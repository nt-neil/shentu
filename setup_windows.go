//go:build windows

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/nt-neil/shentu/tools"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// What shentu setup does that differs by OS: here an elevated prompt,
// %ProgramData%\Shentu with its protected ACL, the console's echo and the
// Shentu and ShentuBot services.

func setupPrivilege() error {
	if !privileged() {
		return privilegeError("setup")
	}
	return nil
}

// prepareConfigDir makes the configuration folder one only SYSTEM and
// Administrators control (stateSDDL), created so in one step, or setting
// that again on a folder that is already trusted; a folder someone else
// made first is refused. The files setup writes inherit it: the env file
// with the keys is readable by SYSTEM and Administrators only, as root's
// 0600 file is on Linux.
func prepareConfigDir() error { return secureDir(configDir(), true) }

var procGlobalMemoryStatusEx = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")

func memTotalGB() float64 {
	var m struct {
		Length, MemoryLoad                     uint32
		TotalPhys, AvailPhys, TotalPageFile    uint64
		AvailPageFile, TotalVirtual, AvailVirt uint64
		AvailExtendedVirtual                   uint64
	}
	m.Length = uint32(unsafe.Sizeof(m))
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); r == 0 {
		return 0
	}
	return float64(m.TotalPhys) / (1 << 30)
}

// stdinTerminal: stdin is a console, or the pipe a Cygwin or MSYS
// terminal (mintty, Git Bash) gives a program, which shows what is typed.
func stdinTerminal() bool {
	st, err := os.Stdin.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice != 0 {
		return true
	}
	return st.Mode()&os.ModeNamedPipe != 0 && ptyPipe(pipeName(windows.Handle(os.Stdin.Fd())))
}

// pipeName is the name of the pipe h, "" if it cannot be read.
func pipeName(h windows.Handle) string {
	var buf [4 + 2*windows.MAX_PATH]byte
	if windows.GetFileInformationByHandleEx(h, windows.FileNameInfo, &buf[0], uint32(len(buf))) != nil {
		return ""
	}
	n := *(*uint32)(unsafe.Pointer(&buf[0])) / 2
	if n > windows.MAX_PATH {
		return ""
	}
	return windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[4])), n))
}

// ptyPipe: name is the pipe of a Cygwin or MSYS terminal
// (\cygwin-<hex>-pty<n>-from-master, \msys-…).
func ptyPipe(name string) bool {
	name = strings.TrimPrefix(name, `\`)
	for _, p := range []string{"cygwin-", "msys-"} {
		if rest, ok := strings.CutPrefix(name, p); ok {
			if i := strings.Index(rest, "-pty"); i > 0 && strings.Contains(rest[i:], "-from-master") {
				return true
			}
		}
	}
	return false
}

// echoOff turns off the console's echo while a secret is typed, and
// returns what turns it on again; an error if it cannot (stdin is no
// console).
func echoOff() (func(), error) {
	h := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return nil, fmt.Errorf("stdin is not a console: %v", err)
	}
	if err := windows.SetConsoleMode(h, mode&^windows.ENABLE_ECHO_INPUT); err != nil {
		return nil, fmt.Errorf("the console's echo could not be turned off: %v", err)
	}
	return func() { windows.SetConsoleMode(h, mode) }, nil
}

// ownedBySetup: p is owned by SYSTEM or Administrators (or
// TrustedInstaller), as a file an elevated setup made is.
func ownedBySetup(p string, _ os.FileInfo) bool {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	o, _, err := sd.Owner()
	return err == nil && trustedSID(o)
}

// hasNetAdmin: this process may change the firewall as block_ip does: an
// elevated token (ShentuBot runs as LocalSystem), with the Windows
// Firewall (MpsSvc) and Task Scheduler (Schedule) services running, which
// a block's rule and its expiry task need. Anything unknown is false.
func hasNetAdmin() bool { return netAdminWhy() == "" }

// netAdminWhy is why this process may not change the firewall, "" if it
// may: also when a rule would not be in force (winFirewallReady: a profile
// off, or group policy not merging local rules). The services are opened for their status only: MpsSvc is
// protected, and asking it for more is refused even to administrators.
func netAdminWhy() string {
	if !privileged() {
		return "not elevated"
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "the service manager: " + err.Error()
	}
	defer windows.CloseServiceHandle(scm)
	for _, name := range []string{"MpsSvc", "Schedule"} {
		n, _ := windows.UTF16PtrFromString(name)
		h, err := windows.OpenService(scm, n, windows.SERVICE_QUERY_STATUS)
		if err != nil {
			return name + ": " + err.Error()
		}
		var st windows.SERVICE_STATUS
		err = windows.QueryServiceStatus(h, &st)
		windows.CloseServiceHandle(h)
		if err != nil {
			return name + ": " + err.Error()
		}
		if st.CurrentState != windows.SERVICE_RUNNING {
			return name + " is not running"
		}
	}
	if err := tools.WinFirewallReady(); err != nil {
		return err.Error()
	}
	return ""
}

// fileMode: the new file takes the folder's ACL (inherited); its owner is
// the elevated administrator's default (Administrators).
func fileMode(*os.File, os.FileMode) error { return nil }

// startOllama: Ollama for Windows is installed and started by its own
// installer, not by setup.
func startOllama(context.Context, *bufio.Reader, bool) error {
	return errors.New("Ollama is not running: install Ollama for Windows from https://ollama.com/download, start it, and run shentu setup again")
}

// serviceState is the service's state, and whether it is installed.
func serviceState(sp svcSpec) (svc.State, bool) {
	m, err := mgr.Connect()
	if err != nil {
		return 0, false
	}
	defer m.Disconnect()
	s, err := m.OpenService(sp.name)
	if err != nil {
		return 0, false
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return 0, true
	}
	return st.State, true
}

func patrolsOn(context.Context) bool {
	st, ok := serviceState(patrolSpec)
	return ok && st == svc.Running
}

// enablePatrols installs the Shentu service if it is not, and starts it:
// it patrols every 30 minutes and sends the daily report.
func enablePatrols(_ context.Context, cfg *Config) error {
	return startService(cfg, patrolSpec, false)
}

// reloadPatrols restarts the Shentu service if it runs, so it reads the
// configuration just saved: it reads it once, when it starts.
func reloadPatrols(context.Context) error {
	if st, ok := serviceState(patrolSpec); !ok || st == svc.Stopped {
		return nil
	}
	cfg, err := loadConfig(configPath())
	if err == nil {
		err = startService(cfg, patrolSpec, true)
	}
	if err != nil {
		return fmt.Errorf("the Shentu service may still run with the old settings (%v); restart it: shentu service stop, then shentu service start", err)
	}
	fmt.Println("Restarted the Shentu service, so it reads the new settings.")
	return nil
}

// settleWait bounds how long startService waits for a service between
// states (starting, stopping) before it sends a control.
var settleWait = 60 * time.Second

// settled waits until s is not between states, and gives its state.
func settled(s *mgr.Service) (svc.State, error) {
	for deadline := time.Now().Add(settleWait); ; {
		st, err := s.Query()
		if err != nil {
			return 0, err
		}
		switch st.State {
		case svc.StartPending, svc.StopPending, svc.ContinuePending, svc.PausePending:
		default:
			return st.State, nil
		}
		if time.Now().After(deadline) {
			return st.State, fmt.Errorf("the service is still %s after %s", stateName(st.State), settleWait)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// serviceBinary is the command line installService gives sp.
func serviceBinary(sp svcSpec) (string, error) {
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	s := windows.EscapeArg(filepath.Join(pf, "Shentu", "shentu.exe"))
	for _, a := range sp.runArgs {
		s += " " + windows.EscapeArg(a)
	}
	return s, nil
}

// startAutomatic checks that s runs the binary installService gave it,
// and sets it to start with Windows again if someone set it to Manual or
// Disabled.
func startAutomatic(s *mgr.Service, sp svcSpec) error {
	c, err := s.Config()
	if err != nil {
		return err
	}
	want, err := serviceBinary(sp)
	if err != nil {
		return err
	}
	if !strings.EqualFold(c.BinaryPathName, want) {
		return fmt.Errorf("the %s service runs %s, not %s; uninstall it (shentu service uninstall%s) and run setup again", sp.name, c.BinaryPathName, want, sp.flag)
	}
	if c.StartType == mgr.StartAutomatic {
		return nil
	}
	c.StartType = mgr.StartAutomatic
	return s.UpdateConfig(c)
}

// startService installs sp if needed, sets it to start with Windows, and
// starts it; restart stops a running one first, so it reads the
// configuration just saved. A service between states is waited for first.
func startService(cfg *Config, sp svcSpec, restart bool) error {
	if _, ok := serviceState(sp); !ok {
		if err := installService(cfg, sp); err != nil {
			return err
		}
	}
	return withService(sp, func(s *mgr.Service) error {
		if err := startAutomatic(s, sp); err != nil {
			return err
		}
		st, err := settled(s)
		if err != nil {
			return err
		}
		if st == svc.Running && !restart {
			return nil
		}
		if st != svc.Stopped {
			if err := stopService(s); err != nil {
				return err
			}
		}
		return s.Start()
	})
}

// botActions: the bot changes no firewall on Windows yet; nothing to set.
func botActions(bool) error { return nil }

// disableBot stops the ShentuBot service and sets it to Disabled, as
// systemctl disable --now does; restartBot sets it to start with Windows
// again.
func disableBot(context.Context) error {
	if _, ok := serviceState(botSpec); !ok {
		return nil
	}
	return withService(botSpec, func(s *mgr.Service) error {
		var stopErr error
		if st, err := settled(s); err != nil {
			stopErr = err
		} else if st != svc.Stopped {
			stopErr = stopService(s)
		}
		c, err := s.Config()
		if err != nil {
			return errors.Join(stopErr, err)
		}
		c.StartType = mgr.StartDisabled
		return errors.Join(stopErr, s.UpdateConfig(c))
	})
}

func restartBot(_ context.Context, cfg *Config) error {
	return startService(cfg, botSpec, true)
}

// secretReaders may read the env file setup writes the keys to.
const secretReaders = "SYSTEM and Administrators only"

// asAdmin is how a command that changes the configuration is run: in an
// elevated prompt, as setup itself is.
func asAdmin(cmd string) string { return cmd }

// onServer is a message naming commands to run on the server, as they
// are run here: "sudo shentu …" is "shentu …" in an elevated prompt.
func onServer(s string) string { return strings.ReplaceAll(s, "sudo shentu", "shentu") }

// netAdminFix is what lets the ShentuBot service change the firewall.
const netAdminFix = "the ShentuBot service must run as LocalSystem (shentu service install --bot) with the Windows Firewall and Task Scheduler services running"

// The wizard's last lines: where the settings are, English and Chinese.
var settingsWhere = [2]string{`%ProgramData%\Shentu\ (secrets in its env file, SYSTEM and Administrators only)`,
	`%ProgramData%\Shentu\（機密在其中的 env 檔，只有 SYSTEM 和 Administrators 能讀）`}

// firewallNote: Windows Firewall is always there.
func firewallNote(context.Context, *wiz, *bufio.Reader, *Config) string { return "" }
