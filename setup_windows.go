//go:build windows

package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"unsafe"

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

// echoOff turns off the console's echo while a secret is typed, and
// returns what turns it on again.
func echoOff() func() {
	h := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil || windows.SetConsoleMode(h, mode&^windows.ENABLE_ECHO_INPUT) != nil {
		return func() {}
	}
	return func() { windows.SetConsoleMode(h, mode) }
}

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

// startService installs sp if needed and starts it; restart stops a
// running one first, so it reads the configuration just saved.
func startService(cfg *Config, sp svcSpec, restart bool) error {
	st, ok := serviceState(sp)
	if !ok {
		if err := installService(cfg, sp); err != nil {
			return err
		}
	}
	return withService(sp, func(s *mgr.Service) error {
		if st == svc.Running && !restart {
			return nil
		}
		if st != svc.Stopped && ok {
			if err := stopService(s); err != nil {
				return err
			}
		}
		return s.Start()
	})
}

// botActions: the bot changes no firewall on Windows yet; nothing to set.
func botActions(bool) error { return nil }

// disableBot stops the ShentuBot service if it runs; set to notifications
// only, it stays stopped when started again.
func disableBot(context.Context) {
	if st, ok := serviceState(botSpec); ok && st != svc.Stopped {
		withService(botSpec, stopService)
	}
}

func restartBot(_ context.Context, cfg *Config) error {
	return startService(cfg, botSpec, true)
}

// secretReaders may read the env file setup writes the keys to.
const secretReaders = "SYSTEM and Administrators only"

// asAdmin is how a command that changes the configuration is run: in an
// elevated prompt, as setup itself is.
func asAdmin(cmd string) string { return cmd }

// The wizard's last lines: where the settings are, English and Chinese.
var settingsWhere = [2]string{`%ProgramData%\Shentu\ (secrets in its env file, SYSTEM and Administrators only)`,
	`%ProgramData%\Shentu\（機密在其中的 env 檔，只有 SYSTEM 和 Administrators 能讀）`}

// firewallNote: Windows Firewall is always there.
func firewallNote(*wiz) string { return "" }
