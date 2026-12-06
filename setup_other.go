//go:build !windows

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nt-neil/shentu/hostenv"
	"github.com/nt-neil/shentu/tools"
)

// What shentu setup does that differs by OS: here systemd's units, root,
// /etc/shentu and stty.

func setupPrivilege() error {
	if os.Geteuid() != 0 {
		return errors.New("setup writes to /etc/shentu; run it with sudo")
	}
	return nil
}

// configOwner is who must own the configuration folder: root (tests
// replace it).
var configOwner = 0

// ownedBySetup: fi (p's) is owned by configOwner, root.
func ownedBySetup(_ string, fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == configOwner
}

// prepareConfigDir makes the folder setup writes its files to, and checks
// it is root's alone, as secureDir does on Windows: a link, a folder
// another user owns, or one that group or others may write is refused,
// not repaired.
func prepareConfigDir() error {
	dir := configDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir():
		return fmt.Errorf("refusing %s: it is a link or not a folder; remove it and run setup again", dir)
	case !ok || int(st.Uid) != configOwner:
		return fmt.Errorf("refusing %s: root does not own it; make it root's (chown root %s) or remove it, and run setup again", dir, dir)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("refusing %s: its group or others may write to it (mode %v); chmod go-w %s and run setup again", dir, fi.Mode().Perm(), dir)
	}
	return nil
}

func memTotalGB() float64 {
	src, err := hostenv.NewLive(nil)
	if err != nil {
		return 0
	}
	return float64(hostenv.LinuxCollector{}.Resources(src).Value.MemTotalBytes) / (1 << 30)
}

// stdinTerminal: stdin is a terminal, which shows what is typed.
func stdinTerminal() bool {
	st, err := os.Stdin.Stat()
	return err != nil || st.Mode()&os.ModeCharDevice != 0
}

// echoOff turns off terminal echo with stty while a secret is typed, and
// returns what turns it on again; an error if it cannot.
func echoOff() (func(), error) {
	off := exec.Command("stty", "-echo")
	off.Stdin = os.Stdin
	if out, err := off.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("stty -echo: %v %s", err, strings.TrimSpace(string(out)))
	}
	return func() {
		on := exec.Command("stty", "echo")
		on.Stdin = os.Stdin
		on.Run()
	}, nil
}

// fileMode gives the new file f the mode perm exactly (not narrowed by
// the umask); its owner is this process's, root.
func fileMode(f *os.File, perm os.FileMode) error { return f.Chmod(perm) }

// hasNetAdmin: this process may change the firewall (CAP_NET_ADMIN,
// bit 12 of CapEff).
func hasNetAdmin() bool {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "CapEff:"); ok {
			caps, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && caps&(1<<12) != 0
		}
	}
	return false
}

// reloadPatrols: the patrol timers start a new process each time, which
// reads the configuration just saved; nothing to do.
func reloadPatrols(context.Context) error { return nil }

// startOllama installs Ollama with its official script if needed, and
// starts it.
func startOllama(ctx context.Context, in *bufio.Reader, yes bool) error {
	if _, err := exec.LookPath("ollama"); err != nil {
		fmt.Println("Ollama (the local model runtime) is not installed.")
		fmt.Println("It will be installed with its official script: curl -fsSL https://ollama.com/install.sh | sh")
		if !yes && !strings.EqualFold(ask(in, "Install Ollama now? [y/N] "), "y") {
			return errors.New("cancelled")
		}
		cmd := exec.CommandContext(ctx, "sh", "-c", "curl -fsSL https://ollama.com/install.sh | sh")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("installing Ollama: %w", err)
		}
	}
	exec.CommandContext(ctx, "systemctl", "enable", "--now", "ollama").Run()
	for i := 0; i < 30 && !ollamaUp(ctx); i++ {
		time.Sleep(time.Second)
	}
	return nil
}

func patrolsOn(ctx context.Context) bool {
	return exec.CommandContext(ctx, "systemctl", "is-enabled", "--quiet", "shentu-patrol.timer").Run() == nil
}

// enablePatrols turns on the patrol every 30 minutes and the daily report.
func enablePatrols(ctx context.Context, _ *Config) error {
	out, err := exec.CommandContext(ctx, "systemctl", "enable", "--now", "shentu-patrol.timer", "shentu-daily.timer").CombinedOutput()
	if err != nil {
		return errors.New(strings.TrimSpace(string(out)))
	}
	return nil
}

// botActions lets the bot service change the firewall, or not.
func botActions(enable bool) error { return writeActionDropIn(enable) }

// disableBot stops the bot service and keeps it off.
func disableBot(ctx context.Context) {
	exec.CommandContext(ctx, "systemctl", "disable", "--now", "shentu-bot").Run()
}

// restartBot (re)starts the bot service so it reads the levels just saved.
func restartBot(ctx context.Context, _ *Config) error {
	exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
	exec.CommandContext(ctx, "systemctl", "enable", "shentu-bot").Run()
	if out, err := exec.CommandContext(ctx, "systemctl", "restart", "shentu-bot").CombinedOutput(); err != nil {
		return errors.New(strings.TrimSpace(string(out)))
	}
	return nil
}

// secretReaders may read the env file setup writes the keys to.
const secretReaders = "root only"

// asAdmin is how a command that changes the configuration is run.
func asAdmin(cmd string) string { return "sudo " + cmd }

// onServer is a message naming commands to run on the server, as they
// are run here: unchanged ("sudo shentu …").
func onServer(s string) string { return s }

// netAdminWhy is why this process may not change the firewall, "" if it may.
func netAdminWhy() string {
	if hasNetAdmin() {
		return ""
	}
	return "this process does not have CAP_NET_ADMIN"
}

// netAdminFix is how the bot service is let change the firewall.
const netAdminFix = "run `sudo shentu setup` (it adds the systemd drop-in)"

// The wizard's last lines: where the settings are, English and Chinese.
var settingsWhere = [2]string{"/etc/shentu/ (secrets in /etc/shentu/env, root only)", "/etc/shentu/（機密在 /etc/shentu/env，只有 root 能讀）"}

// firewallNote is said after the survey when block_ip cannot work here.
func firewallNote(w *wiz) string {
	if tools.NFTCheck() != nil {
		return w.t("  Note: nftables is not installed, so blocking IPs will not work. Install it: sudo apt install nftables (Debian, Ubuntu) or sudo dnf install nftables (Rocky, Alma, RHEL).",
			"  提醒：沒有安裝 nftables，封鎖 IP 功能無法使用。安裝：sudo apt install nftables（Debian、Ubuntu）或 sudo dnf install nftables（Rocky、Alma、RHEL）。")
	}
	return ""
}
