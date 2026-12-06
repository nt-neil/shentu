package main

import (
	"bufio"
	"context"
	"errors"
	"strings"

	"golang.org/x/sys/unix"
)

// The services of shentu setup on macOS: launchd's daemons (service_darwin.go).

func memTotalGB() float64 {
	n, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return 0
	}
	return float64(n) / (1 << 30)
}

// hasNetAdmin: block_ip does not change macOS's firewall.
func hasNetAdmin() bool { return false }

// reloadPatrols: each patrol is a new process, which reads the
// configuration just saved; nothing to do.
func reloadPatrols(context.Context) error { return nil }

// startOllama: Ollama for macOS is an app, installed and started by its user.
func startOllama(context.Context, *bufio.Reader, bool) error {
	return errors.New("Ollama is not running: install Ollama for macOS from https://ollama.com/download (or brew install ollama), start it, and run sudo " + darwinShentu + " setup again")
}

func patrolsOn(ctx context.Context) bool {
	_, err := launchctl(ctx, "print", "system/"+patrolJobs[0].label)
	return err == nil
}

// enablePatrols installs and loads the patrol and daily report daemons.
func enablePatrols(ctx context.Context, _ *Config) error { return installJobs(ctx, patrolJobs) }

// botActions: there is nothing to grant the bot on macOS.
func botActions(bool) error { return nil }

// disableBot unloads the bot's daemon and removes it.
func disableBot(ctx context.Context) { uninstallJobs(ctx, botJobs) }

// restartBot (re)installs and (re)loads the bot's daemon, so it reads the
// levels just saved.
func restartBot(ctx context.Context, _ *Config) error { return installJobs(ctx, botJobs) }

// darwinShentu is the binary install.sh puts in place: commands that run
// as root are written with its full path, since /usr/local/bin, where its
// link is, may belong to a user (Homebrew), who could put another program
// behind "sudo shentu".
const darwinShentu = "/usr/local/shentu/bin/shentu"

// asAdmin is how a command that changes the configuration is run.
func asAdmin(cmd string) string {
	if rest, ok := strings.CutPrefix(cmd, "shentu"); ok {
		cmd = darwinShentu + rest
	}
	return "sudo " + cmd
}

// onServer is a message naming commands to run on the server, with the
// binary's full path.
func onServer(s string) string { return strings.ReplaceAll(s, "sudo shentu", "sudo "+darwinShentu) }

// netAdminWhy is why this process may not change the firewall.
func netAdminWhy() string { return "blocking IPs is not available on macOS" }

// netAdminFix: nothing lets it yet.
const netAdminFix = "it answers questions only on macOS"

// firewallNote is said after the survey.
func firewallNote(w *wiz) string {
	return w.t("  Note: blocking IPs is not available on macOS.", "  提醒：macOS 上還不能封鎖 IP。")
}
