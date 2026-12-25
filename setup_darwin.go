package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nt-neil/shentu/tools"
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

// hasNetAdmin: this process may block with pf as block_ip does (root, pf
// on with macOS's anchors loaded).
func hasNetAdmin() bool { return netAdminWhy() == "" }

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
func disableBot(ctx context.Context) error {
	if err := uninstallJobs(ctx, botJobs); err != nil {
		return err
	}
	for _, j := range botJobs {
		// Only launchd's own answer that it is gone counts: print fails for other reasons too.
		for i := 0; ; i++ {
			out, err := launchctl(ctx, "print", "system/"+j.label)
			if err != nil && strings.Contains(string(out), "Could not find service") {
				break
			}
			if i < 10 {
				time.Sleep(300 * time.Millisecond)
				continue
			}
			if err != nil {
				return fmt.Errorf("launchctl print %s: %v %s", j.label, err, strings.TrimSpace(string(out)))
			}
			return platformNote{en: "the service " + j.label + " is still loaded", zh: "服務 " + j.label + " 還沒有移除"}
		}
	}
	return nil
}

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

// netAdminWhy is why this process may not block with pf, "" if it may.
func netAdminWhy() string {
	if err := tools.PFCheck(); err != nil {
		return err.Error()
	}
	return ""
}

// netAdminFix says how to let it.
const netAdminFix = "turn pf on with sudo " + darwinShentu + " setup, then restart the bot"
