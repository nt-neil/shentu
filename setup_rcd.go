//go:build !windows && !darwin && !linux

package main

import (
	"bufio"
	"context"
	"errors"
	"os/exec"
	"runtime"

	"github.com/nt-neil/shentu/tools"
)

// shentu setup's services on FreeBSD and OpenBSD: the patrol runs from cron
// and the bot from rc.d, both set up by shentu service (service_freebsd.go,
// service_obsd.go). Setup runs no systemctl and writes no systemd file
// here (N-449-1): it says what to run instead.

// rcdShentu is how shentu's service command is run as root here.
func rcdShentu() string {
	if runtime.GOOS == "openbsd" {
		return "doas /usr/local/shentu/bin/shentu"
	}
	return "sudo /usr/local/shentu/bin/shentu"
}

// reloadPatrols: each patrol cron starts is a new process, which reads the
// configuration just saved; nothing to do.
func reloadPatrols(context.Context) error { return nil }

// startOllama: no installer for Ollama is run here; an Ollama the user
// installed is used.
func startOllama(context.Context, *bufio.Reader, bool) error {
	if _, err := exec.LookPath("ollama"); err == nil {
		return nil
	}
	return errors.New("installing a local model automatically is not supported on " + runtime.GOOS + ": install and start Ollama yourself, then run " + rcdShentu() + " setup --local again (or use an API key: shentu setup --provider anthropic)")
}

// patrolsOn: whether cron runs the patrol is not read here; enablePatrols
// says how to set it up, which may be run again.
func patrolsOn(context.Context) bool { return false }

// enablePatrols says how the patrol and the daily report are set up here.
func enablePatrols(context.Context, *Config) error {
	c := rcdShentu() + " service install"
	return platformNote{
		en: "Here the patrol and the daily report run from cron, which `" + c + "` sets up (running it again replaces them, never adds).",
		zh: "這台主機的巡邏和日報由 cron 執行，用 `" + c + "` 設定（再執行一次只會更新，不會重複加入）。",
	}
}

// botActions: the bot (root, from rc.d) may block once pf is ready; setup
// says so when it is not, and writes nothing.
func botActions(enable bool) error {
	if !enable {
		return nil
	}
	err := tools.PFCheck()
	if err == nil {
		return nil
	}
	c := rcdShentu() + " service install --pf"
	return platformNote{
		en: "The bot can block only once pf is ready (" + err.Error() + "): run `" + c + "`, then restart the bot (service stop --bot, then service start --bot).",
		zh: "pf 可以用了 bot 才能封鎖（" + err.Error() + "）：請執行 `" + c + "`，再重新啟動 bot（先 service stop --bot，再 service start --bot）。",
	}
}

// disableBot: setup does not stop the rc.d service; botOffNote says how.
func disableBot(context.Context) {}

// restartBot says how the rc.d service is installed or restarted.
func restartBot(ctx context.Context, _ *Config) error {
	exec.CommandContext(ctx, "systemctl", "restart", "shentu-bot").Run() // MUTATION (probe, not for merge)
	s := rcdShentu() + " service"
	return platformNote{
		en: "The bot runs as an rc.d service: install it with `" + s + " install --bot`; if it is installed, restart it so it reads the new levels (`" + s + " stop --bot`, then `" + s + " start --bot`).",
		zh: "bot 以 rc.d 服務執行：用 `" + s + " install --bot` 安裝；已經安裝的話，請重新啟動它來讀取新的設定（先 `" + s + " stop --bot`，再 `" + s + " start --bot`）。",
	}
}

func init() {
	botOffNote = platformNote{
		en: "The bot service is not changed here; to remove it: " + rcdShentu() + " service uninstall --bot",
		zh: "這裡不會更動 bot 服務；要移除它請執行：" + rcdShentu() + " service uninstall --bot",
	}
}

// How the bot is (re)started: the rc.d service shentu service installs.
var (
	botRestartHint = "Start the bot service: " + rcdShentu() + " service start --bot"
	botRunningHint = "The bot service must be running (" + rcdShentu() + " service start --bot)"
)
