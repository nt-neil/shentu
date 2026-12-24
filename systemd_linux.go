//go:build linux

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Linux's services of shentu setup: systemd's units in packaging/. Every
// systemctl call and every systemd file shentu setup makes is here, built
// on Linux only (N-449-1); FreeBSD and OpenBSD have setup_rcd.go.

// reloadPatrols: the patrol timers start a new process each time, which
// reads the configuration just saved; nothing to do.
func reloadPatrols(context.Context) error { return nil }

// startOllama installs Ollama with its official script if needed, and
// starts it.
func startOllama(ctx context.Context, in *bufio.Reader, yes bool) error {
	if _, err := exec.LookPath("ollama"); err != nil && !systemdHost() {
		return errors.New("installing a local model automatically needs systemd: install and start Ollama yourself, then run sudo shentu setup --local again (or use an API key: shentu setup --provider anthropic)")
	}
	if !systemdHost() {
		return nil
	}
	if _, err := exec.LookPath("ollama"); err != nil {
		fmt.Println("Ollama (the local model runtime) is not installed.")
		fmt.Println("It will be installed with its official script: curl -fsSL https://ollama.com/install.sh | sh")
		if !yes && !answeredYes(askLine(in, "Install Ollama now? [y/N] ")) {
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
	if openrcHost() {
		cur, err := obsdCrontab(ctx)
		return err == nil && slices.Contains(strings.SplitAfter(cur, "\n"), blockBegin("patrol")+"\n")
	}
	return exec.CommandContext(ctx, "systemctl", "is-enabled", "--quiet", "shentu-patrol.timer").Run() == nil
}

// enablePatrols turns on the patrol every 30 minutes and the daily report.
func enablePatrols(ctx context.Context, cfg *Config) error {
	switch linuxInit() {
	case initOpenRC:
		return installOpenRCPatrol(ctx, cfg)
	case initUnknown:
		return errNoInit
	}
	out, err := exec.CommandContext(ctx, "systemctl", "enable", "--now", "shentu-patrol.timer", "shentu-daily.timer").CombinedOutput()
	if err != nil {
		return errors.New(strings.TrimSpace(string(out)))
	}
	return nil
}

// botActions lets the bot service change the firewall, or not: the
// drop-in setup writes for interaction 3 and 4.
// Where OpenRC runs the bot, shentu --confine gives it CAP_NET_ADMIN and
// CAP_NET_RAW at interaction 3 or 4, read from the configuration when it
// starts: restartBot follows.
func botActions(enable bool) error {
	if !systemdHost() {
		return nil
	}
	return writeActionDropIn(enable)
}

// netAdminDropIn is the systemd drop-in (tests replace it).
var netAdminDropIn = "/etc/systemd/system/shentu-bot.service.d/actions.conf"

// writeActionDropIn gives the bot service CAP_NET_ADMIN, or takes it away again.
// CAP_NET_RAW too, for block_ip where nftables is not installed: iptables'
// set match (both builds) and legacy iptables open a raw socket, refused
// without it under this unit's limits (measured on PR #513: "Can't open
// socket to ipset", "can't initialize iptables table `filter'").
func writeActionDropIn(enable bool) error {
	if !enable {
		if err := os.Remove(netAdminDropIn); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(netAdminDropIn), 0o755); err != nil {
		return err
	}
	text := "# Written by `shentu setup` for [bot] interaction = 3 or 4: lets block_ip change the firewall.\n[Service]\nCapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_NET_ADMIN CAP_NET_RAW\n"
	return os.WriteFile(netAdminDropIn, []byte(text), 0o644)
}

// disableBot stops the bot service and keeps it off.
func disableBot(ctx context.Context) error {
	switch linuxInit() {
	case initOpenRC:
		return uninstallOpenRCBot(ctx)
	case initUnknown: // a container, or another init
		return errBotNoService
	}
	out, err := exec.CommandContext(ctx, "systemctl", "disable", "--now", "shentu-bot").CombinedOutput()
	if err == nil {
		return nil
	}
	// No unit file: not installed, or deleted while the bot runs on.
	exec.CommandContext(ctx, "systemctl", "stop", "shentu-bot").Run()
	if b, serr := exec.CommandContext(ctx, "systemctl", "show", "-p", "LoadState", "-p", "ActiveState", "shentu-bot").Output(); serr == nil {
		if st := string(b); strings.Contains(st, "LoadState=not-found") && (strings.Contains(st, "ActiveState=inactive") || strings.Contains(st, "ActiveState=failed")) {
			return nil
		}
	}
	if s := strings.TrimSpace(string(out)); s != "" {
		return errors.New(s)
	}
	return err
}

// restartBot (re)starts the bot service so it reads the levels just saved.
func restartBot(ctx context.Context, cfg *Config) error {
	switch linuxInit() {
	case initOpenRC:
		return installOpenRCBot(ctx, cfg)
	case initUnknown:
		return platformNote{"systemd does not run here, so the bot was not started. Run it with: sudo shentu bot", "這裡沒有執行 systemd，所以沒有啟動 bot。請自行執行：sudo shentu bot"}
	}
	exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
	exec.CommandContext(ctx, "systemctl", "enable", "shentu-bot").Run()
	if out, err := exec.CommandContext(ctx, "systemctl", "restart", "shentu-bot").CombinedOutput(); err != nil {
		return errors.New(strings.TrimSpace(string(out)))
	}
	return nil
}

// botStopCmd is the command that stops the bot and keeps it off, "" where no
// service manager runs it: whoever started it stops it.
func botStopCmd() string {
	switch linuxInit() {
	case initOpenRC:
		return asAdmin("shentu service uninstall --bot")
	case initUnknown:
		return ""
	}
	return "sudo systemctl disable --now shentu-bot"
}

// How the bot is (re)started: the shentu-bot systemd service, or OpenRC's.
var (
	botRestartHint = map[bool]string{true: "Start the service: sudo systemctl restart shentu-bot", false: "Start the service: sudo shentu service start --bot"}[!openrcHost()]
	botRunningHint = map[bool]string{true: "The bot service must be running (systemctl start shentu-bot)", false: "The bot service must be running (sudo shentu service start --bot)"}[!openrcHost()]
)

// systemdHost: systemd runs the services here.
func systemdHost() bool { return linuxInit() == initSystemd }

func init() {
	if openrcHost() {
		respawned = true // supervise-daemon
		// The bot gets CAP_NET_ADMIN from shentu --confine, when it starts.
		netAdminFix = "run `sudo shentu setup` with [bot] interaction 3 or 4, then restart the bot (sudo shentu service stop --bot, then sudo shentu service start --bot)"
	}
}
