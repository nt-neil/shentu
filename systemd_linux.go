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

// botActions lets the bot service change the firewall, or not: the
// drop-in setup writes for interaction 3 and 4.
func botActions(enable bool) error { return writeActionDropIn(enable) }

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
	out, err := exec.CommandContext(ctx, "systemctl", "disable", "--now", "shentu-bot").CombinedOutput()
	if err == nil {
		return nil
	}
	if st, serr := exec.CommandContext(ctx, "systemctl", "show", "-p", "LoadState", "shentu-bot").Output(); serr == nil && strings.TrimSpace(string(st)) == "LoadState=not-found" {
		return nil // not installed: nothing to stop
	}
	if s := strings.TrimSpace(string(out)); s != "" {
		return errors.New(s)
	}
	return err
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

// How the bot is (re)started: the shentu-bot systemd service.
const (
	botRestartHint = "Start the service: sudo systemctl restart shentu-bot"
	botRunningHint = "The bot service must be running (systemctl start shentu-bot)"
)
