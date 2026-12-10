//go:build !windows && !darwin

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nt-neil/shentu/hostenv"
	"github.com/nt-neil/shentu/tools"
)

// The services of shentu setup on Linux: systemd's units in packaging/.

func memTotalGB() float64 {
	src, err := hostenv.NewLive(nil)
	if err != nil {
		return 0
	}
	return float64(hostenv.LinuxCollector{}.Resources(src).Value.MemTotalBytes) / (1 << 30)
}

// hasNetAdmin: this process may change the firewall (CAP_NET_ADMIN,
// bit 12 of CapEff). On FreeBSD and OpenBSD (O3c) the bot runs as root
// from rc.d and there is no CapEff: it may when pf can block (root, pf
// on, anchor "shentu" loaded).
func hasNetAdmin() bool {
	if netAdminBSD() {
		return tools.PFCheck() == nil
	}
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

// botActions lets the bot service change the firewall, or not. On FreeBSD
// and OpenBSD no systemd file is written: the bot (root, from rc.d) may
// block once pf is ready, which service install --pf does; if it is not,
// setup says so.
func botActions(enable bool) error {
	if !netAdminBSD() {
		return writeActionDropIn(enable)
	}
	if err := tools.PFCheck(); enable && err != nil {
		return fmt.Errorf("the bot can block only once pf is ready (%v): %s", err, netAdminFix)
	}
	return nil
}

// bsdShentu is how shentu's service command is run as root on FreeBSD and OpenBSD.
func bsdShentu() string {
	if netAdminOS == "openbsd" {
		return "doas /usr/local/shentu/bin/shentu"
	}
	return "sudo /usr/local/shentu/bin/shentu"
}

// disableBot stops the bot service and keeps it off. On FreeBSD and
// OpenBSD the bot is an rc.d service shentu service installs: setup says
// how to remove it rather than run systemctl.
func disableBot(ctx context.Context) {
	if netAdminBSD() {
		fmt.Println("The bot service is not changed here; to remove it: " + bsdShentu() + " service uninstall --bot")
		return
	}
	exec.CommandContext(ctx, "systemctl", "disable", "--now", "shentu-bot").Run()
}

// restartBot (re)starts the bot service so it reads the levels just saved.
func restartBot(ctx context.Context, _ *Config) error {
	if netAdminBSD() { // an rc.d service: setup does not start it
		return errors.New("on this system the bot runs from rc.d: install it with " + bsdShentu() + " service install --bot, or, installed, restart it (service stop --bot, then service start --bot)")
	}
	exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
	exec.CommandContext(ctx, "systemctl", "enable", "shentu-bot").Run()
	if out, err := exec.CommandContext(ctx, "systemctl", "restart", "shentu-bot").CombinedOutput(); err != nil {
		return errors.New(strings.TrimSpace(string(out)))
	}
	return nil
}

// asAdmin is how a command that changes the configuration is run.
func asAdmin(cmd string) string { return "sudo " + cmd }

// onServer is a message naming commands to run on the server, as they
// are run here: unchanged ("sudo shentu …").
func onServer(s string) string { return s }

// netAdminWhy is why this process may not change the firewall, "" if it may.
func netAdminWhy() string {
	if netAdminBSD() {
		if err := tools.PFCheck(); err != nil {
			return err.Error()
		}
		return ""
	}
	if hasNetAdmin() {
		return ""
	}
	return "this process does not have CAP_NET_ADMIN"
}

// netAdminOS is runtime.GOOS (tests replace it).
var netAdminOS = runtime.GOOS

// netAdminBSD: block_ip uses pf here, which the bot (root) may use when pf can block.
func netAdminBSD() bool { return netAdminOS == "freebsd" || netAdminOS == "openbsd" }

// netAdminFix is how the bot service is let change the firewall.
var netAdminFix = func() string {
	switch runtime.GOOS {
	case "freebsd":
		return "run `sudo /usr/local/shentu/bin/shentu service install --pf`, then restart the bot (service stop --bot, service start --bot)"
	case "openbsd":
		return "run `doas /usr/local/shentu/bin/shentu service install --pf`, then restart the bot (service stop --bot, service start --bot)"
	}
	return "run `sudo shentu setup` (it adds the systemd drop-in)"
}()

// firewallNote is said after the survey when block_ip cannot work here.
func firewallNote(_ context.Context, w *wiz, _ *bufio.Reader, _ *Config) string {
	if tools.NFTCheck() != nil {
		return w.t("  Note: nftables is not installed, so blocking IPs will not work. Install it: sudo apt install nftables (Debian, Ubuntu) or sudo dnf install nftables (Rocky, Alma, RHEL).",
			"  提醒：沒有安裝 nftables，封鎖 IP 功能無法使用。安裝：sudo apt install nftables（Debian、Ubuntu）或 sudo dnf install nftables（Rocky、Alma、RHEL）。")
	}
	return ""
}
