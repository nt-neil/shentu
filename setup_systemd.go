//go:build !windows && !darwin

package main

import (
	"bufio"
	"context"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/nt-neil/shentu/hostenv"
	"github.com/nt-neil/shentu/tools"
)

// What shentu setup shares on Linux and the BSDs. Everything that runs
// systemctl or writes systemd's files is in systemd_linux.go; FreeBSD's and
// OpenBSD's ways (rc.d, cron, shentu service) are in setup_rcd.go.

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
	if tools.LinuxBlockCheck() != nil {
		return w.t("  Note: blocking IPs will not work here: it needs nftables, or iptables with ipset (and firewalld not running). Install nftables: sudo apt install nftables (Debian, Ubuntu) or sudo dnf install nftables (Rocky, Alma, RHEL).",
			"  提醒：這台主機無法封鎖 IP：需要 nftables，或 iptables 加 ipset（而且 firewalld 沒有在執行）。安裝 nftables：sudo apt install nftables（Debian、Ubuntu）或 sudo dnf install nftables（Rocky、Alma、RHEL）。")
	}
	return ""
}
