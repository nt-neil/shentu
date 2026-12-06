package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/nt-neil/shentu/tools"
)

// macOS leaves pf off, and block_ip refuses then. On an explicit yes, setup
// turns it on now and installs pfJob, which turns it on at every start; if
// pf was off before, it says so in pfWasOff, and uninstall turns it off
// again.
var pfJob = launchJob{labelPrefix + "pf", []string{"-E", "-f", "/etc/pf.conf"}, "pf.log",
	"\t<key>RunAtLoad</key>\n\t<true/>\n", "/sbin/pfctl"}

const pfWasOff = "pf-was-off"

// pf as setup and uninstall use it; tests replace them.
var (
	pfEnabled      = tools.PFEnabled
	pfDisable      = tools.PFDisable
	pfRemoveBlocks = tools.RemovePfBlocks
	pfReady        = func() error { return tools.PFCheck() }
)

// firewallNote, after the survey: when pf is not turned on at every start,
// asks whether to (default no, so --yes leaves it).
func firewallNote(ctx context.Context, w *wiz, in *bufio.Reader, cfg *Config) string {
	if _, err := os.Lstat(plistPath(pfJob)); err == nil {
		return w.t("  Blocking IPs uses pf, turned on at every start.", "  封鎖 IP 使用 pf，每次開機都會開啟。")
	}
	on, err := pfEnabled(ctx)
	if err != nil {
		return w.t("  Note: pf's state could not be read ("+err.Error()+"), so blocking IPs may not work.",
			"  提醒：讀不到 pf 的狀態（"+err.Error()+"），封鎖 IP 可能無法使用。")
	}
	fmt.Println(w.t("  Blocking IPs uses pf, macOS's packet filter. It is "+map[bool]string{true: "on now, but not turned on at every start.", false: "off."}[on],
		"  封鎖 IP 使用 macOS 的封包過濾器 pf，"+map[bool]string{true: "目前開著，但開機後不會自動開啟。", false: "目前是關閉的。"}[on]))
	if w.yes || !w.yesNo(in, w.t("  Turn pf on now and at every start?", "  要現在開啟 pf，並在每次開機時開啟嗎？"), false) {
		return w.t("  Without pf on, blocking IPs is refused. To turn it on later, run sudo "+darwinShentu+" setup again.",
			"  pf 沒開時無法封鎖 IP。之後要開啟，再執行一次 sudo "+darwinShentu+" setup。")
	}
	if err := enablePf(ctx, cfg, on); err != nil {
		return w.t("  pf was not turned on: "+err.Error(), "  pf 沒有開啟："+err.Error())
	}
	return w.t("  pf is on, and turned on at every start.", "  pf 已開啟，每次開機都會開啟。")
}

// enablePf installs pfJob (loading it turns pf on) and checks block_ip can
// block; wasOn says whether pf was on before.
func enablePf(ctx context.Context, cfg *Config, wasOn bool) error {
	if !wasOn {
		if err := os.WriteFile(filepath.Join(cfg.StateDir, pfWasOff), nil, 0o600); err != nil {
			return err
		}
	}
	if err := installJobs(ctx, []launchJob{pfJob}); err != nil {
		return err
	}
	return pfReady()
}

// uninstallPf removes block_ip's blocks and pfJob, and turns pf off when
// setup turned it on.
func uninstallPf(ctx context.Context, cfg *Config) error {
	if err := pfRemoveBlocks(ctx); err != nil {
		return fmt.Errorf("the blocks block_ip made were not removed: %v; remove them with sudo pfctl -a com.apple/shentu -F all", err)
	}
	if err := uninstallJobs(ctx, []launchJob{pfJob}); err != nil {
		return err
	}
	dir := "/var/db/shentu"
	if cfg != nil {
		dir = cfg.StateDir
	}
	marker := filepath.Join(dir, pfWasOff)
	if _, err := os.Lstat(marker); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := pfDisable(ctx); err != nil {
		return fmt.Errorf("pf, off before setup turned it on, was not turned off: %v", err)
	}
	return os.Remove(marker)
}
