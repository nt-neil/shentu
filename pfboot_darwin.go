package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/nt-neil/shentu/tools"
)

// macOS leaves pf off, and block_ip refuses then. On an explicit yes, setup
// installs pfJob, which runs `shentu service pf-on` now and at every start:
// it takes a reference on pf (pfctl -E) and keeps its token in pfToken;
// uninstall gives it back (pfctl -X), so pf goes off again only if nothing
// else (a VPN, Internet Sharing) holds one (S-384-4).
var pfJob = launchJob{labelPrefix + "pf", []string{"service", "pf-on"}, "pf.log",
	"\t<key>RunAtLoad</key>\n\t<true/>\n", ""}

const pfToken = "pf-token"

// pf as setup, pf-on and uninstall use it; tests replace them.
var (
	pfEnabled      = tools.PFEnabled
	pfEnable       = tools.PFEnable
	pfRelease      = tools.PFRelease
	pfRemoveBlocks = tools.RemovePfBlocks
	pfReady        = func() error { return tools.PFCheck() }
)

func pfTokenPath(cfg *Config) string {
	dir := "/var/db/shentu"
	if cfg != nil {
		dir = cfg.StateDir
	}
	return filepath.Join(dir, pfToken)
}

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
	if err := pfOn(ctx, cfg); err == nil {
		err = installJobs(ctx, []launchJob{pfJob})
	}
	if err == nil {
		err = pfReady()
	}
	if err != nil {
		return w.t("  pf was not turned on: "+err.Error(), "  pf 沒有開啟："+err.Error())
	}
	return w.t("  pf is on, and turned on at every start.", "  pf 已開啟，每次開機都會開啟。")
}

// pfOn takes a reference on pf and keeps its token, then gives back the
// one kept before (none after a restart): taken first, so pf is never off
// between. /etc/pf.conf is loaded only when pf was off.
func pfOn(ctx context.Context, cfg *Config) error {
	on, err := pfEnabled(ctx)
	if err != nil {
		return err
	}
	token, err := pfEnable(ctx, !on)
	if err != nil {
		return err
	}
	p := pfTokenPath(cfg)
	old, _ := os.ReadFile(p)
	if err := os.WriteFile(p+".tmp", []byte(token+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(p+".tmp", p); err != nil {
		return err
	}
	if o := strings.TrimSpace(string(old)); o != "" && o != token {
		pfRelease(ctx, o) // gone with a restart: nothing to give back
	}
	return nil
}

// uninstallPf removes block_ip's blocks and pfJob, and gives back shentu's
// reference on pf.
func uninstallPf(ctx context.Context, cfg *Config) error {
	if err := pfRemoveBlocks(ctx); err != nil {
		return fmt.Errorf("the blocks block_ip made were not removed: %v; remove them with sudo pfctl -a com.apple/shentu -F all", err)
	}
	if err := uninstallJobs(ctx, []launchJob{pfJob}); err != nil {
		return err
	}
	p := pfTokenPath(cfg)
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if t := strings.TrimSpace(string(b)); t != "" {
		if err := pfRelease(ctx, t); err != nil {
			fmt.Fprintln(os.Stderr, "warning: shentu's reference on pf was not given back ("+err.Error()+"); pf stays as it is: turn it off with sudo pfctl -d if nothing else needs it")
		}
	}
	return os.Remove(p)
}
