package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/nt-neil/shentu/tools"
	"golang.org/x/sys/unix"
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

// pfOn takes a reference on pf and keeps its token with this start's
// boot session, then gives back the one kept before: taken first, so pf is
// never off between. A token kept in an earlier start is not given back:
// pf's references are gone with a restart, and its number may now be
// another program's (S-384-8). /etc/pf.conf is loaded only when pf was off.
func pfOn(ctx context.Context, cfg *Config) error {
	on, err := pfEnabled(ctx)
	if err != nil {
		return err
	}
	boot, err := pfBootTime()
	if err != nil {
		return err
	}
	token, err := pfEnable(ctx, !on)
	if err != nil {
		return err
	}
	p := pfTokenPath(cfg)
	old, oldBoot := readPfToken(p)
	if err := os.WriteFile(p+".tmp", []byte(token+" "+boot+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(p+".tmp", p); err != nil {
		return err
	}
	if old != "" && old != token && oldBoot == boot {
		pfRelease(ctx, old)
	}
	return nil
}

var reUUID = regexp.MustCompile(`^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$`)

// pfWarn takes uninstall's warnings about pf.
var pfWarn io.Writer = os.Stderr

// pfBootTime names this start: kern.bootsessionuuid, new at every start
// and not moved by a clock set (kern.boottime is, S-386-2).
var pfBootTime = func() (string, error) {
	u, err := unix.Sysctl("kern.bootsessionuuid")
	if err != nil || u == "" {
		return "", fmt.Errorf("kern.bootsessionuuid could not be read (%v)", err)
	}
	return u, nil
}

// readPfToken reads pfToken: the token and the start it was taken in
// ("" for either when the file is missing or not understood).
func readPfToken(p string) (token, boot string) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", ""
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		return "", ""
	}
	return f[0], f[1]
}

// uninstallPf removes block_ip's blocks and pfJob, and gives back shentu's
// reference on pf, when it was taken in this start.
func uninstallPf(ctx context.Context, cfg *Config) error {
	if err := pfRemoveBlocks(ctx); err != nil {
		return fmt.Errorf("the blocks block_ip made were not removed: %v; remove them with sudo pfctl -a com.apple/shentu -F all", err)
	}
	_, jerr := os.Lstat(plistPath(pfJob))
	hadJob := jerr == nil
	if err := uninstallJobs(ctx, []launchJob{pfJob}); err != nil {
		return err
	}
	const off = "; pf may still be on: turn it off with sudo pfctl -d if nothing else (a VPN, Internet Sharing) needs it"
	p := pfTokenPath(cfg)
	token, boot := readPfToken(p)
	now, berr := pfBootTime()
	switch {
	case token == "":
		if hadJob { // S-384-7
			fmt.Fprintln(pfWarn, "warning: shentu's record of its reference on pf ("+p+") is missing or not understood"+off)
		}
	case berr != nil: // S-386-1
		fmt.Fprintln(pfWarn, "warning: shentu's reference on pf was not given back: this start could not be told ("+berr.Error()+")"+off)
	case !reUUID.MatchString(boot): // S-387-1: kern.boottime, before S-386-2
		fmt.Fprintln(pfWarn, "warning: shentu's record of its reference on pf is in an older format, so it was not given back"+off)
	case boot != now:
		fmt.Fprintln(pfWarn, "warning: shentu's reference on pf was taken before the last restart, so it was not given back"+off)
	default:
		if err := pfRelease(ctx, token); err != nil {
			fmt.Fprintln(pfWarn, "warning: shentu's reference on pf was not given back ("+err.Error()+")"+off)
		}
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
