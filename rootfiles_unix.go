//go:build darwin || freebsd || linux || openbsd

package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// trustedBinary: launchd (macOS) or cron and rc.d (FreeBSD, OpenBSD) run exe as
// root, so exe and every folder above it must be root's alone (owner
// root, no write for group or others), or the user who could replace it
// would run code as root. Homebrew's
// /usr/local/bin on Intel Macs is a user's: install.sh puts Shentu in
// /usr/local/shentu/bin instead.
func trustedBinary(exe string) error {
	for p := exe; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("%s is a link", p)
		case !ok || st.Uid != 0:
			return fmt.Errorf("%s is not owned by root", p)
		case fi.Mode().Perm()&0o022 != 0:
			return fmt.Errorf("%s may be written by its group or others (mode %v)", p, fi.Mode().Perm())
		}
		if p == "/" || p == filepath.Dir(p) {
			return nil
		}
	}
}

// shQuote quotes s for sh.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// writeRootFile replaces p with b, mode 0644, by a rename in its folder.
func writeRootFile(p string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(p), ".shentu-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}
