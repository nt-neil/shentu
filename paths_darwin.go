package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// macOS: the configuration in /etc/shentu (/private/etc/shentu), the state
// in /var/db/shentu (Apple's place for daemons' data), the services
// launchd's (service_darwin.go).

// osDefaults moves the state to /var/db/shentu; the log and watch paths
// are set for macOS in loadConfig.
func osDefaults(c *Config) { c.StateDir = "/var/db/shentu" }

// trustConfig: run as root (the launchd daemons are), the configuration
// folder and everything in it must be root's alone, as setup leaves it
// (prepareConfigDir) and as on Windows (#373): no links, owner root, no
// write for group or others. Otherwise a user who could change a file
// there would choose what root runs (the model, the notifier, skills). A
// missing folder holds nothing to read; only root may create one in
// /private/etc. Not run as root, the process can do no more than its user.
func trustConfig(path string) (bool, error) {
	if os.Geteuid() != 0 {
		return true, nil
	}
	dir := filepath.Dir(path)
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err := rootOnlyTree(dir, 0); err != nil {
		return false, fmt.Errorf("refusing the configuration: %w; make it root's (sudo chown -R root:wheel %s; sudo chmod -R go-w %s) or remove what is not Shentu's", err, dir, dir)
	}
	return true, nil
}

// trustSkills: the skills are read from the configuration folder, so the
// same check decides (always passes when not root).
func trustSkills(dir string) bool {
	_, err := trustConfig(filepath.Join(filepath.Dir(dir), "shentu.toml"))
	return err == nil
}

// rootOnlyTree checks dir and every entry under it: no links or other
// irregular files, owned by owner (root; tests pass their own), no write
// for group or others.
func rootOnlyTree(dir string, owner int) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular|fs.ModeNamedPipe|fs.ModeSocket|fs.ModeDevice) != 0:
			return fmt.Errorf("%s is a link or not a regular file", p)
		case !ok || int(st.Uid) != owner:
			return fmt.Errorf("%s is not owned by root", p)
		case fi.Mode().Perm()&0o022 != 0:
			return fmt.Errorf("%s may be written by its group or others (mode %v)", p, fi.Mode().Perm())
		}
		return nil
	})
}

// privilegeError is what a command that changes the state says without it.
func privilegeError(what string) error {
	return errors.New(what + " changes /var/db/shentu; run it with sudo")
}

// How the bot is (re)started: its launchd daemon.
const (
	botRestartHint = "Start the bot service: sudo " + darwinShentu + " service start --bot"
	botRunningHint = "The bot service must be running (sudo " + darwinShentu + " service start --bot)"
)
