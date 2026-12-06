//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// What shentu setup does that differs by OS: here what Linux and macOS
// share (root, /etc/shentu, stty); the services are systemd's
// (setup_systemd.go) or launchd's (setup_darwin.go).

func setupPrivilege() error {
	if os.Geteuid() != 0 {
		return errors.New("setup writes to /etc/shentu; run it with sudo")
	}
	return nil
}

// configOwner is who must own the configuration folder: root (tests
// replace it).
var configOwner = 0

// ownedBySetup: fi (p's) is owned by configOwner, root.
func ownedBySetup(_ string, fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == configOwner
}

// prepareConfigDir makes the folder setup writes its files to, and checks
// it is root's alone, as secureDir does on Windows: a link, a folder
// another user owns, or one that group or others may write is refused,
// not repaired.
func prepareConfigDir() error {
	dir := configDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir():
		return fmt.Errorf("refusing %s: it is a link or not a folder; remove it and run setup again", dir)
	case !ok || int(st.Uid) != configOwner:
		return fmt.Errorf("refusing %s: root does not own it; make it root's (chown root %s) or remove it, and run setup again", dir, dir)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("refusing %s: its group or others may write to it (mode %v); chmod go-w %s and run setup again", dir, fi.Mode().Perm(), dir)
	}
	return nil
}

// stdinTerminal: stdin is a terminal, which shows what is typed.
func stdinTerminal() bool {
	st, err := os.Stdin.Stat()
	return err != nil || st.Mode()&os.ModeCharDevice != 0
}

// echoOff turns off terminal echo with stty while a secret is typed, and
// returns what turns it on again; an error if it cannot.
func echoOff() (func(), error) {
	off := exec.Command("stty", "-echo")
	off.Stdin = os.Stdin
	if out, err := off.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("stty -echo: %v %s", err, strings.TrimSpace(string(out)))
	}
	return func() {
		on := exec.Command("stty", "echo")
		on.Stdin = os.Stdin
		on.Run()
	}, nil
}

// fileMode gives the new file f the mode perm exactly (not narrowed by
// the umask); its owner is this process's, root.
func fileMode(f *os.File, perm os.FileMode) error { return f.Chmod(perm) }

// secretReaders may read the env file setup writes the keys to.
const secretReaders = "root only"

// asAdmin is how a command that changes the configuration is run.
func asAdmin(cmd string) string { return "sudo " + cmd }

// onServer is a message naming commands to run on the server, as they
// are run here: unchanged ("sudo shentu …").
func onServer(s string) string { return s }

// The wizard's last lines: where the settings are, English and Chinese.
var settingsWhere = [2]string{"/etc/shentu/ (secrets in /etc/shentu/env, root only)", "/etc/shentu/（機密在 /etc/shentu/env，只有 root 能讀）"}
