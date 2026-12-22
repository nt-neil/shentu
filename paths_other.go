//go:build !windows

package main

import (
	"fmt"
	"os"

	"github.com/nt-neil/shentu/hostenv"
)

// defaultConfigPath is where the configuration lives unless SHENTU_CONFIG says otherwise.
func defaultConfigPath() string { return "/etc/shentu/shentu.toml" }

// ensureStateDir creates the state directory, readable by its owner only.
// Root is refused the services' own where OpenRC runs them, once it is not
// root's: the account whose it is could leave a link there for root to
// write through. What needs it runs as that account (runAsService).
func ensureStateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if rootAtServices(dir) {
		return fmt.Errorf("%s is a link or not root's, so root does not write there (Shentu's services keep their state in it, as an account of their own); if they are not installed or it is broken, sudo shentu service install says what to do", dir)
	}
	return nil
}

// privileged reports a process that may read everything Shentu checks.
// As Shentu's own account under `shentu --confine` (OpenRC) it may too.
func privileged() bool { return os.Geteuid() == 0 || hostenv.Confined }

// unprivilegedNote is chat's warning without it.
const unprivilegedNote = "note: not running as root; some logs and process details will be unreadable and block_ip will fail."

// stateReady is checked before chat and bot; on Unix a state directory
// that cannot be made only turns the audit log off, as before.
func stateReady(string) error { return nil }
