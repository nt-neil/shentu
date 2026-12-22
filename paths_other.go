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
// Root is refused one that is not root's where OpenRC runs the services:
// the account whose it is could leave a link there for root to write through. What needs
// it runs as the account (runAsService).
func ensureStateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if rootAtServices(dir) {
		return fmt.Errorf("%s is not root's (it belongs to the account Shentu's services run as), so root does not write there", dir)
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
