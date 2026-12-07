//go:build !windows && !darwin

package main

import "errors"

// osDefaults adjusts the built-in defaults for the OS; Unix keeps them as set.
func osDefaults(*Config) {}

// trustConfig decides whether the configuration may be read; on Unix the
// files' own modes and /etc's ownership already decide that.
func trustConfig(string) (load bool, err error) { return true, nil }

// trustSkills is true on Unix: the config folder's mode decides.
func trustSkills(string) bool { return true }

// privilegeError is what a command that changes the state says without it.
func privilegeError(what string) error {
	return errors.New(what + " changes /var/lib/shentu; run it with sudo")
}

// How the bot is (re)started: the shentu-bot systemd service.
const (
	botRestartHint = "Start the service: sudo systemctl restart shentu-bot"
	botRunningHint = "The bot service must be running (systemctl start shentu-bot)"
)
