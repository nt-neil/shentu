//go:build !windows && !darwin && !linux && !freebsd && !openbsd

package main

import (
	"bufio"
	"context"
	"errors"
	"os/exec"
	"runtime"
)

// shentu setup on a Unix it installs no services on yet (NetBSD and the
// like, S-449-2): every service step says so (svcnote.go) and runs nothing.

// reloadPatrols: setup installs no patrol here; nothing to reload.
func reloadPatrols(context.Context) error { return nil }

// startOllama: no installer is run here; an Ollama the user installed is used.
func startOllama(context.Context, *bufio.Reader, bool) error {
	if _, err := exec.LookPath("ollama"); err == nil {
		return nil
	}
	return errors.New("installing a local model automatically is not supported on " + runtime.GOOS + ": install and start Ollama yourself, then run shentu setup --local again (or use an API key: shentu setup --provider anthropic)")
}

func patrolsOn(context.Context) bool { return false }

func enablePatrols(context.Context, *Config) error { return unsupportedServices(runtime.GOOS) }

func botActions(enable bool) error {
	if !enable {
		return nil
	}
	return unsupportedBlock(runtime.GOOS)
}

func disableBot(context.Context) error { return nil }

func restartBot(context.Context, *Config) error { return unsupportedServices(runtime.GOOS) }

func init() {
	botOffNote = unsupportedServices(runtime.GOOS)
	patrolsUnsupported = unsupportedServices(runtime.GOOS)
}

// How the bot is started here: by hand, as no service runs it.
var (
	botRestartHint = "Start the bot again: shentu bot (installing it as a service is not supported on " + runtime.GOOS + " yet)"
	botRunningHint = "The bot must be running (shentu bot; installing it as a service is not supported on " + runtime.GOOS + " yet)"
)
