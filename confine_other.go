//go:build !linux

package main

import (
	"context"
	"errors"
	"io"
)

// confineFirst: `shentu --confine` is for Linux with OpenRC (confine_linux.go).
func confineFirst(args []string) ([]string, error) {
	if len(args) > 0 && args[0] == "--confine" {
		return nil, errors.New("shentu --confine is for Linux hosts where OpenRC runs Shentu's services")
	}
	return args, nil
}

// botStopCmd is the command that stops the bot and keeps it off.
func botStopCmd() string { return asAdmin("shentu service uninstall --bot") }

// servicesOwn: the state folder is the account's that Shentu's services
// run as; only where OpenRC runs them (confine_linux.go).
func servicesOwn(string) bool { return false }

// rootAtServices: root, in a folder of that account's.
func rootAtServices(string) bool { return false }

// runAsService is never reached where servicesOwn is never true.
func runAsService(context.Context, io.Reader, io.Writer, ...string) error {
	return errors.New("Shentu's services have no account of their own here")
}
