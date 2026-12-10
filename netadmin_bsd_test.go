//go:build !windows && !darwin

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/tools"
)

// On FreeBSD and OpenBSD (O3c) the bot (root, from rc.d) may change the
// firewall when pf can block, and says why not when it cannot: there is no
// CAP_NET_ADMIN, and no /proc/self/status, there. FreeBSD read CapEff
// before: its bot never blocked.
func TestNetAdminBSD(t *testing.T) {
	prevOS, prevCheck := netAdminOS, tools.PFCheck
	t.Cleanup(func() { netAdminOS, tools.PFCheck = prevOS, prevCheck })
	for _, goos := range []string{"freebsd", "openbsd"} {
		netAdminOS = goos
		tools.PFCheck = func() error { return nil }
		if !hasNetAdmin() || netAdminWhy() != "" {
			t.Errorf("%s pf ready: %v %q", goos, hasNetAdmin(), netAdminWhy())
		}
		tools.PFCheck = func() error { return errors.New("pf is off") }
		if hasNetAdmin() || netAdminWhy() != "pf is off" {
			t.Errorf("%s pf off: %v %q", goos, hasNetAdmin(), netAdminWhy())
		}
	}
	netAdminOS = "linux" // pf is not asked: CapEff is
	tools.PFCheck = func() error { t.Error("PFCheck on Linux"); return nil }
	hasNetAdmin()
}

// On FreeBSD and OpenBSD setup writes no systemd file for interaction 3
// and 4: the bot may block once pf is ready, and setup says so when it is
// not; it neither starts nor stops the rc.d service with systemctl.
func TestBotActionsBSD(t *testing.T) {
	prevOS, prevCheck, prevDropIn := netAdminOS, tools.PFCheck, netAdminDropIn
	t.Cleanup(func() { netAdminOS, tools.PFCheck, netAdminDropIn = prevOS, prevCheck, prevDropIn })
	netAdminDropIn = filepath.Join(t.TempDir(), "shentu-bot.service.d", "actions.conf")
	for _, goos := range []string{"freebsd", "openbsd"} {
		netAdminOS = goos
		tools.PFCheck = func() error { return nil }
		if err := botActions(true); err != nil {
			t.Errorf("%s pf ready: %v", goos, err)
		}
		tools.PFCheck = func() error { return errors.New("pf is off") }
		if err := botActions(true); err == nil || !strings.Contains(err.Error(), "only once pf is ready (pf is off)") {
			t.Errorf("%s pf off: %v", goos, err)
		}
		if err := botActions(false); err != nil {
			t.Errorf("%s off: %v", goos, err)
		}
		if _, err := os.Stat(filepath.Dir(netAdminDropIn)); !os.IsNotExist(err) {
			t.Errorf("%s: a systemd drop-in folder was made: %v", goos, err)
		}
		if err := restartBot(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "service install --bot") {
			t.Errorf("%s restart: %v", goos, err)
		}
	}
	netAdminOS = "linux" // Linux still writes it
	if err := botActions(true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(netAdminDropIn); err != nil {
		t.Errorf("linux: %v", err)
	}
}
