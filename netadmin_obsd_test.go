//go:build !windows && !darwin

package main

import (
	"errors"
	"testing"

	"github.com/nt-neil/shentu/tools"
)

// O3c: on OpenBSD the bot (root, from rc.d) may change the firewall when pf
// can block, and says why not when it cannot: no CAP_NET_ADMIN there.
func TestNetAdminOpenBSD(t *testing.T) {
	prevOS, prevCheck := netAdminOS, tools.PFCheck
	t.Cleanup(func() { netAdminOS, tools.PFCheck = prevOS, prevCheck })
	netAdminOS = "openbsd"
	tools.PFCheck = func() error { return nil }
	if !hasNetAdmin() || netAdminWhy() != "" {
		t.Errorf("pf ready: %v %q", hasNetAdmin(), netAdminWhy())
	}
	tools.PFCheck = func() error { return errors.New("pf, OpenBSD's packet filter, is off") }
	if hasNetAdmin() || netAdminWhy() != "pf, OpenBSD's packet filter, is off" {
		t.Errorf("pf off: %v %q", hasNetAdmin(), netAdminWhy())
	}
}
