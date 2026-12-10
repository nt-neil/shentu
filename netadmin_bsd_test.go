//go:build !windows && !darwin

package main

import (
	"errors"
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
