//go:build openbsd

package tools

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestOpenBSDVulnsLive runs package_vulns on this host: only in the
// openbsd workflow's throwaway VM (SHENTU_OPENBSD_VM=1, as root), after it
// installed png from the release directory while -stable has a newer
// build. It reads only; syspatch -c and pkg_add -u -n ask the mirror.
// SHENTU_OPENBSD_KERNEL_PENDING=1: the workflow ran syspatch after the
// boot and it installed a kernel erratum, so the running kernel lacks it.
func TestOpenBSDVulnsLive(t *testing.T) {
	if os.Getenv("SHENTU_OPENBSD_VM") != "1" {
		t.Skip("asks the mirror: the openbsd workflow's VM only")
	}
	if os.Geteuid() != 0 {
		t.Fatal("run as root")
	}
	out, err := PackageVulns(context.Background(), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%v", out)
	rel, err := exec.Command("/sbin/sysctl", "-n", "kern.osrelease").Output()
	if err != nil || out["os"] != "OpenBSD "+strings.TrimSpace(string(rel)) {
		t.Errorf("os %v, kern.osrelease %q %v", out["os"], rel, err)
	}
	// the errata syspatch -c names, counted apart
	c, err := exec.Command("/usr/sbin/syspatch", "-c").Output()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(strings.Fields(string(c))); out["errata_missing"] != n {
		t.Errorf("errata_missing %v, syspatch -c lists %d", out["errata_missing"], n)
	}
	if want := os.Getenv("SHENTU_OPENBSD_KERNEL_PENDING") == "1"; out["kernel_reboot_needed"] != want {
		t.Errorf("kernel_reboot_needed %v, want %v (%v)", out["kernel_reboot_needed"], want, out["kernel"])
	}
	if n, _ := out["packages_checked"].(int); n < 5 || !strings.Contains(fmt.Sprint(out["outdated"]), "{png ") {
		t.Errorf("packages: %v checked, outdated %v (%v)", out["packages_checked"], out["outdated"], out["packages"])
	}
}
