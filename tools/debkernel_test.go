package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nt-neil/shentu/hostenv"
)

// W50: Debian's kernel image (linux-image-amd64, recorded with it installed
// in debian:12 and debian:13 containers on GitHub's runners) is built from
// linux-signed-amd64, a name Debian's advisories in OSV never give: they
// name linux. The image is looked up as linux at its own version (6.1.194-1,
// linux's; its source's 6.1.194+1 is the signing package's), so a kernel
// advisory is found; before, the kernel matched nothing and said nothing.
func TestPackageVulnsDebianKernel(t *testing.T) {
	for fx, want := range map[string]string{"debian12-kernel-root": "linux@6.1.194-1", "debian13-kernel-root": "linux@6.12.121-1"} {
		t.Run(fx, func(t *testing.T) {
			rp, err := hostenv.LoadReplay(filepath.Join("..", "hostenv", "testdata", "linux", fx))
			if err != nil {
				t.Fatal(err)
			}
			old := kevURL
			kevURL = "https://kev.example.test/kev.json"
			t.Cleanup(func() { kevURL = old })
			withHost(t, rp)
			var asked []string
			out, err := PackageVulns(context.Background(), &http.Client{Transport: srcOSV{asked: &asked, hits: map[string][]string{want: {"DEBIAN-CVE-2099-52910"}}}}, "")
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(asked, want) || slices.ContainsFunc(asked, func(a string) bool { return strings.HasPrefix(a, "linux-signed-") }) {
				t.Errorf("asked %q, want %s and no linux-signed-*", asked, want)
			}
			if out["total_vulns"] != 1 {
				t.Errorf("total_vulns %v, want the kernel's advisory: %v", out["total_vulns"], out)
			}
			if p, _ := out["partial"].(string); strings.Contains(p, "signed") {
				t.Errorf("partial %q", p)
			}
		})
	}
}

// A signed source not looked up (grub's, shim's: their versions are not
// their unsigned sources'), or a kernel image whose version is not linux's
// form, is named in partial, never left out quietly.
func TestDebianSigned(t *testing.T) {
	items := []hostenv.Package{
		{Name: "linux-image-amd64", Source: "linux-signed-amd64", Version: "6.1.194-1"},
		{Name: "linux-image-6.12.12+bpo-arm64", Source: "linux-signed-arm64", Version: "6.12.12-1~bpo12+1"},
		{Name: "linux-image-odd", Source: "linux-signed-amd64", Version: "6.1.194+1"},
		{Name: "grub-efi-amd64-signed", Source: "grub-efi-amd64-signed", Version: "1+2.06+13+deb12u1"},
		{Name: "shim-signed", Source: "shim-signed", Version: "1.44+15.8-1~deb12u1"},
		{Name: "bash", Version: "5.2.15-2+b7"},
	}
	out, unread := debianSigned(items)
	var src []string
	for _, p := range out {
		src = append(src, sourceOf(p))
	}
	if !slices.Equal(src, []string{"linux", "linux", "linux-signed-amd64", "grub-efi-amd64-signed", "shim-signed", "bash"}) {
		t.Errorf("sources %q", src)
	}
	if !slices.Equal(unread, []string{"linux-image-odd 6.1.194+1 (source linux-signed-amd64)", "grub-efi-amd64-signed 1+2.06+13+deb12u1 (source grub-efi-amd64-signed)",
		"shim-signed 1.44+15.8-1~deb12u1 (source shim-signed)"}) {
		t.Errorf("unread %q", unread)
	}
	if items[0].Source != "linux-signed-amd64" {
		t.Error("the package list itself changed")
	}
}

// The KEV check's cap is on advisories whose CVEs are looked up: Linux's
// hundreds of DEBIAN-CVE-… name theirs, and are all checked.
func TestMatchKEVCapLookupsOnly(t *testing.T) {
	var ids []string
	for i := range 900 {
		ids = append(ids, fmt.Sprintf("DEBIAN-CVE-2099-%04d", i))
	}
	ids = append(ids, "DEBIAN-CVE-2099-9999")
	lookups := 0
	found, unchecked := matchKEV(map[string]kevEntry{"CVE-2099-9999": {Name: "x"}}, ids, func(string) ([]string, bool) { lookups++; return nil, true })
	if unchecked != 0 || len(found) != 1 || lookups != 0 {
		t.Errorf("found %v, unchecked %d, lookups %d; want the last one found, none unchecked", found, unchecked, lookups)
	}
	var dsa []string
	for i := range 301 {
		dsa = append(dsa, fmt.Sprintf("DSA-%d-1", 9000+i))
	}
	if _, unchecked := matchKEV(nil, append(ids, dsa...), func(string) ([]string, bool) { return nil, true }); unchecked != 1 {
		t.Errorf("unchecked %d, want the 301st lookup", unchecked)
	}
}

// TestPackageVulnsLiveDebianKernel runs in the oldlinux workflow's debkernel
// job (SHENTU_LIVE_OSV=1), on Debian with linux-image-amd64 installed:
// OSV's advisories of the linux source are found for the kernel.
func TestPackageVulnsLiveDebianKernel(t *testing.T) {
	if os.Getenv("SHENTU_LIVE_OSV") != "1" {
		t.Skip("set SHENTU_LIVE_OSV=1 (the debkernel CI job)")
	}
	out, err := PackageVulns(context.Background(), &http.Client{Timeout: 2 * time.Minute}, "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out["affected"])
	if !strings.Contains(string(b), `"package":"linux"`) {
		t.Errorf("no advisories of linux found for the kernel: %s", b)
	}
	if p, _ := out["partial"].(string); strings.Contains(p, "signed") {
		t.Errorf("partial %q", p)
	}
	t.Logf("total_vulns %v, kev_unchecked %v", out["total_vulns"], out["kev_unchecked"])
}
