package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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

// S-470-1: a signed package other than the kernel is looked up as the one
// source and version its Built-Using names (as recorded on Debian 12);
// via names the signed packages for a source and version no unsigned
// package installed is at (shim 16.1-2 here, shim-unsigned being at
// another), never for one an unsigned package is looked up as (grub2).
// A package whose Built-Using was read and is empty (shim-signed-common)
// is looked up by its own source, as any package, not named in partial. A
// kernel image of another form, or a Built-Using not read (the query
// failed, or dpkg gave no line for the package) or not one source, is
// named in partial with why, never left out quietly.
func TestDebianSigned(t *testing.T) {
	items := []hostenv.Package{
		{Name: "linux-image-amd64", Source: "linux-signed-amd64", Version: "6.1.194-1"},
		{Name: "linux-image-odd", Source: "linux-signed-amd64", Version: "6.1.194+1"},
		{Name: "grub-efi-amd64-signed", Source: "grub-efi-amd64-signed", Version: "1+2.06+13+deb12u2", BuiltUsing: "grub2 (= 2.06-13+deb12u2)"},
		{Name: "grub-efi-amd64-bin", Source: "grub2", Version: "2.06-13+deb12u2"},
		{Name: "shim-signed", Source: "shim-signed", Version: "1.51~1+deb12u1+16.1-2~deb12u1", BuiltUsing: "shim (= 16.1-2~deb12u1)"},
		{Name: "shim-helpers-amd64-signed", Source: "shim-helpers-amd64-signed", Version: "1+16.1+2~deb12u1", BuiltUsing: "shim (= 16.1-2~deb12u1)"},
		{Name: "shim-unsigned", Source: "shim", Version: "15.8-1~deb12u1"},
		{Name: "fwupd-amd64-signed", Source: "fwupd-amd64-signed", Version: "1:1.4+1", BuiltUsing: "fwupd-efi (= 1:1.4-1)"},
		{Name: "two-signed", Source: "two-signed", Version: "1", BuiltUsing: "a (= 1), b (= 2)"},
		{Name: "shim-signed-common", Source: "shim-signed", Version: "1.51~1+deb12u1+16.1-2~deb12u1", BuiltUsingRead: true}, // its line, Built-Using empty (as recorded)
		{Name: "noline-signed", Source: "noline-signed", Version: "1"},                                                      // dpkg gave no line for it
		{Name: "bash", Version: "5.2.15-2+b7"},
	}
	out, via, unread := debianSigned(items)
	var got []string
	for _, p := range out {
		got = append(got, sourceOf(p)+"@"+p.Version)
	}
	if !slices.Equal(got, []string{"linux@6.1.194-1", "linux-signed-amd64@6.1.194+1", "grub2@2.06-13+deb12u2", "grub2@2.06-13+deb12u2",
		"shim@16.1-2~deb12u1", "shim@16.1-2~deb12u1", "shim@15.8-1~deb12u1", "fwupd-efi@1:1.4-1", "two-signed@1",
		"shim-signed@1.51~1+deb12u1+16.1-2~deb12u1", "noline-signed@1", "bash@5.2.15-2+b7"}) {
		t.Errorf("looked up as %q", got)
	}
	if len(via) != 2 || via[pkg{"shim", "16.1-2~deb12u1"}] != "shim-signed (its Built-Using), shim-helpers-amd64-signed (its Built-Using)" ||
		via[pkg{"fwupd-efi", "1:1.4-1"}] != "fwupd-amd64-signed (its Built-Using)" {
		t.Errorf("via %q", via)
	}
	if !slices.Equal(unread, []string{"linux-image-odd 6.1.194+1 (source linux-signed-amd64)",
		`two-signed 1 (source two-signed; Built-Using "a (= 1), b (= 2)" is not one source and version)`,
		"noline-signed 1 (source noline-signed; Built-Using not read)"}) {
		t.Errorf("unread %q", unread)
	}
	if items[2].Source != "grub-efi-amd64-signed" || items[2].Version != "1+2.06+13+deb12u2" {
		t.Error("the package list itself changed")
	}
	// the query failed (or a recording without it): said, with why
	grub := []hostenv.Package{{Name: "grub-efi-amd64-signed", Source: "grub-efi-amd64-signed", Version: "1+2.06+13+deb12u2", BuiltUsingWhy: "dpkg-query exit 2: x"}}
	if _, _, unread := debianSigned(grub); !slices.Equal(unread, []string{
		"grub-efi-amd64-signed 1+2.06+13+deb12u2 (source grub-efi-amd64-signed; Built-Using not read: dpkg-query exit 2: x)"}) {
		t.Errorf("unread %q", unread)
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

// TestPackageVulnsLiveDebianSigned runs in the oldlinux workflow's debsigned
// job (SHENTU_LIVE_OSV=1), on Debian with grub's, shim's and fwupd's signed
// packages installed: each looked up by its Built-Using against OSV, grub2's
// advisories found (shim's at 16.1-2 and fwupd-efi's are none: looked up,
// 0), none of them left in partial.
func TestPackageVulnsLiveDebianSigned(t *testing.T) {
	if os.Getenv("SHENTU_LIVE_OSV") != "1" {
		t.Skip("set SHENTU_LIVE_OSV=1 (the debsigned CI job)")
	}
	asked := &osvAsked{}
	out, err := PackageVulns(context.Background(), &http.Client{Timeout: 2 * time.Minute, Transport: asked}, "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out["affected"])
	if !strings.Contains(string(b), `"package":"grub2"`) {
		t.Errorf("no grub2: %s", b)
	}
	for _, w := range []string{"grub2", "shim", "fwupd-efi", "shim-signed"} { // looked up, whatever OSV has
		if !slices.Contains(asked.names, w) {
			t.Errorf("%s not looked up: %q", w, asked.names)
		}
	}
	if p, _ := out["partial"].(string); strings.Contains(p, "signed") {
		t.Errorf("partial %q", p)
	}
	t.Logf("total_vulns %v, packages_checked %v, affected %s", out["total_vulns"], out["packages_checked"], b)
}

// osvAsked records the package names asked of OSV, passing each request on.
type osvAsked struct {
	mu    sync.Mutex
	names []string
}

func (o *osvAsked) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/querybatch") && r.Body != nil {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
		var q struct {
			Queries []struct {
				Package struct{ Name string } `json:"package"`
			} `json:"queries"`
		}
		json.Unmarshal(b, &q)
		o.mu.Lock()
		for _, x := range q.Queries {
			if !slices.Contains(o.names, x.Package.Name) {
				o.names = append(o.names, x.Package.Name)
			}
		}
		o.mu.Unlock()
	}
	return http.DefaultTransport.RoundTrip(r)
}

// debSignedHost is Debian 12 with the signed packages as recorded on GitHub's
// runners (dpkg's rows), and the Built-Using query answered by bu (nil: not
// answered, the query failing).
func debSignedHost(bu *hostenv.CmdResult) dirHost {
	list := "grub-efi-amd64-bin\tgrub2\t2.06-13+deb12u2\tamd64\tii \n" +
		"grub-efi-amd64-signed\tgrub-efi-amd64-signed\t1+2.06+13+deb12u2\tamd64\tii \n" +
		"shim-signed\tshim-signed\t1.51~1+deb12u1+16.1-2~deb12u1\tamd64\tii \n" +
		"shim-signed-common\tshim-signed\t1.51~1+deb12u1+16.1-2~deb12u1\tall\tii \n" +
		"shim-unsigned\tshim\t16.1-2~deb12u1\tamd64\tii \n" +
		"fwupd-amd64-signed\tfwupd-amd64-signed\t1:1.4+1\tamd64\tii \n"
	names := []string{"grub-efi-amd64-signed", "shim-signed", "shim-signed-common", "fwupd-amd64-signed"}
	cmds := map[string]hostenv.CmdResult{
		strings.Join([]string{"/usr/bin/dpkg-query", "-W", "-f", hostenv.DpkgQueryFormat}, " "): {Stdout: []byte(list)},
	}
	if bu != nil {
		cmds[strings.Join(hostenv.DpkgBuiltUsingArgv(names), " ")] = *bu
	}
	return dirHost{scriptHost{memHost: memHost{
		"/etc/os-release": "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nID=debian\n",
	}, cmds: cmds}}
}

// The Built-Using query as dpkg answers it on Debian 12 (recorded):
// shim-signed-common's line is there, its Built-Using empty.
const debSignedBU = "grub-efi-amd64-signed\tgrub2 (= 2.06-13+deb12u2)\n" +
	"shim-signed\tshim (= 16.1-2~deb12u1)\n" +
	"shim-signed-common\t\n" +
	"fwupd-amd64-signed\tfwupd-efi (= 1:1.4-1)\n"

// S-470-1, collected: one query names the four signed packages. Its line
// there and Built-Using empty (shim-signed-common): looked up by its own
// source, not in partial. No line for it, or the query failing: named in
// partial, with why. fwupd-efi, which OSV has nothing for, is looked up.
func TestPackageVulnsDebianSignedCollected(t *testing.T) {
	_, asked := srcRunHits(t, debSignedHost(&hostenv.CmdResult{Stdout: []byte(debSignedBU)}), nil)
	for _, w := range []string{"grub2@2.06-13+deb12u2", "shim@16.1-2~deb12u1", "fwupd-efi@1:1.4-1", "shim-signed@1.51~1+deb12u1+16.1-2~deb12u1"} {
		if !slices.Contains(asked, w) {
			t.Errorf("%s not asked: %q", w, asked)
		}
	}
	out, _ := srcRunHits(t, debSignedHost(&hostenv.CmdResult{Stdout: []byte(debSignedBU)}), nil)
	if p, _ := out["partial"].(string); p != "" {
		t.Errorf("all told: partial %q", p)
	}
	noLine := strings.Replace(debSignedBU, "shim-signed-common\t\n", "", 1)
	out, _ = srcRunHits(t, debSignedHost(&hostenv.CmdResult{Stdout: []byte(noLine)}), nil)
	if p, _ := out["partial"].(string); !strings.Contains(p, "shim-signed-common 1.51~1+deb12u1+16.1-2~deb12u1 (source shim-signed; Built-Using not read: dpkg gave no line for it)") ||
		strings.Contains(p, "grub-efi-amd64-signed") {
		t.Errorf("no line: partial %q", p)
	}
	out, _ = srcRunHits(t, debSignedHost(nil), nil)
	p, _ := out["partial"].(string)
	for _, n := range []string{"grub-efi-amd64-signed", "shim-signed ", "shim-signed-common", "fwupd-amd64-signed"} {
		if !strings.Contains(p, n) || !strings.Contains(p, "Built-Using not read: dpkg-query: ") {
			t.Errorf("query failed: %s not said: partial %q", n, p)
		}
	}
}

// S-470-1, replayed from GitHub runners (Debian 12 and 13 with grub's,
// shim's and fwupd's signed packages): each signed package is looked up as
// its Built-Using's source and version, none named in partial. grub2's
// version is the unsigned grub packages': one entry, no via. No unsigned
// fwupd-efi is installed: its advisory has its own entry, via naming the
// signed package. shim-signed-common (Built-Using read, empty) is looked
// up by its own source.
func TestPackageVulnsDebianSignedReplay(t *testing.T) {
	for fx, v := range map[string][3]string{
		"debian12-signed-root": {"grub2@2.06-13+deb12u2", "shim@16.1-2~deb12u1", "fwupd-efi@1:1.4-1"},
		"debian13-signed-root": {"grub2@2.12-9+deb13u4", "shim@16.1-2~deb13u1", "fwupd-efi@1:1.7-1"},
	} {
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
			hits := map[string][]string{v[0]: {"DEBIAN-CVE-2099-0001"}, v[2]: {"DEBIAN-CVE-2099-0002"}}
			out, err := PackageVulns(context.Background(), &http.Client{Transport: srcOSV{asked: &asked, hits: hits}}, "")
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range v {
				if !slices.Contains(asked, w) {
					t.Errorf("%s not asked: %q", w, asked)
				}
			}
			if !slices.ContainsFunc(asked, func(a string) bool { return strings.HasPrefix(a, "shim-signed@") }) ||
				slices.ContainsFunc(asked, func(a string) bool {
					return strings.HasPrefix(a, "grub-efi-amd64-signed@") || strings.HasPrefix(a, "fwupd-amd64-signed@")
				}) {
				t.Errorf("asked %q: shim-signed (common) by its own source, the others by their Built-Using only", asked)
			}
			if p, _ := out["partial"].(string); strings.Contains(p, "signed") {
				t.Errorf("partial %q", p)
			}
			if out["total_vulns"] != 2 {
				t.Errorf("total_vulns %v, want 2", out["total_vulns"])
			}
			b, _ := json.Marshal(out["affected"])
			grub, fwupd := strings.Split(v[0], "@"), strings.Split(v[2], "@")
			if want := fmt.Sprintf(`{"package":%q,"version":%q,"vulns":1,"sample_ids":["DEBIAN-CVE-2099-0002"]`, fwupd[0], fwupd[1]); !strings.Contains(string(b), want) ||
				!strings.Contains(string(b), `"via":"fwupd-amd64-signed (its Built-Using)"`) {
				t.Errorf("fwupd-efi: no %s with via: %s", want, b)
			}
			if !strings.Contains(string(b), fmt.Sprintf(`"package":%q`, grub[0])) || strings.Count(string(b), `"via"`) != 1 {
				t.Errorf("grub2 one entry, no via: %s", b)
			}
		})
	}
}

// ranHost records the commands run on it.
type ranHost struct {
	dirHost
	ran *[]string
}

func (h ranHost) Run(ctx context.Context, argv []string) (hostenv.CmdResult, error) {
	*h.ran = append(*h.ran, strings.Join(argv, " "))
	return h.dirHost.Run(ctx, argv)
}

// S-478-1: dpkg's lines for one name (multiarch, one per architecture)
// that say the same are one; lines that differ tell no one source: named
// in partial with why, not the last line taken.
func TestPackageVulnsDebianSignedMultiarch(t *testing.T) {
	list := "shim-signed\t\t1.51~1+deb12u1+16.1-2~deb12u1\tamd64\tii \n" +
		"shim-signed\t\t1.51~1+deb12u1+16.1-2~deb12u1\ti386\tii \n"
	same := "shim-signed\tshim (= 16.1-2~deb12u1)\nshim-signed\tshim (= 16.1-2~deb12u1)\n"
	out, asked := srcRunHits(t, debianHost(list, []string{"shim-signed"}, same), nil)
	if !slices.Contains(asked, "shim@16.1-2~deb12u1") || out["partial"] != nil {
		t.Errorf("same lines: asked %q, partial %v", asked, out["partial"])
	}
	differ := "shim-signed\tshim (= 16.1-2~deb12u1)\nshim-signed\tshim (= 15.8-1~deb12u1)\n"
	out, asked = srcRunHits(t, debianHost(list, []string{"shim-signed"}, differ), nil)
	p, _ := out["partial"].(string)
	if slices.ContainsFunc(asked, func(a string) bool { return strings.HasPrefix(a, "shim@") }) ||
		!strings.Contains(p, "shim-signed 1.51~1+deb12u1+16.1-2~deb12u1 (source shim-signed; Built-Using not read: dpkg gave 2 different Built-Using lines)") {
		t.Errorf("different lines: asked %q, partial %q", asked, p)
	}
}

// S-478-2: the Built-Using query runs for the ecosystem tools reads it for
// (Debian's), whatever the ID; never on Ubuntu (ID_LIKE=debian, its own
// ecosystem), whose signed packages are not looked up by it.
func TestBuiltUsingAsked(t *testing.T) {
	for eco, want := range map[string]bool{"Debian:12": true, "Debian:13": true, "Ubuntu:24.04:LTS": false, "Ubuntu:25.10": false, "": false} {
		if hostenv.BuiltUsingAsked(eco) != want {
			t.Errorf("%q: %v", eco, !want)
		}
	}
	var ran []string
	h := ranHost{ubuntuHost("grub-efi-amd64-signed\tgrub2-signed\t1.202+2.12-1ubuntu7\tamd64\tii \n"), &ran}
	b, _ := h.ReadFile("/etc/os-release")
	set := hostenv.LinuxCollector{}.Packages(context.Background(), h, hostenv.ParseOSRelease(b))
	if len(set.Value.Items) != 1 || slices.ContainsFunc(ran, func(c string) bool { return strings.Contains(c, "Built-Using") }) || set.Value.BuiltUsingUnread != "" {
		t.Errorf("Ubuntu: items %v, ran %q, built_using_unread %q", set.Value.Items, ran, set.Value.BuiltUsingUnread)
	}
}

// N-483-1 and S-483-1: each package's why is its own: shim-signed's two
// architectures' lines differ, grub-efi-amd64-signed has no line; each
// named once with its why, neither with the other's.
func TestPackageVulnsDebianSignedOwnWhy(t *testing.T) {
	list := "shim-signed\t\t1.51~1+deb12u1+16.1-2~deb12u1\tamd64\tii \n" +
		"shim-signed\t\t1.51~1+deb12u1+16.1-2~deb12u1\ti386\tii \n" +
		"grub-efi-amd64-signed\t\t1+2.06+13+deb12u2\tamd64\tii \n"
	bu := "shim-signed\tshim (= 16.1-2~deb12u1)\nshim-signed\tshim (= 15.8-1~deb12u1)\n"
	out, _ := srcRunHits(t, debianHost(list, []string{"shim-signed", "grub-efi-amd64-signed"}, bu), nil)
	p, _ := out["partial"].(string)
	shim := "shim-signed 1.51~1+deb12u1+16.1-2~deb12u1 (source shim-signed; Built-Using not read: dpkg gave 2 different Built-Using lines)"
	grub := "grub-efi-amd64-signed 1+2.06+13+deb12u2 (source grub-efi-amd64-signed; Built-Using not read: dpkg gave no line for it)"
	if strings.Count(p, "shim-signed 1.51") != 1 || !strings.Contains(p, shim) || !strings.Contains(p, grub) {
		t.Errorf("partial %q\nwant once each:\n%s\n%s", p, shim, grub)
	}
}
