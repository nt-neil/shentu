package tools

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// An AlmaLinux host: glibc-common and glibc-devel of one source rpm, and two
// kernels (two builds of kernel).
const almaDupRpm = "glibc-common\t0:2.34-60.el9\tx86_64\nglibc-devel\t0:2.34-60.el9\tx86_64\n" +
	"kernel-core\t0:5.14.0-427.13.1.el9_4\tx86_64\nkernel-core\t0:5.14.0-503.11.1.el9_5\tx86_64\n"
const almaDupSrc = "glibc-common\tx86_64\tglibc-2.34-60.el9.src.rpm\nglibc-devel\tx86_64\tglibc-2.34-60.el9.src.rpm\n" +
	"kernel-core\tx86_64\tkernel-5.14.0-427.13.1.el9_4.src.rpm\nkernel-core\tx86_64\tkernel-5.14.0-503.11.1.el9_5.src.rpm\n"

var almaDupHits = map[string][]string{
	"glibc-common": {"ALSA-2099:0001"},
	"glibc-devel":  {"ALSA-2099:0001", "ALSA-2099:0002"},
	"kernel-core":  {"ALSA-2099:0003"},
}

func entryCounts(t *testing.T, out map[string]any) map[string]int {
	t.Helper()
	var rows []struct {
		Package string `json:"package"`
		Version string `json:"version"`
		Count   int    `json:"vulns"`
	}
	b, _ := json.Marshal(out["affected"])
	json.Unmarshal(b, &rows)
	got := map[string]int{}
	for _, r := range rows {
		got[r.Package+" "+r.Version] = r.Count
	}
	return got
}

// An advisory found for two packages of one source build is one in
// total_vulns and fix_available; each package's entry still lists it. The
// two kernels are two builds: theirs counts twice.
func TestPackageVulnsSourceBuildOnce(t *testing.T) {
	out, _ := srcRunHits(t, rpmHost("almalinux", almaDupRpm, almaDupSrc), almaDupHits)
	if out["total_vulns"] != 4 || out["fix_available"] != 4 || out["fix_unconfirmed"] != 0 {
		t.Errorf("total_vulns %v, fix_available %v, fix_unconfirmed %v; want 4 (0001 once, 0002, 0003 per kernel), 4, 0", out["total_vulns"], out["fix_available"], out["fix_unconfirmed"])
	}
	got := entryCounts(t, out)
	if got["glibc-common 0:2.34-60.el9"] != 1 || got["glibc-devel 0:2.34-60.el9"] != 2 ||
		got["kernel-core 0:5.14.0-427.13.1.el9_4"] != 1 || got["kernel-core 0:5.14.0-503.11.1.el9_5"] != 1 {
		t.Errorf("entries %v; each lists its own", got)
	}
	if out["affected_packages"] != 3 {
		t.Errorf("affected_packages %v, want 3", out["affected_packages"])
	}
}

// The source rpms not read: each package is its own build, as before.
func TestPackageVulnsSourceBuildUnread(t *testing.T) {
	out, _ := srcRunHits(t, rpmHost("almalinux", almaDupRpm, ""), almaDupHits)
	if out["total_vulns"] != 5 || out["fix_available"] != 5 {
		t.Errorf("total_vulns %v, fix_available %v; want 5, 5 (no build known: each package its own)", out["total_vulns"], out["fix_available"])
	}
}

// Amazon Linux's advisories (ALAS) name each package: openssl and
// openssl-libs of one source build, one advisory, counted once.
func TestPackageVulnsSourceBuildALAS(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(`<?xml version="1.0" ?><updates>
<update type="security"><id>ALAS2023-2099-100</id><severity>Important</severity><references><reference id="CVE-2099-0101" type="cve"/></references>
<pkglist><collection><package name="openssl" version="3.0.8" release="1.amzn2023.0.18" epoch="1" arch="aarch64"/><package name="openssl-libs" version="3.0.8" release="1.amzn2023.0.18" epoch="1" arch="aarch64"/></collection></pkglist></update>
</updates>`))
	zw.Close()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mirror.list":
			w.Write([]byte(srv.URL + "/repo/\n"))
		case "/repo/repodata/repomd.xml":
			w.Write([]byte(`<repomd><data type="updateinfo"><location href="repodata/updateinfo.xml.gz"/></data></repomd>`))
		case "/repo/repodata/updateinfo.xml.gz":
			w.Write(gz.Bytes())
		case "/kev":
			w.Write([]byte(`{"vulnerabilities":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	oldMirror, oldKEV, oldPrefixes, oldCache := alasMirrorList, kevURL, mirrorPrefixes, alasCacheDir
	defer func() {
		alasMirrorList, kevURL, mirrorPrefixes, alasCacheDir = oldMirror, oldKEV, oldPrefixes, oldCache
	}()
	cache := t.TempDir()
	alasCacheDir = func() string { return cache }
	mirrorPrefixes = []string{srv.URL + "/"}
	alasMirrorList = func(string, string) string { return srv.URL + "/mirror.list" }
	kevURL = srv.URL + "/kev"
	for _, c := range []struct {
		src  string
		want int
	}{
		{"openssl\taarch64\topenssl-3.0.8-1.amzn2023.0.11.src.rpm\nopenssl-libs\taarch64\topenssl-3.0.8-1.amzn2023.0.11.src.rpm\n", 1},
		{"", 2}, // the source rpms not read
	} {
		cmds := map[string]hostenv.CmdResult{strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", hostenv.RpmQueryFormat}, " "): {
			Stdout: []byte("openssl\t1:3.0.8-1.amzn2023.0.11\taarch64\nopenssl-libs\t1:3.0.8-1.amzn2023.0.11\taarch64\n")}}
		if c.src != "" {
			cmds[strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", rpmSourceQF}, " ")] = hostenv.CmdResult{Stdout: []byte(c.src)}
		}
		withHost(t, scriptHost{memHost: memHost{
			"/etc/os-release": "NAME=\"Amazon Linux\"\nID=\"amzn\"\nVERSION_ID=\"2023\"\nPRETTY_NAME=\"Amazon Linux 2023\"\n",
		}, cmds: cmds})
		out, err := PackageVulns(context.Background(), srv.Client(), "")
		if err != nil {
			t.Fatal(err)
		}
		if out["total_vulns"] != c.want || out["fix_available"] != c.want || len(entryCounts(t, out)) != 2 {
			t.Errorf("source rpms %t: total_vulns %v, fix_available %v, entries %v; want %d, %d, 2", c.src != "", out["total_vulns"], out["fix_available"], entryCounts(t, out), c.want, c.want)
		}
	}
}

// Two kernels, each with kernel-core and kernel-modules. rpm's source query
// tells one version-release per name and architecture, so each package's own
// version stands in for its build's: the subpackages of one kernel are one
// build, the two kernels two.
const almaKernelsRpm = "kernel-core\t0:5.14.0-427.13.1.el9_4\tx86_64\nkernel-core\t0:5.14.0-503.11.1.el9_5\tx86_64\n" +
	"kernel-modules\t0:5.14.0-427.13.1.el9_4\tx86_64\nkernel-modules\t0:5.14.0-503.11.1.el9_5\tx86_64\n"
const almaKernelsSrc = "kernel-core\tx86_64\tkernel-5.14.0-503.11.1.el9_5.src.rpm\n" +
	"kernel-modules\tx86_64\tkernel-5.14.0-503.11.1.el9_5.src.rpm\n"

func TestPackageVulnsSourceBuildKernels(t *testing.T) {
	for _, c := range []struct {
		name string
		src  string
		hits map[string][]string
		want int
	}{
		{"one advisory", almaKernelsSrc, map[string][]string{"kernel-core": {"ALSA-2099:0003"}, "kernel-modules": {"ALSA-2099:0003"}}, 2},
		{"two advisories", almaKernelsSrc, map[string][]string{"kernel-core": {"ALSA-2099:0003"}, "kernel-modules": {"ALSA-2099:0004"}}, 4},
		{"source rpms not read", "", map[string][]string{"kernel-core": {"ALSA-2099:0003"}, "kernel-modules": {"ALSA-2099:0003"}}, 4},
	} {
		out, _ := srcRunHits(t, rpmHost("almalinux", almaKernelsRpm, c.src), c.hits)
		if out["total_vulns"] != c.want || out["fix_available"] != c.want || len(entryCounts(t, out)) != 4 {
			t.Errorf("%s: total_vulns %v, fix_available %v, entries %v; want %d, %d, 4", c.name, out["total_vulns"], out["fix_available"], entryCounts(t, out), c.want, c.want)
		}
	}
}
