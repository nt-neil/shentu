package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// debianHost is Debian 12 with dpkg's list, and the Built-Using query of
// the signed packages named answered by bu.
func debianHost(list string, signed []string, bu string) dirHost {
	cmds := map[string]hostenv.CmdResult{
		strings.Join([]string{"/usr/bin/dpkg-query", "-W", "-f", hostenv.DpkgQueryFormat}, " "): {Stdout: []byte(list)},
	}
	if len(signed) > 0 {
		cmds[strings.Join(hostenv.DpkgBuiltUsingArgv(signed), " ")] = hostenv.CmdResult{Stdout: []byte(bu)}
	}
	return dirHost{scriptHost{memHost: memHost{
		"/etc/os-release": "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nVERSION_ID=\"12\"\nID=debian\n",
	}, cmds: cmds}}
}

type nvRow struct {
	Package string `json:"package"`
	Version string `json:"version"`
	Count   int    `json:"vulns"`
	Exploit int    `json:"actively_exploited"`
	Via     string `json:"via"`
}

// nvRun runs package_vulns on h, OSV answering hits by name@version and
// KEV listing CVE-2099-0002 only; and the rows.
func nvRun(t *testing.T, h dirHost, hits map[string][]string, detail string) (map[string]any, []nvRow) {
	t.Helper()
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	withHost(t, h)
	var asked []string
	out, err := PackageVulns(context.Background(), &http.Client{Transport: srcOSV{asked: &asked, hits: hits,
		kev: `{"vulnerabilities":[{"cveID":"CVE-2099-0002","vulnerabilityName":"made-up","dateAdded":"2099-01-02"}]}`}}, detail)
	if err != nil {
		t.Fatal(err)
	}
	var rows []nvRow
	b, _ := json.Marshal(out["affected"])
	json.Unmarshal(b, &rows)
	return out, rows
}

// S-461-5 and S-461-6, two kernels: linux at two versions is two rows, the
// exploited advisory counted on the version it was found for only, that
// row first; one package affected.
func TestPackageVulnsNameVersionKernels(t *testing.T) {
	h := debianHost("linux-image-6.1.0-30-amd64\tlinux-signed-amd64\t6.1.190-1\tamd64\tii \n"+
		"linux-image-6.1.0-31-amd64\tlinux-signed-amd64\t6.1.194-1\tamd64\tii \n"+
		"bash\t\t5.2.15-2+b7\tamd64\tii \n", nil, "")
	hits := map[string][]string{
		"linux@6.1.190-1": {"DEBIAN-CVE-2099-0001", "DEBIAN-CVE-2099-0002", "DEBIAN-CVE-2099-0003"},
		"linux@6.1.194-1": {"DEBIAN-CVE-2099-0001"},
		"bash":            {"DEBIAN-CVE-2099-0009"},
	}
	out, rows := nvRun(t, h, hits, "")
	if out["affected_packages"] != 2 || out["total_vulns"] != 5 {
		t.Errorf("affected_packages %v, total_vulns %v; want 2 (linux, bash), 5", out["affected_packages"], out["total_vulns"])
	}
	if len(rows) != 3 || rows[0].Package != "linux" || rows[0].Version != "6.1.190-1" || rows[0].Exploit != 1 {
		t.Fatalf("rows %+v; want linux 6.1.190-1 first, 1 exploited", rows)
	}
	for _, r := range rows[1:] {
		if r.Exploit != 0 {
			t.Errorf("%s %s: actively_exploited %d, want 0 (exploited at the other version only)", r.Package, r.Version, r.Exploit)
		}
	}
	if l, _ := out["actively_exploited"].([]Exploit); len(l) != 1 || l[0].Version != "6.1.190-1" {
		t.Errorf("actively_exploited %+v", out["actively_exploited"])
	}
	// the detail of each version marks its own
	d, _ := nvRun(t, h, hits, "linux")
	b, _ := json.Marshal(d)
	if strings.Count(string(b), "CISA KEV since") != 1 {
		t.Errorf("detail marks %d, want 1: %s", strings.Count(string(b), "CISA KEV since"), b)
	}
}

// S-461-5 and S-461-6, a via row: shim's source at the version
// shim-signed was signed from (its own entry, via) and shim-unsigned's at
// another; the exploited one counted on the via row only; one package.
func TestPackageVulnsNameVersionVia(t *testing.T) {
	h := debianHost("shim-unsigned\tshim\t15.8-1~deb12u1\tamd64\tii \n"+
		"shim-signed\t\t1.51~1+deb12u1+16.1-2~deb12u1\tamd64\tii \n",
		[]string{"shim-signed"}, "shim-signed\tshim (= 16.1-2~deb12u1)\n")
	hits := map[string][]string{
		"shim@15.8-1~deb12u1": {"DEBIAN-CVE-2099-0001"},
		"shim@16.1-2~deb12u1": {"DEBIAN-CVE-2099-0002"},
	}
	out, rows := nvRun(t, h, hits, "")
	if out["affected_packages"] != 1 || out["total_vulns"] != 2 {
		t.Errorf("affected_packages %v, total_vulns %v; want 1, 2", out["affected_packages"], out["total_vulns"])
	}
	if len(rows) != 2 || rows[0].Version != "16.1-2~deb12u1" || rows[0].Exploit != 1 || rows[0].Via == "" ||
		rows[1].Version != "15.8-1~deb12u1" || rows[1].Exploit != 0 || rows[1].Via != "" {
		t.Errorf("rows %+v; want the via row 16.1-2 first with 1 exploited, 15.8-1 with none", rows)
	}
}

// N-482-1: both kernels' versions found to have the same exploited
// advisory: each row marks it, and the actively_exploited list (the
// patrol's KEV alert reads it) has it once, as when they were one entry.
func TestPackageVulnsNameVersionSameKEV(t *testing.T) {
	h := debianHost("linux-image-6.1.0-30-amd64\tlinux-signed-amd64\t6.1.190-1\tamd64\tii \n"+
		"linux-image-6.1.0-31-amd64\tlinux-signed-amd64\t6.1.194-1\tamd64\tii \n", nil, "")
	hits := map[string][]string{"linux": {"DEBIAN-CVE-2099-0002"}}
	out, rows := nvRun(t, h, hits, "")
	if len(rows) != 2 || rows[0].Exploit != 1 || rows[1].Exploit != 1 || out["total_vulns"] != 2 || out["affected_packages"] != 1 {
		t.Errorf("rows %+v, total_vulns %v, affected_packages %v; want each version marked, 2, 1", rows, out["total_vulns"], out["affected_packages"])
	}
	if l, _ := out["actively_exploited"].([]Exploit); len(l) != 1 || l[0].Package != "linux" || l[0].CVE != "CVE-2099-0002" || l[0].Version != "6.1.190-1" {
		t.Errorf("actively_exploited %+v, want linux CVE-2099-0002 once, at the version found first (6.1.190-1)", out["actively_exploited"])
	}
}
