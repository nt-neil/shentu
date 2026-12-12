package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// rhelModuleQF is hostenv.RpmModuleFormat, spelled out.
const rhelModuleQF = "%{NAME}\t%{ARCH}\t%{MODULARITYLABEL}\n"

// rhelHost is a RHEL 9.4 host: glibc-common (baseos), nodejs and npm of the
// nodejs:18 module, and nginx not from a module (appstream). mod is rpm's
// answer to the module query (nil: the query fails).
func rhelHost(mod *hostenv.CmdResult) dirHost {
	cmds := map[string]hostenv.CmdResult{
		strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", hostenv.RpmQueryFormat}, " "): {Stdout: []byte(
			"glibc-common\t0:2.34-60.el9\tx86_64\n" +
				"nodejs\t1:18.20.2-2.module+el9.4.0+21731+46b5c8a7\tx86_64\n" +
				"npm\t1:10.5.0-1.18.20.2.2.module+el9.4.0+21731+46b5c8a7\tx86_64\n" +
				"nginx\t1:1.20.1-14.el9\tx86_64\n")},
		strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", rpmSourceQF}, " "): {Stdout: []byte(
			"glibc-common\tx86_64\tglibc-2.34-60.el9.src.rpm\n" +
				"nodejs\tx86_64\tnodejs-18.20.2-2.module+el9.4.0+21731+46b5c8a7.src.rpm\n" +
				"npm\tx86_64\tnodejs-18.20.2-2.module+el9.4.0+21731+46b5c8a7.src.rpm\n" +
				"nginx\tx86_64\tnginx-1.20.1-14.el9.src.rpm\n")},
	}
	if mod != nil {
		cmds[strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", rhelModuleQF}, " ")] = *mod
	}
	return dirHost{scriptHost{memHost: memHost{
		"/etc/os-release": "NAME=\"Red Hat Enterprise Linux\"\nVERSION_ID=\"9.4\"\nID=\"rhel\"\nID_LIKE=\"fedora\"\n",
	}, cmds: cmds}}
}

// rhelModules is rpm's module query answered (the label's case as Red
// Hat's summaries do not always write it).
var rhelModules = &hostenv.CmdResult{Stdout: []byte("glibc-common\tx86_64\t(none)\n" +
	"nodejs\tx86_64\tnodejs:18:9040020240501:rhel9\n" +
	"npm\tx86_64\tnodejs:18:9040020240501:rhel9\n" +
	"nginx\tx86_64\t(none)\n")}

// rhelOSV answers as OSV does for Red Hat (made-up advisories RHSA-2099:*):
// by repository, a module's advisory listed for every older version of
// the package whatever its stream. RHSA-2099:0009's record is not served.
type rhelOSV struct {
	mu     *sync.Mutex
	asked  *[]string // package@ecosystem
	record *[]string // records read
}

var rhelHits = map[string][]string{ // package@repository -> advisories
	"glibc-common@baseos": {"RHSA-2099:0001"},
	"nodejs@appstream":    {"RHSA-2099:0018", "RHSA-2099:0022", "RHSA-2099:0016", "RHSA-2099:0009"},
	"npm@appstream":       {"RHSA-2099:0018", "RHSA-2099:0022"},
	"nginx@appstream":     {"RHSA-2099:0120", "RHSA-2099:0124"},
	"nginx@crb":           {"RHSA-2099:0120"}, // asked in every repository: one advisory, counted once
}

func rhelRecordJSON(summary string, fixed map[string]string) string {
	var aff []map[string]any
	for pkg, f := range fixed {
		eco := "Red Hat:enterprise_linux:9::appstream"
		if pkg == "glibc-common" {
			eco = "Red Hat:enterprise_linux:9::baseos"
		}
		aff = append(aff, map[string]any{"package": map[string]string{"name": pkg, "ecosystem": eco},
			"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": f}}}}})
	}
	b, _ := json.Marshal(map[string]any{"summary": summary, "upstream": []string{"CVE-2099-0001"}, "affected": aff})
	return string(b)
}

var rhelRecords = map[string]string{
	"RHSA-2099:0001": rhelRecordJSON("Red Hat Security Advisory: glibc security update", map[string]string{"glibc-common": "0:2.34-100.el9"}),
	"RHSA-2099:0018": rhelRecordJSON("Red Hat Security Advisory: nodejs:18 security update", map[string]string{
		"nodejs": "1:18.20.4-1.module+el9.4.0+22197+9e60f127", "npm": "1:10.7.0-1.18.20.4.1.module+el9.4.0+22197+9e60f127"}),
	"RHSA-2099:0022": rhelRecordJSON("Red Hat Security Advisory: nodejs:22 security update", map[string]string{
		"nodejs": "1:22.16.0-2.module+el9.6.0+23339+d3c8acfa", "npm": "1:10.9.2-1.22.16.0.2.module+el9.6.0+23339+d3c8acfa"}),
	"RHSA-2099:0016": rhelRecordJSON("Red Hat Security Advisory: nodejs security update", map[string]string{"nodejs": "1:16.20.2-8.el9_4"}),
	"RHSA-2099:0120": rhelRecordJSON("Red Hat Security Advisory: nginx security update", map[string]string{"nginx": "2:1.20.1-22.el9"}),
	"RHSA-2099:0124": rhelRecordJSON("Red Hat Security Advisory: nginx:1.24 security update", map[string]string{"nginx": "2:1.24.0-4.module+el9.6.0+22812+9e9f3bd8"}),
}

func (o rhelOSV) RoundTrip(r *http.Request) (*http.Response, error) {
	body, code := `{}`, 200
	switch {
	case strings.HasSuffix(r.URL.Path, "/querybatch"):
		var q struct {
			Queries []struct {
				Package struct{ Name, Ecosystem string } `json:"package"`
			} `json:"queries"`
		}
		json.NewDecoder(r.Body).Decode(&q)
		res := make([]map[string]any, len(q.Queries))
		o.mu.Lock()
		for i, x := range q.Queries {
			repo := x.Package.Ecosystem[strings.LastIndex(x.Package.Ecosystem, ":")+1:]
			*o.asked = append(*o.asked, x.Package.Name+"@"+x.Package.Ecosystem)
			var v []map[string]string
			for _, id := range rhelHits[x.Package.Name+"@"+repo] {
				v = append(v, map[string]string{"id": id})
			}
			res[i] = map[string]any{"vulns": v}
		}
		o.mu.Unlock()
		b, _ := json.Marshal(map[string]any{"results": res})
		body = string(b)
	case strings.Contains(r.URL.Path, "/vulns/"):
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		o.mu.Lock()
		*o.record = append(*o.record, id)
		o.mu.Unlock()
		if rec, ok := rhelRecords[id]; ok {
			body = rec
		} else {
			body, code = `{"code":5,"message":"Bug not found."}`, 404
		}
	case strings.Contains(r.URL.Host, "kev.example.test"):
		body = `{"vulnerabilities":[{"cveID":"CVE-2099-0001","vulnerabilityName":"made-up"}]}`
	}
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func rhelRun(t *testing.T, h dirHost) (map[string]any, []string, []string) {
	t.Helper()
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	var asked, record []string
	withHost(t, h)
	out, err := PackageVulns(context.Background(), &http.Client{Transport: rhelOSV{mu: &sync.Mutex{}, asked: &asked, record: &record}}, "")
	if err != nil {
		t.Fatal(err)
	}
	return out, asked, record
}

func rhelAffected(t *testing.T, out map[string]any) map[string][]string {
	t.Helper()
	b, _ := json.Marshal(out["affected"])
	var rows []struct {
		Package string   `json:"package"`
		IDs     []string `json:"sample_ids"`
	}
	json.Unmarshal(b, &rows)
	got := map[string][]string{}
	for _, r := range rows {
		got[r.Package] = r.IDs
	}
	return got
}

// RHEL 9: every package asked in baseos, appstream and crb; of a module's
// package only its own stream's advisories are kept, of a package not from
// a module only those not of a module; an advisory whose record is not read
// is kept and said.
func TestPackageVulnsRHEL(t *testing.T) {
	out, asked, record := rhelRun(t, rhelHost(rhelModules))
	for _, e := range []string{"baseos", "appstream", "crb"} {
		if !slices.Contains(asked, "nginx@Red Hat:enterprise_linux:9::"+e) {
			t.Errorf("nginx not asked in %s: %q", e, asked)
		}
	}
	got := rhelAffected(t, out)
	want := map[string][]string{
		"glibc-common": {"RHSA-2099:0001"},
		"nodejs":       {"RHSA-2099:0018", "RHSA-2099:0009"},
		"npm":          {"RHSA-2099:0018"},
		"nginx":        {"RHSA-2099:0120"},
	}
	for p, ids := range want {
		if !slices.Equal(got[p], ids) {
			t.Errorf("%s: %q, want %q", p, got[p], ids)
		}
	}
	// nodejs and npm are of one source rpm: RHSA-2099:0018 counts once
	if len(got) != len(want) || out["total_vulns"] != 4 || out["affected_packages"] != 4 {
		t.Errorf("affected %q, total_vulns %v, affected_packages %v; want 4 packages, 4", got, out["total_vulns"], out["affected_packages"])
	}
	if p, _ := out["partial"].(string); !strings.Contains(p, "1 Red Hat advisories kept without telling") {
		t.Errorf("partial %q, want RHSA-2099:0009 said", p)
	}
	if out["fix_available"] != 4 || out["upgrade_command"] != "dnf upgrade --security" {
		t.Errorf("fix_available %v, upgrade_command %v", out["fix_available"], out["upgrade_command"])
	}
	// The KEV check reuses the records: RHSA-2099:0018 read once.
	n := 0
	for _, id := range record {
		if id == "RHSA-2099:0018" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("RHSA-2099:0018 read %d times, want once: %q", n, record)
	}
	if ex, _ := json.Marshal(out["actively_exploited"]); !strings.Contains(string(ex), "CVE-2099-0001") {
		t.Errorf("actively_exploited %s, want CVE-2099-0001 (by the records' upstream)", ex)
	}
}

// Module streams not read: said, as their advisories cannot be told apart;
// also when rpm exits 0 with nothing on stdout and "incorrect format" on
// stderr (rpm 4.14 without the tag), and for a label not of four parts.
func TestPackageVulnsRHELStreamsUnread(t *testing.T) {
	for name, mod := range map[string]*hostenv.CmdResult{
		"query fails":      nil,
		"incorrect format": {Stderr: "error: incorrect format: unknown tag: \"modularitylabel\"\n"},
		"nothing printed":  {},
		"label of 3 parts": {Stdout: []byte("nodejs\tx86_64\tnodejs:18:9040020240501\n")},
	} {
		out, _, _ := rhelRun(t, rhelHost(mod))
		if p, _ := out["partial"].(string); !strings.Contains(p, "module streams not read") {
			t.Errorf("%s: partial %q, want the module streams not read", name, p)
		}
	}
}

// S-463-3: past maxRHELRecords records, the advisories are kept unread and
// said.
func TestPackageVulnsRHELRecordCap(t *testing.T) {
	old := maxRHELRecords
	maxRHELRecords = 2
	t.Cleanup(func() { maxRHELRecords = old })
	out, _, record := rhelRun(t, rhelHost(rhelModules))
	if len(record) > 3 { // 2 for the streams, the KEV check's own past them
		t.Logf("records read: %q", record)
	}
	if p, _ := out["partial"].(string); !strings.Contains(p, "kept without their record read (more than 2 to read)") {
		t.Errorf("partial %q, want the advisories past 2 records said", p)
	}
}

// S-463-1: a summary naming the stream in another case is that stream's.
func TestRHELStreamCase(t *testing.T) {
	var r rhelRecord
	json.Unmarshal([]byte(rhelRecordJSON("Red Hat Security Advisory: NodeJS:18 security update", map[string]string{
		"nodejs": "1:18.20.4-1.module+el9.4.0+22197+9e60f127"})), &r)
	ecos := []string{"Red Hat:enterprise_linux:9::appstream"}
	if keep, unsure := streamOf(r, "nodejs", "nodejs:18", ecos); !keep || unsure {
		t.Errorf("nodejs:18 keep %v unsure %v, want kept, sure", keep, unsure)
	}
	if keep, _ := streamOf(r, "nodejs", "nodejs:22", ecos); keep {
		t.Error("nodejs:22 kept the NodeJS:18 advisory")
	}
}
