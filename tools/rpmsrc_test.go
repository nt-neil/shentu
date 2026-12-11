package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// rpmSourceQF is hostenv.RpmSourceFormat, spelled out so this file builds on
// a base without it (the reverse check runs it there).
const rpmSourceQF = "%{NAME}\t%{ARCH}\t%{SOURCERPM}\n"

const subRpm = "glibc-common\t0:2.34-60.el9\tx86_64\nbash\t0:5.1.8-6.el9_1\tx86_64\ngpg-pubkey\t0:fd431d51-4ae0493b\t(none)\n"
const subSrc = "glibc-common\tx86_64\tglibc-2.34-60.el9.src.rpm\nbash\tx86_64\tbash-5.1.8-6.el9_1.src.rpm\ngpg-pubkey\t(none)\t(none)\n"

// rpmHost is a host (id rocky, almalinux or opensuse-leap) with the rpm
// package list given and rpm's source query answering src ("" when it fails).
func rpmHost(id, list, src string) dirHost {
	cmds := map[string]hostenv.CmdResult{
		strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", hostenv.RpmQueryFormat}, " "): {Stdout: []byte(list)},
	}
	if src != "" {
		cmds[strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", rpmSourceQF}, " ")] = hostenv.CmdResult{Stdout: []byte(src)}
	}
	return dirHost{scriptHost{memHost: memHost{
		"/etc/os-release": map[string]string{
			"rocky":         "NAME=\"Rocky Linux\"\nVERSION_ID=\"9.4\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n",
			"almalinux":     "NAME=\"AlmaLinux\"\nVERSION_ID=\"9.4\"\nID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\n",
			"opensuse-leap": "NAME=\"openSUSE Leap\"\nVERSION_ID=\"15.6\"\nID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\n",
		}[id],
	}, cmds: cmds}}
}

// rpmSubHost: glibc-common installed and not glibc, whose advisories in
// Rocky's OSV name glibc only.
func rpmSubHost(id string, src bool) dirHost {
	s := ""
	if src {
		s = subSrc
	}
	return rpmHost(id, subRpm, s)
}

// srcOSV answers made-up advisories by name@version (any version when the
// key has none) and records the name@version asked.
type srcOSV struct {
	asked *[]string
	hits  map[string][]string
	kev   string // the KEV list's body, when set
}

var subHits = map[string][]string{"glibc": {"RLSA-2099:0001"}}

func (o srcOSV) RoundTrip(r *http.Request) (*http.Response, error) {
	body := `{}`
	if o.kev != "" && strings.Contains(r.URL.Host, "kev.example.test") {
		body = o.kev
	}
	if strings.HasSuffix(r.URL.Path, "/querybatch") {
		var q struct {
			Queries []struct {
				Package struct{ Name string } `json:"package"`
				Version string                `json:"version"`
			} `json:"queries"`
		}
		json.NewDecoder(r.Body).Decode(&q)
		res := make([]map[string]any, len(q.Queries))
		for i, x := range q.Queries {
			*o.asked = append(*o.asked, x.Package.Name+"@"+x.Version)
			ids, ok := o.hits[x.Package.Name+"@"+x.Version]
			if !ok {
				ids = o.hits[x.Package.Name]
			}
			var v []map[string]string
			for _, id := range ids {
				v = append(v, map[string]string{"id": id})
			}
			res[i] = map[string]any{"vulns": v}
		}
		b, _ := json.Marshal(map[string]any{"results": res})
		body = string(b)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func srcRunHits(t *testing.T, h dirHost, hits map[string][]string) (map[string]any, []string) {
	t.Helper()
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	var asked []string
	withHost(t, h)
	out, err := PackageVulns(context.Background(), &http.Client{Transport: srcOSV{asked: &asked, hits: hits}}, "")
	if err != nil {
		t.Fatal(err)
	}
	return out, asked
}

func srcRun(t *testing.T, h dirHost) (map[string]any, []string) {
	return srcRunHits(t, h, subHits)
}

func names(asked []string) []string {
	var n []string
	for _, a := range asked {
		n = append(n, a[:strings.IndexByte(a, '@')])
	}
	return n
}

// Rocky: a package installed without the binary of its source's name
// (glibc-common, no glibc) is looked up by the source name too, so the
// advisory naming only glibc is found (on 6658be01 it was missed).
// packages_checked counts the installed packages only (S-461-1).
func TestPackageVulnsRockySourceRPM(t *testing.T) {
	out, asked := srcRun(t, rpmSubHost("rocky", true))
	if !slices.Contains(names(asked), "glibc") || !slices.Contains(names(asked), "glibc-common") {
		t.Errorf("asked %q, want glibc-common and its source glibc", asked)
	}
	if out["total_vulns"] != 1 || out["affected_packages"] != 1 || out["packages_checked"] != 3 {
		t.Errorf("total_vulns %v, affected_packages %v, packages_checked %v, want 1, 1, 3: %v", out["total_vulns"], out["affected_packages"], out["packages_checked"], out)
	}
	if _, ok := out["partial"]; ok {
		t.Errorf("partial %v, want none", out["partial"])
	}
}

// openSUSE's advisories name the source package too.
func TestPackageVulnsLeapSourceRPM(t *testing.T) {
	out, asked := srcRun(t, rpmSubHost("opensuse-leap", true))
	if !slices.Contains(names(asked), "glibc") || out["total_vulns"] != 1 {
		t.Errorf("asked %q, total_vulns %v: want glibc asked and found", asked, out["total_vulns"])
	}
}

// rpm414 is rpm 4.14.3's answer to a tag it does not know (SUSE's rpm has
// no MODULARITYLABEL): nothing on stdout, "incorrect format" on stderr,
// exit 0.
var rpm414 = hostenv.CmdResult{Stderr: "error: incorrect format: unknown tag: \"modularitylabel\"\n"}

// B-463-1: on Leap (rpm 4.14.3, no MODULARITYLABEL) the source query is
// the three columns rpm knows, and glibc is asked; the module query, would
// it be asked, answers as rpm 4.14.3 does.
func TestPackageVulnsLeapRpm414(t *testing.T) {
	h := rpmSubHost("opensuse-leap", true)
	h.cmds[strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", "%{NAME}\t%{ARCH}\t%{MODULARITYLABEL}\n"}, " ")] = rpm414
	h.cmds[strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", "%{NAME}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\n"}, " ")] = rpm414
	out, asked := srcRun(t, h)
	if !slices.Contains(names(asked), "glibc") || out["total_vulns"] != 1 {
		t.Errorf("asked %q, total_vulns %v: want glibc asked and found", asked, out["total_vulns"])
	}
	if p, _ := out["partial"].(string); p != "" {
		t.Errorf("partial %q, want none", p)
	}
}

// B-463-1: a source query exiting 0 with nothing on stdout (and "incorrect
// format" on stderr, or not) is not read, and said.
func TestPackageVulnsLeapSourceEmpty(t *testing.T) {
	for name, res := range map[string]hostenv.CmdResult{"incorrect format": rpm414, "nothing printed": {}} {
		h := rpmSubHost("opensuse-leap", false)
		h.cmds[strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", rpmSourceQF}, " ")] = res
		out, _ := srcRun(t, h)
		if p, _ := out["partial"].(string); !strings.Contains(p, "source package names not read") {
			t.Errorf("%s: partial %q, want the source names not read", name, p)
		}
	}
}

// AlmaLinux's advisories name every binary package: only the installed
// names are asked, as before.
func TestPackageVulnsAlmaBinaryNames(t *testing.T) {
	_, asked := srcRun(t, rpmSubHost("almalinux", true))
	if slices.Contains(names(asked), "glibc") {
		t.Errorf("asked %q: the source name asked on AlmaLinux", asked)
	}
}

// The source query failing on Rocky is said: a package whose advisories
// name its source only may be missed.
func TestPackageVulnsRockySourceUnread(t *testing.T) {
	out, _ := srcRun(t, rpmSubHost("rocky", false))
	if p, _ := out["partial"].(string); !strings.Contains(p, "source package names not read") {
		t.Errorf("partial %q, want the source names not read", p)
	}
}

// N-461-1: an advisory the source name and an installed package both find
// is counted once, under the installed package; the source's others count.
func TestPackageVulnsRockySourceSameAdvisory(t *testing.T) {
	out, _ := srcRunHits(t, rpmSubHost("rocky", true), map[string][]string{
		"glibc-common": {"RLSA-2099:0001", "RLSA-2099:0002"},
		"glibc":        {"RLSA-2099:0001", "RLSA-2099:0002", "RLSA-2099:0003"},
	})
	got := map[string][]string{}
	b, _ := json.Marshal(out["affected"])
	var rows []struct {
		Package string   `json:"package"`
		IDs     []string `json:"sample_ids"`
	}
	json.Unmarshal(b, &rows)
	for _, r := range rows {
		got[r.Package] = r.IDs
	}
	if out["total_vulns"] != 3 || out["affected_packages"] != 2 ||
		!slices.Equal(got["glibc-common"], []string{"RLSA-2099:0001", "RLSA-2099:0002"}) || !slices.Equal(got["glibc"], []string{"RLSA-2099:0003"}) {
		t.Errorf("total_vulns %v, affected_packages %v, affected %q; want 3, 2, glibc-common 0001 0002, glibc 0003", out["total_vulns"], out["affected_packages"], got)
	}
}

// N-461-2: the source is looked up at the source rpm's version-release
// (with the epoch of its packages at that version-release), not at a
// package's own version: pam_ssh_agent_auth 0.10.4 is built from openssh
// 8.7p1, as openssh-clients is.
func TestPackageVulnsRockySourceVersion(t *testing.T) {
	h := rpmHost("rocky", "pam_ssh_agent_auth\t0:0.10.4-5.el9\tx86_64\nopenssh-clients\t0:8.7p1-45.el9\tx86_64\n",
		"pam_ssh_agent_auth\tx86_64\topenssh-8.7p1-45.el9.src.rpm\nopenssh-clients\tx86_64\topenssh-8.7p1-45.el9.src.rpm\n")
	out, asked := srcRunHits(t, h, map[string][]string{
		"openssh@0:8.7p1-45.el9": {"RLSA-2099:0010"},
		"openssh@0:0.10.4-5.el9": {"RLSA-2099:0010", "RLSA-2099:0011", "RLSA-2099:0012"},
	})
	if !slices.Contains(asked, "openssh@0:8.7p1-45.el9") || slices.Contains(asked, "openssh@0:0.10.4-5.el9") {
		t.Errorf("asked %q, want openssh at 0:8.7p1-45.el9 only", asked)
	}
	if out["total_vulns"] != 1 || out["packages_checked"] != 2 {
		t.Errorf("total_vulns %v, packages_checked %v, want 1 and 2: %v", out["total_vulns"], out["packages_checked"], out)
	}
}

const perlSrc = "perl-5.32.1-481.el9.src.rpm"

// N-461-3: the epoch is the source's, from its packages at its
// version-release (perl-libs 4:5.32.1-481), not a package's own
// (perl-Errno 0:1.30-481). With none of them, or epochs that differ, the
// source is not looked up, and that is said.
func TestPackageVulnsRockySourceEpoch(t *testing.T) {
	hits := map[string][]string{"perl@4:5.32.1-481.el9": {"RLSA-2099:0020"}, "perl@0:5.32.1-481.el9": {"RLSA-2099:0021"}}
	for _, c := range []struct {
		name, list, src, asked, unsure string
	}{
		{"perl-libs epoch 4",
			"perl-libs\t4:5.32.1-481.el9\tx86_64\nperl-Errno\t0:1.30-481.el9\tx86_64\n",
			"perl-libs\tx86_64\t" + perlSrc + "\nperl-Errno\tx86_64\t" + perlSrc + "\n", "perl@4:5.32.1-481.el9", ""},
		{"no package at the version-release",
			"perl-Errno\t0:1.30-481.el9\tx86_64\n", "perl-Errno\tx86_64\t" + perlSrc + "\n", "", "perl-5.32.1-481.el9"},
		{"epochs differ",
			"perl-libs\t4:5.32.1-481.el9\tx86_64\nperl-odd\t0:5.32.1-481.el9\tx86_64\n",
			"perl-libs\tx86_64\t" + perlSrc + "\nperl-odd\tx86_64\t" + perlSrc + "\n", "", "perl-5.32.1-481.el9"},
	} {
		out, asked := srcRunHits(t, rpmHost("rocky", c.list, c.src), hits)
		var perl []string
		for _, a := range asked {
			if strings.HasPrefix(a, "perl@") {
				perl = append(perl, a)
			}
		}
		p, _ := out["partial"].(string)
		switch {
		case c.asked != "" && (!slices.Equal(perl, []string{c.asked}) || out["total_vulns"] != 1 || p != ""):
			t.Errorf("%s: asked %q, total_vulns %v, partial %q; want %s only, 1", c.name, perl, out["total_vulns"], p, c.asked)
		case c.asked == "" && (len(perl) > 0 || out["total_vulns"] != 0 || !strings.Contains(p, "epoch not told") || !strings.Contains(p, c.unsure)):
			t.Errorf("%s: asked %q, total_vulns %v, partial %q; want perl not asked and %s said", c.name, perl, out["total_vulns"], p, c.unsure)
		}
	}
}

// S-461-2: an installed package of the source's name at another version
// (glibc 60, glibc-common from glibc 50) does not stop the lookup at the
// source's version; an advisory both find counts once.
func TestPackageVulnsRockySourceOtherVersion(t *testing.T) {
	h := rpmHost("rocky", "glibc\t0:2.34-60.el9\tx86_64\nglibc-common\t0:2.34-50.el9\tx86_64\n",
		"glibc\tx86_64\tglibc-2.34-60.el9.src.rpm\nglibc-common\tx86_64\tglibc-2.34-50.el9.src.rpm\n")
	out, asked := srcRunHits(t, h, map[string][]string{
		"glibc@0:2.34-60.el9": {"RLSA-2099:0030"},
		"glibc@0:2.34-50.el9": {"RLSA-2099:0030", "RLSA-2099:0031"},
	})
	if !slices.Contains(asked, "glibc@0:2.34-50.el9") || !slices.Contains(asked, "glibc@0:2.34-60.el9") {
		t.Errorf("asked %q, want glibc at 60 (installed) and 50 (glibc-common's source)", asked)
	}
	if out["total_vulns"] != 2 || out["packages_checked"] != 2 {
		t.Errorf("total_vulns %v, packages_checked %v; want 2 (0030 once, 0031) and 2", out["total_vulns"], out["packages_checked"])
	}
}

// N-461-4: an advisory only the source at glibc-common's version found is
// listed under glibc at that version, via glibc-common, with its fixed
// version above it; not under the installed glibc 60.
func TestPackageVulnsRockySourceOwnEntry(t *testing.T) {
	h := rpmHost("rocky", "glibc\t0:2.34-60.el9\tx86_64\nglibc-common\t0:2.34-50.el9\tx86_64\n",
		"glibc\tx86_64\tglibc-2.34-60.el9.src.rpm\nglibc-common\tx86_64\tglibc-2.34-50.el9.src.rpm\n")
	hits := map[string][]string{"glibc@0:2.34-50.el9": {"RLSA-2099:0031"}}
	out, _ := srcRunHits(t, h, hits)
	b, _ := json.Marshal(out["affected"])
	var rows []struct {
		Package string   `json:"package"`
		Version string   `json:"version"`
		IDs     []string `json:"sample_ids"`
		Via     string   `json:"via"`
	}
	json.Unmarshal(b, &rows)
	if len(rows) != 1 || rows[0].Package != "glibc" || rows[0].Version != "0:2.34-50.el9" || rows[0].Via != "glibc-common" || !slices.Equal(rows[0].IDs, []string{"RLSA-2099:0031"}) {
		t.Errorf("affected %+v, want glibc 0:2.34-50.el9 via glibc-common with RLSA-2099:0031 only", rows)
	}
	// The details: the record's fixed version is above 50, with the version and via said.
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	withHost(t, h)
	var asked []string
	d, err := PackageVulns(context.Background(), &http.Client{Transport: recOSV{srcOSV{asked: &asked, hits: hits}}}, "glibc")
	if err != nil {
		t.Fatal(err)
	}
	db, _ := json.Marshal(d["vulns"])
	if !strings.Contains(string(db), `"fixed_version":"0:2.34-55.el9"`) || !strings.Contains(string(db), `"version":"0:2.34-50.el9"`) || !strings.Contains(string(db), `"via":"glibc-common"`) {
		t.Errorf("details %s, want RLSA-2099:0031 fixed in 0:2.34-55.el9, at 0:2.34-50.el9 via glibc-common", db)
	}
}

// recOSV is srcOSV with a record for RLSA-2099:0031 (fixed in 2.34-55).
type recOSV struct{ srcOSV }

func (o recOSV) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/vulns/RLSA-2099:0031") {
		body := `{"id":"RLSA-2099:0031","summary":"made-up","affected":[{"package":{"name":"glibc","ecosystem":"Rocky Linux:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:2.34-55.el9"}]}]}]}`
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
	return o.srcOSV.RoundTrip(r)
}

// S-461-4: the sources not looked up are named up to 20, the rest counted.
func TestPackageVulnsRockySourceUnsureCap(t *testing.T) {
	var list, src strings.Builder
	for i := range 25 {
		fmt.Fprintf(&list, "sub%02d\t0:1.0-1.el9\tx86_64\n", i)
		fmt.Fprintf(&src, "sub%02d\tx86_64\tsrc%02d-2.0-1.el9.src.rpm\n", i, i)
	}
	out, _ := srcRunHits(t, rpmHost("rocky", list.String(), src.String()), nil)
	p, _ := out["partial"].(string)
	if !strings.Contains(p, "src19-2.0-1.el9, and 5 more") || strings.Contains(p, "src20-") {
		t.Errorf("partial %q, want 20 named and 5 more", p)
	}
}

// The source of the same name and version as an installed package is not
// asked twice (glibc 60 and glibc-common 60).
func TestPackageVulnsRockySourceSameEVR(t *testing.T) {
	h := rpmHost("rocky", "glibc\t0:2.34-60.el9\tx86_64\nglibc-common\t0:2.34-60.el9\tx86_64\n",
		"glibc\tx86_64\tglibc-2.34-60.el9.src.rpm\nglibc-common\tx86_64\tglibc-2.34-60.el9.src.rpm\n")
	_, asked := srcRunHits(t, h, nil)
	n := 0
	for _, a := range asked {
		if a == "glibc@0:2.34-60.el9" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("asked %q: glibc at 0:2.34-60.el9 %d times, want once", asked, n)
	}
}

// A source rpm name not name-version-release.src.rpm: the source is not
// looked up (no guess), and that is said.
func TestPackageVulnsRockySourceUnparsed(t *testing.T) {
	h := rpmHost("rocky", "odd-sub\t0:1.0-1.el9\tx86_64\n", "odd-sub\tx86_64\toddsrc.src.rpm\n")
	out, asked := srcRunHits(t, h, nil)
	if len(asked) != 1 || !strings.HasPrefix(asked[0], "odd-sub@") {
		t.Errorf("asked %q, want odd-sub only", asked)
	}
	if p, _ := out["partial"].(string); !strings.Contains(p, "odd-sub") || !strings.Contains(p, "not name-version-release.src.rpm") {
		t.Errorf("partial %q, want odd-sub's source rpm said", p)
	}
}
