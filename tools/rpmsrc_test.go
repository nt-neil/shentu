package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// rpmSourceQF is hostenv.RpmSourceFormat, spelled out so this file builds on
// a base without it (the reverse check runs it there).
const rpmSourceQF = "%{NAME}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\n"

// rpmSubHost is a host (id rocky, almalinux or opensuse-leap) with glibc-common
// installed and not glibc: Rocky's advisories in OSV name the source rpm
// (glibc) only. src: rpm's source query answers.
func rpmSubHost(id string, src bool) dirHost {
	cmds := map[string]hostenv.CmdResult{
		strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", hostenv.RpmQueryFormat}, " "): {Stdout: []byte(
			"glibc-common\t0:2.34-60.el9\tx86_64\nbash\t0:5.1.8-6.el9_1\tx86_64\ngpg-pubkey\t0:fd431d51-4ae0493b\t(none)\n")},
	}
	if src {
		cmds[strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", rpmSourceQF}, " ")] = hostenv.CmdResult{Stdout: []byte(
			"glibc-common\tx86_64\tglibc-2.34-60.el9.src.rpm\t(none)\nbash\tx86_64\tbash-5.1.8-6.el9_1.src.rpm\t(none)\ngpg-pubkey\t(none)\t(none)\t(none)\n")}
	}
	return dirHost{scriptHost{memHost: memHost{
		"/etc/os-release": map[string]string{
			"rocky":         "NAME=\"Rocky Linux\"\nVERSION_ID=\"9.4\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n",
			"almalinux":     "NAME=\"AlmaLinux\"\nVERSION_ID=\"9.4\"\nID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\n",
			"opensuse-leap": "NAME=\"openSUSE Leap\"\nVERSION_ID=\"15.6\"\nID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\n",
		}[id],
	}, cmds: cmds}}
}

// srcOSV answers a made-up advisory (RLSA-2099:0001) for "glibc" only, as
// OSV does for Rocky, and records the names asked.
type srcOSV struct{ asked *[]string }

func (o srcOSV) RoundTrip(r *http.Request) (*http.Response, error) {
	body := `{}`
	if strings.HasSuffix(r.URL.Path, "/querybatch") {
		var q struct {
			Queries []struct {
				Package struct{ Name string } `json:"package"`
			} `json:"queries"`
		}
		json.NewDecoder(r.Body).Decode(&q)
		res := make([]map[string]any, len(q.Queries))
		for i, x := range q.Queries {
			*o.asked = append(*o.asked, x.Package.Name)
			res[i] = map[string]any{}
			if x.Package.Name == "glibc" {
				res[i] = map[string]any{"vulns": []map[string]string{{"id": "RLSA-2099:0001"}}}
			}
		}
		b, _ := json.Marshal(map[string]any{"results": res})
		body = string(b)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func srcRun(t *testing.T, h dirHost) (map[string]any, []string) {
	t.Helper()
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	var asked []string
	withHost(t, h)
	out, err := PackageVulns(context.Background(), &http.Client{Transport: srcOSV{asked: &asked}}, "")
	if err != nil {
		t.Fatal(err)
	}
	return out, asked
}

// Rocky: a package installed without the binary of its source's name
// (glibc-common, no glibc) is looked up by the source name too, so the
// advisory naming only glibc is found (on 6658be01 it was missed).
func TestPackageVulnsRockySourceRPM(t *testing.T) {
	out, asked := srcRun(t, rpmSubHost("rocky", true))
	if !slices.Contains(asked, "glibc") || !slices.Contains(asked, "glibc-common") {
		t.Errorf("asked %q, want glibc-common and its source glibc", asked)
	}
	if out["total_vulns"] != 1 || out["affected_packages"] != 1 {
		t.Errorf("total_vulns %v, affected_packages %v, want 1 and 1: %v", out["total_vulns"], out["affected_packages"], out)
	}
	if _, ok := out["partial"]; ok {
		t.Errorf("partial %v, want none", out["partial"])
	}
}

// openSUSE's advisories name the source package too.
func TestPackageVulnsLeapSourceRPM(t *testing.T) {
	out, asked := srcRun(t, rpmSubHost("opensuse-leap", true))
	if !slices.Contains(asked, "glibc") || out["total_vulns"] != 1 {
		t.Errorf("asked %q, total_vulns %v: want glibc asked and found", asked, out["total_vulns"])
	}
}

// AlmaLinux's advisories name every binary package: only the installed
// names are asked, as before.
func TestPackageVulnsAlmaBinaryNames(t *testing.T) {
	_, asked := srcRun(t, rpmSubHost("almalinux", true))
	if slices.Contains(asked, "glibc") {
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
