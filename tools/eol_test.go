package tools

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nt-neil/shentu/hostenv"
)

// withEOLClock sets the clock to noon UTC of day ("2006-01-02"), or to
// the instant given in RFC 3339.
func withEOLClock(t *testing.T, day string) {
	t.Helper()
	d, err := time.Parse(time.RFC3339, day)
	if err != nil {
		d, _ = time.Parse(time.DateOnly, day)
		d = d.Add(12 * time.Hour)
	}
	old := eolNow
	eolNow = func() time.Time { return d }
	t.Cleanup(func() { eolNow = old })
}

func dpkgHost(osRelease string, dpkg ...string) scriptHost {
	list := "bash\t\t5.1-2+deb11u1\tamd64\tii \n"
	if len(dpkg) > 0 {
		list = dpkg[0]
	}
	return scriptHost{memHost: memHost{"/etc/os-release": osRelease}, cmds: map[string]hostenv.CmdResult{
		strings.Join([]string{"/usr/bin/dpkg-query", "-W", "-f", hostenv.DpkgQueryFormat}, " "): {Stdout: []byte(list)},
	}}
}

// A2 (plan 743e09, 2): a release past its support whose feed finds nothing
// says so, with the date and the vendor's page, never only "0 found"; a
// supported one (Debian 12), or the same release before its end, does not.
func TestPackageVulnsEndOfSupport(t *testing.T) {
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	hc := &http.Client{Transport: emptyFeeds{}}
	debian11 := "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"11\"\n"
	ubuntu2004 := "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"20.04\"\nVERSION=\"20.04.6 LTS (Focal Fossa)\"\n"
	for _, c := range []struct {
		name, osr, day, want string
	}{
		{"Debian 11 past", debian11, "2026-12-06", "2026-08-31"},
		{"Debian 11 on its last day", debian11, "2026-08-31", ""},
		{"Debian 11 at the end of its last day (UTC)", debian11, "2026-09-01T00:00:00Z", ""},
		{"Debian 11 a second later", debian11, "2026-09-01T00:00:01Z", "2026-08-31"},
		{"Ubuntu 20.04 past", ubuntu2004, "2026-12-06", "2025-05-31"},
		{"Debian 12", "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\n", "2026-12-06", ""},
	} {
		withEOLClock(t, c.day)
		withHost(t, dpkgHost(c.osr))
		out, err := PackageVulns(context.Background(), hc, "")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if n, _ := out["total_vulns"].(int); n != 0 {
			t.Fatalf("%s: total_vulns %d, want 0 (empty feeds)", c.name, n)
		}
		e, ok := out["end_of_support"].(EndOfSupport)
		note, _ := out["end_of_support_note"].(string)
		if c.want == "" {
			if ok || note != "" {
				t.Errorf("%s: end of support said: %+v %q", c.name, e, note)
			}
			continue
		}
		if !ok || e.Ended != c.want || !strings.HasPrefix(e.Source, "https://") || !strings.Contains(note, "does not mean none") || !strings.Contains(note, c.want) {
			t.Errorf("%s: %+v %q", c.name, e, note)
		}
	}
}

// N-377-1: with vulnerabilities found, the note does not say none were
// found; it says more may be missing. Judged on the final total.
func TestPackageVulnsEndOfSupportSomeFound(t *testing.T) {
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	withEOLClock(t, "2026-12-06")
	withHost(t, dpkgHost("NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"20.04\"\n", "linux-image-6.8.0-1-generic\tlinux\t6.8.0-1.1\tamd64\tii \n"))
	var asked []string
	out, err := PackageVulns(context.Background(), &http.Client{Transport: pagedOSV{asked: &asked}}, "")
	if err != nil {
		t.Fatal(err)
	}
	note, _ := out["end_of_support_note"].(string)
	if n, _ := out["total_vulns"].(int); n == 0 || strings.Contains(note, "does not mean none") || !strings.Contains(note, "more may be missing") || !strings.Contains(note, "2025-05-31") {
		t.Errorf("total %v, note %q", out["total_vulns"], note)
	}
}

// Amazon Linux 1 (no feed): cannot tell, with its end date and AWS's page.
func TestAmazonLinux1EndOfSupport(t *testing.T) {
	withEOLClock(t, "2026-12-06")
	withHost(t, memHost{"/etc/os-release": "NAME=\"Amazon Linux AMI\"\nID=\"amzn\"\nVERSION_ID=\"2018.03\"\n"})
	_, err := PackageVulns(context.Background(), http.DefaultClient, "")
	if err == nil || !strings.Contains(err.Error(), "cannot tell") || !strings.Contains(err.Error(), "2023-12-31") || !strings.Contains(err.Error(), "https://aws.amazon.com/amazon-linux-ami/") {
		t.Errorf("Amazon Linux 1: %v", err)
	}
}

// Every row has a date that parses and an https page.
func TestEndOfSupportTable(t *testing.T) {
	for k, e := range endOfSupport {
		if _, err := time.Parse(time.DateOnly, e.Ended); err != nil || !strings.HasPrefix(e.Source, "https://") || e.Release == "" || e.What == "" {
			t.Errorf("%v: %+v", k, e)
		}
	}
}
