package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// PHP 8.2's security support ends on 2026-12-31 (php.net's supported
// versions): from 00:00:00 UTC on 2027-01-01 on it is a branch php.net no
// longer fixes, and the day before it is not.
func TestPHPEOL82(t *testing.T) {
	for _, c := range []struct {
		day  string
		v    [3]int
		want bool
	}{
		{"2026-12-31T23:59:59Z", [3]int{8, 2, 37}, false},
		{"2027-01-01T00:00:00Z", [3]int{8, 2, 37}, true},
		{"2027-01-01T00:00:00Z", [3]int{8, 2, 0}, true},
		{"2027-06-01", [3]int{8, 3, 38}, false},
		{"2027-06-01", [3]int{8, 6, 1}, false},
		{"2026-12-01", [3]int{8, 1, 34}, true},
		{"2026-12-01", [3]int{7, 4, 33}, true},
		{"2027-06-01", [3]int{9, 2, 0}, false},
		{"2027-06-01", [3]int{0, 0, 0}, false},
	} {
		withEOLClock(t, c.day)
		if got := phpEOL(c.v); got != c.want {
			t.Errorf("%s %v: phpEOL = %v, want %v", c.day, c.v, got, c.want)
		}
	}
}

// From 2027-01-01 a PHP 8.2 not from the distribution is told it is on an
// ended branch, and one behind 8.2.37 keeps the CVEs 8.2.37 fixed, now with
// advice to move to a fixed branch; before, nothing changes. The
// distribution's 8.2 gets no end-of-life line: its advisories speak for it.
func TestPHPRisksEOL82(t *testing.T) {
	keys := func(r []Risk) []string { return phpKeys(r) }
	// before the end: 8.2.36 from source has its CVE line, no eol line
	withEOLClock(t, "2026-12-31T23:59:59Z")
	h := newPHPHost(t)
	h.bin("/usr/local/bin/php", "8.2.36")
	r := phpRisks(context.Background())
	if phpFind(r, "php8.2:eol") != nil || len(r) != 1 || !strings.Contains(r[0].Summary, "Upgrade to PHP 8.2.37 (or 8.6.1)") {
		t.Errorf("8.2.36 on 2026-12-31: %v %v", keys(r), r)
	}
	// after: the eol line (info) and the CVE line, advising a fixed branch
	withEOLClock(t, "2027-01-01T00:00:00Z")
	h = newPHPHost(t)
	h.bin("/usr/local/bin/php", "8.2.36")
	r = phpRisks(context.Background())
	eol := phpFind(r, "php8.2:eol")
	if eol == nil || eol.Severity != "info" || len(r) != 2 {
		t.Fatalf("8.2.36 on 2027-01-01: %v", keys(r))
	}
	var cve *Risk
	for i := range r {
		if r[i].Key != "php8.2:eol" {
			cve = &r[i]
		}
	}
	if cve.Severity != "warning" || !strings.Contains(cve.Summary, "CVE-2026-150739") ||
		!strings.Contains(cve.Summary, "Upgrade to a branch php.net still fixes, such as PHP 8.6.1 (8.2.37, this branch's last release") ||
		strings.Contains(cve.Summary, "Upgrade to PHP 8.2.37") {
		t.Errorf("8.2.36 on 2027-01-01, the CVE line: %+v", *cve)
	}
	// 8.2.37, the branch's last release: only the eol line
	h = newPHPHost(t)
	h.bin("/usr/local/bin/php", "8.2.37")
	if r := phpRisks(context.Background()); len(r) != 1 || r[0].Key != "php8.2:eol" {
		t.Errorf("8.2.37 on 2027-01-01: %v", keys(r))
	}
	// the distribution's 8.2.37: nothing (its advisories speak for it)
	h = newPHPHost(t)
	h.bin("/usr/bin/php8.2", "8.2.37")
	h.dpkg("/usr/bin/php8.2", "php8.2-cli", "8.2.37-1~deb12u1")
	if r := phpRisks(context.Background()); len(r) != 0 {
		t.Errorf("distribution 8.2.37 on 2027-01-01: %v", keys(r))
	}
	// 8.3 is not touched
	h = newPHPHost(t)
	h.bin("/usr/local/bin/php", "8.3.38")
	if r := phpRisks(context.Background()); len(r) != 0 {
		t.Errorf("8.3.38 on 2027-01-01: %v", keys(r))
	}
}

// The package comparison: from 2027-01-01 a third-party 8.2 at its last
// release is "no longer fixes", one behind it is still compared.
func TestUpstreamEOL82(t *testing.T) {
	run := func(day string) (map[string]string, map[string][]string) {
		withEOLClock(t, day)
		sury := "-1+0~20241123.1+debian12~1.gbp1+deb.sury.org+1"
		withHost(t, dirHost{scriptHost{memHost: memHost{
			"/etc/os-release": "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nID=debian\n",
		}, cmds: map[string]hostenv.CmdResult{
			strings.Join([]string{"/usr/bin/dpkg-query", "-W", "-f", hostenv.DpkgQueryFormat}, " "): {Stdout: []byte(
				"bash\t\t5.2.15-2+b7\tarm64\tii \n" +
					"php8.2-fpm\tphp8.2\t8.2.36" + sury + "\tarm64\tii \n" +
					"php8.2-cli\tphp8.2\t8.2.37" + sury + "\tarm64\tii \n")},
		}}})
		out, _, err := packageVulnsAll(context.Background(), &http.Client{Transport: kevFeeds{}}, surfaceDetail)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(out)
		var got struct {
			Upstream []struct {
				Package  string
				Affected []string
			} `json:"third_party_upstream"`
			Unchecked []struct{ Package, Why string } `json:"third_party_unchecked"`
		}
		json.Unmarshal(b, &got)
		why, hit := map[string]string{}, map[string][]string{}
		for _, u := range got.Unchecked {
			why[u.Package] = u.Why
		}
		for _, h := range got.Upstream {
			hit[h.Package] = h.Affected
		}
		return why, hit
	}
	why, hit := run("2026-12-31T23:59:59Z")
	if strings.Contains(why["php8.2-cli"], "no longer fixes") || !slices.Contains(hit["php8.2-fpm"], "CVE-2026-150739") {
		t.Errorf("2026-12-31: why %v hit %v", why, hit)
	}
	why, hit = run("2027-01-01T00:00:00Z")
	if !strings.Contains(why["php8.2-cli"], "PHP 8.2 is a branch php.net no longer fixes") || !slices.Contains(hit["php8.2-fpm"], "CVE-2026-150739") ||
		strings.Contains(why["php8.2-fpm"], "no longer fixes") {
		t.Errorf("2027-01-01: why %v hit %v", why, hit)
	}
}
