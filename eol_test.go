package main

import (
	"strings"
	"testing"

	"github.com/nt-neil/shentu/tools"
)

// A2 (plan 743e09, 2): the daily report says a release past its support may
// lack advisories, with the date and the vendor's page, in both languages;
// "no known vulnerability" never stands alone for it.
func TestUncheckedVulnsEndOfSupport(t *testing.T) {
	e := tools.EndOfSupport{Release: "Debian 11", Ended: "2026-08-31", What: "LTS", Source: "https://www.debian.org/News/2026/20260831"}
	for _, zh := range []bool{false, true} {
		none := uncheckedVulns(dt(zh, "vuln_os"), map[string]any{"total_vulns": 0, "end_of_support": e}, nil, zh)
		some := uncheckedVulns(dt(zh, "vuln_os"), map[string]any{"total_vulns": 3, "end_of_support": e}, nil, zh)
		for _, s := range []string{none, some} {
			if !strings.Contains(s, "Debian 11") || !strings.Contains(s, "2026-08-31") || !strings.Contains(s, e.Source) {
				t.Errorf("zh=%v: %q", zh, s)
			}
		}
		if zh && !strings.Contains(none, "沒查到已知漏洞，但") || !zh && !strings.Contains(none, "no known vulnerability found, but") {
			t.Errorf("zh=%v none found: %q", zh, none)
		}
		if strings.Contains(some, "沒查到") || strings.Contains(some, "no known vulnerability") {
			t.Errorf("zh=%v some found, said none: %q", zh, some)
		}
		if s := uncheckedVulns(dt(zh, "vuln_os"), map[string]any{"total_vulns": 0}, nil, zh); strings.Contains(s, "2026-08-31") {
			t.Errorf("zh=%v supported release: %q", zh, s)
		}
	}
}
