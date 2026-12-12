package main

import (
	"strings"
	"testing"

	"github.com/nt-neil/shentu/tools"
)

// RHEL 7 in the daily report: past maintenance with ELS named (not "past
// its support"), and how many vulnerabilities have their fix only there.
func TestUncheckedVulnsRHEL7(t *testing.T) {
	r := map[string]any{"total_vulns": 4, "fix_only_extended_support": []string{"RHSA-2098:0101", "RHSA-2098:0102"},
		"end_of_support": tools.EndOfSupport{Release: "Red Hat Enterprise Linux 7", Ended: "2024-06-30", What: "maintenance support",
			Source: "https://access.redhat.com/support/policy/updates/errata", Extended: "Red Hat's Extended Life Cycle Support (ELS)"}}
	for _, c := range []struct {
		zh   bool
		want []string
		not  []string
	}{
		{false, []string{"past its maintenance support (ended 2024-06-30", "2 of these vulnerabilities have their fix only in Red Hat's extended support"}, []string{"past its support (", "OSV", "ecosystem"}},
		{true, []string{"已過一般維護期（2024-06-30 結束", "其中 2 個漏洞的修正只在 Red Hat 延伸支援提供"}, []string{"已經停止支援", "OSV", "ecosystem"}},
	} {
		got := uncheckedVulns("installed packages", r, nil, c.zh)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("zh=%v: %q lacks %q", c.zh, got, w)
			}
		}
		for _, n := range c.not {
			if strings.Contains(got, n) {
				t.Errorf("zh=%v: %q says %q", c.zh, got, n)
			}
		}
	}
	// Not RHEL 7: the end of support as before, no ELS line.
	r = map[string]any{"total_vulns": 0, "end_of_support": tools.EndOfSupport{Release: "Debian 11", Ended: "2026-08-31", Source: "x"}}
	if got := uncheckedVulns("installed packages", r, nil, false); !strings.Contains(got, "past its support (ended 2026-08-31") || strings.Contains(got, "extended support") {
		t.Errorf("Debian 11: %q", got)
	}
}
