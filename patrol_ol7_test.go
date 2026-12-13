package main

import (
	"strings"
	"testing"

	"github.com/nt-neil/shentu/tools"
)

// Oracle Linux 7 in the daily report: its public fixes stopped, said in
// one line; without that, as before. RHEL 7's lines stay word for word.
func TestUncheckedVulnsOL7(t *testing.T) {
	r := map[string]any{"total_vulns": 3, "public_fixes_ended": "x"}
	for zh, want := range map[bool]string{
		false: "- Oracle Linux 7's public fixes are no longer updated: fixes since come only with Oracle's extended support",
		true:  "- Oracle Linux 7 的公開修正已停止更新：之後的修正只在 Oracle 延伸支援提供",
	} {
		if got := uncheckedVulns("installed packages", r, nil, zh); !strings.Contains(got, want) {
			t.Errorf("zh=%v: %q lacks %q", zh, got, want)
		}
	}
	rhel := map[string]any{"total_vulns": 4, "fix_only_extended_support": []string{"RHSA-2098:0101", "RHSA-2098:0102"},
		"end_of_support": tools.EndOfSupport{Release: "Red Hat Enterprise Linux 7", Ended: "2024-06-30", What: "maintenance support",
			Source: "https://access.redhat.com/support/policy/updates/errata", Extended: "Red Hat's Extended Life Cycle Support (ELS)"}}
	for _, r := range []map[string]any{{"total_vulns": 3}, rhel} {
		for _, zh := range []bool{false, true} {
			if got := uncheckedVulns("installed packages", r, nil, zh); strings.Contains(got, "Oracle") {
				t.Errorf("zh=%v %v: %q", zh, r, got)
			}
		}
	}
	for zh, want := range map[bool][]string{
		false: {"- Red Hat Enterprise Linux 7 is past its maintenance support (ended 2024-06-30, https://access.redhat.com/support/policy/updates/errata): some fixes since come only with Red Hat's extended support",
			"- 2 of these vulnerabilities have their fix only in Red Hat's extended support"},
		true: {"- Red Hat Enterprise Linux 7 已過一般維護期（2024-06-30 結束，https://access.redhat.com/support/policy/updates/errata）：之後的部分修正只在 Red Hat 延伸支援提供",
			"- 其中 2 個漏洞的修正只在 Red Hat 延伸支援提供"},
	} {
		got := uncheckedVulns("installed packages", rhel, nil, zh)
		for _, w := range want {
			if !strings.Contains(got, w+"\n") && !strings.HasSuffix(got, w) {
				t.Errorf("zh=%v: RHEL 7 line changed: %q lacks %q", zh, got, w)
			}
		}
	}
}
