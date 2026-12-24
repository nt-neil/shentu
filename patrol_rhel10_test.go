package main

import (
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// RHEL 10 in the daily report: with vulnerabilities listed, one line on a
// host kept on an earlier minor release with extended support. Not with
// none, nor on another release.
func TestUncheckedVulnsRHEL10(t *testing.T) {
	for zh, want := range map[bool]string{
		false: "- If this host stays on an earlier minor release with Red Hat's extended support (EUS), packages already fixed may still be listed, and updating will not remove them",
		true:  "- 這台主機若使用 Red Hat 延伸支援（EUS）停留在較舊的小版本，已經修好的套件仍可能列出，更新後也不會消失",
	} {
		if got := uncheckedVulns("installed packages", map[string]any{"total_vulns": 3, "ecosystems_note": hostenv.RHEL10EUSNote}, nil, zh); !strings.Contains(got, want+"\n") {
			t.Errorf("zh=%v: %q lacks %q", zh, got, want)
		}
		rhel9 := map[string]any{"total_vulns": 3}
		if n := hostenv.PatchFeedFor(map[string]string{"ID": "rhel", "VERSION_ID": "9.4"}).Note; n != "" {
			rhel9["ecosystems_note"] = n
		}
		for _, r := range []map[string]any{{"total_vulns": 0, "ecosystems_note": hostenv.RHEL10EUSNote}, rhel9} {
			if got := uncheckedVulns("installed packages", r, nil, zh); got != "" {
				t.Errorf("zh=%v %v: %q", zh, r, got)
			}
		}
	}
}
