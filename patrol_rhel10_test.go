package main

import (
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// RHEL 10 in the daily report: with vulnerabilities found, one line on a
// host kept on an earlier minor release with extended support. The check is
// complete, so nothing says it is not. No line with none found, nor on
// another release.
func TestEUSNoteRHEL10(t *testing.T) {
	for zh, want := range map[bool]string{
		false: "\nIf this host stays on an earlier minor release with Red Hat's extended support (EUS), packages already fixed may still be listed, and updating will not remove them.\n",
		true:  "\n這台主機若使用 Red Hat 延伸支援（EUS）停留在較舊的小版本，已經修好的套件仍可能列出，更新後也不會消失。\n",
	} {
		found := map[string]any{"total_vulns": 3, "ecosystems_note": hostenv.PatchFeedFor(map[string]string{"ID": "rhel", "VERSION_ID": "10.0"}).Note}
		if got := eusNote(found, zh); got != want {
			t.Errorf("zh=%v: %q, want %q", zh, got, want)
		}
		if got := uncheckedVulns("installed packages", found, nil, zh); got != "" {
			t.Errorf("zh=%v: a complete check said not to be: %q", zh, got)
		}
		for _, r := range []map[string]any{nil, {"total_vulns": 0, "ecosystems_note": hostenv.RHEL10EUSNote},
			{"total_vulns": 3, "ecosystems_note": hostenv.PatchFeedFor(map[string]string{"ID": "rhel", "VERSION_ID": "9.4"}).Note}} {
			if got := eusNote(r, zh); got != "" {
				t.Errorf("zh=%v %v: %q", zh, r, got)
			}
		}
	}
}
