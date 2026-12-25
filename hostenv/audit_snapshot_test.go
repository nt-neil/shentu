package hostenv

import (
	"sort"
	"testing"
)

// The snapshot comparison of TestCollectLeavesHostUnchanged (Windows only),
// kept here so that what it ignores is tested on every platform.

type snapChange struct{ kind, key string }

func snapshotDiff(a, b map[string]string) []snapChange {
	var out []snapChange
	for k, v := range a {
		if w, ok := b[k]; !ok {
			out = append(out, snapChange{"gone:", k})
		} else if w != v {
			out = append(out, snapChange{"changed:", k})
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, snapChange{"new:", k})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out
}

// snapshotNoise names single values Defender is known to write by itself,
// each with the CI run that showed it with no collection running.
var snapshotNoise = map[string]bool{
	// windows.yml run 43276183872, windows-2025: TestSnapshotNoise saw it
	// appear at 18:11:07Z with no collection running; it had failed run
	// 43274891487 (windows-2022) as "new".
	`SOFTWARE\Microsoft\Windows Defender\UX Configuration\ToastOrSsoTrigger`: true,
	// windows.yml run 43276183872, windows-2022: appeared at 18:07:07Z in
	// the watch that runs before any collection in the job.
	`SOFTWARE\Microsoft\Windows Defender\Scan\LastAggressiveCheck`: true,
	// Defender's own engine bookkeeping, which Shentu never writes (it
	// reads Defender's settings only): ci.yml run 48360289211, windows-2025,
	// failed #439 with it "changed" across the collection while neither
	// control saw it; Defender may write it when the collection's
	// MSFT_MpComputerStatus query asks for its status (S-440-1), which is
	// still a read. Only this value: the rest of Diagnostics is compared.
	`SOFTWARE\Microsoft\Windows Defender\Diagnostics\LastKnownGoodEngineCandidate`: true,
}

// collectionWrites is what changed across the collection (before → after)
// and is not noise: a key a control saw change with no collection (pre →
// before, after → post), or a snapshotNoise value. ignored lists those.
func collectionWrites(pre, before, after, post map[string]string) (writes, ignored []snapChange) {
	noise := map[string]bool{}
	for _, d := range append(snapshotDiff(pre, before), snapshotDiff(after, post)...) {
		noise[d.key] = true
	}
	for _, d := range snapshotDiff(before, after) {
		if noise[d.key] || snapshotNoise[d.key] {
			ignored = append(ignored, d)
			continue
		}
		writes = append(writes, d)
	}
	return writes, ignored
}

// A write the collector made fails the test, Defender's known values do
// not, and a value under the same key that is not listed still does.
func TestCollectionWrites(t *testing.T) {
	const diag = `SOFTWARE\Microsoft\Windows Defender\Diagnostics\`
	base := map[string]string{
		diag + "LastKnownGoodEngineCandidate": "01",
		diag + "OtherValue":                   "01",
		`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\EnableFirewall`: "01",
	}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range base {
			m[a] = b
		}
		if v == "" {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	for _, c := range []struct {
		name, key, val string
		write          bool
	}{
		{"Defender's engine candidate", diag + "LastKnownGoodEngineCandidate", "02", false},
		{"another value under Diagnostics", diag + "OtherValue", "02", true},
		{"a new value under Diagnostics", diag + "LastKnownGoodEngineCandidate2", "01", true},
		{"the firewall", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\EnableFirewall`, "00", true},
		{"a firewall value gone", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\EnableFirewall`, "", true},
	} {
		after := with(c.key, c.val)
		writes, ignored := collectionWrites(base, base, after, after)
		if got := len(writes) == 1 && writes[0].key == c.key; got != c.write || len(writes)+len(ignored) != 1 {
			t.Errorf("%s: writes %v ignored %v, want write %v", c.name, writes, ignored, c.write)
		}
	}
	// a key a control saw change is noise, whatever it is
	ctl := with(diag+"OtherValue", "03")
	if w, _ := collectionWrites(base, ctl, with(diag+"OtherValue", "04"), with(diag+"OtherValue", "04")); len(w) != 0 {
		t.Errorf("changed in the control: writes %v", w)
	}
}
