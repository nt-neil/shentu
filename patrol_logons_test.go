package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	shchecks "github.com/nt-neil/shentu/checks"
	"github.com/nt-neil/shentu/hostenv"
	"github.com/nt-neil/shentu/tools"
)

// Windows failed logons in the patrol: one finding per remote source at or
// over the threshold, named by how they came; no remote address is counted,
// not a source; an unreadable or cleared log is said, never "none".
func TestWinLogonFindings(t *testing.T) {
	r := map[string]any{"complete": true, "sources": []tools.SSHSource{
		{IP: "203.0.113.9", Failed: 12, FailedKinds: map[string]int{"rdp": 2, "network": 10}},
		{IP: "198.51.100.4", Failed: 9, FailedKinds: map[string]int{"network": 9}},
		{IP: "2001:db8::7", Failed: 10, Accepted: 1, FailedKinds: map[string]int{"other": 10}},
		{IP: "local", Failed: 5},
		{IP: "127.0.0.1", Failed: 30, FailedKinds: map[string]int{"rdp": 30}},
		{IP: "::1", Failed: 4},
	}}
	out, why := winLogonFindings(r, nil, 10, false)
	if len(out) != 2 || out[0].Key != "logon:203.0.113.9" || out[0].Severity != "warning" || out[1].Key != "logon:2001:db8::7" || out[1].Severity != "critical" {
		t.Fatalf("findings: %+v", out)
	}
	for _, s := range []string{"12 failed Windows logons from 203.0.113.9 in the last hour", "RDP: 2", "network logons (file sharing, or RDP with Network Level Authentication): 10", "successful logons: 0"} {
		if !strings.Contains(out[0].Summary, s) {
			t.Errorf("summary %q lacks %q", out[0].Summary, s)
		}
	}
	if strings.Contains(out[0].Summary, "SSH") || strings.Contains(out[0].Summary, "LogonType") || strings.Contains(out[0].Summary, "4625") {
		t.Errorf("summary names SSH or an event field: %q", out[0].Summary)
	}
	if !strings.Contains(why, "no remote address in the last hour: 39") || strings.Contains(why, "Not checked") {
		t.Errorf("why: %q", why)
	}
	zh, whyZh := winLogonFindings(r, nil, 10, true)
	if !strings.Contains(zh[0].zh, "RDP：2 次") || !strings.Contains(zh[0].zh, "網路登入") || !strings.Contains(whyZh, "39 次") {
		t.Errorf("zh: %q %q", zh[0].zh, whyZh)
	}

	// fail closed: unreadable (no rights) is Not checked, with the reason
	out, why = winLogonFindings(nil, errors.New("the Windows Security log could not be read (Shentu must run elevated): Access is denied."), 10, false)
	if out != nil || !strings.Contains(why, "Not checked: failed logons to Windows") || !strings.Contains(why, "Access is denied") {
		t.Errorf("unreadable: %+v %q", out, why)
	}
	// cleared within the hour: what was read still counts, and the report says the counts are a lower bound
	r = map[string]any{"complete": false, "error": "the Windows Security log was cleared at 2026-12-09T08:00:00Z: logons before that are gone",
		"sources": []tools.SSHSource{{IP: "203.0.113.9", Failed: 10, FailedKinds: map[string]int{"rdp": 10}}}}
	out, why = winLogonFindings(r, nil, 10, false)
	if len(out) != 1 || !strings.Contains(why, "Not checked in full: failed logons to Windows") || !strings.Contains(why, "was cleared at") {
		t.Errorf("cleared: %+v %q", out, why)
	}
}

// The survey's 24-hour auth.bruteforce is not pushed in a round that has
// per-source logon findings; other findings stay.
// The survey's 24-hour alert, as checks/more.go bruteforce writes it and the
// survey joins it (tools/winsurvey.go: title, then each source's evidence).
func dailyAlert(parts ...string) finding {
	return finding{Key: dailyBruteforceKey, Severity: "warning", Summary: dailyBruteforceTitle + " " + strings.Join(parts, "; ")}
}

// The format the dedup reads is the one checks writes.
func TestDailyBruteforceFormat(t *testing.T) {
	o := hostenv.OK(hostenv.AuthEvents{WindowHours: 24, FailedBySrc: map[string]int{"203.0.113.9": 30, "::ffff:198.51.100.4": 25}})
	var parts []string
	for _, x := range shchecks.Run(&hostenv.Facts{AuthEvents: o}) {
		if x.Check == "auth.bruteforce" && x.Status == shchecks.StatusFail {
			if x.Title != dailyBruteforceTitle || !dailyBruteforcePart.MatchString(x.Evidence) {
				t.Errorf("checks writes %q / %q", x.Title, x.Evidence)
			}
			parts = append(parts, x.Evidence)
		}
	}
	if len(parts) != 2 {
		t.Fatalf("parts %q", parts)
	}
	rest, ok := otherSources(dailyAlert(parts...).Summary, map[string]bool{"198.51.100.4": true})
	if !ok || rest != "203.0.113.9: 30 failures in 24h" {
		t.Errorf("rest %q %v", rest, ok)
	}
}

func TestWithoutDailyBruteforce(t *testing.T) {
	a, b := "203.0.113.9: 30 failures in 24h", "198.51.100.4: 25 failures in 24h"
	other := []finding{{Key: "port:3389"}, {Key: "auth.log_cleared:The security log was cleared"}}
	for _, c := range []struct {
		name    string
		daily   finding
		alerted map[string]bool
		want    string // the daily alert's summary left, "" for none
	}{
		{"its one source alerted", dailyAlert(a), map[string]bool{"203.0.113.9": true}, ""},
		{"another source slow over the day", dailyAlert(a, b), map[string]bool{"203.0.113.9": true}, dailyBruteforceTitle + " " + b},
		{"both alerted", dailyAlert(a, b), map[string]bool{"203.0.113.9": true, "198.51.100.4": true}, ""},
		{"mapped address", dailyAlert("::ffff:203.0.113.9: 30 failures in 24h"), map[string]bool{"203.0.113.9": true}, ""},
		{"none of its sources", dailyAlert(b), map[string]bool{"203.0.113.9": true}, dailyBruteforceTitle + " " + b},
		{"not read as sources: kept whole", finding{Key: dailyBruteforceKey, Summary: dailyBruteforceTitle + " " + a + " (from a log any local user can write to)"},
			map[string]bool{"203.0.113.9": true}, dailyBruteforceTitle + " " + a + " (from a log any local user can write to)"},
	} {
		all := append([]finding{c.daily}, other...)
		got := withoutDailyBruteforce(all, c.alerted)
		var left string
		for _, f := range got {
			if f.Key == dailyBruteforceKey {
				left = f.Summary
			}
		}
		if left != c.want || len(got) != len(other)+map[bool]int{true: 1}[c.want != ""] || got[len(got)-1].Key != other[1].Key {
			t.Errorf("%s: %q (%d findings), want %q", c.name, left, len(got), c.want)
		}
		if all[0].Summary != c.daily.Summary {
			t.Errorf("%s: the input changed", c.name)
		}
	}
}

// The round's call site: on Windows a per-address alert takes its address
// out of the survey's 24-hour alert, which stays for the others; under the
// threshold, or on Linux (SSH), it stays whole.
func TestLoginRound(t *testing.T) {
	a, b := "203.0.113.9: 30 failures in 24h", "198.51.100.4: 25 failures in 24h"
	survey := func(parts ...string) []finding {
		return []finding{dailyAlert(parts...), {Key: "auth.log_cleared:The security log was cleared"}, {Key: "port:3389"}}
	}
	show := func(f []finding) string {
		var k []string
		for _, x := range f {
			if x.Key == dailyBruteforceKey {
				k = append(k, x.Summary)
			} else {
				k = append(k, x.Key)
			}
		}
		return strings.Join(k, " | ")
	}
	over := map[string]any{"complete": true, "sources": []tools.SSHSource{{IP: "203.0.113.9", Failed: 12, FailedKinds: map[string]int{"network": 12}}}}
	under := map[string]any{"complete": true, "sources": []tools.SSHSource{{IP: "203.0.113.9", Failed: 3}}}
	for _, c := range []struct {
		name, goos string
		survey     []finding
		r          map[string]any
		want       string
	}{
		{"windows alert", "windows", survey(a), over, "auth.log_cleared:The security log was cleared | port:3389 | logon:203.0.113.9"},
		{"windows alert, another source slow", "windows", survey(a, b), over,
			dailyBruteforceTitle + " " + b + " | auth.log_cleared:The security log was cleared | port:3389 | logon:203.0.113.9"},
		{"windows under the threshold", "windows", survey(a), under, dailyBruteforceTitle + " " + a + " | auth.log_cleared:The security log was cleared | port:3389"},
		{"linux", "linux", survey(a), map[string]any{"complete": true}, dailyBruteforceTitle + " " + a + " | auth.log_cleared:The security log was cleared | port:3389"},
	} {
		got, _ := loginRound(c.survey, c.goos, c.r, nil, 10, false)
		if show(got) != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.name, show(got), c.want)
		}
	}
}

// A partial check's reason in the report's own language: the Security log
// cleared (host time, with its UTC offset), the event cap, journald shown only in part; any
// other reason the tool gave keeps its words after a Chinese lead (S-431-2).
func TestPartialReasonsInLanguage(t *testing.T) {
	old := time.Local
	time.Local = time.FixedZone("UTC+8", 8*3600)
	t.Cleanup(func() { time.Local = old })
	src := []tools.SSHSource{{IP: "203.0.113.9", Failed: 1}}
	cleared := map[string]any{"complete": false, "error": "the Windows Security log was cleared at 2026-12-09T08:00:00.1234567Z: logons before that are gone",
		"cleared_at": "2026-12-09T08:00:00.1234567Z", "sources": src}
	cut := map[string]any{"complete": false, "note": "more than 10000 matching events: counts are a lower bound", "cut_at": 10000, "sources": src}
	other := map[string]any{"complete": false, "error": "the event log service is not running", "sources": src}
	journal := map[string]any{"complete": false, "permission": true, "journal_partial": true,
		"source": "journald (only part of it: this user is neither root nor in systemd-journal or adm)"}
	for _, c := range []struct {
		name, en, zh string
		ssh          bool
		r            map[string]any
	}{
		{"cleared", "was cleared at 2026-12-09 16:00:00 UTC+08:00 (host time): logons before that are gone", "（\"Windows 的 Security 紀錄在 2026-12-09 16:00:00 UTC+08:00（主機時間）被清除過，之前的登入已經看不到\"）", false, cleared},
		{"cut", "more than 10000 matching events: the rest were not read", "符合的事件超過 10000 筆，超過的沒有讀", false, cut},
		{"other", "(\"the event log service is not running\")", "有登入紀錄被截斷或讀不到：the event log service is not running", false, other},
		{"journald in part", "neither root nor in systemd-journal or adm: journald shows it only part of the log", "journald 只給它看一部分紀錄", true, journal},
		{"SSH other", "(\"journalctl: exit status 1\")", "有登入紀錄被截斷或讀不到：journalctl: exit status 1", true, map[string]any{"complete": false, "error": "journalctl: exit status 1"}},
		{"SSH source", "(\"/var/log/secure (no journal to confirm it)\")", "登入紀錄只讀到一部分（來源：/var/log/secure (no journal to confirm it)）", true, map[string]any{"complete": false, "source": "/var/log/secure (no journal to confirm it)"}},
	} {
		var en, zh string
		if c.ssh {
			_, en = sshFindings(c.r, nil, 5, false)
			_, zh = sshFindings(c.r, nil, 5, true)
		} else {
			_, en = winLogonFindings(c.r, nil, 10, false)
			_, zh = winLogonFindings(c.r, nil, 10, true)
		}
		if !strings.Contains(en, c.en) || !strings.Contains(zh, c.zh) {
			t.Errorf("%s:\n%s\n%s", c.name, en, zh)
		}
		if c.name != "other" && c.name != "SSH other" && c.name != "SSH source" {
			if left := englishLeft(zh); len(left) > 0 {
				t.Errorf("%s: English left in the Chinese line: %q %s", c.name, left, zh)
			}
		}
	}
}

// S-438-2: the 24-hour alert's cooldown compares its sources. Within the
// cooldown the same sources (counts changed) are not pushed again; a new
// source is, on Linux (the alert as the survey gives it) and on Windows
// (the sources alerted by the hour taken out first). A summary not read as
// sources is cooled by its key alone, as before.
func TestDailyBruteforceCooldownSources(t *testing.T) {
	a, b, c := "203.0.113.9: %d failures in 24h", "198.51.100.4: %d failures in 24h", "::ffff:192.0.2.7: %d failures in 24h"
	daily := func(parts ...string) []finding {
		return riskFindings(tools.SiteProfile{}, []tools.Risk{{Key: dailyBruteforceKey, Severity: "warning", Summary: dailyBruteforceTitle + " " + strings.Join(parts, "; ")}})
	}
	now, cd := time.Now(), 6*time.Hour
	alerted := map[string]time.Time{}
	round := func(name string, all []finding, want bool) {
		t.Helper()
		fresh := freshFindings(all, alerted, cd, now)
		if (len(fresh) == 1) != want {
			t.Errorf("%s: pushed %+v, want pushed %v", name, fresh, want)
		}
		markAlerted(alerted, all, fresh, cd, now)
		now = now.Add(30 * time.Minute)
	}
	round("first: B", daily(fmt.Sprintf(b, 25)), true)
	round("B again, more failures", daily(fmt.Sprintf(b, 31)), false)
	round("C joins", daily(fmt.Sprintf(b, 33), fmt.Sprintf(c, 22)), true)
	round("B and C again", daily(fmt.Sprintf(c, 23), fmt.Sprintf(b, 34)), false)
	// Windows: A is alerted by the hour this round, so the alert says B and C,
	// already pushed; then D joins.
	win := func(parts ...string) []finding {
		return withoutDailyBruteforce(daily(parts...), map[string]bool{"203.0.113.9": true})
	}
	round("Windows: A by the hour, B and C as before", win(fmt.Sprintf(a, 40), fmt.Sprintf(b, 35), fmt.Sprintf(c, 24)), false)
	round("Windows: D joins", win(fmt.Sprintf(a, 41), fmt.Sprintf(b, 35), fmt.Sprintf(c, 24), "198.51.100.200: 21 failures in 24h"), true)
	// Not read as sources: the key alone, as before.
	odd := riskFindings(tools.SiteProfile{}, []tools.Risk{{Key: dailyBruteforceKey, Severity: "warning", Summary: dailyBruteforceTitle + " 203.0.113.9: 30 failures in 24h (unverified)"}})
	if coolKey(odd[0]) != dailyBruteforceKey {
		t.Errorf("unread summary: %q", coolKey(odd[0]))
	}
}

// N-456-1 (review 1's probes): the cooldown is per source, so a smaller set
// of sources already pushed is not pushed again; a source past its cooldown
// is.
func TestDailyBruteforceCooldownPerSource(t *testing.T) {
	a, b, c := "203.0.113.9: %d failures in 24h", "198.51.100.4: %d failures in 24h", "192.0.2.7: %d failures in 24h"
	daily := func(parts ...string) []finding {
		return riskFindings(tools.SiteProfile{}, []tools.Risk{{Key: dailyBruteforceKey, Severity: "warning", Summary: dailyBruteforceTitle + " " + strings.Join(parts, "; ")}})
	}
	win := func(hourly string, parts ...string) []finding {
		return withoutDailyBruteforce(daily(parts...), map[string]bool{hourly: true})
	}
	now, cd := time.Now(), 24*time.Hour
	alerted := map[string]time.Time{}
	round := func(name string, all []finding, want bool) {
		t.Helper()
		fresh := freshFindings(all, alerted, cd, now)
		if (len(fresh) == 1) != want {
			t.Errorf("%s: pushed %+v, want pushed %v", name, fresh, want)
		}
		markAlerted(alerted, all, fresh, cd, now)
		now = now.Add(time.Hour)
	}
	// Linux: B leaves the 24-hour window, A is left.
	round("Linux: A and B", daily(fmt.Sprintf(a, 30), fmt.Sprintf(b, 30)), true)
	round("Linux: B rolled out, A left", daily(fmt.Sprintf(a, 31)), false)
	round("Linux: B back", daily(fmt.Sprintf(a, 31), fmt.Sprintf(b, 22)), false)
	// Windows: A, B and C pushed; then A, then C, alerted by the hour.
	alerted = map[string]time.Time{}
	all := []string{fmt.Sprintf(a, 40), fmt.Sprintf(b, 40), fmt.Sprintf(c, 40)}
	round("Windows: A, B and C", win("", all...), true)
	round("Windows: A by the hour, B and C left", win("203.0.113.9", all...), false)
	round("Windows: C by the hour, A and B left", win("192.0.2.7", all...), false)
	// Past the cooldown each source is pushed again when it comes back.
	now = now.Add(cd)
	round("A after the cooldown", daily(fmt.Sprintf(a, 25)), true)
	round("B and C after the cooldown", daily(fmt.Sprintf(b, 25), fmt.Sprintf(c, 25)), true)
	round("A, B and C again within the cooldown", daily(fmt.Sprintf(a, 26), fmt.Sprintf(b, 26), fmt.Sprintf(c, 26)), false)
}

// N-456-2: the per-source keys stay within maxSourceMarks and the cooldown
// while new sources come every hour for days; keys of other alerts, past
// any cooldown or not, are kept.
func TestDailyBruteforceSourceMarksPruned(t *testing.T) {
	now, cd := time.Now(), 24*time.Hour
	old := now.Add(-90 * 24 * time.Hour)
	alerted := map[string]time.Time{
		"sudo:nopasswd#aaaa": old, "reboot:pending": old, "auth.bruteforce:other#x": old,
	}
	for h := 0; h < 30*24; h++ {
		var parts []string
		for i := 0; i < 300; i++ {
			parts = append(parts, fmt.Sprintf("10.%d.%d.%d: 30 failures in 24h", h/256, h%256, i))
		}
		f := riskFindings(tools.SiteProfile{}, []tools.Risk{{Key: dailyBruteforceKey, Severity: "warning", Summary: dailyBruteforceTitle + " " + strings.Join(parts, "; ")}})
		markAlerted(alerted, f, freshFindings(f, alerted, cd, now), cd, now)
		n := 0
		for k, t0 := range alerted {
			if strings.HasPrefix(k, dailyBruteforceKey+"#") {
				n++
				if now.Sub(t0) >= cd {
					t.Fatalf("hour %d: %s past the cooldown kept", h, k)
				}
			}
		}
		if n > maxSourceMarks {
			t.Fatalf("hour %d: %d per-source keys, cap %d", h, n, maxSourceMarks)
		}
		now = now.Add(time.Hour)
	}
	for _, k := range []string{"sudo:nopasswd#aaaa", "reboot:pending", "auth.bruteforce:other#x"} {
		if _, ok := alerted[k]; !ok {
			t.Errorf("%s (another alert's key) was dropped", k)
		}
	}
	// The cap keeps the newest: the last hour's sources are all there.
	for i := 0; i < 300; i++ {
		h := 30*24 - 1
		if _, ok := alerted[fmt.Sprintf("%s#10.%d.%d.%d", dailyBruteforceKey, h/256, h%256, i)]; !ok {
			t.Fatalf("last hour's source %d dropped", i)
		}
	}
}

// N-456-3: one round over maxSourceMarks keeps every source it marked, so
// they are not pushed again. A 24-hour window: 300 new sources an hour for
// the first 24 hours (7200 at most in a round), then none; each round says
// the sources of the last 24 hours. Every round with a new source is pushed,
// none without.
func TestDailyBruteforceCapKeepsThisRound(t *testing.T) {
	now, cd := time.Now(), 24*time.Hour
	alerted := map[string]time.Time{}
	src := func(h, i int) string { return fmt.Sprintf("10.0.%d.%d", h, i) }
	for h := 0; h < 72; h++ {
		var parts []string
		for s := max(0, h-23); s <= min(h, 23); s++ {
			for i := 0; i < 300; i++ {
				parts = append(parts, src(s, i)+": 30 failures in 24h")
			}
		}
		if len(parts) == 0 {
			break
		}
		f := riskFindings(tools.SiteProfile{}, []tools.Risk{{Key: dailyBruteforceKey, Severity: "warning", Summary: dailyBruteforceTitle + " " + strings.Join(parts, "; ")}})
		fresh := freshFindings(f, alerted, cd, now)
		if want := h < 24; (len(fresh) == 1) != want {
			t.Fatalf("hour %d (%d sources): pushed %v, want %v", h, len(parts), len(fresh) == 1, want)
		}
		markAlerted(alerted, f, fresh, cd, now)
		n := 0
		for k, t0 := range alerted {
			if strings.HasPrefix(k, dailyBruteforceKey+"#") {
				n++
				if now.Sub(t0) >= cd {
					t.Fatalf("hour %d: %s past the cooldown kept", h, k)
				}
			}
		}
		if n > max(maxSourceMarks, len(parts)) {
			t.Fatalf("hour %d: %d per-source keys, %d this round, cap %d", h, n, len(parts), maxSourceMarks)
		}
		now = now.Add(time.Hour)
	}
}

// S-456-1: the alert's key alone (a release before per-source keys, or a
// summary not read as sources) goes past the cooldown; within it, it stays.
func TestDailyBruteforceBareKeyPruned(t *testing.T) {
	now, cd := time.Now(), 24*time.Hour
	alerted := map[string]time.Time{dailyBruteforceKey: now.Add(-time.Hour), dailyBruteforceKey + "x": now.Add(-90 * cd)}
	markAlerted(alerted, nil, nil, cd, now)
	if _, ok := alerted[dailyBruteforceKey]; !ok {
		t.Error("the key alone, within the cooldown, was dropped")
	}
	markAlerted(alerted, nil, nil, cd, now.Add(cd))
	if _, ok := alerted[dailyBruteforceKey]; ok {
		t.Error("the key alone, past the cooldown, was kept")
	}
	if _, ok := alerted[dailyBruteforceKey+"x"]; !ok {
		t.Error("another key starting with it was dropped")
	}
}
