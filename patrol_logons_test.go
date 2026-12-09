package main

import (
	"errors"
	"strings"
	"testing"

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
