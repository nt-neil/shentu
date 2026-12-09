package main

import (
	"errors"
	"strings"
	"testing"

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
func TestWithoutDailyBruteforce(t *testing.T) {
	// keys the product makes: checks/more.go bruteforce's alert and the log-cleared alert beside it
	all := []finding{{Key: "auth.bruteforce:Repeated failed logins from one source"}, {Key: "port:3389"},
		{Key: "auth.log_cleared:The security log was cleared"}, {Key: "logon:203.0.113.9"}}
	got := withoutDailyBruteforce(all)
	if len(got) != 3 || got[0].Key != "port:3389" || got[1].Key != all[2].Key || got[2].Key != all[3].Key || len(all) != 4 || all[0].Key == "port:3389" {
		t.Errorf("got %+v (input %+v)", got, all)
	}
}

// The round's call site: on Windows a per-source alert drops the survey's
// repeated-failed-logins alert, and nothing else; with no per-source alert,
// or on Linux (SSH), the survey's alert stays.
func TestLoginRound(t *testing.T) {
	survey := func() []finding {
		return []finding{{Key: dailyBruteforceKey}, {Key: "auth.log_cleared:The security log was cleared"}, {Key: "port:3389"}}
	}
	keys := func(f []finding) string {
		var k []string
		for _, x := range f {
			k = append(k, x.Key)
		}
		return strings.Join(k, " ")
	}
	over := map[string]any{"complete": true, "sources": []tools.SSHSource{{IP: "203.0.113.9", Failed: 12, FailedKinds: map[string]int{"network": 12}}}}
	under := map[string]any{"complete": true, "sources": []tools.SSHSource{{IP: "203.0.113.9", Failed: 3}}}
	for _, c := range []struct {
		name, goos string
		r          map[string]any
		want       string
	}{
		{"windows alert", "windows", over, "auth.log_cleared:The security log was cleared port:3389 logon:203.0.113.9"},
		{"windows under the threshold", "windows", under, dailyBruteforceKey + " auth.log_cleared:The security log was cleared port:3389"},
		{"linux", "linux", map[string]any{"complete": true}, dailyBruteforceKey + " auth.log_cleared:The security log was cleared port:3389"},
	} {
		got, _ := loginRound(survey(), c.goos, c.r, nil, 10, false)
		if keys(got) != c.want {
			t.Errorf("%s: %s, want %s", c.name, keys(got), c.want)
		}
	}
}
