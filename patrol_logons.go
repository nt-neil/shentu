package main

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/nt-neil/shentu/tools"
)

// winLogonFindings is sshFindings for Windows: the Security log's failed
// logons of the last hour, one finding per source at or over threshold
// (key logon:<ip>, cooled down on its own as ssh:<ip> is). Failed logons
// with no remote address (local, or a loopback one, as an RDP gateway or a
// proxy on this host shows) are not an attack source to block: their count
// goes in the report. why is the Not checked line: an unreadable log is
// never "no failed logons".
func winLogonFindings(r map[string]any, err error, threshold int, zh bool) (out []finding, why string) {
	if err != nil {
		return nil, fmt.Sprintf(dt(zh, "logon_failed"), cutLine(mask(err.Error())))
	}
	sources, _ := r["sources"].([]tools.SSHSource)
	local := 0
	for _, s := range sources {
		if a, err := netip.ParseAddr(s.IP); err != nil || a.IsLoopback() {
			local += s.Failed
			continue
		}
		if s.Failed < threshold {
			continue
		}
		sev := "warning"
		if s.Accepted > 0 {
			sev = "critical"
		}
		out = append(out, finding{"logon:" + s.IP, sev,
			fmt.Sprintf(dt(false, "f_logon"), s.Failed, s.IP, logonKinds(s.FailedKinds, false), s.Accepted), s,
			fmt.Sprintf(dt(true, "f_logon"), s.Failed, s.IP, logonKinds(s.FailedKinds, true), s.Accepted), ""})
	}
	if c, _ := r["complete"].(bool); !c {
		detail, _ := r["error"].(string)
		if detail == "" {
			detail, _ = r["note"].(string)
		}
		if detail == "" {
			detail = dt(zh, "ssh_cut")
		}
		why = fmt.Sprintf(dt(zh, "logon_partial"), cutLine(mask(detail)))
	}
	if local > 0 {
		why += fmt.Sprintf(dt(zh, "logon_local"), local)
	}
	return out, why
}

// logonKinds says how a source's failed logons came: RDP, network logons,
// other, in that order, the kinds seen only.
func logonKinds(k map[string]int, zh bool) string {
	var parts []string
	for _, c := range []struct{ kind, text string }{{"rdp", "logon_rdp"}, {"network", "logon_net"}, {"other", "logon_other"}} {
		if n := k[c.kind]; n > 0 {
			parts = append(parts, fmt.Sprintf(dt(zh, c.text), n))
		}
	}
	return strings.Join(parts, map[bool]string{false: ", ", true: "、"}[zh])
}

// loginRound adds the last hour's failed logins to a round's findings
// (out, the survey's so far): SSH's, or on Windows the Security log's, where
// a round with per-source findings drops the survey's 24-hour alert for the
// same failed logons.
func loginRound(out []finding, goos string, r map[string]any, err error, threshold int, zh bool) ([]finding, string) {
	if goos != "windows" {
		f, why := sshFindings(r, err, threshold, zh)
		return append(out, f...), why
	}
	f, why := winLogonFindings(r, err, threshold, zh)
	if len(f) > 0 {
		out = withoutDailyBruteforce(out)
	}
	return append(out, f...), why
}

// dailyBruteforceKey is the survey's 24-hour alert for repeated failed
// logins (checks/more.go bruteforce; the risk key is check:title).
const dailyBruteforceKey = "auth.bruteforce:Repeated failed logins from one source"

// withoutDailyBruteforce drops the survey's repeated-failed-logins alert from
// a round that has per-source logon findings: the same failed logons, pushed
// once. Any other finding of the round stays (the survey's note that login
// events could not be read is unchecked:auth.bruteforce, a not-checked line,
// never a finding here).
func withoutDailyBruteforce(all []finding) []finding {
	out := all[:0:0]
	for _, f := range all {
		if f.Key != dailyBruteforceKey {
			out = append(out, f)
		}
	}
	return out
}
