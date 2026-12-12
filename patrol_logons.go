package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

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
		cleared, _ := r["cleared_at"].(string)
		cut, _ := r["cut_at"].(int)
		switch {
		case cleared != "": // as error says, in the report's language and local time
			detail = fmt.Sprintf(dt(zh, "logon_cleared"), localTime(cleared))
		case cut > 0:
			detail = fmt.Sprintf(dt(zh, "logon_cut"), cut)
		default:
			detail = partialReason(detail, zh)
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
		alerted := map[string]bool{}
		for _, x := range f {
			if ip, ok := strings.CutPrefix(x.Key, "logon:"); ok {
				alerted[sameAddr(ip)] = true
			}
		}
		out = withoutDailyBruteforce(out, alerted)
	}
	return append(out, f...), why
}

// dailyBruteforceKey is the survey's 24-hour alert for repeated failed
// logins (checks/more.go bruteforce; the risk key is check:title). One risk
// holds every source over the 24-hour threshold, its summary the title and
// each source's "<address>: <n> failures in <h>h", joined with "; ".
const (
	dailyBruteforceKey   = "auth.bruteforce:" + dailyBruteforceTitle
	dailyBruteforceTitle = "Repeated failed logins from one source"
)

var dailyBruteforcePart = regexp.MustCompile(`^(.+): \d+ failures in \d+h$`)

// withoutDailyBruteforce takes the sources alerted this round per address
// (alerted, by sameAddr) out of the survey's 24-hour alert: the same failed
// logons, pushed once. The alert stays for the other sources, so one slow
// over a day is still said while another is alerted by the hour; it goes
// only when all of its sources were alerted. A summary not read as sources
// stays whole. Any other finding of the round stays (the survey's note that
// login events could not be read is unchecked:auth.bruteforce, a not-checked
// line, never a finding here).
func withoutDailyBruteforce(all []finding, alerted map[string]bool) []finding {
	out := all[:0:0]
	for _, f := range all {
		if f.Key == dailyBruteforceKey {
			rest, ok := otherSources(f.Summary, alerted)
			if ok && rest == "" {
				continue
			}
			if ok {
				f.Summary, f.zh = dailyBruteforceTitle+" "+rest, ""
				f.cooling = dailyBruteforceCooling(f.Summary)
			}
		}
		out = append(out, f)
	}
	return out
}

// otherSources is the 24-hour alert's sources not in alerted; ok is false
// when a part of the summary is not a source.
func otherSources(summary string, alerted map[string]bool) (string, bool) {
	body, ok := strings.CutPrefix(summary, dailyBruteforceTitle+" ")
	if !ok {
		return "", false
	}
	var kept []string
	for _, p := range strings.Split(body, "; ") {
		m := dailyBruteforcePart.FindStringSubmatch(p)
		if m == nil {
			return "", false
		}
		if !alerted[sameAddr(m[1])] {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, "; "), true
}

// dailyBruteforceCooling is what the cooldown of the 24-hour alert compares
// besides its key: its sources, so a source new to it within the cooldown
// is pushed (S-438-2), and the same sources are not; "" (the key alone, as
// before) when the summary is not read as sources.
func dailyBruteforceCooling(summary string) string {
	body, ok := strings.CutPrefix(summary, dailyBruteforceTitle+" ")
	if !ok {
		return ""
	}
	var src []string
	for _, p := range strings.Split(body, "; ") {
		m := dailyBruteforcePart.FindStringSubmatch(p)
		if m == nil {
			return ""
		}
		src = append(src, sameAddr(m[1]))
	}
	slices.Sort(src)
	return strings.Join(slices.Compact(src), ",")
}

// maxSourceMarks caps the 24-hour alert's per-source keys in alerted. The
// cap's trade-off (S-456-2): with more than this many sources within the
// cooldown, the oldest marks are dropped, and a source whose mark was
// dropped is pushed again if it comes back within the cooldown.
const maxSourceMarks = 4096

// pruneSourceMarks drops the 24-hour alert's per-source keys (Key#source)
// past cooldown, which freshFindings no longer reads, then the oldest past
// maxSourceMarks, never one of current, this round's (N-456-3: those are
// bounded by the 24-hour window; dropped, they would be pushed again). The alert's key alone (a summary not read
// as sources, or a release before per-source keys) goes past cooldown too
// (S-456-1). No other key is touched: one not known to be the 24-hour
// alert's is kept.
func pruneSourceMarks(alerted map[string]time.Time, current map[string]bool, cooldown time.Duration, now time.Time) {
	if t, ok := alerted[dailyBruteforceKey]; ok && now.Sub(t) >= cooldown {
		delete(alerted, dailyBruteforceKey)
	}
	var keys []string
	for k, t := range alerted {
		if !strings.HasPrefix(k, dailyBruteforceKey+"#") {
			continue
		}
		if now.Sub(t) >= cooldown {
			delete(alerted, k)
			continue
		}
		if !current[k] {
			keys = append(keys, k)
		}
	}
	n := 0
	for k := range alerted {
		if strings.HasPrefix(k, dailyBruteforceKey+"#") {
			n++
		}
	}
	if n <= maxSourceMarks {
		return
	}
	drop := min(len(keys), n-maxSourceMarks)
	slices.SortFunc(keys, func(a, b string) int {
		if c := alerted[a].Compare(alerted[b]); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	for _, k := range keys[:drop] {
		delete(alerted, k)
	}
}

// sameAddr is an address as the two counts compare it: the survey has the
// event's address as written, the patrol's per-address alert its parsed form.
func sameAddr(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}

// partialReason is a partial check's reason as the tool gave it (English),
// in a Chinese report after a Chinese lead; none is ssh_cut.
func partialReason(detail string, zh bool) string {
	if detail == "" {
		return dt(zh, "ssh_cut")
	}
	if zh {
		return fmt.Sprintf(dt(true, "partial_other"), detail)
	}
	return detail
}

// localTime is an event time (RFC 3339) in this host's local time, with
// its offset from UTC (who reads the report may be elsewhere, N-441-1);
// one that does not parse is left as it is.
func localTime(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return s
	}
	return t.Local().Format("2006-01-02 15:04:05 UTC-07:00")
}
