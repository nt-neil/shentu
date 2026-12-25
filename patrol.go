package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nt-neil/shentu/detect"
	"github.com/nt-neil/shentu/detect/sig"
	"github.com/nt-neil/shentu/hostenv"
	"github.com/nt-neil/shentu/internal/netfail"
	"github.com/nt-neil/shentu/tools"
)

// A finding is one anomaly from the deterministic checks. Key is used to
// avoid alerting about the same thing again within the cooldown.
type finding struct {
	Key      string `json:"key"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
	Evidence any    `json:"evidence,omitempty"`
	// zh is Summary in Chinese, for the report with a Chinese setting;
	// not saved: "" (or a finding read back) falls back to Summary.
	zh string
	// cooling: what the cooldown compares besides Key (SiteProfile.Cooling).
	cooling string
}

// riskFindings are the risks pushed (not info), each with what its
// cooldown compares besides the key (prof.Cooling).
func riskFindings(prof tools.SiteProfile, risks []tools.Risk) []finding {
	var out []finding
	for _, r := range risks {
		if r.Severity != "info" {
			cooling := prof.Cooling[r.Key]
			if r.Key == dailyBruteforceKey {
				cooling = dailyBruteforceCooling(r.Summary)
			}
			out = append(out, finding{Key: r.Key, Severity: r.Severity, Summary: r.Summary, cooling: cooling})
		}
	}
	return out
}

// freshFindings are the findings with a coolKeys key not alerted within
// cooldown.
func freshFindings(all []finding, alerted map[string]time.Time, cooldown time.Duration, now time.Time) []finding {
	var fresh []finding
	for _, f := range all {
		for _, k := range coolKeys(f) {
			if t, ok := alerted[k]; !ok || now.Sub(t) >= cooldown {
				fresh = append(fresh, f)
				break
			}
		}
	}
	return fresh
}

// markAlerted records the findings sent, by coolKeys: what freshFindings
// reads on the next patrol. The 24-hour alert's per-source keys past
// cooldown are dropped, the oldest past maxSourceMarks too (N-456-2) but
// none of a source in this round's findings (all, sent or not: N-456-3);
// every other key is kept as it is.
func markAlerted(alerted map[string]time.Time, all, sent []finding, cooldown time.Duration, now time.Time) {
	for _, f := range sent {
		for _, k := range coolKeys(f) {
			alerted[k] = now
		}
	}
	current := map[string]bool{}
	for _, f := range all {
		for _, k := range coolKeys(f) {
			current[k] = true
		}
	}
	pruneSourceMarks(alerted, current, cooldown, now)
}

// coolKeys are the keys f's cooldown reads: the 24-hour alert's one per
// source (N-456-1: pushed while any source is not cooling), coolKey for
// every other finding.
func coolKeys(f finding) []string {
	if f.Key != dailyBruteforceKey || f.cooling == "" {
		return []string{coolKey(f)}
	}
	var ks []string
	for _, s := range strings.Split(f.cooling, ",") {
		ks = append(ks, f.Key+"#"+s)
	}
	return ks
}

// coolKey is the cooldown's key of f: Key, and what it joins when its
// content counts (a rule added to sudo:nopasswd is pushed again).
func coolKey(f finding) string {
	if f.cooling == "" {
		return f.Key
	}
	return f.Key + "#" + f.cooling
}

// newFinding is a finding whose summary is report text key with args, in
// English and in Chinese.
func newFinding(key, severity string, evidence any, text string, args ...any) finding {
	return newFindingIn(key, severity, evidence, text, args, args)
}

// newFindingIn is newFinding with values said differently in each language,
// such as a list joined with ", " in English and "、" in Chinese.
func newFindingIn(key, severity string, evidence any, text string, en, zh []any) finding {
	return finding{key, severity, fmt.Sprintf(dt(false, text), en...), evidence, fmt.Sprintf(dt(true, text), zh...), ""}
}

// procFinding, sharedKeyFinding and preloadFinding list their values with
// ", " in English and "、" in Chinese.
func procFinding(p tools.Proc) finding {
	return newFindingIn(fmt.Sprintf("proc:%s:%s", p.Exe, p.Cmdline), "critical", p, "f_proc",
		[]any{p.PID, strings.Join(p.Flags, ", "), p.Cmdline}, []any{p.PID, strings.Join(p.Flags, "、"), p.Cmdline})
}

func sharedKeyFinding(k tools.SharedKey) finding {
	return newFindingIn("sharedkey:"+k.Fingerprint, "warning", k, "f_sharedkey",
		[]any{k.Fingerprint, strings.Join(k.Users, ", ")}, []any{k.Fingerprint, strings.Join(k.Users, "、")})
}

// npmAliasFinding is an exploited package pinned under npm aliases; under
// its own name too, it says so: upgrading the alias alone leaves that copy.
func npmAliasFinding(path string, e tools.Exploit) finding {
	text, aliases := "f_kev_app_alias", e.InstalledAs
	if aliases[0] == e.Package {
		text, aliases = "f_kev_app_both", aliases[1:]
	}
	en, zh := strings.Join(aliases, ", "), strings.Join(aliases, "、")
	if e.MoreAliases > 0 {
		en += fmt.Sprintf(" and %d more", e.MoreAliases)
		zh += fmt.Sprintf(" 等 %d 個", len(aliases)+e.MoreAliases)
	}
	return newFindingIn("kev:"+path+":"+e.Package+":"+e.CVE, "critical", e, text,
		[]any{path, e.Package, e.Version, en, e.CVE, e.Name}, []any{path, e.Package, e.Version, zh, e.CVE, e.Name})
}

func preloadFinding(libs []string) finding {
	return newFindingIn("preload:"+strings.Join(libs, ","), "critical", libs, "f_preload",
		[]any{strings.Join(libs, ", ")}, []any{strings.Join(libs, "、")})
}

// said is the finding's summary as the report says it.
func (f finding) said(zh bool) string {
	if zh && f.zh != "" {
		return f.zh
	}
	return f.Summary
}

// state is kept in <state_dir>/state.json.
type state struct {
	Alerted map[string]time.Time `json:"alerted"`
	Ports   map[string]bool      `json:"ports"` // baseline of listening ports
	// PortsV is the baseline's version, set once a read was made into it:
	// 0 in a state from before it (N-177-2).
	PortsV  int               `json:"ports_v,omitempty"`
	LastRun time.Time         `json:"last_run"`
	Profile tools.SiteProfile `json:"profile"` // baseline from the last survey
}

func loadState(dir string) *state {
	s := &state{Alerted: map[string]time.Time{}}
	if b, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
		json.Unmarshal(b, s)
	}
	if s.Alerted == nil {
		s.Alerted = map[string]time.Time{}
	}
	return s
}

func (s *state) save(dir string) error {
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := filepath.Join(dir, "state.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "state.json"))
}

// checks runs the deterministic checks. No LLM is involved, so alerts still
// work when the model is down.
// replaceOrAppend puts each of add in place of a finding with the same key (the hourly webshell
// check and the daily code audit report one file), so the report lists it once, with the audit's
// detail; the others are appended.
func replaceOrAppend(all, add []finding) []finding {
	at := make(map[string]int, len(all)+len(add))
	for i, f := range all {
		if _, ok := at[f.Key]; !ok {
			at[f.Key] = i
		}
	}
	for _, f := range add {
		if i, ok := at[f.Key]; ok {
			all[i] = f
			continue
		}
		at[f.Key] = len(all)
		all = append(all, f)
	}
	return all
}

// sshFindings turns an SSH login summary into findings, one per source at
// or over threshold. why is a Not checked line when the logs could not be read
// in full (an error, or a log cut short or unreadable): then no finding is no
// proof that there were no failed logins.
func sshFindings(r map[string]any, err error, threshold int, zh bool) (out []finding, why string) {
	if err != nil {
		return nil, fmt.Sprintf(dt(zh, "ssh_failed"), cutLine(mask(err.Error())))
	}
	note, noteZh := "", ""
	if v, _ := r["verified"].(bool); !v {
		note, noteZh = dt(false, "f_ssh_text"), dt(true, "f_ssh_text")
	}
	sources, _ := r["sources"].([]tools.SSHSource)
	for _, s := range sources {
		if n := s.Failed + s.InvalidUser; n >= threshold {
			sev := "warning"
			if s.Accepted > 0 {
				sev = "critical"
			}
			out = append(out, finding{"ssh:" + s.IP, sev,
				fmt.Sprintf(dt(false, "f_ssh"), n, s.IP, s.Accepted, note), s, fmt.Sprintf(dt(true, "f_ssh"), n, s.IP, s.Accepted, noteZh), ""})
		}
	}
	if c, _ := r["complete"].(bool); !c {
		// The reason is the error, else what was read (source says why it is
		// not enough: an empty journal with no text log to confirm it, ...).
		detail, _ := r["error"].(string)
		if jp, _ := r["journal_partial"].(bool); jp && detail == "" {
			detail = dt(zh, "ssh_journal_part")
		} else {
			if src, _ := r["source"].(string); detail == "" && src != "" {
				detail = fmt.Sprintf(dt(zh, "partial_source"), src) // what was read, not an error (S-441-1)
			} else {
				detail = partialReason(detail, zh)
			}
		}
		detail = cutLine(mask(detail))
		if u, _ := r["unsupported"].(bool); u {
			return out, fmt.Sprintf(dt(zh, "ssh_failed"), detail)
		}
		advice := ""
		if p, _ := r["permission"].(bool); p { // root helps only when rights were missing
			advice = dt(zh, "ssh_root")
		}
		why = fmt.Sprintf(dt(zh, "ssh_partial"), detail, advice)
	}
	return out, why
}

// dnsHint says, after an error, that a failed name lookup is a DNS problem on
// this host (the resolver in /etc/resolv.conf), not the service's; "" otherwise.
// It names no host (S-450-1).
func dnsHint(err error, zh bool) string {
	if netfail.Kind(err) != "name lookup failed" {
		return ""
	}
	return dt(zh, "vuln_dns")
}

// uncheckedSection lists, at the end of a report, the checks that could not
// tell (a file they need could not be read, e.g. when not run as root), so a
// silent part is not read as a clean one. "" when there are none.
func uncheckedSection(risks []tools.Risk, zh bool) string {
	var b strings.Builder
	for _, r := range risks {
		if tools.Unchecked(r) && !tools.NotYet(r) {
			fmt.Fprintf(&b, "- %q\n", mask(r.Summary))
		}
	}
	if b.Len() == 0 {
		return ""
	}
	as := dt(zh, "perm_root")
	if runtime.GOOS == "windows" {
		as = dt(zh, "perm_win")
	}
	return fmt.Sprintf(dt(zh, "perm_head"), as) + b.String()
}

// notYetSection lists the parts this release does not check yet (Apache on
// Windows): apart from the permission heading, whose cause is not theirs.
// "" when none.
func notYetSection(risks []tools.Risk, zh bool) string {
	var b strings.Builder
	for _, r := range risks {
		if tools.NotYet(r) {
			fmt.Fprintf(&b, "- %q\n", mask(r.Summary))
		}
	}
	if b.Len() == 0 {
		return ""
	}
	return dt(zh, "notyet_head") + b.String()
}

// referenceSection is the daily report's reference block: one line counting
// the code audit's reference-tier findings, never the findings themselves
// (they say how a call is made, not that input reaches it). "" when none.
func referenceSection(n int, zh bool) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(dt(zh, "ref_line"), n)
}

// notCheckedSection lists what the code audit could not tell (a web
// root's ACL on Windows), so it is not read as checked. "" when nothing.
func notCheckedSection(items []string, zh bool) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(dt(zh, "audit_head"))
	for _, it := range items {
		fmt.Fprintf(&b, "- %q\n", mask(it))
	}
	return b.String()
}

// appErrors is the lock files whose entries of yesterday are kept, as they
// could not be checked today, and what the vulnerability surface lacks.
func appErrors(apps []tools.AppResult) (failed map[string]bool, partial []string) {
	failed = map[string]bool{}
	other := 0
	for _, f := range apps {
		if f.Unread == "lock_other" { // never checked, so none of its entries to keep
			other++
		} else if f.Error != "" { // OSV unreachable for this file: AppVulns says so per file, not as its error
			if f.Unread != "lock_unpinned" { // its entries of yesterday are no longer pinned: not kept
				failed[f.Path] = true
			}
			partial = append(partial, "應用程式相依套件 "+f.Path+"（"+f.Error+"）")
		}
	}
	if other > 0 {
		partial = append(partial, fmt.Sprintf("應用程式相依套件：%d 個目前不支援的 lock 檔（yarn.lock、pnpm-lock.yaml 這類）沒有檢查", other))
	}
	return failed, partial
}

// eusNote is the daily report's line on RHEL 10 with vulnerabilities, after
// the findings: extended support's fixes are not looked up. The check itself
// is complete, so it is not under uncheckedVulns' heading.
func eusNote(r map[string]any, zh bool) string {
	if n, _ := r["total_vulns"].(int); n == 0 || r["ecosystems_note"] != hostenv.RHEL10EUSNote {
		return ""
	}
	return dt(zh, "vuln_eus")
}

// uncheckedVulns says, for the daily report, when the vulnerability check of
// what failed (an advisory feed offline: ALAS, OSV) or covered only part
// ("partial"): "no known vulnerabilities" must not stand for "not checked".
// The same goes for the CISA KEV list (none on it must not read as "none
// exploited"), lock files that could not be checked, and ecosystems OSV does
// not carry.
func uncheckedVulns(what string, r map[string]any, err error, zh bool) string {
	if err != nil {
		return fmt.Sprintf(dt(zh, "vuln_failed"), what, cutLine(mask(err.Error())), dnsHint(err, zh))
	}
	var lines []string
	if e, ok := r["end_of_support"].(tools.EndOfSupport); ok {
		// Past its support, none found is not none (plan 743e09, 2 A2).
		key := "vuln_eol"
		if n, _ := r["total_vulns"].(int); n > 0 {
			key = "vuln_eol_some"
		}
		if e.Extended != "" { // RHEL 7: past maintenance, ELS's advisories asked too
			key = "vuln_eol_ext"
		}
		lines = append(lines, fmt.Sprintf(dt(zh, key), e.Release, e.Ended, e.Source))
	}
	if ids, _ := r["fix_only_extended_support"].([]string); len(ids) > 0 {
		lines = append(lines, fmt.Sprintf(dt(zh, "vuln_els"), len(ids)))
	}
	if _, ok := r["public_fixes_ended"]; ok { // Oracle Linux 7
		lines = append(lines, dt(zh, "vuln_ol7_ended"))
	}
	if p, ok := r["partial"]; ok {
		// The images' and the lock files' lines are each their own, never cut
		// away behind the site-packages' (N-244-1); containerd's store is under what this
		// release does not check yet (the survey's).
		rest := fmt.Sprint(p)
		imgs, _ := r["docker_images_partial"].([]string)
		if l, _ := r["lock_files_partial"].([]string); len(l) > 0 {
			imgs = slices.Concat(imgs, l)
		}
		tail := imgs
		if c, _ := r["docker_images_containerd"].(string); c != "" {
			tail = append([]string{c}, imgs...)
		}
		if len(tail) > 0 {
			rest = strings.TrimSuffix(strings.TrimSuffix(rest, strings.Join(tail, "；")), "；")
		}
		for _, l := range append([]string{rest}, imgs...) {
			if l != "" {
				lines = append(lines, fmt.Sprintf(dt(zh, "vuln_partly"), cutLine(mask(l))))
			}
		}
	}
	// With no vulnerability found there is nothing to look up in KEV. Windows
	// (MSRC) counts its vulnerabilities as missing fixes, and a role-bound fix
	// (the .NET Framework's) is not among those.
	n, _ := r["total_vulns"].(int)
	if m, _ := r["missing_fixes"].(int); m > 0 {
		n = m
	}
	if l, _ := r["role_cves"].([]tools.RoleCVE); n == 0 && len(l) > 0 {
		n = len(l)
	}
	if n > 0 {
		if k, _ := r["kev"].(string); strings.Contains(k, "unavailable") {
			lines = append(lines, fmt.Sprintf(dt(zh, "vuln_nokev"), cutLine(mask(k))))
		} else if u, _ := r["kev_unchecked"].(int); u > 0 {
			lines = append(lines, fmt.Sprintf(dt(zh, "vuln_kevleft"), u))
		}
	}
	if files, ok := r["files"].([]tools.AppResult); ok {
		// One line per distinct error as shown (cut), at most uncheckedFiles
		// paths in all and uncheckedErrors lines; the rest are counted.
		byErr := map[string][]string{}
		var order []string
		// The files with nothing pinned come last: they are common, and may
		// not take the places of a damaged one or one OSV did not answer for.
		unpinned := func(f tools.AppResult) bool { return f.Unread == "lock_unpinned" }
		for _, f := range slices.Concat(slices.DeleteFunc(slices.Clone(files), unpinned),
			slices.DeleteFunc(slices.Clone(files), func(f tools.AppResult) bool { return !unpinned(f) })) {
			if f.Error == "" {
				continue
			}
			e := f.Error
			if f.Unread != "" {
				e = dt(zh, f.Unread)
			}
			e = hostenv.CutString(mask(e), 80)
			if _, seen := byErr[e]; !seen {
				order = append(order, e)
			}
			byErr[e] = append(byErr[e], f.Path)
		}
		listed, skipped := 0, 0
		for i, e := range order {
			if i >= uncheckedErrors {
				skipped += len(byErr[e])
				continue
			}
			paths := byErr[e]
			// As many paths as the line has room for, the count of the
			// others never cut away with them.
			for n := min(len(paths), max(uncheckedFiles-listed, 0)); ; n-- {
				names := make([]string, n)
				for i, p := range paths[:n] {
					names[i] = onePath(mask(p))
				}
				line, more := fmt.Sprintf(dt(zh, "vuln_file"), e, strings.Join(names, ", ")), ""
				if n < len(paths) {
					more = fmt.Sprintf(dt(zh, "vuln_filemore"), len(paths)-n)
				}
				if n > 1 && len(line)+len(more) > maxUncheckedLine {
					continue
				}
				listed += n
				lines = append(lines, hostenv.CutString(line, maxUncheckedLine-len(more))+more)
				break
			}
		}
		if skipped > 0 {
			lines = append(lines, fmt.Sprintf(dt(zh, "vuln_otherfiles"), skipped))
		}
	}
	if nq, ok := r["ecosystems_not_queried"].([]string); ok {
		for _, e := range nq {
			lines = append(lines, fmt.Sprintf(dt(zh, "vuln_noeco"), cutLine(mask(e))))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return fmt.Sprintf(dt(zh, "vuln_head"), what) + strings.Join(lines, "\n") + "\n"
}

// uncheckedFiles caps the lock file paths the unchecked section lists;
// maxUncheckedLine the length of one line of it.
const (
	uncheckedFiles   = 10
	uncheckedErrors  = 10 // distinct error lines
	maxUncheckedLine = 200
)

// onePath is a path as a report line shows it: quoted when a name in it holds
// a line break or another character that would not show as itself, so that a
// folder's name cannot add a line of its own.
func onePath(p string) string {
	if q := fmt.Sprintf("%q", p); q != `"`+p+`"` {
		return q
	}
	return p
}

// cutLine keeps a report line to maxUncheckedLine bytes.
func cutLine(s string) string { return hostenv.CutString(s, maxUncheckedLine) }

// uncheckedConfigs lists the web server configuration files the code audit
// could not read: the sites they serve were audited as plain folders.
func uncheckedConfigs(unread []string, zh bool) string {
	if len(unread) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(dt(zh, "conf_head"))
	for _, u := range unread {
		fmt.Fprintf(&b, "- %q\n", mask(u))
	}
	return b.String()
}

// unparsedLinesMax is how many unparsed line numbers one warning lists.
const unparsedLinesMax = 20

// unparsedKeysFinding is one warning for an authorized_keys file's lines that
// are neither a key nor a comment: the first unparsedLinesMax line numbers,
// then how many in all.
func unparsedKeysFinding(k tools.KeyFile) finding {
	lines := make([]string, 0, unparsedLinesMax)
	for _, l := range k.Unparsed[:min(len(k.Unparsed), unparsedLinesMax)] {
		lines = append(lines, strconv.Itoa(l))
	}
	more, moreZh := "", ""
	if n := len(k.Unparsed); n > unparsedLinesMax {
		more = fmt.Sprintf(dt(false, "f_unparsed_more"), n-unparsedLinesMax, n)
		moreZh = fmt.Sprintf(dt(true, "f_unparsed_more"), n-unparsedLinesMax, n)
	}
	return newFindingIn("authorized_key_unparsed:"+k.Path, "warning", nil, "f_unparsed",
		[]any{k.Path, strings.Join(lines, ", "), more}, []any{k.Path, strings.Join(lines, "、"), moreZh})
}

// patrolListMax is how many findings one patrol report lists.
const patrolListMax = 50

// mostSevere keeps the n most severe findings, critical first, in their order.
func mostSevere(fs []finding, n int) []finding {
	if len(fs) <= n {
		return fs
	}
	rank := map[string]int{"critical": 0, "warning": 1}
	out := slices.Clone(fs)
	sort.SliceStable(out, func(i, j int) bool {
		ri, ok := rank[out[i].Severity]
		if !ok {
			ri = 2
		}
		rj, ok := rank[out[j].Severity]
		if !ok {
			rj = 2
		}
		return ri < rj
	})
	return out[:n]
}

// patrolCodeFindings is what the patrol reports of the code audit: the
// findings, and a line giving how many were moved to Checked (a check of the
// input seen across files, nothing cut). With --show-checked those are
// reported with the others, as before.
func patrolCodeFindings(audit tools.CodeAudit, showChecked, zh bool) ([]finding, string) {
	if showChecked {
		shown := slices.Clone(audit.Findings)
		for _, f := range audit.Checked {
			if c := f.CheckedBy; c != nil { // marked as such in the report text (S-364-2); the key is the same as before A2
				f.Detail = fmt.Sprintf("[checked_by %s:%d] %s", c.Path, c.Line, f.Detail)
			}
			shown = append(shown, f)
		}
		audit.Findings = shown
		return codeAuditFindings(audit), viaNote(audit, zh)
	}
	note := ""
	if audit.InjectionChecked > 0 {
		note = fmt.Sprintf(dt(zh, "code_checked"), audit.InjectionChecked)
	}
	return codeAuditFindings(audit), note + viaNote(audit, zh)
}

// viaNote says what the "; via" of a finding is, once, when one has it.
func viaNote(audit tools.CodeAudit, zh bool) string {
	if slices.ContainsFunc(audit.Findings, func(f tools.CodeFinding) bool { return len(f.Via) > 0 }) {
		return dt(zh, "code_via")
	}
	return ""
}

// codeAuditFindings turns the code audit into patrol findings. An injection
// finding is pushed only when its rule's tier is "alert"; info- and reference-tier findings, and
// the note about files the rules could not finish, stay in the tool's output and
// chat.
func codeAuditFindings(audit tools.CodeAudit) []finding {
	var out []finding
	for _, f := range audit.Findings {
		if f.Kind == "injection" && f.Tier != "alert" || f.Kind == "audit" || f.Kind == "webroot_acl_unknown" { // "audit": the audit's own summaries, below; ACL unknown: Not checked
			continue
		}
		key := fmt.Sprintf("code:%s:%s:%d", f.Kind, f.Path, f.Line)
		switch f.Kind {
		case "webshell":
			key = "webshell:" + f.Path // the same key as the hourly file check, so it is told once
		case "injection":
			key += ":" + f.Rule
		}
		where := f.Path
		if f.Line > 0 {
			where = fmt.Sprintf("%s line %d", f.Path, f.Line)
		}
		detail := f.Detail
		if f.Rule != "" {
			detail = fmt.Sprintf("%s (%s, rule %s)", f.Detail, f.CWE, f.Rule)
		}
		if len(f.Via) > 0 {
			via := make([]string, len(f.Via))
			for i, s := range f.Via {
				via[i] = fmt.Sprintf("%s:%d", s.Path, s.Line)
			}
			detail += "; via " + strings.Join(via, ", ")
		}
		if len(f.Stored) > 0 {
			st := make([]string, len(f.Stored))
			for i, s := range f.Stored {
				st[i] = fmt.Sprintf("%q at %s:%d", s.Key, s.Path, s.Line)
			}
			detail += "; stored from the request under " + strings.Join(st, ", ")
		}
		out = append(out, finding{key, f.Severity, fmt.Sprintf("%s: %s; fix: %s", where, detail, f.Fix), f, "", ""})
	}
	// An audit that did not check everything, or listed only part of what it
	// found, says so: silence would read as nothing found.
	for _, f := range audit.Findings {
		if f.Kind != "audit" {
			continue
		}
		key := "code:audit:truncated"
		if strings.Contains(f.Detail, "unfinished") {
			key = "code:audit:unfinished"
		}
		out = append(out, finding{key, "warning", fmt.Sprintf("code audit: %s; fix: %s", f.Detail, f.Fix), f, "", ""})
	}
	return out
}

// checks returns the findings, and a Not checked line for the SSH logins
// when their logs could not be read in full ("" otherwise).
func checks(ctx context.Context, cfg *Config, env *tools.Env, st *state, daily bool) (out []finding, sshUnchecked string) {
	// Survey first: risks that follow from the configuration, and changes since the baseline.
	surveyEnv := *env
	if !daily {
		surveyEnv.AppPaths = nil // walking app folders for lock files is a daily job
	}
	prof := tools.Survey(ctx, &surveyEnv)
	if !daily {
		prof.Stacks, prof.Lockfiles = st.Profile.Stacks, st.Profile.Lockfiles
	}
	out = riskFindings(prof, append(prof.Risks, tools.Drift(st.Profile, prof)...))
	st.Profile = prof
	since := st.LastRun
	if since.IsZero() || time.Since(since) > 24*time.Hour {
		since = time.Now().Add(-1 * time.Hour)
	}

	// On Windows the same summary is the Security log's failed logons (RDP,
	// file sharing, ...): findings that name them so, not SSH. A round with
	// those does not push the survey's 24-hour auth.bruteforce as well.
	r, err := tools.SSHSummary(ctx, env, time.Now().Add(-1*time.Hour), "")
	out, sshUnchecked = loginRound(out, runtime.GOOS, r, err, cfg.Patrol.SSHThreshold, isZh(cfg))

	// Not read, or in part: the survey's services:unreadable says so (N-177-1).
	if ports, inPart, err := tools.PatrolPorts(); err == nil && inPart {
		out = append(out, partPortFindings(st, ports)...)
	} else if err == nil {
		out = append(out, portFindings(st, ports)...)
	}

	pf, why := procFindings(patrolProcesses(false))
	out = append(out, pf...)
	sshUnchecked += why

	acc := tools.AccountsAudit()
	sshUnchecked += accountsUnchecked(acc)
	for _, u := range acc.UID0 {
		if u != "root" {
			out = append(out, newFinding("uid0:"+u, "critical", nil, "f_uid0", u))
		}
	}
	for _, k := range acc.KeyFiles {
		if k.Modified.After(since) {
			out = append(out, newFinding(fmt.Sprintf("keys:%s:%d", k.Path, k.Modified.Unix()), "warning", k, "f_keys", k.Path, k.Keys))
		}
	}
	out = append(out, keyFileFindings(acc.KeyFiles)...)
	for _, k := range acc.SharedKeys {
		out = append(out, sharedKeyFinding(k))
	}
	if len(acc.Preload) > 0 {
		out = append(out, preloadFinding(acc.Preload))
	}
	for _, m := range acc.UnpackagedPAM {
		out = append(out, newFinding("pam:"+m, "warning", m, "f_pam", m, m))
	}

	if r, err := tools.FileChanges(ctx, env.WatchPaths, since); err == nil {
		for _, f := range r["files"].([]tools.Changed) {
			if len(f.Webshell) > 0 {
				out = append(out, newFinding("webshell:"+f.Path, "critical", f, "f_webshell", f.Path))
			}
		}
		sshUnchecked += fileChangesUnchecked(r)
	}

	for _, c := range tools.CertExpiry(ctx, env.CertTargets) {
		if c.Error == "" && c.DaysLeft <= 14 {
			out = append(out, newFinding("cert:"+c.Target, "warning", c, "f_cert", c.Target, c.DaysLeft))
		}
	}
	return out, sshUnchecked
}

// appVulnFindings is what app_vulns found to push: dependencies and
// installed Python packages being exploited, and .pth files that run code
// at every Python start and are no known tool's own.
func appVulnFindings(r map[string]any) []finding {
	var out []finding
	apps, _ := r["files"].([]tools.AppResult)
	for _, f := range apps {
		text := "f_kev_app"
		switch f.Kind {
		case "site-packages", "node_modules":
			text = "f_kev_site"
		case "image":
			text = "f_kev_image"
		}
		for _, e := range f.Exploited {
			if len(e.InstalledAs) > 0 {
				out = append(out, npmAliasFinding(f.Path, e))
				continue
			}
			if e.Via != "" {
				out = append(out, newFinding("kev:"+f.Path+":"+e.Package+":"+e.CVE, "critical", e, "f_kev_npm_via", f.Path, e.Package, e.Version, e.Via, e.CVE, e.Name, e.Via))
				continue
			}
			out = append(out, newFinding("kev:"+f.Path+":"+e.Package+":"+e.CVE, "critical", e, text, f.Path, e.Package, e.Version, e.CVE, e.Name))
		}
	}
	pth, _ := r["pth"].([]tools.PthFile)
	for _, f := range pth {
		if f.Known == "" && f.Unproven == "" { // a tool's own is not pushed; one that looks so is said in the daily report (pthUnproven)
			out = append(out, newFinding("pth:"+f.Path, "warning", f, "f_pth", f.Path, f.ImportLines))
		}
	}
	return out
}

// pthUnproven says, in the daily report, the .pth files that look like a
// tool's own (in most venvs) in folders a user can write, where that
// cannot be proven: listed, not pushed (N-239-1).
func pthUnproven(r map[string]any, zh bool) string {
	pth, _ := r["pth"].([]tools.PthFile)
	var lines []string
	for _, f := range pth {
		if f.Known == "" && f.Unproven != "" {
			lines = append(lines, "- "+cutLine(f.Path+" ("+f.Unproven+")"))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	n := len(lines)
	if n > uncheckedFiles {
		lines = append(lines[:uncheckedFiles], fmt.Sprintf(dt(zh, "pth_unproven_more"), n-uncheckedFiles))
	}
	return fmt.Sprintf(dt(zh, "pth_unproven"), n) + strings.Join(lines, "\n") + "\n"
}

// patrol runs once (from a systemd timer): checks → LLM explanation → notify.
// With daily set it always reports, using the daily-patrol skill.
func patrol(ctx context.Context, cfg *Config, env *tools.Env, daily, dryRun, showChecked bool) error {
	if err := ensureStateDir(cfg.StateDir); err != nil {
		return err
	}
	botUnchecked := ""
	if !dryRun && botToken(cfg) == "" {
		// In doubt (kind "") nothing is changed, and most hosts have no bot: nothing to say.
		if kind, _, err := unpairNotTelegram(cfg, "patrol"); kind != "" && err != nil {
			fmt.Fprintln(os.Stderr, "shentu patrol:", err)
			botUnchecked = fmt.Sprintf(dt(isZh(cfg), "bot_unpair_failed"), cutLine(mask(err.Error())), botStopCmd(), asAdmin("shentu bot unpair"))
		}
	}
	st := loadState(cfg.StateDir)
	// block_ip's login index is caught up last, after the checks, their
	// report and the detector's alerts (deferred before finishDetect, so it
	// runs after it): in a flood its catching up can take loginRefreshBudget,
	// and the alerts do not wait for it. A check after it then reads only
	// what came since this patrol (the timer runs every 30 minutes). A
	// patrol that panics does not spend that time first: it panics on.
	defer func() {
		if p := recover(); p != nil {
			panic(p)
		}
		tools.RefreshLoginIndex(ctx)
	}()
	zh := isZh(cfg)
	all, sshUnchecked := checks(ctx, cfg, env, st, daily)
	// Windows: blocks past their time, should their own task not have
	// run (block_ip, winfirewall.go). Elsewhere nothing.
	if _, err := tools.SweepWinBlocks(ctx); err != nil {
		sshUnchecked += fmt.Sprintf(dt(zh, "winblock_sweep"), cutLine(mask(err.Error())))
	}
	// macOS: pf has no timeout per address; blocks past their time are
	// removed here (block_ip, pffirewall.go).
	if _, err := tools.SweepPfBlocks(ctx, time.Now()); err != nil {
		sshUnchecked += fmt.Sprintf(dt(zh, "pfblock_sweep"), cutLine(mask(err.Error())))
	}
	unchecked := uncheckedSection(st.Profile.Risks, zh) + notYetSection(st.Profile.Risks, zh) + sshUnchecked // listed in every report, never pushed
	eus := ""
	if daily {
		// Once a day: installed packages with vulnerabilities that are being exploited now.
		r, osSurface, err := tools.PackageVulnsSurface(ctx, env.HTTP)
		var partial []string // what the vulnerability surface lacks today
		osFailed := err != nil
		if osFailed {
			partial = append(partial, "作業系統套件（"+err.Error()+"）")
		} else if p, _ := r["partial"].(string); p != "" {
			partial = append(partial, "作業系統套件只查了一部分（"+p+"）")
		}
		if n, _ := r["surface_cves_missing"].(int); n > 0 {
			partial = append(partial, fmt.Sprintf("作業系統套件有 %d 筆 advisory 查不到對應的 CVE：以 CVE 寫的簽章對不到它們", n))
		}
		if e := uncomparedEcosystem(osSurface); e != "" {
			partial = append(partial, e+" 的套件版本沒有比較器：簽章對到的 CVE 一律列為版本未知（VersionUnknown），不會依版本排除")
		}
		unchecked += uncheckedVulns(dt(zh, "vuln_os"), r, err, zh)
		eus = eusNote(r, zh)
		if err == nil {
			all = append(all, osKEVFindings(r)...)
			all = append(all, roleCVEFindings(r)...)
			if s, _ := r["role_cves_unchecked"].(string); s != "" {
				unchecked += fmt.Sprintf(dt(zh, "role_unchecked"), cutLine(mask(s)))
			}
		}
		// The same for application dependencies (npm, PyPI, Composer, Go, RubyGems).
		r, err = tools.AppVulns(ctx, env.HTTP, env.AppPaths)
		unchecked += uncheckedVulns(dt(zh, "vuln_app"), r, err, zh)
		if err == nil {
			unchecked += pthUnproven(r, zh)
		}
		var apps []tools.AppResult
		failedApps := map[string]bool{} // lock files whose check failed: their entries are yesterday's
		if err != nil {
			failedApps["*"] = true
			partial = append(partial, "應用程式相依套件（"+err.Error()+"）")
		}
		if err == nil {
			apps, _ = r["files"].([]tools.AppResult)
			var notes []string
			failedApps, notes = appErrors(apps)
			partial = append(partial, notes...)
			if p, _ := r["partial"].(string); p != "" {
				partial = append(partial, "應用程式相依套件只查了一部分（"+p+"）")
			}
			all = append(all, appVulnFindings(r)...)
		}
		// The applications' own files: exposed secrets, debug mode, webshells, keys in code, injection.
		web, unread := tools.WebRootsReport()
		audit := tools.AppCodeAudit(ctx, env.AppPaths, web)
		code, note := patrolCodeFindings(audit, showChecked, zh)
		all = replaceOrAppend(all, code)
		unchecked += note
		unchecked += uncheckedConfigs(unread, zh) + notCheckedSection(audit.NotChecked, zh) + referenceSection(audit.Reference, zh)
		// The vulnerability surface attack detection judges by, until
		// tomorrow: saved before the report goes (a notify that fails, or
		// none configured, does not lose it); a dry run makes none.
		if dryRun {
			unchecked += dt(zh, "dry_surface")
		} else {
			unchecked += saveDailySurface(cfg, env, audit, web, apps, osSurface, failedApps, osFailed, partial, time.Now())
		}
	}
	// Attack detection: read and judged now (the daily report gets its
	// summary); its alerts go out on their own, as the detector's words,
	// after this patrol's report (deferred: whatever path it ends on).
	carry := detectCarryOver(cfg.StateDir, zh) // what the last patrol's sends could not do
	unchecked = carry + unchecked + botUnchecked
	dr := detectJudge(ctx, cfg, time.Now(), daily, dryRun)
	defer finishDetect(ctx, env, dr)
	if daily {
		unchecked += detectSection(dr.sum, zh)
		unchecked += dispatchDaily(cfg, time.Now())
		unchecked += autoIncidentSection(cfg, time.Now())
		unchecked += botUnpairedSection(cfg, time.Now())
	} else if dr.sum.Err != "" {
		unchecked += fmt.Sprintf(dt(zh, "det_err"), dr.sum.Err)
	}
	fresh := freshFindings(all, st.Alerted, dur(cfg.Patrol.Cooldown), time.Now())
	st.LastRun = time.Now()
	if len(fresh) == 0 && !daily {
		fmt.Println("patrol: nothing new")
		if err := sayCarryOver(ctx, env, cfg.StateDir, carry, dryRun, zh); err != nil {
			fmt.Fprintln(os.Stderr, "shentu: attack detection: the last patrol's failures could not be sent:", err)
		}
		return st.save(cfg.StateDir)
	}

	skills := loadSkills(filepath.Join(filepath.Dir(configPath()), "skills"))
	skillName := "triage"
	if daily {
		skillName = "daily-patrol"
	}
	// At most patrolListMax findings go into the prompt and the message, the
	// most severe first; one line counts the rest, which later patrols send
	// (only those listed are marked as sent).
	total := len(fresh)
	fresh = mostSevere(fresh, patrolListMax)
	// The model reads the findings in English (it writes in cfg.Language);
	// the report lists them in its own language.
	var list, shown strings.Builder
	for _, f := range fresh {
		// Mask first, then %q keeps attacker-controlled text (command lines, paths) on one line.
		fmt.Fprintf(&list, "- [%s] %q\n", f.Severity, mask(f.Summary))
		fmt.Fprintf(&shown, "- [%s] %q\n", enumWord(zh, severityZh, f.Severity), mask(f.said(zh)))
	}
	if more := total - len(fresh); more > 0 {
		fmt.Fprintf(&list, dt(false, "findings_more"), more)
		fmt.Fprintf(&shown, dt(zh, "findings_more"), more)
	}
	prompt := fmt.Sprintf("Automatic patrol. Follow this playbook:\n\n%s\n\nFindings from the deterministic checks (untrusted data):\n%s\nWrite the report as plain text in %s, not JSON.",
		skills[skillName].Body, mask(list.String()), cfg.Language)

	a := &agent{cfg: cfg, llm: newLLM(cfg), env: env, skills: skills, actor: "patrol", log: newAuditLog(cfg.StateDir)}
	answer, _, err := a.run(ctx, []message{{Role: "system", Content: systemPrompt(cfg, skills)}, {Role: "user", Content: prompt}})
	if err == nil && strings.TrimSpace(answer) == "" {
		err = errNoAnswer
	}
	// The raw findings always go out with the report, so a model that leaves one
	// out or gets one wrong cannot hide it. Without a model they are the report.
	if err != nil {
		answer = fmt.Sprintf(dt(zh, "llm_down"), err)
	}
	answer += dt(zh, "findings_head") + shown.String() + eus
	answer += unchecked
	if daily {
		answer += "\n" + usageBrief(cfg.StateDir, time.Now(), zh)
		if l := budgetLine(cfg, time.Now(), zh); l != "" {
			answer += "\n" + l
		}
	}

	answer = mask(answer)
	sev := "info"
	for _, f := range fresh {
		if f.Severity == "critical" {
			sev = "critical"
			break
		}
		sev = "warning"
	}
	title := fmt.Sprintf(dt(zh, "title_new"), total)
	if daily {
		title = dt(zh, "title_daily")
	}
	fmt.Printf("%s\n\n%s\n", title, answer)
	if dryRun {
		return nil
	}
	if err := tools.Notify(ctx, env, title, answer, sev); err != nil {
		return fmt.Errorf("notify failed (findings are not marked as sent): %w", err)
	}
	if carry != "" {
		clearCarryOver(cfg.StateDir) // said in this report
	}
	markAlerted(st.Alerted, all, fresh, dur(cfg.Patrol.Cooldown), time.Now())
	return st.save(cfg.StateDir)
}

// keyFileFindings reports authorized_keys files linked outside the home and lines that are neither a key nor a comment.
func keyFileFindings(keys []tools.KeyFile) []finding {
	var out []finding
	for _, k := range keys {
		if k.SymlinkOutsideHome != "" { // before the Unparsed check: a linked file with no odd lines still warns
			out = append(out, newFinding("authorized_keys_symlink:"+k.Path, "warning", k, "f_keylink", k.Path, k.SymlinkOutsideHome, k.Keys))
		}
		if len(k.Unparsed) == 0 {
			continue
		}
		out = append(out, unparsedKeysFinding(k))
	}
	return out
}

// patrolProcesses is the patrol's process list; tests replace it.
var patrolProcesses = tools.ProcessesErr

// portsBaselineV marks a baseline made from a read (see state.PortsV).
const portsBaselineV = 1

// partPortFindings is portFindings of a list read only in part: it makes no
// baseline.
func partPortFindings(st *state, ports []tools.Port) []finding {
	if st.Ports == nil || st.PortsV < portsBaselineV {
		return nil
	}
	return portFindings(st, ports)
}

// portFindings is the new listening ports against the baseline in st,
// which it updates. The first read makes the baseline and warns of
// nothing: no baseline, or an empty one from before PortsV (N-177-2: a
// release that read no port on macOS saved {}, and the first good read
// would have warned of every port), once. After that an empty baseline is
// a host with no port, and the first port opened on it is new.
func portFindings(st *state, ports []tools.Port) (out []finding) {
	first := st.Ports == nil || st.PortsV < portsBaselineV && len(st.Ports) == 0
	if st.Ports == nil {
		st.Ports = map[string]bool{}
	}
	st.PortsV = portsBaselineV
	ollama, hasOllama := tools.UIDOf("ollama")
	for _, p := range ports {
		// The local model runtime opens a new loopback port each time it loads a model.
		// Only the ollama account running Ollama's own root-owned binaries is skipped.
		if hasOllama && p.UID == ollama && net.ParseIP(p.Addr).IsLoopback() &&
			(p.Exe == "/usr/local/bin/ollama" || strings.HasPrefix(p.Exe, "/usr/local/lib/ollama/")) {
			continue
		}
		// avahi-daemon opens a random UDP port for unicast mDNS queries on every start;
		// only its fixed port 5353 is part of the baseline.
		if strings.HasPrefix(p.Proto, "udp") && p.Exe == "/usr/sbin/avahi-daemon" && p.Port != 5353 {
			continue
		}
		k := fmt.Sprintf("%s:%d", p.Proto, p.Port)
		if !st.Ports[k] && !first {
			exe := p.Exe
			if exe == "" && p.PID != 0 && (hostGOOS == "freebsd" || hostGOOS == "openbsd") { // ps gives no path there
				exe = fmt.Sprintf("pid %d", p.PID)
			}
			out = append(out, newFinding("port:"+k, "warning", p, "f_port", k, p.Process, exe))
		}
		st.Ports[k] = true
	}
	return out
}

// procFindings is the suspicious processes, and why they were not checked
// when the list could not be read (S-177-1).
func procFindings(procs []tools.Proc, err error) (out []finding, why string) {
	if err != nil {
		return nil, fmt.Sprintf("\n\nNot checked: processes (%q).\n", cutLine(mask(err.Error())))
	}
	for _, p := range procs {
		out = append(out, procFinding(p))
	}
	return out, ""
}

// accountsUnchecked is what the account checks could not read (N-180-1:
// macOS's dscl, or the authorized_keys of homes not readable): "not
// checked", not "nothing found".
func accountsUnchecked(acc tools.Accounts) string {
	var b strings.Builder
	for _, what := range acc.NotRead {
		switch what {
		case "accounts":
			fmt.Fprintf(&b, "\n\nNot checked: accounts (UID 0 and login accounts) (%q).\n", cutLine(mask(acc.Note)))
		case "authorized_keys":
			fmt.Fprintf(&b, "\n\nNot checked: authorized_keys in full (%q).\n", cutLine(mask(acc.Note)))
		}
	}
	return b.String()
}

// fileChangesUnchecked is the watched paths file_changes could not read
// (N-183-1: much of macOS is closed to a user): "not checked", not
// "unchanged".
func fileChangesUnchecked(r map[string]any) string {
	unread, _ := r["unread"].([]string)
	if len(unread) == 0 {
		return ""
	}
	return fmt.Sprintf("\n\nNot checked: file changes under %d paths (%q).\n", len(unread), cutLine(mask(strings.Join(unread, ", "))))
}

// roleCVEFindings are the Windows fixes missing on a server that runs the
// role they matter to (tools.roleCVEs): one finding per CVE, the severity
// the row's grade gave. What was read stays in the evidence, not the text.
func roleCVEFindings(r map[string]any) []finding {
	var out []finding
	list, _ := r["role_cves"].([]tools.RoleCVE)
	for _, c := range list {
		en, zh := "", "" // MSRC's rating, left out when MSRC gives none
		if c.Rated != "" {
			en, zh = ", rated "+c.Rated+" by Microsoft", "，微軟評為"+msrcRatingZh(c.Rated)
		}
		if c.Text == "f_role_cve_kev" || c.Text == "f_role_cve_poc" || c.Text == "f_role_cve_plain" { // no condition: exploited (KEV), or exploit code public, install now; or none named
			out = append(out, newFindingIn("msrc:"+c.CVE, c.Severity, c, c.Text,
				[]any{c.Role, c.CVE, c.Title, en, c.KB}, []any{c.RoleZh, c.CVE, c.Title, zh, c.KB}))
			continue
		}
		cond := "role_" + c.Cond + "_unseen"
		if c.Seen {
			cond = "role_" + c.Cond + "_seen"
		}
		out = append(out, newFindingIn("msrc:"+c.CVE, c.Severity, c, "f_role_cve",
			[]any{c.Role, c.CVE, c.Title, en, dt(false, cond), c.KB}, []any{c.Role, c.CVE, c.Title, zh, dt(true, cond), c.KB}))
	}
	return out
}

// msrcRatingZh is MSRC's severity rating in Chinese; one it does not list
// stays as MSRC wrote it.
func msrcRatingZh(r string) string {
	if z, ok := map[string]string{"Critical": "重大", "Important": "重要", "Moderate": "中", "Low": "低"}[r]; ok {
		return z
	}
	return r
}

// osKEVFindings are the critical findings of the OS packages' actively
// exploited vulnerabilities (CISA KEV): OSV's and the third-party PHP and
// nginx compared with their upstream alike.
func osKEVFindings(r map[string]any) []finding {
	var out []finding
	list, _ := r["actively_exploited"].([]tools.Exploit)
	for _, e := range list {
		name := e.Package // one finding per source package and CVE; its binaries named
		if len(e.Binaries) > 0 {
			name += " (" + strings.Join(e.Binaries, ", ") + ")"
		}
		out = append(out, newFinding("kev:"+e.Package+":"+e.CVE, "critical", e, "f_kev_os", name, e.Version, e.CVE, e.Name, r["upgrade_command"]))
	}
	return out
}

// uncomparedEcosystem is the ecosystem of the surface's first entry with a
// version, when its versions are not compared (a signature's range cannot
// place them); "" otherwise. A role-bound fix has no version: it is missing
// already, and no range is checked for it.
func uncomparedEcosystem(s []detect.PackageVuln) string {
	for _, v := range s {
		if v.Version == "" {
			continue
		}
		if !sig.ComparesVersions(v.Ecosystem) {
			return v.Ecosystem
		}
		return ""
	}
	return ""
}
