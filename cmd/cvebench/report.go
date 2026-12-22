package main

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/nt-neil/shentu/rules"
	"github.com/nt-neil/shentu/rules/engine"
)

// markdown renders the summary and the per-case table. It names rules, files
// and lines only, never code.
func markdown(results []caseResult, rs []rules.Rule, now time.Time, scanNote string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# CVE bench\n\n%s, %d rules, %d cases.\n\n", now.Format("2006-01-02"), len(rs), len(results))
	if scanNote != "" {
		fmt.Fprintf(&b, "%s.\n\n", scanNote)
	}
	fmt.Fprintf(&b, "- caught: a rule of the case's class reports within %d lines of a line the fix changed, in the vulnerable release.\n", window)
	b.WriteString("- fixed FP: a rule that caught the case still reports at the fix in the fixed release; the rate is over caught cases.\n")
	b.WriteString("- rule source: a rule cites the id in its refs, so the rule was written from it; independent: no rule cites it.\n")
	b.WriteString("- in fix files: reports of the case's class anywhere in the fix files of the vulnerable release, near the fix or not.\n")
	b.WriteString("- findings and time: every report of every rule on the whole release, and the time to scan it.\n")
	b.WriteString("- known gaps: cases the rules cannot catch yet (known_gap says why), run and listed apart, out of the rates.\n")
	b.WriteString("- with sink lines: as caught and fixed FP, a finding of the class on the very line of the call the fix protects also counting (a case's [[sinks]], one per case, with the upstream fix as its basis). A cross-file flow is reported at the callee's sink, outside the fix files. Shown next to the main verdict, which does not count them. \"shared helper\": other flows reach that line too.\n")
	b.WriteString("- with reference: as caught and fixed FP, a reference-tier rule (about how a call is made, not about input reaching it) also counting. The main verdict and the with-sink-lines columns leave those rules out; a reference rule's own rows say \"caught (reference)\".\n")
	b.WriteString("- with caller lines: as caught and fixed FP, a finding of the class elsewhere also counting when the call that reaches it from the scanned file (its via) is at the fix, as a finding's own line is read. Shown next to the main verdict, which does not count them.\n")
	b.WriteString("- unfinished files: files a limit cut short, or too big to read; calls cut: files checked to the end whose calls were not all followed (cross-file findings may be missing). Cuts by cause count both.\n\n")

	b.WriteString("## Summary\n\n")
	b.WriteString("| group | cases | caught | catch rate | fixed FP | fixed FP rate | findings per release (vulnerable / fixed) | scan time per release | caught with sink lines | fixed FP with sink lines | caught with reference | fixed FP with reference | caught with caller lines | fixed FP with caller lines |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	groups := []struct {
		name string
		in   func(caseResult) bool
	}{
		{"all", func(caseResult) bool { return true }},
		{"rule source", func(r caseResult) bool { return r.RuleSource }},
		{"independent", func(r caseResult) bool { return !r.RuleSource }},
	}
	for _, key := range sortedKeys(results, func(r caseResult) string { return r.Ecosystem }) {
		groups = append(groups, struct {
			name string
			in   func(caseResult) bool
		}{key, func(r caseResult) bool { return r.Ecosystem == key }})
	}
	for _, key := range sortedKeys(results, func(r caseResult) string { return r.Class }) {
		groups = append(groups, struct {
			name string
			in   func(caseResult) bool
		}{key, func(r caseResult) bool { return r.Class == key }})
	}
	for _, g := range groups {
		var n, caught, fp, vf, ff, cs, fs, cr, fr, cc, fc int
		var t time.Duration
		for _, r := range results {
			if r.Err != "" || r.KnownGap != "" || !g.in(r) {
				continue
			}
			n++
			if r.Caught {
				caught++
			}
			if r.FixedFP {
				fp++
			}
			if r.CaughtSink {
				cs++
			}
			if r.FixedFPSink {
				fs++
			}
			if r.CaughtRef {
				cr++
			}
			if r.FixedFPRef {
				fr++
			}
			if r.CaughtCaller {
				cc++
			}
			if r.FixedFPCaller {
				fc++
			}
			vf += len(r.Vuln.Findings)
			ff += len(r.FixedScan.Findings)
			t += r.Vuln.Time + r.FixedScan.Time
		}
		if n == 0 {
			continue
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %s | %d | %s | %.1f / %.1f | %.1fs | %d (%s) | %d (%s) | %d (%s) | %d (%s) | %d (%s) | %d (%s) |\n", g.name, n, caught, pct(caught, n), fp, pct(fp, caught),
			float64(vf)/float64(n), float64(ff)/float64(n), t.Seconds()/float64(2*n), cs, pct(cs, n), fs, pct(fs, cs), cr, pct(cr, n), fr, pct(fr, cr), cc, pct(cc, n), fc, pct(fc, cc))
	}

	var gaps []caseResult
	for _, r := range results {
		if r.KnownGap != "" && r.Err == "" {
			gaps = append(gaps, r)
		}
	}
	if len(gaps) > 0 {
		b.WriteString("\n## Known gaps\n\n")
		b.WriteString("Cases the rules cannot catch yet, left out of the rates above. A gap caught here is a rule or engine change to look at.\n\n")
		b.WriteString("| gap | class | why | caught | fixed FP |\n|---|---|---|---|---|\n")
		for _, r := range gaps {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", r.ID, r.Class, r.KnownGap, mark(r.Caught, "caught"), mark(r.FixedFP, "still reports"))
		}
	}

	var errs []string
	for _, r := range results {
		if r.Err != "" {
			errs = append(errs, fmt.Sprintf("- %s: %s", r.ID, r.Err))
		}
	}
	if len(errs) > 0 {
		fmt.Fprintf(&b, "\n%d cases could not run and are left out of the summary:\n\n%s\n", len(errs), strings.Join(errs, "\n"))
	}

	b.WriteString("\n## Cuts by cause\n\n")
	b.WriteString("| cause | files (vulnerable / fixed) |\n|---|---|\n")
	for _, c := range cutCauses(results) {
		v, f := 0, 0
		for _, r := range results {
			v += r.Vuln.Cuts[c]
			f += r.FixedScan.Cuts[c]
		}
		fmt.Fprintf(&b, "| %s | %d / %d |\n", c, v, f)
	}
	var clocked []string
	for _, r := range results {
		if r.Vuln.Clock+r.FixedScan.Clock > 0 {
			clocked = append(clocked, fmt.Sprintf("| %s | %d / %d |", r.ID, r.Vuln.Clock, r.FixedScan.Clock))
		}
	}
	if len(clocked) > 0 {
		b.WriteString("\n## Cut by a clock\n\nFiles a clock or the heap cut short: these cases' results depend on how busy the machine was.\n\n| case | files (vulnerable / fixed) |\n|---|---|\n")
		b.WriteString(strings.Join(clocked, "\n") + "\n")
	}
	var checked []string
	checkedFP, fixedFP := 0, 0
	for _, r := range results {
		if r.Err != "" || r.KnownGap != "" {
			continue
		}
		if r.FixedFP {
			fixedFP++
			if r.FixedFPChecked {
				checkedFP++
			}
		}
		for _, side := range []struct {
			name string
			s    scanResult
		}{{"vulnerable", r.Vuln}, {"fixed", r.FixedScan}} {
			for _, f := range side.s.Findings {
				if c := f.CheckedBy; c != nil {
					checked = append(checked, fmt.Sprintf("| %s | %s | %s:%d | %s | %s %s:%d `%s` |", r.ID, side.name, f.Path, f.Line, f.RuleID, c.Kind, c.Path, c.Line, c.What))
				}
			}
		}
	}
	if len(checked) > 0 {
		fmt.Fprintf(&b, "\n## Checked across files\n\nFindings of files scanned on their own that following their calls into other files reached only with the input "+
			"stopped at a sanitizer or check (checked_by). They are still findings and still count everywhere above. "+
			"Fixed FP with checked_by on every finding at the fix: %d of %d fixed FP.\n\n| case | release | line | rule | checked by |\n|---|---|---|---|---|\n", checkedFP, fixedFP)
		b.WriteString(strings.Join(checked, "\n") + "\n")
	}
	var moved, lost []string
	heldCases, heldLines := 0, 0
	for _, r := range results {
		if r.Err != "" {
			continue
		}
		if n := r.Vuln.HeldByCut + r.FixedScan.HeldByCut; n > 0 {
			heldCases++
			heldLines += n
		}
		if r.LostToChecked {
			lost = append(lost, r.ID)
		}
		for _, side := range []struct {
			name string
			s    scanResult
			fix  func(FixFile) [][]int
		}{{"vulnerable", r.Vuln, func(ff FixFile) [][]int { return ff.Vulnerable }}, {"fixed", r.FixedScan, func(ff FixFile) [][]int { return ff.Fixed }}} {
			for _, f := range side.s.Suppressed {
				at := ""
				for _, ff := range r.FixFiles {
					if near([]engine.Finding{f}, f.RuleID, ff.Path, side.fix(ff)) {
						at = "at the fix"
					}
				}
				c := f.CheckedBy
				moved = append(moved, fmt.Sprintf("| %s | %s | %s:%d | %s | %s | %s %s:%d `%s` |", r.ID, side.name, f.Path, f.Line, f.RuleID, at, c.Kind, c.Path, c.Line, c.What))
			}
		}
	}
	if len(moved) > 0 || len(lost) > 0 || heldLines > 0 {
		fmt.Fprintf(&b, "\n## Moved to checked\n\nFindings app_code_audit moves out of its findings to checked (A2): every file's calls pass ran whole, none reports the line, "+
			"and following the file's calls stopped every input reaching it at checked_by. They count nowhere above; -show-checked keeps them. "+
			"Moved: %d line(s). Held by a cut (some file's calls pass not whole, so nothing in the release moves): %d case(s), %d line(s). "+
			"Cases caught only with the moved lines (a true vulnerability the move hid): %d %v.\n\n| case | release | line | rule | near the fix | checked by |\n|---|---|---|---|---|---|\n", len(moved), heldCases, heldLines, len(lost), lost)
		b.WriteString(strings.Join(moved, "\n") + "\n")
	}
	var held []string
	php := 0
	for _, r := range results {
		if r.Lang != "php" {
			continue
		}
		php++
		if r.Vuln.NamesIncomplete || r.FixedScan.NamesIncomplete {
			held = append(held, fmt.Sprintf("| %s | %v / %v |", r.ID, r.Vuln.NamesIncomplete, r.FixedScan.NamesIncomplete))
		}
	}
	if len(held) > 0 {
		fmt.Fprintf(&b, "\n## Receivers held back\n\n%d of %d PHP cases: a file of the release was left out (a skipped folder, too deep, too big, not read), so no method sink counted as the project's own (receivers).\n\n| case | incomplete (vulnerable / fixed) |\n|---|---|\n", len(held), php)
		b.WriteString(strings.Join(held, "\n") + "\n")
	}
	var ownLeft []string
	for _, r := range results {
		if n, m := r.Vuln.OwnMethod, r.FixedScan.OwnMethod; n+m > 0 {
			ownLeft = append(ownLeft, fmt.Sprintf("| %s | %d / %d |", r.ID, n, m))
		}
	}
	if len(ownLeft) > 0 {
		fmt.Fprintf(&b, "\n## Own methods left out\n\n%d case(s): findings of files on their own whose every sink call was a method of the project's own of a library it never names (receivers), left out once the project was indexed.\n\n| case | findings left out (vulnerable / fixed) |\n|---|---|\n", len(ownLeft))
		b.WriteString(strings.Join(ownLeft, "\n") + "\n")
	}
	b.WriteString("\n## Cases\n\n")
	b.WriteString("| case | package | releases | class | group | rule | vulnerable | fixed | in fix files | findings | unfinished files | scan time | calls cut | cuts by cause | at sink line (vulnerable / fixed) | at caller line (vulnerable / fixed) |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range results {
		group := "independent"
		if r.RuleSource {
			group = "rule source"
		}
		pkg := r.Ecosystem + " " + r.Package
		rel := r.Vulnerable + " → " + r.Fixed
		if r.Err != "" {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | error | | | | | | | | | | |\n", r.ID, pkg, rel, r.Class, group)
			continue
		}
		for _, rr := range r.Rules {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %d | %d / %d | %d / %d | %.1fs / %.1fs | %d / %d | %s / %s | %s | %s / %s |\n",
				r.ID, pkg, rel, r.Class, group, rr.Rule, mark(rr.Vuln, caughtWord(rr)), mark(rr.Fixed, "still reports"), r.InFixFiles,
				len(r.Vuln.Findings), len(r.FixedScan.Findings), r.Vuln.Unfinished, r.FixedScan.Unfinished,
				r.Vuln.Time.Seconds(), r.FixedScan.Time.Seconds(), r.Vuln.CallsCut, r.FixedScan.CallsCut,
				cutCell(r.Vuln.Cuts), cutCell(r.FixedScan.Cuts), sinkCell(r, rr), mark(rr.VulnCaller, "caught"), mark(rr.FixedCaller, "still reports"))
		}
	}
	return b.String()
}

// sinkCell is "-" for a case with no sink lines, else whether the rule reports
// on one in the vulnerable and in the fixed release.
func sinkCell(r caseResult, rr ruleResult) string {
	if len(r.Sinks) == 0 {
		return "-"
	}
	out := mark(rr.VulnSink, "caught") + " / " + mark(rr.FixedSink, "still reports")
	for _, sl := range r.Sinks {
		if sl.Shared {
			return out + " (shared helper)"
		}
	}
	return out
}

// cutCauses lists the causes any release was cut short by, sorted.
func cutCauses(results []caseResult) []string {
	seen := map[string]bool{}
	for _, r := range results {
		for c := range r.Vuln.Cuts {
			seen[c] = true
		}
		for c := range r.FixedScan.Cuts {
			seen[c] = true
		}
	}
	out := make([]string, 0, len(seen))
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// cutCell renders one release's cuts as cause:files, or "-".
func cutCell(m map[string]int) string {
	if len(m) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		keys[i] = fmt.Sprintf("%s:%d", k, m[k])
	}
	return strings.Join(keys, " ")
}

// caughtWord is a rule's "caught", marked when the main verdict leaves the rule out.
func caughtWord(rr ruleResult) string {
	if rr.Reference {
		return "caught (reference)"
	}
	return "caught"
}

func mark(ok bool, s string) string {
	if ok {
		return s
	}
	return "-"
}

func pct(n, d int) string {
	if d == 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f%%", 100*float64(n)/float64(d))
}

func sortedKeys(results []caseResult, key func(caseResult) string) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range results {
		if k := key(r); !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
