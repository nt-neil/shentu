package engine

import (
	"path"
	"strconv"
	"strings"
)

// Cleared is a finding ClearByCalls left out, with the sanitizer or check
// the calls across files showed the input stopped at.
type Cleared struct {
	Finding
	By Stop
}

// ClearByCalls splits the findings of a file scanned on its own (own, from
// ScanTimed) into those kept and those the project's pass over the same file
// (part, from ScanCallsPart) cleared. A finding is cleared only when all hold:
//   - the flow came only through calls the file alone could not follow
//     (Finding.Unfollowed), and its rule is not of the reference tier;
//   - the rule was analysed again over the whole file with every call
//     followed, nothing cut and every callee surely bound (part.Complete);
//   - that pass does not report the same rule, path and line;
//   - and it reached that sink with the input made clean at a sanitizer or a
//     check it names (part.Evidence): positive proof, not only a finding the
//     pass does not make.
//
// canon writes a path as both passes are compared on; nil compares
// NormalizePath's form.
func ClearByCalls(own []Finding, part CallsPart, canon func(string) string) (kept []Finding, cleared []Cleared) {
	if canon == nil {
		canon = NormalizePath
	}
	complete := map[string]bool{}
	for _, r := range part.Complete {
		complete[r] = true
	}
	key := func(rule, path string, line int) string {
		return rule + "\x00" + canon(path) + "\x00" + strconv.Itoa(line)
	}
	again := map[string]bool{}
	for _, f := range part.Found {
		again[key(f.RuleID, f.Path, f.Line)] = true
	}
	by := map[string]Stop{}
	for _, e := range part.Evidence {
		by[key(e.Rule, e.Path, e.Line)] = e.By
	}
	for _, f := range own {
		k := key(f.RuleID, f.Path, f.Line)
		stop, proven := by[k]
		if f.Unfollowed && f.Tier != "reference" && complete[f.RuleID] && !again[k] && proven {
			cleared = append(cleared, Cleared{Finding: f, By: stop})
		} else {
			kept = append(kept, f)
		}
	}
	return kept, cleared
}

// NormalizePath is a path as ClearByCalls compares it when the caller gives no
// other form: slashes, no "." or ".." parts or leading "./", and lower case,
// so two spellings of one file (a\b.php and ./A/b.php) count as one. Folding
// the case can only make more keys equal, which keeps more findings.
func NormalizePath(p string) string {
	p = path.Clean(strings.ReplaceAll(p, `\`, "/"))
	p = strings.TrimPrefix(p, "./")
	return strings.ToLower(p)
}
