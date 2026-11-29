package engine

import (
	"path"
	"strconv"
	"strings"
)

// ClearByCalls splits the findings of a file scanned on its own (own, from
// ScanTimed) into those kept and those the project's pass over the same file
// (part, from ScanCallsPart) cleared: the flow came only through calls the
// file alone could not follow (Finding.Unfollowed), the rule was analysed
// again over the whole file with every call followed and nothing cut
// (part.Complete), and that pass did not report it. Anything else is kept:
// a reference rule's finding, one a value not only weak reached, a rule the
// pass cut or did not run again, or a key the pass reports too.
//
// canon writes a path as both passes are compared on; nil compares
// NormalizePath's form. A caller that can read the files passes one that also
// resolves symbolic links.
func ClearByCalls(own []Finding, part CallsPart, canon func(string) string) (kept, cleared []Finding) {
	if canon == nil {
		canon = NormalizePath
	}
	complete := map[string]bool{}
	for _, r := range part.Complete {
		complete[r] = true
	}
	key := func(f Finding) string { return f.RuleID + "\x00" + canon(f.Path) + "\x00" + strconv.Itoa(f.Line) }
	again := map[string]bool{}
	for _, f := range part.Found {
		again[key(f)] = true
	}
	for _, f := range own {
		if f.Unfollowed && f.Tier != "reference" && complete[f.RuleID] && !again[key(f)] {
			cleared = append(cleared, f)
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
