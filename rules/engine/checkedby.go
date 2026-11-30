package engine

import (
	"path"
	"strconv"
	"strings"
)

// AnnotateChecked marks the findings of a file scanned on its own (own, from
// ScanTimed) that the project's pass over the same file (part, from
// ScanCallsPart) reached only with the input stopped at a sanitizer or a check
// it names (part.Evidence), and does not report itself: Finding.CheckedBy, a
// check seen across files for the reader to confirm. Every finding is kept;
// own is not changed.
func AnnotateChecked(own []Finding, part CallsPart) []Finding {
	by := CheckedStops(part)
	out := make([]Finding, len(own))
	for i, f := range own {
		if stop, ok := by[CheckedKey(f.RuleID, f.Path, f.Line)]; ok {
			f.CheckedBy = &stop
		}
		out[i] = f
	}
	return out
}

// CheckedStops are the stops AnnotateChecked marks findings with, by
// CheckedKey: the pass's evidence, but for a line it reports itself.
func CheckedStops(part CallsPart) map[string]Stop {
	again := map[string]bool{}
	for _, f := range part.Found {
		again[CheckedKey(f.RuleID, f.Path, f.Line)] = true
	}
	by := map[string]Stop{}
	for _, e := range part.Evidence {
		if k := CheckedKey(e.Rule, e.Path, e.Line); !again[k] {
			by[k] = e.By
		}
	}
	return by
}

// CheckedKey is a finding's rule, path (NormalizePath) and line, as
// CheckedStops keys them.
func CheckedKey(rule, p string, line int) string {
	return rule + "\x00" + NormalizePath(p) + "\x00" + strconv.Itoa(line)
}

// NormalizePath is a path as AnnotateChecked compares the two passes on:
// slashes, no "." or ".." parts or leading "./", and lower case.
func NormalizePath(p string) string {
	p = path.Clean(strings.ReplaceAll(p, `\`, "/"))
	p = strings.TrimPrefix(p, "./")
	return strings.ToLower(p)
}
