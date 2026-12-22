package engine

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// auditPathChecked is auditPath (the product path) with AnnotateChecked:
// every finding of both passes, those of the file on its own marked
// CheckedBy where the project's pass saw the input stopped.
func auditPathChecked(t *testing.T, e *Engine, pr *Project, path string, src []byte) []Finding {
	t.Helper()
	own, _, err := e.ScanTimed(LangOf(path), path, src)
	if err != nil && !errors.Is(err, ErrCalls) {
		t.Fatal(err)
	}
	own, _ = pr.FilterOwn(own) // as app_code_audit, before the merge
	part, err := pr.ScanCallsPart(path, src, nil)
	if err != nil && !errors.Is(err, ErrCalls) {
		t.Fatal(err)
	}
	var out []Finding
	seen := map[string]bool{}
	for _, f := range append(AnnotateChecked(own, part), part.Found...) {
		if k := f.RuleID + "\x00" + f.Path + "\x00" + strconv.Itoa(f.Line); !seen[k] {
			seen[k] = true
			out = append(out, f)
		}
	}
	return out
}

// sendFileLines counts the send-file findings of a project, and those marked
// CheckedBy.
func sendFileLines(t *testing.T, files map[string]string) (listed, checked int) {
	t.Helper()
	return sendFileLinesWith(t, engineForTest(t), files)
}

func sendFileLinesWith(t *testing.T, e *Engine, files map[string]string) (listed, checked int) {
	t.Helper()
	var paths []string
	for p := range files {
		paths = append(paths, p)
	}
	pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(files[p]), nil }, ProjectOptions{})
	for _, p := range paths {
		for _, f := range taintOnly(auditPathChecked(t, e, pr, p, []byte(files[p]))) {
			if f.RuleID == "js-path-traversal-send-file" {
				listed++
				if f.CheckedBy != nil {
					checked++
				}
			}
		}
	}
	return listed, checked
}

// destructuredRequireFollowed: a value returned through const { f } =
// require("./h") reaches the caller (call-path).
const destructuredRequireFollowed = true

// A helper in another file that checks the path: the route's finding is
// listed, marked CheckedBy; one that does not check it: listed, unmarked.
func TestCheckedByFixtures(t *testing.T) {
	for _, c := range []struct {
		dir     string
		checked bool
	}{
		{"a", false}, // destructured require, the helper checks nothing (needs call-path: before it the call's value is lost, nothing is reported)
		{"b", true},  // destructured require, the helper refuses .. and absolute paths
		{"c", false}, // namespace require, the helper checks nothing
		{"d", true},  // namespace require, the helper refuses .. and absolute paths
	} {
		t.Run(c.dir, func(t *testing.T) {
			if (c.dir == "a" || c.dir == "b") && !destructuredRequireFollowed {
				t.Skip("a destructured require loses the call's value before call-path")
			}
			files := map[string]string{}
			for _, f := range []string{"helper.js", "route.js"} {
				b, err := os.ReadFile(filepath.Join("testdata", "scanpathdrop", c.dir, f))
				if err != nil {
					t.Fatal(err)
				}
				files[f] = string(b)
			}
			listed, checked := sendFileLines(t, files)
			if listed == 0 || (checked > 0) != c.checked {
				t.Errorf("listed %d checked %d, want listed and checked %v", listed, checked, c.checked)
			}
		})
	}
}

// Every row is listed; only the checked helper is marked CheckedBy.
func TestCheckedByOnlyWhereChecked(t *testing.T) {
	head := "const path = require('path');\nconst BASE = path.resolve('/srv/files');\nconst h = require('./helper');\n"
	route := func(use string) string {
		return head + "module.exports = function (app) {\n  app.get('/f', (req, res) => {\n" + use + "  });\n};\n"
	}
	checked := "const path = require('path');\nfunction resolveWithin(base, t) {\n  const b = path.resolve(base);\n  const target = path.resolve(b, t);\n  if (path.relative(b, target).startsWith('..')) { return null; }\n  return { target };\n}\nmodule.exports = { resolveWithin };\n"
	helper := func(body string) string {
		return "const path = require('path');\nfunction resolveWithin(base, t, mode) {\n" + body + "}\nmodule.exports = { resolveWithin };\n"
	}
	for _, c := range []struct {
		name  string
		files map[string]string
		want  bool // marked CheckedBy
	}{
		{"the checked helper (marked)", map[string]string{"helper.js": checked, "route.js": route("    const r = h.resolveWithin(BASE, req.query.name);\n    if (!r) { return res.status(400).end(); }\n    res.sendFile(r.target);\n")}, true},
		{"two paths to one line, one of them straight from the request", map[string]string{"helper.js": checked, "route.js": route("    const r = h.resolveWithin(BASE, req.query.name);\n    if (!r) { return res.status(400).end(); }\n    res.sendFile(req.query.raw ? req.query.raw : r.target);\n")}, false},
		{"a helper with a return that skips the check", map[string]string{"helper.js": helper("  const b = path.resolve(base);\n  const target = path.resolve(b, t);\n  if (mode === 'raw') { return { target };\n  }\n  if (path.relative(b, target).startsWith('..')) { return null; }\n  return { target };\n"), "route.js": route("    const r = h.resolveWithin(BASE, req.query.name, req.query.mode);\n    if (!r) { return res.status(400).end(); }\n    res.sendFile(r.target);\n")}, false},
		{"a check on one branch only", map[string]string{"helper.js": helper("  const b = path.resolve(base);\n  const target = path.resolve(b, t);\n  if (mode) {\n    if (path.relative(b, target).startsWith('..')) { return null; }\n  }\n  return { target };\n"), "route.js": route("    const r = h.resolveWithin(BASE, req.query.name, req.query.mode);\n    if (!r) { return res.status(400).end(); }\n    res.sendFile(r.target);\n")}, false},
		{"a check only logged", map[string]string{"helper.js": helper("  const b = path.resolve(base);\n  const target = path.resolve(b, t);\n  if (path.relative(b, target).startsWith('..')) { console.log('outside'); }\n  return { target };\n"), "route.js": route("    const r = h.resolveWithin(BASE, req.query.name);\n    res.sendFile(r.target);\n")}, false},
		{"another variable checked", map[string]string{"helper.js": helper("  const b = path.resolve(base);\n  const target = path.resolve(b, t);\n  const other = path.resolve(b, 'x');\n  if (path.relative(b, other).startsWith('..')) { return null; }\n  return { target };\n"), "route.js": route("    const r = h.resolveWithin(BASE, req.query.name);\n    res.sendFile(r.target);\n")}, false},
		{"startsWith(base) with no separator", map[string]string{"helper.js": helper("  const b = path.resolve(base);\n  const target = path.resolve(b, t);\n  if (!target.startsWith(b)) { return null; }\n  return { target };\n"), "route.js": route("    const r = h.resolveWithin(BASE, req.query.name);\n    if (!r) { return res.status(400).end(); }\n    res.sendFile(r.target);\n")}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			listed, checked := sendFileLines(t, c.files)
			if listed == 0 || (checked > 0) != c.want {
				t.Errorf("listed %d checked %d, want listed and checked %v", listed, checked, c.want)
			}
		})
	}
}

// AnnotateChecked marks a finding only with evidence for its rule, path and
// line that the pass does not report itself; it keeps every finding.
func TestAnnotateCheckedConditions(t *testing.T) {
	own := []Finding{{RuleID: "r", Path: `src\A.js`, Line: 7}}
	stop := Stop{Path: "h.js", Line: 3, Rule: "r", Kind: "check", What: "x"}
	for _, c := range []struct {
		name   string
		part   CallsPart
		marked bool
	}{
		{"evidence of the line", CallsPart{Evidence: []Evidence{{Rule: "r", Path: "./src/a.js", Line: 7, By: stop}}}, true},
		{"the pass reports the line too", CallsPart{Evidence: []Evidence{{Rule: "r", Path: "src/a.js", Line: 7, By: stop}}, Found: []Finding{{RuleID: "r", Path: "src/x/../a.js", Line: 7}}}, false},
		{"no evidence", CallsPart{}, false},
		{"evidence of another line", CallsPart{Evidence: []Evidence{{Rule: "r", Path: "src/a.js", Line: 8, By: stop}}}, false},
		{"evidence of another rule", CallsPart{Evidence: []Evidence{{Rule: "q", Path: "src/a.js", Line: 7, By: stop}}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := AnnotateChecked(own, c.part)
			if len(got) != 1 || (got[0].CheckedBy != nil) != c.marked {
				t.Errorf("got %+v, want one finding marked %v", got, c.marked)
			}
			if own[0].CheckedBy != nil {
				t.Error("own was changed")
			}
		})
	}
}

// A rule whose calls a cap cut short: the finding is listed.
func TestCheckedByCutListed(t *testing.T) {
	files := map[string]string{}
	for _, f := range []string{"helper.js", "route.js"} {
		b, err := os.ReadFile(filepath.Join("testdata", "scanpathdrop", "d", f))
		if err != nil {
			t.Fatal(err)
		}
		files[f] = string(b)
	}
	e := engineForTest(t)
	e.Limits.MaxCallWork = 1
	if listed, _ := sendFileLinesWith(t, e, files); listed == 0 {
		t.Errorf("listed %d, want listed", listed)
	}
}
