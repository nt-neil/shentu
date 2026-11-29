package engine

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// auditPathCleared is auditPath (the product path) with ClearByCalls: a
// finding of the file on its own that the project's pass over it cleared is
// left out, as app_code_audit leaves it out.
func auditPathCleared(t *testing.T, e *Engine, pr *Project, path string, src []byte) (kept []Finding, cleared []Cleared) {
	t.Helper()
	own, _, err := e.ScanTimed(LangOf(path), path, src)
	if err != nil && !errors.Is(err, ErrCalls) {
		t.Fatal(err)
	}
	part, err := pr.ScanCallsPart(path, src, nil)
	if err != nil && !errors.Is(err, ErrCalls) {
		t.Fatal(err)
	}
	own, cleared = ClearByCalls(own, part, nil)
	seen := map[string]bool{}
	for _, f := range append(own, part.Found...) {
		if k := f.RuleID + "\x00" + f.Path + "\x00" + strconv.Itoa(f.Line); !seen[k] {
			seen[k] = true
			kept = append(kept, f)
		}
	}
	return kept, cleared
}

func sendFileLines(t *testing.T, files map[string]string) (kept, cleared int) {
	t.Helper()
	return sendFileLinesWith(t, engineForTest(t), files)
}

func sendFileLinesWith(t *testing.T, e *Engine, files map[string]string) (kept, cleared int) {
	t.Helper()
	var paths []string
	for p := range files {
		paths = append(paths, p)
	}
	pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(files[p]), nil }, ProjectOptions{})
	for _, p := range paths {
		k, c := auditPathCleared(t, e, pr, p, []byte(files[p]))
		for _, f := range taintOnly(k) {
			if f.RuleID == "js-path-traversal-send-file" {
				kept++
			}
		}
		for _, f := range c {
			if f.RuleID == "js-path-traversal-send-file" {
				cleared++
			}
		}
	}
	return kept, cleared
}

// destructuredRequireFollowed: a value returned through const { f } =
// require("./h") reaches the caller (call-path).
const destructuredRequireFollowed = false

// A helper in another file that checks the path clears the finding of the
// route's file scanned on its own; one that does not, or a check that does
// not hold, keeps it.
func TestClearByCallsFixtures(t *testing.T) {
	for _, c := range []struct {
		dir  string
		want bool // reported
	}{
		{"a", true},  // destructured require, the helper checks nothing (needs call-path: before it the call's value is lost, nothing is reported)
		{"b", false}, // destructured require, the helper refuses .. and absolute paths
		{"c", true},  // namespace require, the helper checks nothing
		{"d", false}, // namespace require, the helper refuses .. and absolute paths
	} {
		t.Run(c.dir, func(t *testing.T) {
			if c.dir == "a" && !destructuredRequireFollowed {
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
			kept, cleared := sendFileLines(t, files)
			t.Logf("kept %d cleared %d", kept, cleared)
			if (kept > 0) != c.want {
				t.Errorf("reported %v (kept %d, cleared %d), want %v", kept > 0, kept, cleared, c.want)
			}
		})
	}
}

func TestClearByCallsKeeps(t *testing.T) {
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
		want  bool // reported
	}{
		{"the checked helper (cleared)", map[string]string{"helper.js": checked, "route.js": route("    const r = h.resolveWithin(BASE, req.query.name);\n    if (!r) { return res.status(400).end(); }\n    res.sendFile(r.target);\n")}, false},
		{"two paths to one line, one of them straight from the request", map[string]string{"helper.js": checked, "route.js": route("    const r = h.resolveWithin(BASE, req.query.name);\n    if (!r) { return res.status(400).end(); }\n    res.sendFile(req.query.raw ? req.query.raw : r.target);\n")}, true},
		{"a helper with a return that skips the check", map[string]string{"helper.js": helper("  const b = path.resolve(base);\n  const target = path.resolve(b, t);\n  if (mode === 'raw') { return { target };\n  }\n  if (path.relative(b, target).startsWith('..')) { return null; }\n  return { target };\n"), "route.js": route("    const r = h.resolveWithin(BASE, req.query.name, req.query.mode);\n    if (!r) { return res.status(400).end(); }\n    res.sendFile(r.target);\n")}, true},
		{"a check on one branch only", map[string]string{"helper.js": helper("  const b = path.resolve(base);\n  const target = path.resolve(b, t);\n  if (mode) {\n    if (path.relative(b, target).startsWith('..')) { return null; }\n  }\n  return { target };\n"), "route.js": route("    const r = h.resolveWithin(BASE, req.query.name, req.query.mode);\n    if (!r) { return res.status(400).end(); }\n    res.sendFile(r.target);\n")}, true},
		{"a check only logged", map[string]string{"helper.js": helper("  const b = path.resolve(base);\n  const target = path.resolve(b, t);\n  if (path.relative(b, target).startsWith('..')) { console.log('outside'); }\n  return { target };\n"), "route.js": route("    const r = h.resolveWithin(BASE, req.query.name);\n    res.sendFile(r.target);\n")}, true},
		{"another variable checked", map[string]string{"helper.js": helper("  const b = path.resolve(base);\n  const target = path.resolve(b, t);\n  const other = path.resolve(b, 'x');\n  if (path.relative(b, other).startsWith('..')) { return null; }\n  return { target };\n"), "route.js": route("    const r = h.resolveWithin(BASE, req.query.name);\n    res.sendFile(r.target);\n")}, true},
		{"startsWith(base) with no separator", map[string]string{"helper.js": helper("  const b = path.resolve(base);\n  const target = path.resolve(b, t);\n  if (!target.startsWith(b)) { return null; }\n  return { target };\n"), "route.js": route("    const r = h.resolveWithin(BASE, req.query.name);\n    if (!r) { return res.status(400).end(); }\n    res.sendFile(r.target);\n")}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			kept, cleared := sendFileLines(t, c.files)
			t.Logf("kept %d cleared %d", kept, cleared)
			if (kept > 0) != c.want {
				t.Errorf("reported %v (kept %d, cleared %d), want %v", kept > 0, kept, cleared, c.want)
			}
		})
	}
}

// ClearByCalls clears only what every condition allows.
func TestClearByCallsConditions(t *testing.T) {
	proof := []Evidence{{Rule: "r", Path: "a.js", Line: 7, By: Stop{Path: "h.js", Line: 3, Rule: "r", Kind: "check"}}}
	own := func(p string, unf bool, tier string) []Finding {
		return []Finding{{RuleID: "r", Path: p, Line: 7, Unfollowed: unf, Tier: tier}}
	}
	part := func(complete bool, found ...Finding) CallsPart {
		p := CallsPart{Found: found, Evidence: proof}
		if complete {
			p.Complete = []string{"r"}
		}
		return p
	}
	for _, c := range []struct {
		name    string
		own     []Finding
		part    CallsPart
		cleared bool
	}{
		{"all conditions hold", own("a.js", true, "info"), part(true), true},
		{"the pass reports the key too", own("a.js", true, "info"), part(true, Finding{RuleID: "r", Path: "a.js", Line: 7}), false},
		{"the pass reports it under another spelling of the path", own(`src\A.js`, true, "info"), part(true, Finding{RuleID: "r", Path: "./src/a.js", Line: 7}), false},
		{"the pass reports it under a path with ..", own("src/a.js", true, "info"), part(true, Finding{RuleID: "r", Path: "src/x/../a.js", Line: 7}), false},
		{"the rule not complete", own("a.js", true, "info"), part(false), false},
		{"a value not only weak", own("a.js", false, "info"), part(true), false},
		{"a reference rule", own("a.js", true, "reference"), part(true), false},
		{"no evidence", own("a.js", true, "info"), CallsPart{Complete: []string{"r"}}, false},
		{"evidence of another line", own("a.js", true, "info"), CallsPart{Complete: []string{"r"}, Evidence: []Evidence{{Rule: "r", Path: "a.js", Line: 8}}}, false},
		{"evidence of another rule", own("a.js", true, "info"), CallsPart{Complete: []string{"r"}, Evidence: []Evidence{{Rule: "q", Path: "a.js", Line: 7}}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, cl := ClearByCalls(c.own, c.part, nil)
			if (len(cl) > 0) != c.cleared {
				t.Errorf("cleared %v, want %v", len(cl) > 0, c.cleared)
			}
		})
	}
}

// A rule whose calls a cap cut short is not Complete: the finding of the file
// on its own stays, though the check is the one that clears it uncut.
func TestClearByCallsCutKeeps(t *testing.T) {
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
	if kept, cleared := sendFileLinesWith(t, e, files); kept == 0 || cleared != 0 {
		t.Errorf("kept %d cleared %d, want kept", kept, cleared)
	}
}
