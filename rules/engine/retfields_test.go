package engine

import (
	"sort"
	"strings"
	"testing"
)

// retHelper is a JavaScript helper that checks the path it builds and
// returns it with the input it was given: { full, target }.
func retHelper(ret string) string {
	return "const path = require(\"path\");\n\nfunction resolveWithin(baseDir, target) {\n  const base = path.resolve(baseDir);\n" +
		"  const full = path.resolve(base, target);\n  const rel = path.relative(base, full);\n" +
		"  if (rel.startsWith(\"..\") || path.isAbsolute(rel)) {\n    return null;\n  }\n  return " + ret + ";\n}\n"
}

// retRoute is a route that sends what use makes of r = resolveWithin(...).
func retRoute(call, use string) string {
	return "module.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    " + call +
		"\n    if (!r) {\n      return res.status(400).end();\n    }\n    res.sendFile(" + use + ");\n  });\n};\n"
}

// TestReturnedObjectKeys: a caller reading one key of the object literal a
// helper returns gets what that key holds, not what the other keys hold.
func TestReturnedObjectKeys(t *testing.T) {
	e := engineForTest(t)
	call := "const r = resolveWithin(\"/srv\", req.query.name);"
	rows := []struct {
		name string
		src  string
		want bool
	}{
		{"r.full: the checked path", retHelper("{ full, target }") + retRoute(call, "r.full"), false},
		{"r.full with a key: value pair", retHelper("{ full: full, target: target }") + retRoute(call, "r.full"), false},
		{"r.target: the input", retHelper("{ full, target }") + retRoute(call, "r.target"), true},
		{"destructured full", retHelper("{ full, target }") + retRoute("const { full, target } = resolveWithin(\"/srv\", req.query.name); const r = full;", "full"), false},
		{"destructured target", retHelper("{ full, target }") + retRoute("const { full, target } = resolveWithin(\"/srv\", req.query.name); const r = full;", "target"), true},
		{"destructured under another name", retHelper("{ full, target }") + retRoute("const { full: p } = resolveWithin(\"/srv\", req.query.name); const r = p;", "p"), false},
		{"the call's key read at once: .full", retHelper("{ full, target }") + retRoute("const r = 1;", "resolveWithin(\"/srv\", req.query.name).full"), false},
		{"the call's key read at once: .target", retHelper("{ full, target }") + retRoute("const r = 1;", "resolveWithin(\"/srv\", req.query.name).target"), true},
		{"a key the literal does not have", retHelper("{ full, target }") + retRoute(call, "r.other"), true},
		{"r whole", retHelper("{ full, target }") + retRoute(call, "r"), true},
		{"r.full written again with input", retHelper("{ full, target }") + retRoute(strings.Replace(call, "const", "let", 1)+" r.full = req.query.name;", "r.full"), true},
		{"r made again", retHelper("{ full, target }") + retRoute(strings.Replace(call, "const", "let", 1)+" r = { full: req.query.name };", "r.full"), true},
		{"another return gives the input itself", strings.Replace(retHelper("{ full, target }"), "    return null;", "    return target;", 1) + retRoute(call, "r.full"), true},
		{"a spread in the literal", retHelper("{ ...{ full: target }, full }") + retRoute(call, "r.full"), true},
		{"a computed key", retHelper("{ [target]: target, full }") + retRoute(call, "r.full"), true},
		{"the key holds the input", retHelper("{ full: target }") + retRoute(call, "r.full"), true},
		{"no helper: the input itself", retRoute("const r = req.query.name;", "r"), true},
		{"a quoted key written as a name", retHelper("{ \"full\": full, target }") + retRoute(call, "r.full"), false},
		{"tested with && before the read", retHelper("{ full, target }") + retRoute(call+" if (r && r.full) { res.sendFile(r.full); }", "r.full"), false},
		// r reaches code the state does not follow: r.full is the whole value again
		{"r passed to a function first", retHelper("{ full, target }") + retRoute(call+" fill(r);", "r.full"), true},
		{"r aliased, the alias written", retHelper("{ full, target }") + retRoute(call+" const q = r; q.full = req.query.name;", "r.full"), true},
		{"r aliased through ||", retHelper("{ full, target }") + retRoute(call+" const q = r || {}; q.full = req.query.name;", "r.full"), true},
		{"Object.assign(r, ...)", retHelper("{ full, target }") + retRoute(call+" Object.assign(r, { full: req.query.name });", "r.full"), true},
		{"a method of r called", retHelper("{ full, target }") + retRoute(call+" r.full.concat(req.query.name);", "r.full"), true},
		{"r made again in a closure", retHelper("{ full, target }") + retRoute(strings.Replace(call, "const", "let", 1)+" req.on(\"data\", () => { r = { full: req.query.name }; });", "r.full"), true},
		{"r.full written in a closure", retHelper("{ full, target }") + retRoute(call+" req.on(\"data\", () => { r.full = req.query.name; });", "r.full"), true},
		{"a key holding a function", retHelper("{ full, target, get: () => target }") + retRoute(call, "r.full"), true},
		{"a quoted key that is no name", retHelper("{ full, \"a.b\": target }") + retRoute(call, "r.full"), true},
	}
	for _, c := range rows {
		fs, _, err := e.ScanTimed(LangOf("app.js"), "app.js", []byte(c.src))
		if err != nil {
			t.Fatal(err)
		}
		got := false
		for _, f := range taintOnly(fs) {
			got = got || strings.Contains(f.RuleID, "path-traversal")
		}
		if got != c.want {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.want)
		}
	}
}

// TestReturnedObjectKeysAcrossFiles: the same through a helper in another
// file of the project. The file on its own does not read the helper (its
// finding stays); the project's pass sees the checked key and marks it.
func TestReturnedObjectKeysAcrossFiles(t *testing.T) {
	e := engineForTest(t)
	helper := retHelper("{ resolvedTarget: full, normalized: target }") + "\nmodule.exports = { resolveWithin };\n"
	app := func(use string) string {
		return "const { resolveWithin } = require(\"./path-helper\");\n\n" + retRoute("const r = resolveWithin(\"/srv\", req.query.name);", use)
	}
	rows := []struct {
		name          string
		use           string
		marked, plain int // path-traversal findings with and without CheckedBy
	}{
		{"r.resolvedTarget: checked in the helper", "r.resolvedTarget", 1, 0},
		{"r.normalized: the input", "r.normalized", 0, 1},
	}
	for _, c := range rows {
		files := map[string]string{"app.js": app(c.use), "path-helper.js": helper}
		var paths []string
		for p := range files {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		pr := e.NewProject(paths, func(x string) ([]byte, error) { return []byte(files[x]), nil }, ProjectOptions{})
		marked, plain := 0, 0
		for _, f := range taintOnly(auditPathChecked(t, e, pr, "app.js", []byte(files["app.js"]))) {
			if !strings.Contains(f.RuleID, "path-traversal") {
				continue
			}
			if f.CheckedBy != nil {
				marked++
			} else {
				plain++
			}
		}
		if marked != c.marked || plain != c.plain {
			t.Errorf("%s: %d marked, %d unmarked; want %d, %d", c.name, marked, plain, c.marked, c.plain)
		}
	}
}
