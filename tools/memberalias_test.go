package tools

import (
	"context"
	"path/filepath"
	"testing"
)

// The ways a file can make a member alias another function (review S-324-1),
// on the product path: b.js's f checks the path, a.js calls f. Every row is
// reported; where the file can rebind f or the module, the call is not
// followed into b.js (rules/engine TestJSMemberAliasRebound), so no check of
// b.js is read as this call's.
func TestMemberAliasReboundReported(t *testing.T) {
	const rule = "js-path-traversal-send-file"
	b := "const path = require(\"path\");\nfunction f(x) { return path.basename(x); }\nmodule.exports = { f };\n"
	route := func(pre, inner string) string {
		return pre + "\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    " + inner + "\n    res.sendFile(f(req.query.n));\n  });\n};\n"
	}
	for _, r := range memberAliasAuditRows(route) {
		t.Run(r.name, func(t *testing.T) {
			k := newKeptAudit(t, map[string]string{"a.js": r.a, "b.js": b})
			n := 0
			for _, f := range listedAll(AppCodeAudit(context.Background(), []string{k.dir}, nil)) {
				if f.Rule == rule && filepath.Base(f.Path) == "a.js" {
					n++
				}
			}
			if n == 0 {
				t.Errorf("not reported")
			}
		})
	}
}

type memberAliasAuditRow struct {
	name, a string
	rebound bool // the file can make f another function at run time
}

func memberAliasAuditRows(route func(pre, inner string) string) []memberAliasAuditRow {
	return []memberAliasAuditRow{
		{"member alias", route("const h = require(\"./b\");\nconst f = h.f;", ""), false},
		{"destructured alias", route("const h = require(\"./b\");\nconst { f } = h;", ""), false},
		{"member of require()", route("const f = require(\"./b\").f;", ""), false},
		{"let, assigned again", route("const h = require(\"./b\");\nlet f = h.f;\nf = (x) => x;", ""), true},
		{"let destructured, assigned again", route("const h = require(\"./b\");\nlet { f } = h;\nf = (x) => x;", ""), true},
		{"var, assigned in another function", route("const h = require(\"./b\");\nvar f = h.f;\nfunction reset() { f = (x) => x; }\nreset();", ""), true},
		{"shadowed in a block", route("const h = require(\"./b\");\nconst f = h.f;", "const f = (x) => x;"), true},
		{"a parameter shadows the module", "const h = require(\"./b\");\nfunction mk(h) {\n  const f = h.f;\n  return function (req, res) {\n    res.sendFile(f(req.query.n));\n  };\n}\nmodule.exports = function (app) {\n  app.get(\"/f\", mk(h));\n};\n", true},
		{"the alias in another scope", "const h = require(\"./b\");\nfunction other() {\n  const f = h.f;\n  return f;\n}\nconst f = (x) => x;\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.sendFile(f(req.query.n));\n  });\n};\n", true},
		{"the module's member assigned before", route("const h = require(\"./b\");\nh.f = (x) => x;\nconst f = h.f;", ""), true},
		{"the module assigned again", route("let h = require(\"./b\");\nh = { f: (x) => x };\nconst f = h.f;", ""), true},
	}
}
