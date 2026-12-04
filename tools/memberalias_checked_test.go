package tools

import (
	"context"
	"path/filepath"
	"testing"
)

// With the cross-file check annotation (#318) and member aliases (#324): a row
// whose file can rebind the alias or its module is reported with no
// checked_by, since the call is not followed into b.js; an alias the file
// cannot rebind is followed, and b.js's check marks it.
func TestMemberAliasReboundNotChecked(t *testing.T) {
	const rule = "js-path-traversal-send-file"
	b := "const path = require(\"path\");\nfunction f(x) { return path.basename(x); }\nmodule.exports = { f };\n"
	route := func(pre, inner string) string {
		return pre + "\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    " + inner + "\n    res.sendFile(f(req.query.n));\n  });\n};\n"
	}
	for _, r := range memberAliasAuditRows(route) {
		t.Run(r.name, func(t *testing.T) {
			k := newKeptAudit(t, map[string]string{"a.js": r.a, "b.js": b})
			n, checked := 0, 0
			for _, f := range listedAll(AppCodeAudit(context.Background(), []string{k.dir}, nil)) {
				if f.Rule == rule && filepath.Base(f.Path) == "a.js" {
					n++
					if f.CheckedBy != nil {
						checked++
					}
				}
			}
			switch {
			case n == 0:
				t.Errorf("not reported")
			case r.rebound && checked > 0:
				t.Errorf("reported with checked_by (%d of %d), want none", checked, n)
			case !r.rebound && checked == 0:
				t.Errorf("reported with no checked_by, want b.js's check")
			}
		})
	}
}
