package tools

import (
	"context"
	"path/filepath"
	"testing"
)

// A member alias (const f = b.f) whose member another file of the project
// may write (S-324-2): the finding stays, with no checked_by, since b.js's
// check is not surely the one that runs. Files have no order, so a write in
// any file counts. A write on another module, or a file's own exports, does
// not. Every row is reported once: only the annotation changes.
func TestMemberAliasWrittenElsewhere(t *testing.T) {
	const rule = "js-path-traversal-send-file"
	b := "const path = require(\"path\");\nfunction f(x) { return path.basename(x); }\nmodule.exports = { f };\n"
	route := "\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.sendFile(f(req.query.n));\n  });\n};\n"
	alias := "const b = require('./b');\nconst f = b.f;" + route
	for _, r := range []struct {
		name    string
		files   map[string]string
		checked bool
	}{
		// b.js's check stands: checked_by
		{"nothing writes f", map[string]string{"a.js": alias, "b.js": b}, true},
		{"b.js itself writes exports.f", map[string]string{"a.js": alias, "b.js": "const path = require(\"path\");\nexports.f = (x) => path.basename(x);\n"}, true},
		{"another module's f written", map[string]string{"a.js": alias, "b.js": b, "o.js": "exports.f = (s) => s;\n", "c.js": "require('./o').f = (s) => s;\n"}, true},
		{"another file's own exports.f", map[string]string{"a.js": alias, "b.js": b, "c.js": "exports.f = (s) => s;\n"}, true},
		{"another file's own module.exports.f", map[string]string{"a.js": alias, "b.js": b, "c.js": "module.exports.f = (s) => s;\n"}, true},
		// f may be rewritten: no checked_by (checked_by on integ f5d4f782)
		{"a third file writes require('./b').f", map[string]string{"a.js": alias, "b.js": b, "c.js": "require('./b').f = (s) => s;\n"}, false},
		{"a third file writes require('./b.js').f", map[string]string{"a.js": alias, "b.js": b, "c.js": "require('./b.js').f = (s) => s;\n"}, false},
		{"a third file writes through its handle", map[string]string{"a.js": alias, "b.js": b, "c.js": "const m = require('./b');\nm.f = (s) => s;\n"}, false},
		{"a third file writes f on an unknown object", map[string]string{"a.js": alias, "b.js": b, "c.js": "function g(o) { o.f = (s) => s; }\nmodule.exports = { g };\n"}, false},
		{"a file read after the alias writes it", map[string]string{"a.js": alias, "b.js": b, "z.js": "require('./b')['f'] = (s) => s;\n"}, false},
		{"require('./b').f alias, a third file writes it", map[string]string{"a.js": "const f = require('./b').f;" + route, "b.js": b, "c.js": "require('./b.js').f = (s) => s;\n"}, false},
		// as on integ
		{"the same file writes it through another specifier", map[string]string{"a.js": "const b = require('./b');\nconst f = b.f;\nconst b2 = require('./b.js');\nb2.f = (s) => s;" + route, "b.js": b}, false},
		// review 1 of #338 (N-338-1): any use of the module object but reading
		// or calling a member counts (fail closed)
		{"Object.assign on the module", map[string]string{"a.js": alias, "b.js": b, "c.js": "Object.assign(require('./b'), { f: (s) => s });\n"}, false},
		{"Object.defineProperty on the module", map[string]string{"a.js": alias, "b.js": b, "c.js": "Object.defineProperty(require('./b'), 'f', { value: (s) => s });\n"}, false},
		{"Reflect.set on the module", map[string]string{"a.js": alias, "b.js": b, "c.js": "Reflect.set(require('./b'), 'f', (s) => s);\n"}, false},
		{"an object destructuring target", map[string]string{"a.js": alias, "b.js": b, "c.js": "const m = require('./b');\n({ f: m.f } = { f: (s) => s });\n"}, false},
		{"an array destructuring target", map[string]string{"a.js": alias, "b.js": b, "c.js": "const m = require('./b');\n[m.f] = [(s) => s];\n"}, false},
		{"a computed key", map[string]string{"a.js": alias, "b.js": b, "c.js": "const m = require('./b');\nconst k = 'f';\nm[k] = (s) => s;\n"}, false},
		{"&&= on the member", map[string]string{"a.js": alias, "b.js": b, "c.js": "const m = require('./b');\nm.f &&= (s) => s;\n"}, false},
		{"the re-export's target writes it through require", map[string]string{"a.js": alias, "b.js": "module.exports = require('./impl');\n", "impl.js": b + "require('./impl').f = (s) => s;\n"}, false},
	} {
		t.Run(r.name, func(t *testing.T) {
			k := newKeptAudit(t, r.files)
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
			case n != 1:
				t.Errorf("reported %d times, want 1", n)
			case r.checked && checked == 0:
				t.Errorf("no checked_by, want b.js's check")
			case !r.checked && checked > 0:
				t.Errorf("checked_by, want none")
			}
		})
	}
}
