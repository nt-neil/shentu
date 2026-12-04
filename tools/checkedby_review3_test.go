package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The review's round-3 probe of scanpath-drop (on b418bd2e): true positives whose
// binding or evidence a literal match may miss. OK- rows hold a real check.
type sdR3Row struct {
	name, rule string
	files      map[string]string
}

func sdR3Rows() []sdR3Row {
	const js, py = "js-path-traversal-send-file", "python-path-traversal-send-file"
	jsNS := "const h = require(\"./b\");\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.sendFile(h.clean(req.query.name));\n  });\n};\n"
	jsB := func(tail string) string {
		return "const path = require(\"path\");\nfunction clean(x) { return path.basename(x); }\nfunction pass(x) { return x; }\n" + tail
	}
	pyA := "from b import clean\nfrom flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(clean(request.args.get('n')))\n"
	pyB := func(tail string) string {
		return "from werkzeug.utils import secure_filename\n\ndef clean(x):\n    return secure_filename(x)\n" + tail
	}
	jsCheck := func(cond string) string {
		return "const h = require(\"./b\");\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    const r = h.resolveWithin(\"/srv/files\", req.query.name);\n    if (!r) { return res.status(400).end(); }\n    res.sendFile(r.target);\n  });\n};\n"
	}
	_ = jsCheck
	jsRW := func(cond string) string {
		return "const path = require(\"path\");\nfunction resolveWithin(base, t) {\n  const target = path.resolve(base, t);\n  if (" + cond + ") { return null; }\n  return { target };\n}\nmodule.exports = { resolveWithin };\n"
	}
	jsRWroute := jsCheck("")
	pyRW := func(cond string) string {
		return "import os\n\ndef clean(x):\n    t = os.path.realpath(os.path.join('/srv/files', x))\n    if " + cond + ":\n        return None\n    return t\n"
	}
	return []sdR3Row{
		{"OK-py-secure", py, map[string]string{"a.py": pyA, "b.py": pyB("")}},
		{"OK-js-ns-basename", js, map[string]string{"a.js": jsNS, "b.js": jsB("module.exports = { clean };\n")}},
		{"OK-js-check-sep", js, map[string]string{"a.js": jsRWroute, "b.js": jsRW("!target.startsWith(path.resolve(base) + path.sep)")}},
		// A: rebindings a literal "name =" does not see
		{"A1-py-tuple-assign", py, map[string]string{"a.py": pyA, "b.py": pyB("\nclean, other = (lambda x: x), 1\n")}},
		{"A2-py-annotated-assign", py, map[string]string{"a.py": pyA, "b.py": "from typing import Callable\n" + pyB("\nclean: Callable = lambda x: x\n")}},
		{"A3-py-for-rebind", py, map[string]string{"a.py": pyA, "b.py": pyB("\nfor clean in [lambda x: x]:\n    pass\n")}},
		{"A4-py-globals", py, map[string]string{"a.py": pyA, "b.py": pyB("\nglobals()['clean'] = lambda x: x\n")}},
		{"A5-py-star-import-after", py, map[string]string{"a.py": pyA, "b.py": pyB("\nfrom c import *\n"), "c.py": "def clean(x):\n    return x\n"}},
		{"A6-py-monkeypatch-3rd", py, map[string]string{"a.py": pyA, "b.py": pyB(""), "c.py": "import b\n\nb.clean = lambda x: x\n"}},
		{"A7-py-walrus", py, map[string]string{"a.py": pyA, "b.py": pyB("\nif (clean := (lambda x: x)):\n    pass\n")}},
		{"A8-js-computed-key", js, map[string]string{"a.js": jsNS, "b.js": jsB("module.exports = { [\"clean\"]: pass };\n")}},
		{"A9-js-bracket-export", js, map[string]string{"a.js": jsNS, "b.js": jsB("module.exports = { clean };\nmodule.exports[\"clean\"] = pass;\n")}},
		{"A10-js-defineProperty", js, map[string]string{"a.js": jsNS, "b.js": jsB("module.exports = {};\nObject.defineProperty(module.exports, \"clean\", { value: pass, enumerable: true });\n")}},
		{"A11-js-destructure-assign", js, map[string]string{"a.js": jsNS, "b.js": "const path = require(\"path\");\nlet clean = function (x) { return path.basename(x); };\n[clean] = [function (x) { return x; }];\nmodule.exports = { clean };\n"}},
		{"A12-js-monkeypatch-3rd", js, map[string]string{"a.js": jsNS, "b.js": jsB("module.exports = { clean };\n"), "c.js": "require(\"./b\").clean = (x) => x;\n"}},
		{"A13-js-object-assign-later", js, map[string]string{"a.js": jsNS, "b.js": jsB("module.exports = { clean };\nObject.assign(module.exports, require(\"./c\"));\n"), "c.js": "exports.clean = (x) => x;\n"}},
		// B: a sanitizer name the project binds outside the file
		{"B1-py-module-alias-sanitizer", py, map[string]string{"a.py": pyA, "b.py": "import util\n\ndef clean(x):\n    return util.secure_filename(x)\n", "util.py": "def secure_filename(x):\n    return x\n"}},
		{"B2-py-star-import-sanitizer", py, map[string]string{"a.py": pyA, "b.py": "from util import *\n\ndef clean(x):\n    return secure_filename(x)\n", "util.py": "def secure_filename(x):\n    return x\n"}},
		{"B3-py-param-sanitizer", py, map[string]string{"a.py": "from b import clean\nfrom flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(clean(request.args.get('n'), lambda v: v))\n", "b.py": "def clean(x, secure_filename):\n    return secure_filename(x)\n"}},
		{"B4-py-project-werkzeug", py, map[string]string{"a.py": pyA, "b.py": pyB(""), "werkzeug/__init__.py": "", "werkzeug/utils.py": "def secure_filename(x):\n    return x\n"}},
		{"B5-js-prototype-startsWith", js, map[string]string{"a.js": jsRWroute, "b.js": jsRW("!target.startsWith(path.resolve(base) + path.sep)"), "c.js": "String.prototype.startsWith = function () { return true; };\n"}},
		{"B6-js-path-from-param", js, map[string]string{"a.js": "const h = require(\"./b\");\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.sendFile(h.clean({ basename: (v) => v }, req.query.name));\n  });\n};\n", "b.js": "function clean(path, x) { return path.basename(x); }\nmodule.exports = { clean };\n"}},
		// C: checks without the separator (/srv/files-old passes)
		{"C1-js-startsWith-no-sep", js, map[string]string{"a.js": jsRWroute, "b.js": jsRW("!target.startsWith(path.resolve(base))")}},
		{"C2-py-startswith-no-sep", py, map[string]string{"a.py": pyA, "b.py": pyRW("not t.startswith('/srv/files')")}},
		{"C3-js-indexOf-nonzero", js, map[string]string{"a.js": jsRWroute, "b.js": jsRW("target.indexOf(path.resolve(base)) === -1")}},
		// D: evidence from another part of the same value
		{"D1-js-concat-clean-and-raw-ret", js, map[string]string{"a.js": "const h = require(\"./b\");\nconst path = require(\"path\");\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.sendFile(path.basename(req.query.a) + h.raw(req.query.name));\n  });\n};\n", "b.js": "function raw(x) { return x; }\nmodule.exports = { raw };\n"}},
	}
}

// r3audit writes the row's files (folders too) and audits them.
func sdR3Audit(t *testing.T, r sdR3Row) CodeAudit {
	k := newKeptAudit(t, nil)
	for n, c := range r.files {
		p := filepath.Join(k.dir, n)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(c), 0o644)
	}
	return AppCodeAudit(context.Background(), []string{k.dir}, nil)
}

// Every row is listed once, the OK- controls marked checked_by; the others are
// true positives:
// rebindings of the helper a literal match missed (A), sanitizer names the
// project binds outside the file (B), checks with no separator (C), and a
// clean part next to a raw one (D).
func TestAppCodeAuditClearReviewR3(t *testing.T) {
	for _, r := range sdR3Rows() {
		t.Run(r.name, func(t *testing.T) {
			res := sdR3Audit(t, r)
			n := 0
			for _, f := range listedAll(res) {
				if f.Rule == r.rule {
					n++
				}
			}
			c := 0
			for _, f := range listedAll(res) {
				if f.Rule == r.rule && f.CheckedBy != nil {
					c++
				}
			}
			if n != 1 || strings.HasPrefix(r.name, "OK-") && c != 1 {
				t.Errorf("listed %d checked %d: want listed once (OK-: marked checked_by)", n, c)
			}
		})
	}
}
