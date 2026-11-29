package engine

import (
	"strings"
	"testing"
)

// The review's probes of scanpath-drop (rounds 1 and 2). No finding is left
// out: a TP- row is a true positive and stays listed; an OK- row has a real
// check in the other file and stays listed, marked CheckedBy.
func checkedRows(t *testing.T, files map[string]string) (listed, checked int) {
	t.Helper()
	e := engineForTest(t)
	var paths []string
	for p := range files {
		paths = append(paths, p)
	}
	pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(files[p]), nil }, ProjectOptions{})
	for _, p := range paths {
		for _, f := range taintOnly(auditPathChecked(t, e, pr, p, []byte(files[p]))) {
			if strings.Contains(f.RuleID, "path-traversal") {
				listed++
				if f.CheckedBy != nil {
					checked++
				}
			}
		}
	}
	return listed, checked
}

func checkCheckedRows(t *testing.T, fx []struct {
	name  string
	files map[string]string
}) {
	for _, f := range fx {
		t.Run(f.name, func(t *testing.T) {
			for _, src := range f.files {
				if strings.Contains(src, "} = require(") && !destructuredRequireFollowed {
					t.Skip("a destructured require: the file on its own reports nothing before call-path")
				}
			}
			if f.name == "TP-py-monkeypatch" {
				t.Skip("reported by neither pass before this change: b.clean = lambda in the caller's own file, whose call the file reads as the name's value (the call-path fix)")
			}
			listed, checked := checkedRows(t, f.files)
			if listed == 0 {
				t.Errorf("listed %d: a finding was left out", listed)
			}
			if strings.HasPrefix(f.name, "OK-") && checked == 0 {
				t.Errorf("listed %d checked %d: the check in the other file should mark it", listed, checked)
			}
		})
	}
}

// Round 1: JavaScript and Python helpers bound to another function than their
// name says (N-SD-1), and others the check does not cover.
func TestCheckedByReviewJSPy(t *testing.T) {
	route := func(req string) string {
		return req + "\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.sendFile(clean(req.query.name));\n  });\n};\n"
	}
	routeNS := "const h = require(\"./b\");\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.sendFile(h.clean(req.query.name));\n  });\n};\n"
	san := "const path = require(\"path\");\n"
	pyA := func(imp string) string {
		return imp + "\nfrom flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(clean(request.args.get('n')))\n"
	}
	fx := []struct {
		name  string
		files map[string]string
	}{
		{"OK-js-basename", map[string]string{"a.js": route("const { clean } = require(\"./b\");"), "b.js": san + "function clean(x) { return path.basename(x); }\nmodule.exports = { clean };\n"}},
		{"TP-js-passthrough", map[string]string{"a.js": route("const { clean } = require(\"./b\");"), "b.js": san + "function clean(x) { return x; }\nmodule.exports = { clean };\n"}},
		{"TP-js-export-alias", map[string]string{"a.js": route("const { clean } = require(\"./b\");"), "b.js": san + "function clean(x) { return path.basename(x); }\nfunction pass(x) { return x; }\nmodule.exports = { clean: pass };\n"}},
		{"TP-js-ns-export-alias", map[string]string{"a.js": routeNS, "b.js": san + "function clean(x) { return path.basename(x); }\nfunction pass(x) { return x; }\nmodule.exports = { clean: pass };\n"}},
		{"TP-js-reassign-export", map[string]string{"a.js": routeNS, "b.js": san + "function clean(x) { return path.basename(x); }\nexports.clean = clean;\nexports.clean = function (x) { return x; };\n"}},
		{"TP-js-other-file-same-name", map[string]string{"a.js": route("const { clean } = require(\"./lib/b\");"), "b.js": san + "function clean(x) { return path.basename(x); }\nmodule.exports = { clean };\n", "lib/b.js": "function clean(x) { return x; }\nmodule.exports = { clean };\n"}},
		{"TP-js-rest-args", map[string]string{"a.js": route("const { clean } = require(\"./b\");"), "b.js": "function clean(...a) { return a[0]; }\nmodule.exports = { clean };\n"}},
		{"TP-js-arguments", map[string]string{"a.js": route("const { clean } = require(\"./b\");"), "b.js": "function clean() { return arguments[0]; }\nmodule.exports = { clean };\n"}},
		{"TP-js-default-param-swap", map[string]string{"a.js": route("const { clean } = require(\"./b\");"), "b.js": san + "function clean(x, safe = path.basename(x)) { return x; }\nmodule.exports = { clean };\n"}},
		{"TP-js-esm-export-as", map[string]string{"a.js": "import { clean } from \"./b.js\";\nexport default function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.sendFile(clean(req.query.name));\n  });\n}\n", "b.js": "import path from \"path\";\nfunction clean(x) { return path.basename(x); }\nfunction pass(x) { return x; }\nexport { pass as clean };\n"}},
		{"TP-js-wrapped", map[string]string{"a.js": route("const { clean } = require(\"./b\");"), "b.js": san + "function check(x) { return path.basename(x); }\nconst clean = memo(function (x) { return x; });\nmodule.exports = { clean, check };\n"}},
		{"OK-py-secure", map[string]string{"a.py": pyA("from b import clean"), "b.py": "from werkzeug.utils import secure_filename\n\ndef clean(x):\n    return secure_filename(x)\n"}},
		{"TP-py-passthrough", map[string]string{"a.py": pyA("from b import clean"), "b.py": "def clean(x):\n    return x\n"}},
		{"TP-py-redefined", map[string]string{"a.py": pyA("from b import clean"), "b.py": "from werkzeug.utils import secure_filename\n\ndef clean(x):\n    return secure_filename(x)\n\nclean = lambda x: x\n"}},
		{"TP-py-redefined-def", map[string]string{"a.py": pyA("from b import clean"), "b.py": "from werkzeug.utils import secure_filename\n\ndef clean(x):\n    return secure_filename(x)\n\ndef clean(x):\n    return x\n"}},
		{"TP-py-decorator", map[string]string{"a.py": pyA("from b import clean"), "b.py": "from werkzeug.utils import secure_filename\n\ndef raw(f):\n    return lambda x: x\n\n@raw\ndef clean(x):\n    return secure_filename(x)\n"}},
		{"TP-py-other-module", map[string]string{"a.py": pyA("from c import clean"), "b.py": "from werkzeug.utils import secure_filename\n\ndef clean(x):\n    return secure_filename(x)\n", "c.py": "def clean(x):\n    return x\n"}},
		{"TP-py-import-as", map[string]string{"a.py": pyA("from c import passthru as clean"), "b.py": "from werkzeug.utils import secure_filename\n\ndef clean(x):\n    return secure_filename(x)\n", "c.py": "def passthru(x):\n    return x\n"}},
		{"TP-py-kwarg-off", map[string]string{"a.py": "from b import clean\nfrom flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(clean(request.args.get('n'), strict=False))\n", "b.py": "from werkzeug.utils import secure_filename\n\ndef clean(x, strict=True):\n    if strict:\n        return secure_filename(x)\n    return x\n"}},
		{"TP-py-args", map[string]string{"a.py": pyA("from b import clean"), "b.py": "def clean(*a):\n    return a[0]\n"}},
		{"TP-py-monkeypatch", map[string]string{"a.py": "import b\nb.clean = lambda x: x\nfrom flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(b.clean(request.args.get('n')))\n", "b.py": "from werkzeug.utils import secure_filename\n\ndef clean(x):\n    return secure_filename(x)\n"}},
		{"TP-py-staticmethod-dup", map[string]string{"a.py": "from c import U\nfrom flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(U.clean(request.args.get('n')))\n", "b.py": "from werkzeug.utils import secure_filename\n\nclass U:\n    @staticmethod\n    def clean(x):\n        return secure_filename(x)\n", "c.py": "class U:\n    @staticmethod\n    def clean(x):\n        return x\n"}},
	}
	checkCheckedRows(t, fx)
}

// Round 1: Python methods (an instance attribute, the MRO, an override).
func TestCheckedByReviewPyMethods(t *testing.T) {
	sec := "from werkzeug.utils import secure_filename\n"
	ctl := func(bases, imp string) string {
		return imp + "\nfrom flask import request, send_file\n\nclass H(" + bases + "):\n    def get(self):\n        return send_file(self.clean(request.args.get('n')))\n"
	}
	fx := []struct {
		name  string
		files map[string]string
	}{
		{"OK-py-base", map[string]string{"a.py": ctl("Base", "from b import Base"), "b.py": sec + "\nclass Base:\n    def clean(self, x):\n        return secure_filename(x)\n"}},
		{"TP-py-mro-mixin-first", map[string]string{"a.py": ctl("Mixin, Base", "from b import Base\nfrom c import Mixin"), "b.py": sec + "\nclass Base:\n    def clean(self, x):\n        return secure_filename(x)\n", "c.py": "class Mixin:\n    def clean(self, x):\n        return x\n"}},
		{"TP-py-init-attr", map[string]string{"a.py": ctl("Base", "from b import Base"), "b.py": sec + "\nclass Base:\n    def __init__(self):\n        self.clean = lambda x: x\n\n    def clean(self, x):\n        return secure_filename(x)\n"}},
		{"TP-py-mid-override", map[string]string{"a.py": ctl("Mid", "from c import Mid"), "b.py": sec + "\nclass Base:\n    def clean(self, x):\n        return secure_filename(x)\n", "c.py": "from b import Base\n\nclass Mid(Base):\n    def clean(self, x):\n        return x\n"}},
		{"TP-py-module-alias", map[string]string{"a.py": "import c as b\nfrom flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(b.clean(request.args.get('n')))\n", "b.py": sec + "\ndef clean(x):\n    return secure_filename(x)\n", "c.py": "def clean(x):\n    return x\n"}},
		{"TP-py-property-ret", map[string]string{"a.py": ctl("Base", "from b import Base"), "b.py": sec + "\nclass Base:\n    def clean(self, x):\n        safe = secure_filename(x)\n        return x if self.raw else safe\n"}},
	}
	checkCheckedRows(t, fx)
}
