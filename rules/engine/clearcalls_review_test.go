package engine

import (
	"strings"
	"testing"
)

// The review's probes of scanpath-drop (rounds 1 and 2): a TP- row is a true
// positive, whose finding of the file on its own must not be cleared; an OK-
// row has a real check in the other file and is cleared.
func clearedRows(t *testing.T, files map[string]string) (kept, cleared int) {
	t.Helper()
	e := engineForTest(t)
	var paths []string
	for p := range files {
		paths = append(paths, p)
	}
	pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(files[p]), nil }, ProjectOptions{})
	for _, p := range paths {
		k, c := auditPathCleared(t, e, pr, p, []byte(files[p]))
		for _, f := range taintOnly(k) {
			if strings.Contains(f.RuleID, "path-traversal") {
				kept++
			}
		}
		for _, f := range c {
			if strings.Contains(f.RuleID, "path-traversal") {
				cleared++
			}
		}
	}
	return kept, cleared
}

func checkClearedRows(t *testing.T, fx []struct {
	name  string
	files map[string]string
}) {
	for _, f := range fx {
		t.Run(f.name, func(t *testing.T) {
			if f.name == "OK-js-basename" && !destructuredRequireFollowed {
				t.Skip("a destructured require: the file on its own reports nothing before call-path")
			}
			kept, cleared := clearedRows(t, f.files)
			if strings.HasPrefix(f.name, "OK-") {
				if cleared == 0 || kept != 0 {
					t.Errorf("kept %d cleared %d: the check in the other file should clear it", kept, cleared)
				}
			} else if cleared != 0 {
				t.Errorf("kept %d cleared %d: a true positive was cleared", kept, cleared)
			}
		})
	}
}

// Round 1: JavaScript and Python helpers bound to another function than their
// name says (N-SD-1), and others the check does not cover.
func TestClearByCallsReviewJSPy(t *testing.T) {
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
	checkClearedRows(t, fx)
}

// Round 1: Python methods (an instance attribute, the MRO, an override).
func TestClearByCallsReviewPyMethods(t *testing.T) {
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
	checkClearedRows(t, fx)
}

func TestBindingsOnce(t *testing.T) {
	for _, c := range []struct {
		lang, src string
		want      bool
	}{
		{"js", "function clean(x) { return x; }\nmodule.exports = { clean };\n", true},
		{"js", "function clean(x) { return x; }\nexports.clean = clean;\n", true},
		{"js", "const clean = (x) => x;\nmodule.exports = { clean: clean };\n", true},
		{"js", "function clean(x) { return x; }\nfunction pass(x) { return x; }\nmodule.exports = { clean: pass };\n", false},
		{"js", "function clean(x) { return x; }\nfunction pass(x) { return x; }\nexport { pass as clean };\n", false},
		{"js", "function clean(x) { return x; }\nclean = (x) => x;\n", false},
		{"js", "function clean(x) { return x; }\nexports.clean = function (x) { return x; };\n", false},
		{"python", "def clean(x):\n    return x\n", true},
		{"python", "def clean(x):\n    return x\n\nclean = lambda x: x\n", false},
		{"python", "def clean(x):\n    return x\n\ndef clean(x):\n    return x\n", false},
		{"python", "def raw(f):\n    return f\n\n@raw\ndef clean(x):\n    return x\n", false},
		{"python", "class B:\n    def __init__(self):\n        self.clean = lambda x: x\n\n    def clean(self, x):\n        return x\n", false},
		{"python", "class B:\n    @staticmethod\n    def clean(x):\n        return x\n", false},
	} {
		if got := bindingsOnce(lex(c.lang, c.src, nil), "clean", c.lang == "python"); got != c.want {
			t.Errorf("%s %q: %v, want %v", c.lang, c.src, got, c.want)
		}
	}
}
