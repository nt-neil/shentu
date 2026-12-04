package tools

import (
	"context"
	"strings"
	"testing"
)

// The review's round-2 probe of scanpath-drop, on the product path: every row
// is listed once; the OK- controls have a real check in the other file and
// are marked checked_by.
func TestAppCodeAuditClearReviewR2(t *testing.T) {
	const js, py, php = "js-path-traversal-send-file", "python-path-traversal-send-file", "php-path-traversal-file-read"
	jsNS := func(call string) string {
		return "const h = require(\"./b\");\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.sendFile(" + call + ");\n  });\n};\n"
	}
	pyA := func(call string) string {
		return "from b import clean\nfrom flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(" + call + ")\n"
	}
	phpA := func(call string) string { return "<?php\nrequire 'b.php';\n$p = " + call + ";\nreadfile($p);\n" }
	rows := []struct {
		name, rule string
		files      map[string]string
	}{
		{"OK-js-basename", js, map[string]string{"a.js": jsNS("h.clean(req.query.name)"), "b.js": "const path = require(\"path\");\nfunction clean(x) { return path.basename(x); }\nmodule.exports = { clean };\n"}},
		{"OK-py-secure", py, map[string]string{"a.py": pyA("clean(request.args.get('n'))"), "b.py": "from werkzeug.utils import secure_filename\n\ndef clean(x):\n    return secure_filename(x)\n"}},
		{"OK-php-basename", php, map[string]string{"a.php": phpA("h($_GET['f'])"), "b.php": "<?php\nfunction h($x) { return basename($x); }\n"}},
		{"S1-py-local-secure_filename", py, map[string]string{"a.py": pyA("clean(request.args.get('n'))"), "b.py": "def secure_filename(x):\n    return x\n\ndef clean(x):\n    return secure_filename(x)\n"}},
		{"S1-js-local-path-object", js, map[string]string{"a.js": jsNS("h.clean(req.query.name)"), "b.js": "const path = { basename: (x) => x };\nfunction clean(x) { return path.basename(x); }\nmodule.exports = { clean };\n"}},
		{"S1-js-local-basename-fn", js, map[string]string{"a.js": jsNS("h.clean(req.query.name)"), "b.js": "const path = require(\"path\");\npath.basename = (x) => x;\nfunction clean(x) { return path.basename(x); }\nmodule.exports = { clean };\n"}},
		{"S1-php-ns-basename", php, map[string]string{"a.php": "<?php\nrequire 'b.php';\n$p = \\Lib\\h($_GET['f']);\nreadfile($p);\n", "b.php": "<?php\nnamespace Lib;\nfunction basename($x) { return $x; }\nfunction h($x) { return basename($x); }\n"}},
		{"S1-py-import-as-sanitizer", py, map[string]string{"a.py": pyA("clean(request.args.get('n'))"), "b.py": "from os.path import normpath as secure_filename\n\ndef clean(x):\n    return secure_filename(x)\n"}},
		{"S2-js-flag-from-input", js, map[string]string{"a.js": jsNS("h.clean(req.query.name, req.query.s)"), "b.js": "const path = require(\"path\");\nfunction clean(x, s) { if (s) { return path.basename(x); } return x; }\nmodule.exports = { clean };\n"}},
		{"S2-py-flag-from-input", py, map[string]string{"a.py": pyA("clean(request.args.get('n'), request.args.get('s'))"), "b.py": "from werkzeug.utils import secure_filename\n\ndef clean(x, s):\n    if s:\n        return secure_filename(x)\n    return x\n"}},
		{"S2-py-try-except", py, map[string]string{"a.py": pyA("clean(request.args.get('n'))"), "b.py": "from werkzeug.utils import secure_filename\n\ndef clean(x):\n    try:\n        return secure_filename(x)\n    except Exception:\n        return x\n"}},
		{"S2-php-early-return-raw", php, map[string]string{"a.php": phpA("h($_GET['f'])"), "b.php": "<?php\nfunction h($x) {\n\tif (strlen($x) > 3) {\n\t\treturn $x;\n\t}\n\treturn basename($x);\n}\n"}},
		{"S2-js-loop-only", js, map[string]string{"a.js": jsNS("h.clean(req.query.name)"), "b.js": "const path = require(\"path\");\nfunction clean(x) { let r = x; for (const p of []) { r = path.basename(r); } return r; }\nmodule.exports = { clean };\n"}},
		{"S3-php-other-arg", php, map[string]string{"a.php": phpA("h($_GET['a'], $_GET['f'])"), "b.php": "<?php\nfunction h($a, $b) { $s = basename($a); return $b; }\n"}},
		{"S3-py-checked-copy-unused", py, map[string]string{"a.py": pyA("clean(request.args.get('n'))"), "b.py": "from werkzeug.utils import secure_filename\n\ndef clean(x):\n    safe = secure_filename(x)\n    return x\n"}},
		{"S3-js-checked-other-field", js, map[string]string{"a.js": "const h = require(\"./b\");\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    const r = h.clean(req.query.name);\n    res.sendFile(r.raw);\n  });\n};\n", "b.js": "const path = require(\"path\");\nfunction clean(x) { return { safe: path.basename(x), raw: x }; }\nmodule.exports = { clean };\n"}},
		{"S3-php-two-sinks-two-flows", php, map[string]string{"a.php": "<?php\nrequire 'b.php';\nreadfile(h($_GET['a']) . g($_GET['f']));\n", "b.php": "<?php\nfunction h($x) { return basename($x); }\nfunction g($x) { return $x; }\n"}},
		{"S3-py-check-then-concat", py, map[string]string{"a.py": pyA("clean(request.args.get('n'), request.args.get('m'))"), "b.py": "from werkzeug.utils import secure_filename\n\ndef clean(x, y):\n    return secure_filename(x) + y\n"}},
		{"S4-yii-named-own-where", "php-sqli-yii-query", map[string]string{"a.php": "<?php\nuse yii\\db\\Query;\nrequire 'b.php';\n$q = new Query();\n$q->where(h($_GET['id']));\n", "b.php": "<?php\nfunction h($x) { return $x; }\n", "c.php": "<?php\nclass Repo {\n\tfunction where($c) { return $this; }\n}\n"}},
		{"S4-yii-unnamed-own-where", "php-sqli-yii-query", map[string]string{"a.php": "<?php\nrequire 'b.php';\n$q = Yii::$app->db->createCommand();\n$q->where(h($_GET['id']));\n", "b.php": "<?php\nfunction h($x) { return $x; }\n", "c.php": "<?php\nclass Repo {\n\tfunction where($c) { return $this; }\n}\n"}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			k := newKeptAudit(t, r.files)
			res := AppCodeAudit(context.Background(), []string{k.dir}, nil)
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
