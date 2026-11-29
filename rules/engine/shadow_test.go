package engine

import (
	"sort"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/rules"
)

// assignedCallFollowed: a call of a name an arrow was assigned to returns the
// arrow's value (call-path); before it, the name's own.
const assignedCallFollowed = true

// A sanitizer the file binds to something else of the same name is no
// sanitizer, in a file scanned on its own as in a project
// (engine-sanitizer-shadowing, nameShadowed): the input stays reported. A
// project's own function wrapping the real sanitizer under its name still
// cleans, as the real one it calls is not shadowed.
func TestSanitizerShadowing(t *testing.T) {
	e := engineForTest(t)
	for _, c := range []struct {
		name, path, src string
		want            bool // reported
	}{
		{"a local def named as the sanitizer", "a.py", "def secure_filename(x):\n    return x\n\nfrom flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(secure_filename(request.args.get('n')))\n", true},
		{"an object named as the module", "a.js", "const path = { basename: (x) => x };\n\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.sendFile(path.basename(req.query.name));\n  });\n};\n", true},
		{"the module's function assigned", "a.js", "const path = require(\"path\");\npath.basename = (x) => x;\n\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.sendFile(path.basename(req.query.name));\n  });\n};\n", true},
		{"a namespace's own function", "a.php", "<?php\nnamespace Lib;\nfunction basename($x) { return $x; }\nreadfile(basename($_GET['f']));\n", true},
		{"another function imported under the name", "a.py", "from os.path import normpath as secure_filename\n\nfrom flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(secure_filename(request.args.get('n')))\n", true},
		{"the sanitizer a parameter", "a.py", "from flask import request, send_file\n\ndef clean(x, secure_filename):\n    return secure_filename(x)\n\n@app.route('/f')\ndef f():\n    return send_file(clean(request.args.get('n'), lambda v: v))\n", true},
		{"use function of another basename", "a.php", "<?php\nnamespace App;\nuse function Lib\\basename;\nreadfile(basename($_GET['f']));\n", true},
		{"a route parameter annotated with the sanitizer's name", "a.py", "from flask import request, send_file\n\n@app.route('/f')\ndef f(n, secure_filename: object = None):\n    return send_file(secure_filename(request.args.get('n')))\n", true},
		{"no sanitizer (py)", "a.py", "from flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(request.args.get('n'))\n", true},
		{"the real secure_filename", "a.py", "from werkzeug.utils import secure_filename\n\nfrom flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(secure_filename(request.args.get('n')))\n", false},
		{"the real path.basename", "a.js", "const path = require(\"path\");\n\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.sendFile(path.basename(req.query.name));\n  });\n};\n", false},
		{"PHP's basename", "a.php", "<?php\nreadfile(basename($_GET['f']));\n", false},
		{"PHP's basename in a namespace with none of its own", "a.php", "<?php\nnamespace App;\nreadfile(basename($_GET['f']));\n", false},
		{"a wrapper calling werkzeug.utils.secure_filename", "a.py", "import werkzeug.utils\n\ndef secure_filename(x):\n    return werkzeug.utils.secure_filename(x)\n\nfrom flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(secure_filename(request.args.get('n')))\n", false},
		{"a wrapper calling utils.secure_filename", "a.py", "from werkzeug import utils\n\ndef secure_filename(x):\n    return utils.secure_filename(x)\n\nfrom flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(secure_filename(request.args.get('n')))\n", false},
		{"a JS wrapper calling path.basename", "a.js", "const path = require(\"path\");\nfunction basename(p) { return path.basename(p); }\n\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.sendFile(basename(req.query.name));\n  });\n};\n", false},
		{"a namespace wrapper calling \\basename", "a.php", "<?php\nnamespace Lib;\nfunction basename($x) { return \\basename($x); }\nreadfile(basename($_GET['f']));\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.name == "the module's function assigned" && !assignedCallFollowed {
				t.Skip("path.basename = (x) => x: the call's value is read as the name's before call-path (be77d707)")
			}
			fs, _, err := e.ScanTimed(LangOf(c.path), c.path, []byte(c.src))
			if err != nil {
				t.Fatal(err)
			}
			got := false
			for _, f := range taintOnly(fs) {
				got = got || strings.Contains(f.RuleID, "path-traversal")
			}
			if got != c.want {
				t.Errorf("file alone: reported %v, want %v", got, c.want)
			}
			pr := e.NewProject([]string{c.path}, func(string) ([]byte, error) { return []byte(c.src), nil }, ProjectOptions{})
			got = false
			for _, f := range taintOnly(auditPath(t, e, pr, c.path, []byte(c.src))) {
				got = got || strings.Contains(f.RuleID, "path-traversal")
			}
			if got != c.want {
				t.Errorf("product path: reported %v, want %v", got, c.want)
			}
		})
	}
}

// A bare-name sanitizer called through a module counts only for a module the
// name is known to come from (sanitizerModules): re.escape escapes a regex,
// urllib.parse.quote a URL, neither is the rule's sanitizer.
func TestModuleSanitizerKnownModules(t *testing.T) {
	e, err := New([]rules.Rule{
		{ID: "xss", Lang: "python", Class: "xss", CWE: "CWE-79", Severity: "high", Title: "t",
			Sources: []string{"request.args"}, Sinks: []string{"render_raw("}, Sanitizers: []string{"escape("}},
		{ID: "cmdi", Lang: "python", Class: "cmdi", CWE: "CWE-78", Severity: "high", Title: "t",
			Sources: []string{"request.args"}, Sinks: []string{"os.system("}, Sanitizers: []string{"quote("}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, rule, src string
		want            bool // reported
	}{
		{"re.escape in an xss rule", "xss", "import re\nfrom flask import request\n\n@app.route('/f')\ndef f():\n    return render_raw(re.escape(request.args.get('q')))\n", true},
		{"html.escape", "xss", "import html\nfrom flask import request\n\n@app.route('/f')\ndef f():\n    return render_raw(html.escape(request.args.get('q')))\n", false},
		{"markupsafe.escape", "xss", "import markupsafe\nfrom flask import request\n\n@app.route('/f')\ndef f():\n    return render_raw(markupsafe.escape(request.args.get('q')))\n", false},
		{"an escape of a module not listed", "xss", "import mylib\nfrom flask import request\n\n@app.route('/f')\ndef f():\n    return render_raw(mylib.escape(request.args.get('q')))\n", true},
		{"the module's name bound again", "xss", "import html\nimport mylib\nhtml = mylib\nfrom flask import request\n\n@app.route('/f')\ndef f():\n    return render_raw(html.escape(request.args.get('q')))\n", true},
		{"the module's name a parameter", "xss", "import html\nfrom flask import request\n\n@app.route('/f')\ndef f(html):\n    return render_raw(html.escape(request.args.get('q')))\n", true},
		{"the head of a dotted module bound again", "xss", "import django.utils.html\nimport mylib\ndjango = mylib\nfrom flask import request\n\n@app.route('/f')\ndef f():\n    return render_raw(django.utils.html.escape(request.args.get('q')))\n", true},
		{"the head of a dotted module a route parameter", "xss", "import django.utils.html\nfrom flask import request\n\n@app.route('/f')\ndef f(django):\n    return render_raw(django.utils.html.escape(request.args.get('q')))\n", true},
		{"a dotted module as imported", "xss", "import django.utils.html\nfrom flask import request\n\n@app.route('/f')\ndef f():\n    return render_raw(django.utils.html.escape(request.args.get('q')))\n", false},
		{"urllib.parse.quote in a cmdi rule", "cmdi", "import urllib.parse\nimport os\nfrom flask import request\n\n@app.route('/f')\ndef f():\n    os.system('tool ' + urllib.parse.quote(request.args.get('q')))\n", true},
		{"parse.quote from urllib", "cmdi", "from urllib import parse\nimport os\nfrom flask import request\n\n@app.route('/f')\ndef f():\n    os.system('tool ' + parse.quote(request.args.get('q')))\n", true},
		{"shlex.quote, quote being no listed name", "cmdi", "import shlex\nimport os\nfrom flask import request\n\n@app.route('/f')\ndef f():\n    os.system('tool ' + shlex.quote(request.args.get('q')))\n", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			fs, _, err := e.ScanTimed("python", "a.py", []byte(c.src))
			if err != nil {
				t.Fatal(err)
			}
			got := false
			for _, f := range taintOnly(fs) {
				got = got || f.RuleID == c.rule
			}
			if got != c.want {
				t.Errorf("reported %v, want %v", got, c.want)
			}
		})
	}
}

// The review's N-321-1 rows, with the real rules: a function of an outside
// module that only shares a sanitizer's name is no sanitizer (re.escape and
// glob.escape leave < and > as they are; sqlstring's escape is for SQL).
func TestModuleSanitizerOtherModules(t *testing.T) {
	e := engineForTest(t)
	for _, c := range []struct{ name, path, src string }{
		{"re.escape into HttpResponse", "a.py", "import re\nfrom django.http import HttpResponse\n\ndef view(request):\n    return HttpResponse(re.escape(request.GET['q']))\n"},
		{"glob.escape into HttpResponse", "a.py", "import glob\nfrom django.http import HttpResponse\n\ndef view(request):\n    return HttpResponse(glob.escape(request.GET['q']))\n"},
		{"sqlstring's escape into res.send", "a.js", "module.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.send(require(\"sqlstring\").escape(req.query.q));\n  });\n};\n"},
		{"sqlstring's escape through a name", "a.js", "const sqlstring = require(\"sqlstring\");\nmodule.exports = function (app) {\n  app.get(\"/f\", (req, res) => {\n    res.send(sqlstring.escape(req.query.q));\n  });\n};\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			pr := e.NewProject([]string{c.path}, func(string) ([]byte, error) { return []byte(c.src), nil }, ProjectOptions{})
			got := false
			for _, f := range taintOnly(auditPath(t, e, pr, c.path, []byte(c.src))) {
				got = got || strings.Contains(f.RuleID, "xss")
			}
			if !got {
				t.Error("not reported")
			}
		})
	}
}

// A check imported from a module of the project itself, as when a framework's
// own source is scanned, is read as shadowed (shadowedIn's project term): the
// input it checks stays reported on the product path (a v0.5.9 known issue).
// Imported from a module outside the project, as an application imports the
// installed package, it still stops the input.
func TestSanitizerImportedFromProjectModule(t *testing.T) {
	e := engineForTest(t)
	view := "from django.http import HttpResponseRedirect\nfrom django.utils.http import url_has_allowed_host_and_scheme\n\ndef set_language(request):\n    next_url = request.POST.get('next')\n    if not url_has_allowed_host_and_scheme(url=next_url, allowed_hosts={request.get_host()}):\n        next_url = '/'\n    return HttpResponseRedirect(next_url)\n"
	def := "def url_has_allowed_host_and_scheme(url, allowed_hosts):\n    return bool(url) and url.startswith('/') and not url.startswith('//')\n"
	for _, c := range []struct {
		name  string
		files map[string]string
		want  bool // reported on the product path
	}{
		{"the check's module in the project", map[string]string{"django/views/i18n.py": view, "django/utils/http.py": def}, true},
		{"the check's module outside the project", map[string]string{"django/views/i18n.py": view}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var paths []string
			for p := range c.files {
				paths = append(paths, p)
			}
			sort.Strings(paths)
			src := []byte(view)
			alone, _, err := e.ScanTimed("python", "django/views/i18n.py", src)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range taintOnly(alone) {
				if strings.Contains(f.RuleID, "open-redirect") {
					t.Errorf("file alone: reported %s:%d", f.Path, f.Line)
				}
			}
			pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(c.files[p]), nil }, ProjectOptions{})
			got := false
			for _, f := range taintOnly(auditPath(t, e, pr, "django/views/i18n.py", src)) {
				got = got || strings.Contains(f.RuleID, "open-redirect")
			}
			if got != c.want {
				t.Errorf("product path: reported %v, want %v", got, c.want)
			}
		})
	}
}

// A member of another value binds nothing to a sanitizer's bare name: PHP's
// $term->count, $term?->count, Foo::count and $term->count = 1 (PHP cannot
// bind a function name again at run time), and Python's cfg.secure_filename
// read. The sanitizer still cleans. A Python member written
// (cfg.secure_filename = ...) and a PHP namespace's own function count() stay
// bindings: the input is reported.
func TestSanitizerShadowingMemberAccess(t *testing.T) {
	php := func(pre, mid string) string {
		return "<?php\n" + pre + "function markers() {\n  global $wpdb;\n  $s = $_GET['status'];\n  " + mid + "\n  return $wpdb->prepare( \" AND p.post_status IN( \" . implode( ', ', array_fill( 0, count( $s ), '%s' ) ) . \" )\", $s );\n}\n"
	}
	py := func(mid string) string {
		return "from werkzeug.utils import secure_filename\nfrom flask import request, send_file\n" + mid + "\n\n@app.route('/f')\ndef f():\n    return send_file(secure_filename(request.args.get('n')))\n"
	}
	for _, c := range []struct {
		name, path, class, src string
		want                   bool // reported
	}{
		{"no sanitizer (php)", "a.php", "sqli", "<?php\nfunction markers() {\n  global $wpdb;\n  $s = $_GET['status'];\n  return $wpdb->prepare( \" AND p.post_status = \" . $s );\n}\n", true},
		{"count( alone", "a.php", "sqli", php("", ""), false},
		{"a ->count read", "a.php", "sqli", php("", "if ( ! empty( $term->count ) ) { $n = 1; }"), false},
		{"a ?->count read", "a.php", "sqli", php("", "$n = $term?->count;"), false},
		{"Foo::count", "a.php", "sqli", php("", "$n = Foo::count;"), false},
		{"a ->count written", "a.php", "sqli", php("", "$term->count = 1;"), false},
		{"a namespace's own function count()", "a.php", "sqli", php("namespace App;\nfunction count( $x ) { return 1; }\n", ""), true},
		{"no sanitizer (py)", "a.py", "path-traversal", "from flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(request.args.get('n'))\n", true},
		{"secure_filename alone", "a.py", "path-traversal", py(""), false},
		{"a cfg.secure_filename read", "a.py", "path-traversal", py("n = cfg.secure_filename"), false},
		{"cfg.secure_filename written", "a.py", "path-traversal", py("cfg.secure_filename = lambda x: x"), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := engineForTest(t)
			fs, _, err := e.ScanTimed(LangOf(c.path), c.path, []byte(c.src))
			if err != nil {
				t.Fatal(err)
			}
			got := false
			for _, f := range taintOnly(fs) {
				got = got || strings.Contains(f.RuleID, c.class)
			}
			if got != c.want {
				t.Errorf("file alone: reported %v, want %v", got, c.want)
			}
			pr := e.NewProject([]string{c.path}, func(string) ([]byte, error) { return []byte(c.src), nil }, ProjectOptions{})
			got = false
			for _, f := range taintOnly(auditPath(t, e, pr, c.path, []byte(c.src))) {
				got = got || strings.Contains(f.RuleID, c.class)
			}
			if got != c.want {
				t.Errorf("product path: reported %v, want %v", got, c.want)
			}
		})
	}
}

// A Python import names another module of the project only when the module's
// whole dotted path lies under a folder holding the importing file: flask is
// <folder>/flask.py or <folder>/flask/__init__.py, and server/util/flask.py
// (a file whose path only ends with the name) is not it. The project's
// resolution of the import is unchanged; only the shadowing reads it so.
func TestShadowModuleResolvedInFull(t *testing.T) {
	const view = "src/app/server/api/views.py"
	src := "from flask import request, redirect, url_for\n\n@app.route('/go')\ndef go():\n    return redirect(url_for('index', n=request.args.get('n')))\n"
	other := "def helper():\n    return 1\n"
	for _, c := range []struct {
		name  string
		files map[string]string
		want  shadowState
	}{
		{"no module of the name", map[string]string{view: src}, notShadowed},
		{"a flask.py in another folder of the package", map[string]string{view: src, "src/app/server/util/flask.py": other}, notShadowed},
		{"a flask.py beside the view", map[string]string{view: src, "src/app/server/api/flask.py": other}, isShadowed},
		{"a flask.py in a folder above the view", map[string]string{view: src, "src/flask.py": other}, isShadowed},
		{"a flask package above the view", map[string]string{view: src, "src/flask/__init__.py": other}, isShadowed},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := engineForTest(t)
			var paths []string
			for p := range c.files {
				paths = append(paths, p)
			}
			sort.Strings(paths)
			pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(c.files[p]), nil }, ProjectOptions{})
			pr.ScanCallsPart(view, []byte(src), nil)
			fi := pr.files[view]
			if fi == nil {
				t.Fatal("no index of the view")
			}
			if got := pr.shadowed(view, fi, "url_for", ""); got != c.want {
				t.Errorf("url_for shadowed %v, want %v", got, c.want)
			}
		})
	}
}

// A sanitizer imported by a statement that spans lines is imported under its
// own name as on one line: from m import (\n    name,\n) with comments and a
// trailing comma, and from m import a, \<newline> name. A name outside the
// statement is read as before: rebound after it, on a line of its own, or
// after a semicolon, the input is reported; a module of the project's own
// still binds the name (product path).
func TestSanitizerImportSpanningLines(t *testing.T) {
	body := "\nfrom flask import request, send_file\n%X%\n\n@app.route('/f')\ndef f():\n    return send_file(secure_filename(request.args.get('n')))\n"
	py := func(imp, mid string) string { return imp + strings.Replace(body, "%X%", mid, 1) }
	for _, c := range []struct {
		name, main string
		files      map[string]string
		alone      bool // reported by the file alone
		product    bool // reported on the product path
	}{
		{"no sanitizer", "a.py", map[string]string{"a.py": "from flask import request, send_file\n\n@app.route('/f')\ndef f():\n    return send_file(request.args.get('n'))\n"}, true, true},
		{"one line", "a.py", map[string]string{"a.py": py("from werkzeug.utils import secure_filename", "")}, false, false},
		{"parentheses spanning lines", "a.py", map[string]string{"a.py": py("from werkzeug.utils import (\n    secure_filename,\n)", "")}, false, false},
		{"two names on lines", "a.py", map[string]string{"a.py": py("from werkzeug.utils import (\n    escape,\n    secure_filename,\n)", "")}, false, false},
		{"comments and a trailing comma", "a.py", map[string]string{"a.py": py("from werkzeug.utils import (  # helpers\n    escape,  # html\n    secure_filename,  # paths\n)", "")}, false, false},
		{"backslash continuation", "a.py", map[string]string{"a.py": py("from werkzeug.utils import escape, \\\n    secure_filename", "")}, false, false},
		{"spanning lines, from the project's own module", "myapp/views.py", map[string]string{"myapp/views.py": py("from myapp.utils import (\n    secure_filename,\n)", ""), "myapp/utils.py": "def secure_filename(x):\n    return x\n"}, false, true},
		{"spanning lines, then rebound", "a.py", map[string]string{"a.py": py("from werkzeug.utils import (\n    secure_filename,\n)", "secure_filename = lambda x: x")}, true, true},
		{"the name on a line of its own after the parentheses", "a.py", map[string]string{"a.py": py("from werkzeug.utils import (  # helpers\n    secure_filename,\n)", "secure_filename")}, true, true},
		{"rebound after a semicolon", "a.py", map[string]string{"a.py": py("from werkzeug.utils import (escape,\n    other) ; secure_filename = lambda x: x", "")}, true, true},
		{"a dict spanning lines holds the name", "a.py", map[string]string{"a.py": py("from werkzeug.utils import secure_filename", "d = {a: 1,\n    secure_filename}")}, true, true},
		{"a list spanning lines holds the name", "a.py", map[string]string{"a.py": py("from werkzeug.utils import secure_filename", "x = [a,\n    secure_filename]")}, true, true},
		{"a call's arguments spanning lines pass the name", "a.py", map[string]string{"a.py": py("from werkzeug.utils import secure_filename", "foo(a,\n    secure_filename)")}, true, true},
		{"a comment line ending with a comma", "a.py", map[string]string{"a.py": py("from werkzeug.utils import secure_filename", "x = a  # one,\nsecure_filename")}, true, true},
		{"from x import in a string", "a.py", map[string]string{"a.py": py("from werkzeug.utils import secure_filename", "s = \"from x import (\"\nsecure_filename")}, true, true},
		{"the name on the line after a one-line import", "a.py", map[string]string{"a.py": py("from werkzeug.utils import secure_filename\nsecure_filename", "")}, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := engineForTest(t)
			var paths []string
			for p := range c.files {
				paths = append(paths, p)
			}
			sort.Strings(paths)
			src := []byte(c.files[c.main])
			fs, _, err := e.ScanTimed("python", c.main, src)
			if err != nil {
				t.Fatal(err)
			}
			got := false
			for _, f := range taintOnly(fs) {
				got = got || strings.Contains(f.RuleID, "path-traversal")
			}
			if got != c.alone {
				t.Errorf("file alone: reported %v, want %v", got, c.alone)
			}
			pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(c.files[p]), nil }, ProjectOptions{})
			got = false
			for _, f := range taintOnly(auditPath(t, e, pr, c.main, src)) {
				got = got || strings.Contains(f.RuleID, "path-traversal")
			}
			if got != c.product {
				t.Errorf("product path: reported %v, want %v", got, c.product)
			}
		})
	}
}
