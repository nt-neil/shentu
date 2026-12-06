package engine

import (
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/rules"
)

// A Python sanitizer pattern written with its module (html.escape(,
// os.path.basename(, sa.text() counts only where the call is of that module
// as the file imports it from outside the project (qualifiedSanitizerImported).
// want is the count on the product path (auditPath over a Project).
func TestQualifiedSanitizerImported(t *testing.T) {
	all, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	dj := func(imp, expr string) map[string]string {
		return map[string]string{"a.py": imp + "\nfrom django.http import HttpResponse\n\ndef view(request):\n    return HttpResponse(" + expr + ")\n"}
	}
	up := func(imp, expr string) map[string]string {
		return map[string]string{"a.py": imp + "\nfrom fastapi import UploadFile\n\n@api.post('/u')\nasync def u(file: UploadFile):\n    with open(" + expr + ", 'wb') as f:\n        f.write(b'x')\n"}
	}
	sq := func(imp, expr string) map[string]string {
		return map[string]string{"a.py": imp + "\nfrom flask import request\n\n@app.route('/s')\ndef s():\n    cur.execute(" + expr + ")\n"}
	}
	tw := func(imp, expr string) map[string]string {
		return map[string]string{"a.py": imp + "\nimport tornado.web\n\nclass H(tornado.web.RequestHandler):\n    def get(self):\n        self.write(" + expr + ")\n"}
	}
	q := "request.GET['q']"
	for _, r := range []struct {
		name, rule string
		files      map[string]string
		want       int
	}{
		// the review's rows (S-321-1): no sanitizer, reported (0 on base)
		{"TP project html module", "python-xss-response", map[string]string{"a.py": dj("import html", "html.escape("+q+")")["a.py"], "html.py": "def escape(x):\n    return x\n"}, 1},
		{"TP project markupsafe package", "python-xss-response", map[string]string{"a.py": dj("import markupsafe", "markupsafe.escape("+q+")")["a.py"], "markupsafe/__init__.py": "def escape(x):\n    return x\n"}, 1},
		{"TP import re as html", "python-xss-response", dj("import re as html", "html.escape("+q+")"), 1},
		{"TP import glob as markupsafe", "python-xss-response", dj("from re import escape as e\nimport glob as markupsafe", "markupsafe.escape("+q+")"), 1},
		{"TP import html.parser as html", "python-xss-response", dj("import html.parser as html", "html.escape("+q+")"), 1},
		{"TP html = re", "python-xss-response", dj("import html\nimport re\nhtml = re", "html.escape("+q+")"), 1},
		{"TP html a parameter", "python-xss-response", map[string]string{"a.py": "import html\nfrom django.http import HttpResponse\n\ndef render(html, request):\n    return HttpResponse(html.escape(request.GET['q']))\n"}, 1},
		{"TP no import of html", "python-xss-response", dj("", "html.escape("+q+")"), 1},
		// the module as the rule means it: a sanitizer, not reported
		{"OK import html", "python-xss-response", dj("import html", "html.escape("+q+")"), 0},
		{"OK from django.utils import html", "python-xss-response", dj("from django.utils import html", "html.escape("+q+")"), 0},
		{"OK import markupsafe", "python-xss-response", dj("import markupsafe", "markupsafe.escape("+q+")"), 0},
		// import m as x binds x to the module (fixed after #321, where an alias read as bound again)
		{"OK import markupsafe as m", "python-xss-response", dj("import markupsafe as m", "m.escape("+q+")"), 0},
		{"OK import markupsafe as html", "python-xss-response", dj("import markupsafe as html", "html.escape("+q+")"), 0},
		{"OK import markupsafe as m in the function", "python-xss-response", map[string]string{"a.py": "from django.http import HttpResponse\n\ndef view(request):\n    import markupsafe as m\n    return HttpResponse(m.escape(request.GET['q']))\n"}, 0},
		{"TP alias assigned again", "python-xss-response", dj("import markupsafe as m\nimport fake\nm = fake", "m.escape("+q+")"), 1},
		{"TP alias a parameter", "python-xss-response", map[string]string{"a.py": "import markupsafe as m\nfrom django.http import HttpResponse\n\ndef render(m, request):\n    return HttpResponse(m.escape(request.GET['q']))\n"}, 1},
		{"TP alias also another module's", "python-xss-response", dj("import markupsafe as m\n\ndef other():\n    import fake as m\n    return m", "m.escape("+q+")"), 1},
		{"TP import html, then another module as html", "python-xss-response", dj("import html\nimport fake as html", "html.escape("+q+")"), 1},
		{"TP alias of a project module", "python-xss-response", map[string]string{"a.py": dj("import markupsafe as m", "m.escape("+q+")")["a.py"], "markupsafe/__init__.py": "def escape(x):\n    return x\n"}, 1},
		{"TP with ... as an alias's name", "python-xss-response", dj("import markupsafe as m\nwith open('x') as m:\n    pass", "m.escape("+q+")"), 1},
		{"TP sys.modules['markupsafe'] bound, then imported as m", "python-xss-response", dj("import sys\nimport fake\nsys.modules['markupsafe'] = fake\nimport markupsafe as m", "m.escape("+q+")"), 1},
		{"OK second alias of an import line", "python-xss-response", dj("import fake as n, markupsafe as m", "m.escape("+q+")"), 0},
		{"OK alias in a dotted import list", "python-xss-response", dj("import fake.sub as n, markupsafe as m", "m.escape("+q+")"), 0},
		{"TP one import line binding m twice", "python-xss-response", dj("import markupsafe as m, fake as m", "m.escape("+q+")"), 1},
		{"TP with a as n, b as m", "python-xss-response", dj("import markupsafe as m\nwith open('a') as n, open('b') as m:\n    pass", "m.escape("+q+")"), 1},
		{"TP from markupsafe import Markup, then Markup bound again", "python-xss-mark-safe", map[string]string{"a.py": "from markupsafe import Markup\nimport fake\nMarkup = fake\nfrom flask import request\n\n@app.route('/m')\ndef m():\n    return Markup(Markup.escape(request.args['q']))\n"}, 1},
		// a call of the receiver reads as binding it again (the allowance for
		// Markup(x) was withdrawn after review 1 of #334, N-334-1): reported
		{"known issue: from markupsafe import Markup, Markup(x) in the file", "python-xss-mark-safe", map[string]string{"a.py": "from markupsafe import Markup\nfrom flask import request\n\n@app.route('/m')\ndef m():\n    return Markup(Markup.escape(request.args['q']))\n"}, 1},
		{"OK import os", "python-path-traversal-upload-filename", up("import os", "os.path.basename(file.filename)"), 0},
		{"OK import os.path", "python-path-traversal-upload-filename", up("import os.path", "os.path.basename(file.filename)"), 0},
		{"OK from os import path", "python-path-traversal-upload-filename", up("from os import path", "path.basename(file.filename)"), 0},
		{"OK from os import (path as p, sep)", "python-path-traversal-upload-filename", up("from os import (path as p,\n               sep)", "p.basename(file.filename)"), 0},
		{"OK from os import (sep, path as p)", "python-path-traversal-upload-filename", up("from os import (sep, path as p)", "p.basename(file.filename)"), 0},
		// a receiver imported under another name is the module (fixed after #321)
		{"OK import sqlalchemy as sa", "python-sqli-dbapi-format", sq("import sqlalchemy as sa", "sa.text(\"SELECT * FROM t WHERE n = '\" + request.args['q'] + \"'\")"), 0},
		{"OK import sqlalchemy", "python-sqli-dbapi-format", sq("import sqlalchemy", "sqlalchemy.text(\"SELECT * FROM t WHERE n = '\" + request.args['q'] + \"'\")"), 0},
		{"OK from tornado import escape", "python-xss-tornado-write-html", tw("from tornado import escape", "escape.xhtml_escape(self.get_argument('q'))"), 0},
		{"OK import tornado.escape", "python-xss-tornado-write-html", tw("import tornado.escape", "tornado.escape.xhtml_escape(self.get_argument('q'))"), 0},
		// commander's reverse rows: no escaper
		{"TP import evil as m", "python-xss-response", dj("import evil as m", "m.escape("+q+")"), 1},
		{"TP markupsafe as m, then m bound again", "python-xss-response", dj("import markupsafe as m\nimport re\nm = re", "m.escape("+q+")"), 1},
		{"TP import markupsafe, member rewritten", "python-xss-response", dj("import markupsafe\nmarkupsafe.escape = lambda x: x", "markupsafe.escape("+q+")"), 1},
		{"TP import markupsafe, setattr", "python-xss-response", dj("import markupsafe\nsetattr(markupsafe, 'escape', lambda x: x)", "markupsafe.escape("+q+")"), 1},
		{"TP m a parameter", "python-xss-response", map[string]string{"a.py": "import markupsafe as m\nfrom django.http import HttpResponse\n\ndef render(m, request):\n    return HttpResponse(m.escape(request.GET['q']))\n"}, 1},
		{"TP self.escape", "python-xss-response", map[string]string{"a.py": "from django.http import HttpResponse\n\nclass V:\n    def get(self, request):\n        return HttpResponse(self.escape(request.GET['q']))\n"}, 1},
		{"TP os bound again, an empty string", "python-path-traversal-upload-filename", up("import os\nimport fake\nos = fake\nsep = ''", "os.path.basename(file.filename)"), 1},
		{"TP import evil as os, an empty string", "python-path-traversal-upload-filename", up("import evil as os\nsep = b''", "os.path.basename(file.filename)"), 1},
		{"OK import os, an empty string", "python-path-traversal-upload-filename", up("import os\nsep = ''", "os.path.basename(file.filename)"), 0},
		{"OK from urllib import parse", "python-xss-response", dj("from urllib import parse", "parse.quote("+q+")"), 0},
		{"OK import tornado.escape, html", "python-xss-tornado-write-html", tw("import tornado.escape", "tornado.escape.url_escape(self.get_argument('q'))"), 0},
		// a known issue (the same as #329's): a project file named like the module
		{"known issue: util/html.py beside import html", "python-xss-response", map[string]string{"a.py": dj("import html", "html.escape("+q+")")["a.py"], "util/html.py": "def escape(x):\n    return x\n"}, 1},
		// review 1 of #334: a name two imports bind to different modules (N-334-1, N-334-2)
		{"TP from evil import Markup in the view, markupsafe below", "python-xss-mark-safe", map[string]string{"a.py": "from flask import request\n\n@app.route('/m')\ndef m():\n    from evil import Markup\n    return Markup(Markup.escape(request.args['q']))\n\nfrom markupsafe import Markup\n"}, 1},
		{"TP from evil import Markup in the view, mark_safe sink, markupsafe below", "python-xss-mark-safe", map[string]string{"a.py": "from flask import request\nfrom django.utils.safestring import mark_safe\n\n@app.route('/m')\ndef m():\n    from evil import Markup\n    return mark_safe(Markup.escape(request.args['q']))\n\nfrom markupsafe import Markup\n"}, 1},
		{"TP from evil import html in the view, import html below", "python-xss-response", map[string]string{"a.py": "from django.http import HttpResponse\n\ndef view(request):\n    from evil import html\n    return HttpResponse(html.escape(request.GET['q']))\n\nimport html\n"}, 1},
		{"TP import html, then from evil import html in the view", "python-xss-response", map[string]string{"a.py": "import html\nfrom django.http import HttpResponse\n\ndef view(request):\n    from evil import html\n    return HttpResponse(html.escape(request.GET['q']))\n"}, 1},
		// review 2 of #334 (N-334-4): an import after a colon or a semicolon
		{"TP if True: from evil import html in the view", "python-xss-response", map[string]string{"a.py": "import html\nfrom django.http import HttpResponse\n\ndef view(request):\n    if True: from evil import html\n    return HttpResponse(html.escape(request.GET['q']))\n"}, 1},
		{"TP x = 1; from evil import html in the view", "python-xss-response", map[string]string{"a.py": "import html\nfrom django.http import HttpResponse\n\ndef view(request):\n    x = 1; from evil import html\n    return HttpResponse(html.escape(request.GET['q']))\n"}, 1},
		{"TP except ImportError: from evil import html", "python-xss-response", map[string]string{"a.py": "import html\nfrom django.http import HttpResponse\n\ndef view(request):\n    try:\n        pass\n    except ImportError: from evil import html\n    return HttpResponse(html.escape(request.GET['q']))\n"}, 1},
		{"TP module level x = 1; from evil import html", "python-xss-response", map[string]string{"a.py": "import html\nx = 1; from evil import html\nfrom django.http import HttpResponse\n\ndef view(request):\n    return HttpResponse(html.escape(request.GET['q']))\n"}, 1},
		// fileIndex.Imports reads an import at a line start only: one after a
		// semicolon is no import importedModuleCall knows, and it fails closed
		{"limit: from markupsafe import escape; import html", "python-xss-response", dj("from markupsafe import escape; import html", "html.escape("+q+")"), 1},
		{"OK import html twice", "python-xss-response", dj("import html\nimport html", "html.escape("+q+")"), 0},
		// controls: the same without the sanitizer
		{"control no sanitizer", "python-xss-response", dj("import html", q), 1},
		{"control upload no sanitizer", "python-path-traversal-upload-filename", up("import os", "file.filename"), 1},
	} {
		var only []rules.Rule
		for _, x := range all {
			if x.ID == r.rule {
				only = append(only, x)
			}
		}
		e, err := New(only)
		if err != nil {
			t.Fatal(err)
		}
		var paths []string
		for p := range r.files {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		files := r.files
		pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(files[p]), nil }, ProjectOptions{})
		n := 0
		for _, f := range taintOnly(auditPath(t, e, pr, "a.py", []byte(files["a.py"]))) {
			if f.RuleID == r.rule {
				n++
			}
		}
		if n != r.want {
			t.Errorf("%s: %d, want %d\n%s", r.name, n, r.want, files["a.py"])
		}
	}
}

// Every Python sanitizer pattern written with a module must name the module
// it is read through: its prefix is a module (pyModuleHeads, the top-level
// modules the rules mean, so html.escape( is html's), or sanitizerModules
// lists one for its name (sa.text( after import sqlalchemy as sa). A new
// pattern with a prefix neither covers fails here, rather than becoming no
// sanitizer anywhere (commander, t9).
func TestQualifiedSanitizerPatternsResolve(t *testing.T) {
	pyModuleHeads := []string{"html", "markupsafe", "bleach", "urllib", "tornado", "os", "ast", "io", "ldap", "secrets",
		"shlex", "sqlalchemy", "uuid", "werkzeug", "yaml"}
	pyAliases := map[string]string{"sa": "sqlalchemy"} // import sqlalchemy as sa
	all, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	dotted := regexp.MustCompile(`^([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\.([A-Za-z_]\w*)\($`)
	n := 0
	for _, r := range all {
		if r.Lang != "python" {
			continue
		}
		for _, s := range r.Sanitizers {
			m := dotted.FindStringSubmatch(s)
			if m == nil {
				continue
			}
			n++
			prefix, name := m[1], m[2]
			head := strings.SplitN(prefix, ".", 2)[0]
			if slices.Contains(pyModuleHeads, head) {
				continue
			}
			ok := false
			for _, mod := range sanitizerModules["python"][name] {
				// from tornado import escape: tornado.escape for escape.; from
				// markupsafe import Markup: markupsafe.Markup for Markup.; and
				// the aliases the code conventionally writes
				if strings.HasSuffix(mod, "."+prefix) || pyAliases[prefix] == mod {
					ok = true
				}
			}
			if !ok {
				t.Errorf("%s: sanitizer %q: %q is no module this test knows, and sanitizerModules lists none for %q", r.ID, s, prefix, name)
			}
		}
	}
	if n == 0 {
		t.Fatal("no Python sanitizer pattern with a module read")
	}
}
