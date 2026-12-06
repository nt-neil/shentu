package engine

import (
	"fmt"
	"slices"
	"testing"
)

// abort(...) called through its module (bottle.abort, flask.abort,
// werkzeug.exceptions.abort), the name before it an import of the file,
// ends the request as abort(...) does; another value's abort does not.
func TestPyModuleAbort(t *testing.T) {
	e := engineForTest(t)
	const route = "@app.get('/d')\ndef d():\n    p = os.path.realpath(os.path.join(BASE, request.args['f']))\n    if not p.startswith(BASE + os.sep):\n        %s\n    return send_file(p)\n"
	for _, c := range []struct {
		name, head, stop string
		want             bool
	}{
		{"abort", "from bottle import abort\n", "abort(400)", false},
		{"bottle.abort", "import bottle\n", "bottle.abort(400, 'bad path')", false},
		{"flask.abort", "import flask\n", "flask.abort(403)", false},
		{"an alias of flask: read as bound again, as for sanitizers (known issue)", "import flask as fl\n", "fl.abort(403)", true},
		{"werkzeug.exceptions.abort", "import werkzeug.exceptions\n", "werkzeug.exceptions.abort(404)", false},
		{"from werkzeug import exceptions", "from werkzeug import exceptions\n", "exceptions.abort(404)", false},
		{"neutral: another object's abort", "import bottle\n", "resp.abort(400)", true},
		{"neutral: a value named bottle", "import bottle\nbottle = Session()\n", "bottle.abort(400)", true},
		{"neutral: bottle not imported", "", "bottle.abort(400)", true},
		{"neutral: abort of a module of no framework", "import mylib\n", "mylib.abort(400)", true},
		{"neutral: a member of the module's value", "import bottle\n", "bottle.response.abort(400)", true},
		{"neutral: abort's result used", "import flask\n", "x = flask.abort", true},
		{"abort in a conditional expression", "from bottle import abort\n", "abort(403) if request.method == 'X' else None", true},
		{"abort or another value", "from bottle import abort\n", "abort(403) or None", true},
		{"flask.abort in a conditional expression", "import flask\n", "flask.abort(403) if request.method == 'X' else None", true},
		{"flask.abort or another value", "import flask\n", "flask.abort(403) or None", true},
		{"abort with a comment after it", "import flask\n", "flask.abort(403)  # rejected", false},
	} {
		src := "import os\nfrom flask import Flask, request, send_file\n" + c.head + "app = Flask(__name__)\n" + fmt.Sprintf(route, c.stop)
		fs, err := e.Scan("python", "a.py", []byte(src))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := slices.ContainsFunc(fs, func(f Finding) bool { return f.RuleID == "python-path-traversal-send-file" })
		if got != c.want {
			t.Errorf("%s: reported %v, want %v (%v)", c.name, got, c.want, fs)
		}
	}
}

// An exit call ends the statement it is: with ";" or a comment after it in
// PHP and JS too, the sink after the check that rejects is not reached.
func TestExitCallWholeStatement(t *testing.T) {
	e := engineForTest(t)
	for _, c := range []struct {
		name, lang, rule, src string
	}{
		{"php wp_die ;", "php", "php-cmdi-shell-exec", "<?php\n$c = $_GET['c'];\nif (!in_array($c, ['a', 'b'], true)) {\n  wp_die('no') ; // rejected\n}\nshell_exec($c);\n"},
		{"php die() ;", "php", "php-cmdi-shell-exec", "<?php\n$c = $_GET['c'];\nif (!in_array($c, ['a', 'b'], true)) {\n  die() ; # rejected\n}\nshell_exec($c);\n"},
		{"js exit() ;", "js", "", "app.get('/x', (req, res) => {\n  const c = req.query.c;\n  if (!['a', 'b'].includes(c)) {\n    exit(1) ; // rejected\n  }\n  exec(c);\n});\n"},
		{"python abort()", "python", "python-cmdi-shell", "import os\nfrom flask import request, abort\n\ndef v():\n    c = request.args['c']\n    if c not in ('a', 'b'):\n        abort(400)  # rejected\n    os.system(c)\n"},
	} {
		fs, err := e.Scan(c.lang, c.name, []byte(c.src))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if slices.ContainsFunc(fs, func(f Finding) bool { return c.rule == "" || f.RuleID == c.rule }) {
			t.Errorf("%s: reported after the exit: %v", c.name, fs)
		}
	}
}
