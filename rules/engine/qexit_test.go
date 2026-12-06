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
