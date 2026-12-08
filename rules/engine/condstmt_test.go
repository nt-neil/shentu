package engine

import (
	"fmt"
	"slices"
	"testing"
)

// A conditional expression that is the whole statement is an if: an exit
// in one branch ends the path where its condition holds (X if C else Y,
// C ? X : Y).
func TestCondExprStatement(t *testing.T) {
	e := engineForTest(t)
	py := "import os\nfrom flask import Flask, request, send_file, abort\napp = Flask(__name__)\n@app.get('/d')\ndef d():\n    p = os.path.realpath(os.path.join(BASE, request.args['f']))\n    %s\n    return send_file(p)\n"
	js := "app.get('/x', (req, res) => {\n  const c = req.query.c;\n  %s\n  exec(c);\n});\n"
	php := "<?php\n$c = $_GET['c'];\n%s\nshell_exec($c);\n"
	for _, c := range []struct {
		name, lang, rule, form, stmt string
		want                         bool
	}{
		{"python abort if the check fails", "python", "python-path-traversal-send-file", py, "abort(403) if not p.startswith(BASE + os.sep) else None", false},
		{"python abort in the else branch", "python", "python-path-traversal-send-file", py, "None if p.startswith(BASE + os.sep) else abort(403)", false},
		{"python abort in a nested else branch", "python", "python-path-traversal-send-file", py, "None if p.startswith(BASE + os.sep) else abort(403) if p else abort(404)", false},
		{"neutral: python abort on another check", "python", "python-path-traversal-send-file", py, "abort(403) if request.method == 'X' else None", true},
		{"neutral: python no exit in either branch", "python", "python-path-traversal-send-file", py, "print(p) if not p.startswith(BASE + os.sep) else None", true},
		{"neutral: python a value assigned", "python", "python-path-traversal-send-file", py, "x = abort(403) if not p.startswith(BASE + os.sep) else None", true},
		{"js exit if the check fails", "js", "", js, "!['a', 'b'].includes(c) ? process.exit(1) : null;", false},
		{"js exit in the else branch", "js", "", js, "['a', 'b'].includes(c) ? null : process.exit(1);", false},
		{"neutral: js exit on another check", "js", "", js, "req.query.x ? process.exit(1) : null;", true},
		{"neutral: js a value assigned", "js", "", js, "const x = !['a', 'b'].includes(c) ? process.exit(1) : null;", true},
		{"neutral: a TypeScript optional method in a class", "js", "", js, "class K { m?(): void; n?: string }\n  req.query.x ? process.exit(1) : null;", true},
		{"php die if the check fails", "php", "php-cmdi-shell-exec", php, "!in_array($c, ['a', 'b'], true) ? die('no') : null;", false},
		{"neutral: php echo of the value", "php", "php-cmdi-shell-exec", php, "echo !in_array($c, ['a', 'b'], true) ? 'no' : 'ok';", true},
	} {
		fs, err := e.Scan(c.lang, c.name, []byte(fmt.Sprintf(c.form, c.stmt)))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := slices.ContainsFunc(fs, func(f Finding) bool { return c.rule == "" || f.RuleID == c.rule })
		if got != c.want {
			t.Errorf("%s: reported %v, want %v (%v)", c.name, got, c.want, fs)
		}
	}
}
