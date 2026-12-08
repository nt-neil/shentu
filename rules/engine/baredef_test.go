package engine

import (
	"slices"
	"testing"
)

// A sink written as a bare name (text(, exec() called where the file defines
// a function of that name itself is that function: its summary says what
// reaches a real sink, not the sink's name.
func TestBareSinkOwnDefinition(t *testing.T) {
	e := engineForTest(t)
	const sqla, jsExec = "python-sqli-sqlalchemy-text", "js-cmdi-exec"
	const q = "text(f\"x {request.args['q']}\")"
	for _, c := range []struct {
		name, rule, lang, src string
		want                  []int
	}{
		{"a def text inside the handler", sqla, "python",
			"from flask import request\ndef h():\n    def text(m):\n        return m\n    return " + q + "\n", nil},
		{"a def text at the top", sqla, "python",
			"from flask import request\ndef text(m):\n    return m\ndef h():\n    return " + q + "\n", nil},
		{"a def text that passes it on to sqlalchemy.text", sqla, "python",
			"import sqlalchemy\nfrom flask import request\ndef text(m):\n    return sqlalchemy.text(m)\ndef h():\n    return " + q + "\n", []int{4}},
		{"neutral: text imported from sqlalchemy", sqla, "python",
			"from flask import request\nfrom sqlalchemy import text\ndef h():\n    return " + q + "\n", []int{4}},
		{"neutral: imported, and a def text in another function", sqla, "python",
			"from flask import request\nfrom sqlalchemy import text\ndef g():\n    def text(m):\n        return m\n    return text('a')\ndef h():\n    return " + q + "\n", []int{8}},
		{"neutral: neither imported nor defined", sqla, "python",
			"from flask import request\ndef h():\n    return " + q + "\n", []int{3}},
		{"neutral: a method named text", sqla, "python",
			"from flask import request\nclass C:\n    def text(self, m):\n        return m\ndef h():\n    return " + q + "\n", []int{6}},
		{"a function exec of the file", jsExec, "js",
			"const app = require('express')()\nfunction exec(c) { return c }\napp.get('/a', (req, res) => { res.send(exec(`ls ${req.query.d}`)) })\n", nil},
		{"a function exec that runs it through child_process", jsExec, "js",
			"const cp = require('child_process')\nconst app = require('express')()\nfunction exec(c) { return cp.exec(c) }\napp.get('/a', (req, res) => { exec(`ls ${req.query.d}`) })\n", []int{3}},
		{"an MCP tool's own def text", sqla, "python",
			"from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\n@mcp.tool()\ndef g(job: str):\n    def text(m):\n        return m\n    return text(f'job {job}')\n", nil},
		{"a def text, and text passed by keyword elsewhere", sqla, "python",
			"from flask import request\ndef text(m):\n    return m\ndef g(m):\n    return render(text=m)\ndef h():\n    return " + q + "\n", nil},
		{"neutral: a def text, then text assigned sqlalchemy.text at the top", sqla, "python",
			"import sqlalchemy\nfrom flask import request\ndef text(m):\n    return m\ntext = sqlalchemy.text\ndef h():\n    return " + q + "\n", []int{7}},
		{"neutral: text assigned sa.text at the top, a def text in another function", sqla, "python",
			"import sqlalchemy as sa\nfrom flask import request\ntext = sa.text\ndef g():\n    def text(m):\n        return m\n    return text('a')\ndef h():\n    return " + q + "\n", []int{9}},
		{"neutral: a star import, a def text in another function", sqla, "python",
			"from flask import request\nfrom sqlalchemy import *\ndef g():\n    def text(m):\n        return m\n    return text('a')\ndef h():\n    return " + q + "\n", []int{8}},
		{"neutral: a star import, then a def text at the top (matched, as before)", sqla, "python",
			"from flask import request\nfrom sqlalchemy import *\ndef text(m):\n    return m\ndef h():\n    return " + q + "\n", []int{6}},
		{"neutral: text first of a tuple assigned at the top, a def text in another function", sqla, "python",
			"import sqlalchemy as sa\nfrom flask import request\ntext, y = sa.text, 1\ndef g():\n    def text(m):\n        return m\n    return text('a')\ndef h():\n    return " + q + "\n", []int{9}},
		{"neutral: text assigned with a type annotation at the top, a def text in another function", sqla, "python",
			"import sqlalchemy as sa\nfrom flask import request\ntext: object = sa.text\ndef g():\n    def text(m):\n        return m\n    return text('a')\ndef h():\n    return " + q + "\n", []int{9}},
		{"neutral: exec first of an array assigned, a function exec in another function", jsExec, "js",
			"const app = require('express')()\nconst cp = require('child_process')\nlet exec, x\n[exec, x] = [cp.exec, 1]\nfunction g() { function exec(c) { return c } return exec('a') }\napp.get('/a', (req, res) => { exec(`ls ${req.query.d}`) })\n", []int{6}},
		{"a def text, and text passed as a plain argument elsewhere", sqla, "python",
			"from flask import request\ndef text(m):\n    return m\ndef g(m):\n    return render(m, text, size=1)\ndef h():\n    return " + q + "\n", nil},
		{"a const exec of an arrow function", jsExec, "js",
			"const app = require('express')()\nconst exec = (c) => c\napp.get('/a', (req, res) => { res.send(exec(`ls ${req.query.d}`)) })\n", nil},
		{"neutral: exec assigned util.promisify(cp.exec), a function exec in another function", jsExec, "js",
			"const app = require('express')()\nconst cp = require('child_process')\nconst util = require('util')\nconst exec = util.promisify(cp.exec)\nfunction g() { function exec(c) { return c } return exec('a') }\napp.get('/a', async (req, res) => { await exec(`ls ${req.query.d}`) })\n", []int{6}},
		{"neutral: exec from child_process", jsExec, "js",
			"const { exec } = require('child_process')\nconst app = require('express')()\napp.get('/a', (req, res) => { exec(`ls ${req.query.d}`) })\n", []int{3}},
	} {
		fs, err := e.Scan(c.lang, "a."+map[string]string{"python": "py", "js": "js"}[c.lang], []byte(c.src))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var got []int
		for _, f := range fs {
			if f.RuleID == c.rule {
				got = append(got, f.Line)
			}
		}
		slices.Sort(got)
		got = slices.Compact(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.want)
		}
	}
}
