package engine

import (
	"slices"
	"strings"
	"testing"
)

// A binding of a bare sink's name stops the file's own function of that name
// from standing for the sink only where the binding's scope holds the call:
// a local of another function does not, a parameter of the calling function
// or a global does.
func TestBareSinkBindingScope(t *testing.T) {
	e := engineForTest(t)
	const sqla, jsExec = "python-sqli-sqlalchemy-text", "js-cmdi-exec"
	py := func(lines ...string) string {
		return "import sqlalchemy as sa\nfrom flask import request\ndef text(m):\n    return m\n" + strings.Join(lines, "\n") + "\n"
	}
	const q = "text(f\"x {request.args['q']}\")"
	js := func(lines ...string) string {
		return "const app = require('express')()\nconst cp = require('child_process')\nfunction exec(c) { return c }\n" + strings.Join(lines, "\n") + "\n"
	}
	long := strings.Repeat("a + ", 300) + "a" // past exprEndCap
	const route = "app.get('/a', (req, res) => { res.send(exec(`ls ${req.query.d}`)) })"
	for _, c := range []struct {
		name, rule, lang, src string
		want                  []int
	}{
		// Python: lines 1-4 are the imports and def text.
		{"a local text in another function", sqla, "python",
			py("def g(r):", "    text = r.text", "    return text.upper()", "def h():", "    return "+q), nil},
		{"a loop variable text in another function", sqla, "python",
			py("def g(rows):", "    for text in rows:", "        print(text)", "def h():", "    return "+q), nil},
		{"a comprehension variable text in another function", sqla, "python",
			py("def g(rows):", "    return [text for text in rows]", "def h():", "    return "+q), nil},
		{"text read as a subscript", sqla, "python",
			py("cache = {}", "cache[text] = 1", "def h():", "    return "+q), nil},
		{"a one-line def with a parameter text", sqla, "python",
			py("def g(text): x = 1", "def h():", "    return "+q), nil},
		{"a one-line if reading text", sqla, "python",
			py("if callable(text): x = 1", "def h():", "    return "+q), nil},
		{"neutral: a parameter text of another function", sqla, "python",
			py("def g(text):", "    return text.upper()", "def h():", "    return "+q), nil},
		{"a lambda's parameter text, its default taken for an assignment", sqla, "python",
			py("f = lambda text, y=1: y", "def h():", "    return "+q), nil},
		{"a parameter text of the calling function", sqla, "python",
			py("def h(text):", "    return "+q), []int{6}},
		{"text bound by := in the calling function", sqla, "python",
			py("def h():", "    if (text := sa.text):", "        return "+q), []int{7}},
		{"a later target of a module loop: for k, text in", sqla, "python",
			py("for k, text in {1: sa.text}.items():", "    pass", "def h():", "    return "+q), []int{8}},
		{"neutral: a local text in the calling function", sqla, "python",
			py("def h():", "    text = sa.text", "    return "+q), []int{7}},
		{"neutral: text declared global and assigned in another function", sqla, "python",
			py("def g():", "    global text", "    text = sa.text", "def h():", "    return "+q), []int{9}},
		{"neutral: nonlocal text assigned in an inner function", sqla, "python",
			py("def h():", "    text = None", "    def inner():", "        nonlocal text", "        text = sa.text", "    inner()", "    return "+q), []int{11}},
		{"neutral: a class attribute text (counts for the file)", sqla, "python",
			py("class C:", "    text = 'x'", "def h():", "    return "+q), []int{8}},
		{"neutral: a local text of the function around the calling one", sqla, "python",
			py("def h():", "    text = sa.text", "    def inner():", "        return "+q, "    return inner()"), []int{8}},
		{"neutral: a lambda past the cap, then text assigned at the top (N-420-1)", sqla, "python",
			py("def h():", "    return "+q, "f = lambda: "+long, "text = sa.text"), []int{6}},
		{"neutral: a lambda past the cap in brackets, then text assigned at the top", sqla, "python",
			py("def h():", "    return "+q, "g = [lambda: "+long+"]", "text = sa.text"), []int{6}},
		{"neutral: text assigned sa.text at the top", sqla, "python",
			py("text = sa.text", "def h():", "    return "+q), []int{7}},

		// JavaScript: lines 1-3 are the requires and function exec.
		{"exec read with no semicolon, then a declaration on the next line", jsExec, "js",
			js("console.log(exec)", "const y = 2", route), nil},
		{"exec in an array with no semicolon, then a declaration", jsExec, "js",
			js("[exec, 1].forEach(console.log)", "let a = 1", route), nil},
		{"if (exec) with no semicolon, then a declaration", jsExec, "js",
			js("if (exec) console.log(1)", "var y = 2", route), nil},
		{"an arrow function's parameter exec, its body assigns", jsExec, "js",
			js("const f = (exec) => { let x = 1; return x }", route), nil},
		{"a let exec in another function", jsExec, "js",
			js("function g() { let exec = 1; return exec }", route), nil},
		{"a default parameter exec of another function", jsExec, "js",
			js("function run(exec = 1) { return exec }", route), nil},
		{"neutral: an arrow function's expression body with parameter exec", jsExec, "js",
			js("const f = exec => exec.trim()", route), nil},
		{"a for-of target exec", jsExec, "js",
			js("for (const [k, exec] of Object.entries({ a: cp.exec })) { console.log(k) }", route), []int{5}},
		{"neutral: exec assigned with no declaration in another function", jsExec, "js",
			js("function g() { exec = cp.exec }", route), []int{5}},
		{"neutral: a let exec in the handler", jsExec, "js",
			js("app.get('/a', (req, res) => { let exec = cp.exec; res.send(exec(`ls ${req.query.d}`)) })"), []int{4}},
		{"neutral: a let exec in a block of the handler (counts for the whole function)", jsExec, "js",
			js("app.get('/a', (req, res) => { { let exec = cp.exec } res.send(exec(`ls ${req.query.d}`)) })"), []int{4}},
		{"neutral: an arrow function's body past the cap, then var exec (N-420-1)", jsExec, "js",
			js(route, "const f = x => "+long, "var exec = cp.exec"), []int{4}},
		{"neutral: an arrow function's body with a bracket nothing closes, then var exec", jsExec, "js",
			js(route, "const f = x => foo(", "var exec = cp.exec"), []int{4}},
		{"init() with { var exec } on the next lines: a block, not a method (S-420-2)", jsExec, "js",
			js(route, "init()", "{", "  var exec = cp.exec", "}"), []int{4}},
		{"an Allman method of a class: its parameter exec (S-420b-1)", jsExec, "js",
			js("class A {", "  run(exec)", "  {", "    return exec", "  }", "}", route), nil},
		{"an Allman static method of a class", jsExec, "js",
			js("class A extends B {", "  static run(exec)", "  {", "    return exec", "  }", "}", route), nil},
		{"an Allman method of a TypeScript class: a typed parameter exec", jsExec, "ts",
			js("class A {", "  run(exec: string)", "  {", "    return exec", "  }", "}", route), nil},
		{"an Allman method of an object literal", jsExec, "js",
			js("const o = {", "  run(exec)", "  {", "    return exec", "  }", "}", route), nil},
		{"neutral: a class, then init() with { var exec } on the next lines: a block", jsExec, "js",
			js("class A {}", "init()", "{", "  var exec = cp.exec", "}", route), []int{9}},
		{"neutral: a case, then init() with { var exec } on the next lines: no object literal", jsExec, "js",
			js("switch (x) {", "case 1: {", "  init(a)", "  {", "    var exec = cp.exec", "  }", "}", "}", route), []int{12}},
		{"neutral: a label, then init() with { var exec } on the next lines", jsExec, "js",
			js("lbl: {", "  init(a)", "  {", "    var exec = cp.exec", "  }", "}", route), []int{10}},
		{"neutral: o.class, then a block with init() and { var exec }: no class body", jsExec, "js",
			js("o.class", "{", "  init(a)", "  {", "    var exec = cp.exec", "  }", "}", route), []int{11}},
		{"neutral: an array target over several lines with no semicolons", jsExec, "js",
			js("let exec, x;", "[", "  exec,", "  x", "] = [cp.exec, 1]", route), []int{9}},
	} {
		lang, ext := c.lang, map[string]string{"python": "py", "js": "js", "ts": "ts"}[c.lang]
		if lang == "ts" {
			lang = "js" // TypeScript scans as JavaScript, by its file name
		}
		fs, err := e.Scan(lang, "a."+ext, []byte(c.src))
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
