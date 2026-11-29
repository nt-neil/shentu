package engine

import (
	"maps"
	"os"
	"testing"

	"github.com/nt-neil/shentu/rules"
)

// A call's value is what the call returns. The name called may hold something
// in the state (a function expression or arrow assigned to it, a name a
// require() destructuring binds): that is the callee, not the value of the
// call, so it must not stand for the call's result after it.
func callPathEngine(t *testing.T) *Engine {
	t.Helper()
	three := 3
	e, err := New([]rules.Rule{
		{ID: "jwt-alg", Lang: "js", Class: "weak-crypto", CWE: "CWE-347", Severity: "high", Title: "t",
			Sources: []string{"jwt.decode("}, Sinks: []string{"jwt.verify("}, Sanitizers: []string{},
			Args: []rules.Args{{Sinks: []string{"jwt.verify("}, Arg: &three, Key: "algorithms"}}},
		{ID: "js-send", Lang: "js", Class: "xss", CWE: "CWE-79", Severity: "high", Title: "t",
			Sources: []string{"req.query"}, Sinks: []string{"res.send("}, Sanitizers: []string{"escapeHtml("}},
		{ID: "php-inc", Lang: "php", Class: "path-traversal", CWE: "CWE-22", Severity: "high", Title: "t",
			Sources: []string{"$_GET"}, Sinks: []string{"include "}, Sanitizers: []string{"basename("}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

type callPathCase struct {
	name  string
	files map[string]string
	want  bool
}

func callPathReported(t *testing.T, e *Engine, files map[string]string) bool {
	var paths []string
	for p := range files {
		paths = append(paths, p)
	}
	pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(files[p]), nil }, ProjectOptions{})
	for _, p := range paths {
		if len(taintOnly(auditPath(t, e, pr, p, []byte(files[p])))) > 0 {
			return true
		}
	}
	return false
}

const jwtHead = "const jwt = require('jsonwebtoken');\n"
const jwtUse = "function login(req, key) {\n  const token = req.body.id_token;\n  const { alg } = headerOf(token);\n  return jwt.verify(token, key, { algorithms: alg }).sub;\n}\n"
const jwtLib = "function headerOf(token) {\n  return jwt.decode(token, { complete: true }).header;\n}\nmodule.exports = { headerOf };\n"

func callPathCases() []callPathCase {
	same := func(def string) map[string]string { return map[string]string{"auth.js": jwtHead + def + jwtUse} }
	other := func(lib, imp, use string) map[string]string {
		return map[string]string{"utils.js": jwtHead + lib, "auth.js": jwtHead + imp + "\n" + use}
	}
	return []callPathCase{
		// helpers in the same file
		{"a function declaration", same("function headerOf(token) {\n  return jwt.decode(token, { complete: true }).header;\n}\n"), true},
		{"an arrow with braces", same("const headerOf = token => {\n  return jwt.decode(token, { complete: true }).header;\n};\n"), true},
		{"an arrow with an expression body", same("const headerOf = token => jwt.decode(token, { complete: true }).header;\n"), true},
		{"an async arrow", same("const headerOf = async token => {\n  return jwt.decode(token, { complete: true }).header;\n};\n"), true},
		{"an arrow with a default parameter", same("const headerOf = (token = '') => {\n  return jwt.decode(token, { complete: true }).header;\n};\n"), true},
		{"a function expression", same("const headerOf = function (token) {\n  return jwt.decode(token, { complete: true }).header;\n};\n"), true},
		{"an arrow through a variable", same("const headerOf = token => {\n  const d = jwt.decode(token, { complete: true });\n  return d.header;\n};\n"), true},
		// require() destructurings
		{"a destructured require", other(jwtLib, "const { headerOf } = require('./utils');", jwtUse), true},
		{"a renamed destructured require", other(jwtLib, "const { headerOf: h } = require('./utils');", "function login(req, key) {\n  const token = req.body.id_token;\n  const { alg } = h(token);\n  return jwt.verify(token, key, { algorithms: alg }).sub;\n}\n"), true},
		{"a nested destructured require (known limit: a method of an exported object)", other("const auth = {\n  headerOf(token) {\n    return jwt.decode(token, { complete: true }).header;\n  },\n};\nmodule.exports = { auth };\n", "const { auth: { headerOf } } = require('./utils');", jwtUse), false},
		// a module's members taken by another name (engine-module-member-alias)
		{"a require destructured after it", other(jwtLib, "const utils = require('./utils');\nconst { headerOf } = utils;", jwtUse), true},
		{"a require destructured after it, renamed", other(jwtLib, "const utils = require('./utils');\nconst { headerOf: h } = utils;", "function login(req, key) {\n  const token = req.body.id_token;\n  const { alg } = h(token);\n  return jwt.verify(token, key, { algorithms: alg }).sub;\n}\n"), true},
		{"a member of a required module kept in a name", other(jwtLib, "const utils = require('./utils');\nconst headerOf = utils.headerOf;", jwtUse), true},
		{"a member of an imported namespace kept in a name", other(jwtLib, "import * as utils from './utils';\nconst headerOf = utils.headerOf;", jwtUse), true},
		{"a member read off require() itself", other(jwtLib, "const headerOf = require('./utils').headerOf;", jwtUse), true},
		{"the alias before the require it reads", other(jwtLib, "let utils;\nutils = null;\nconst headerOf = utils2.headerOf;\nconst utils2 = require('./utils');", jwtUse), true},
		{"a member of a module whose function returns no input", other("function headerOf(token) {\n  return { alg: 'RS256' };\n}\nmodule.exports = { headerOf };\n", "const utils = require('./utils');\nconst headerOf = utils.headerOf;", jwtUse), false},
		{"a member of a module that does not export it", other("function other(token) {\n  return jwt.decode(token, { complete: true }).header;\n}\nmodule.exports = { other };\n", "const utils = require('./utils');\nconst headerOf = utils.headerOf;", jwtUse), false},
		{"a member of a name that is not a module", other(jwtLib, "const utils = { headerOf: t => ({ alg: 'RS256' }) };\nconst headerOf = utils.headerOf;", jwtUse), false},
		// counter-examples
		{"the name given a clean function again (known limit: both functions are read as one)", same("let headerOf = token => jwt.decode(token, { complete: true }).header;\nheaderOf = token => ({ alg: 'RS256' });\n"), true},
		{"an arrow that returns no input", same("const headerOf = token => ({ alg: 'RS256' });\n"), false},
		{"a sanitizer kept in a variable (known limit: not read as the sanitizer)", map[string]string{"a.js": "const clean = escapeHtml;\nfunction h(req, res) {\n  res.send(clean(req.query.x));\n}\n"}, true},
		{"a sanitizer called by its name", map[string]string{"a.js": "function h(req, res) {\n  res.send(escapeHtml(req.query.x));\n}\n"}, false},
		{"a callback passed to map", map[string]string{"a.js": "const fn = s => s.trim();\nfunction h(req, res) {\n  res.send([req.query.x].map(fn).join(''));\n}\n"}, true},
		{"array_map with a builtin", map[string]string{"a.php": "<?php\n$p = array_map('trim', $_GET['p']);\ninclude $p[0];\n"}, true},
		{"array_map with basename (as before this change)", map[string]string{"a.php": "<?php\n$p = array_map('basename', $_GET['p']);\ninclude $p[0];\n"}, true},
		{"a method of an object holding input (as before this change)", map[string]string{"a.php": "<?php\nclass R { function get($k) { return $this->v[$k]; } }\n$req = new R();\n$req->v = $_GET;\ninclude $req->get('p');\n"}, false},
		{"a method of the request object", map[string]string{"a.js": "function h(req, res) {\n  res.send(req.query.get('x'));\n}\n"}, true},
	}
}

func TestCallPathKeepsTheCallValue(t *testing.T) {
	e := callPathEngine(t)
	report := os.Getenv("ZZ_CALLPATH_REPORT") != ""
	for _, c := range callPathCases() {
		t.Run(c.name, func(t *testing.T) {
			got := callPathReported(t, e, c.files)
			if report {
				t.Logf("RESULT %-55s %v", c.name, got)
				return
			}
			if got != c.want {
				t.Errorf("reported %v, want %v", got, c.want)
			}
		})
	}
}

// Only a member read alone is an alias of the module's function.
func TestJSMemberAliasesIndexed(t *testing.T) {
	src := "const utils = require('./utils');\n" +
		"const a = utils.f;\n" +
		"const { g, h: k } = utils;\n" +
		"const r = require('./other').q;\n" +
		"const v = utils.f('x');\n" +
		"const w = utils.f.bind(null);\n" +
		"obj.x = utils.f;\n" +
		"const local = { f: 1 };\n" +
		"const z = local.f;\n" +
		"const { m: { n } } = utils;\n"
	fi := &fileIndex{}
	indexJS(lex("js", src, nil), fi)
	want := map[string]imp{"utils": {"./utils", ""}, "a": {"./utils", "f"}, "g": {"./utils", "g"}, "k": {"./utils", "h"}, "r": {"./other", "q"}}
	if !maps.Equal(fi.Imports, want) {
		t.Errorf("imports %v, want %v", fi.Imports, want)
	}
}

// memberAliasRows are the ways a file can make an alias another function
// (review S-324-1): none of them is indexed, so the call is not followed into
// the module and no check there is read as this call's.
func memberAliasRows() []struct {
	name, src string
	alias     bool
} {
	return []struct {
		name, src string
		alias     bool
	}{
		{"const f = h.f", "const h = require('./b');\nconst f = h.f;\nf(x);\n", true},
		{"const { f } = h", "const h = require('./b');\nconst { f } = h;\nf(x);\n", true},
		{"const f = require().f", "const f = require('./b').f;\nf(x);\n", true},
		{"import * as h", "import * as h from './b';\nconst f = h.f;\nf(x);\n", true},
		{"let, assigned again", "const h = require('./b');\nlet f = h.f;\nf = (x) => x;\nf(x);\n", false},
		{"let destructured, assigned again", "const h = require('./b');\nlet { f } = h;\nf = (x) => x;\nf(x);\n", false},
		{"var, assigned in another function", "const h = require('./b');\nvar f = h.f;\nfunction reset() { f = (x) => x; }\nreset();\nf(x);\n", false},
		{"const, assigned again", "const h = require('./b');\nconst f = h.f;\nf = (x) => x;\nf(x);\n", false},
		{"shadowed in a block", "const h = require('./b');\nconst f = h.f;\nfunction g() {\n  const f = (x) => x;\n  f(x);\n}\n", false},
		{"a parameter of that name", "const h = require('./b');\nconst f = h.f;\nfunction g(f) { return f(x); }\n", false},
		{"declared again by function", "const h = require('./b');\nconst f = h.f;\nfunction f(x) { return x; }\nf(x);\n", false},
		{"the alias in another scope", "const h = require('./b');\nfunction other() {\n  const f = h.f;\n  return f;\n}\nconst f = (x) => x;\nf(x);\n", false},
		{"the alias passed on", "const h = require('./b');\nconst f = h.f;\nwrap(f);\nf(x);\n", false},
		{"a parameter shadows the module", "const h = require('./b');\nfunction mk(h) {\n  const f = h.f;\n  return f(x);\n}\n", false},
		{"the module's member assigned before", "const h = require('./b');\nh.f = (x) => x;\nconst f = h.f;\nf(x);\n", false},
		{"the module's member assigned after", "const h = require('./b');\nconst f = h.f;\nh.f = (x) => x;\nf(x);\n", false},
		{"the module assigned again", "let h = require('./b');\nh = { f: (x) => x };\nconst f = h.f;\nf(x);\n", false},
		{"the module declared again in a block", "const h = require('./b');\nconst f = h.f;\nif (y) {\n  const h = other;\n}\nf(x);\n", false},
		{"the module passed on", "const h = require('./b');\nconst f = h.f;\npatch(h);\nf(x);\n", false},
		{"the module by let", "let h = require('./b');\nconst f = h.f;\nf(x);\n", false},
		{"another handle on the module changes it", "const h = require('./b');\nconst h2 = require('./b');\nh2.f = (x) => x;\nconst f = h.f;\nf(x);\n", false},
		{"require() itself changes the module", "const f = require('./b').f;\nrequire('./b').f = (x) => x;\nf(x);\n", false},
		{"an import and a require of the module", "import * as h from './b';\nconst f = h.f;\nconst m = require(\"./b\");\nf(x);\n", false},
	}
}

func TestJSMemberAliasRebound(t *testing.T) {
	for _, r := range memberAliasRows() {
		t.Run(r.name, func(t *testing.T) {
			fi := &fileIndex{}
			indexJS(lex("js", r.src, nil), fi)
			if _, ok := fi.Imports["f"]; ok != r.alias {
				t.Errorf("f indexed %v, want %v (imports %v)", ok, r.alias, fi.Imports)
			}
		})
	}
}
