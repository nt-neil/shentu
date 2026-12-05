package engine

import (
	"maps"
	"slices"
	"testing"
	"time"
)

// TestCrossNeededCallables: a sink method reached only through a callable a
// PHP builtin calls (call_user_func, call_user_func_array), or through an
// object the file's top-level code makes, is followed: the file's calls pass
// runs. Before, the call graph saw no caller of the method and the pass was
// skipped, both for the file on its own and on the product path.
func TestCrossNeededCallables(t *testing.T) {
	e := engineForTest(t)
	cls := "class C {\n  function m($x) { system($x); }\n  static function s($x) { system($x); }\n"
	cases := []struct {
		name, path, src string
		want            []int // lines reported, file on its own and on the product path
	}{
		{"array($this) in a method nobody calls", "a.php", "<?php\n" + cls + "  function n() { call_user_func(array($this, 'm'), $_GET['c']); }\n}\n", []int{3}},
		{"[$this] in a method nobody calls", "a.php", "<?php\n" + cls + "  function n() { call_user_func([$this, 'm'], $_GET['c']); }\n}\n", []int{3}},
		{"array_map", "a.php", "<?php\n" + cls + "  function n() { return array_map(array($this, 'm'), $_GET['c']); }\n}\n", []int{3}},
		{"call_user_func_array", "a.php", "<?php\n" + cls + "  function n() { call_user_func_array(array($this, 'm'), array($_GET['c'])); }\n}\n", []int{3}},
		{"function name at top level", "a.php", "<?php\nfunction f($x) { system($x); }\ncall_user_func('f', $_GET['c']);\n", []int{2}},
		{"array('C', 's') at top level", "a.php", "<?php\n" + cls + "}\ncall_user_func(array('C', 's'), $_GET['c']);\n", []int{4}},
		{"'C::s' at top level", "a.php", "<?php\n" + cls + "}\ncall_user_func('C::s', $_GET['c']);\n", []int{4}},
		{"top-level object", "a.php", "<?php\n" + cls + "}\n$c = new C();\n$c->m($_GET['c']);\n", []int{3}},
		{"top-level object, JavaScript", "a.js", "const cp = require('child_process');\nclass R { m(x) { cp.exec(x); } }\nconst app = require('express')();\nconst r = new R();\napp.get('/x', (req, res) => { r.m(req.query.c); });\n", []int{2}},
		{"object made in a route callback, JavaScript", "a.js", "const cp = require('child_process');\nclass R { m(x) { cp.exec(x); } }\nconst app = require('express')();\napp.get('/x', (req, res) => { const r = new R(); r.m(req.query.c); });\n", []int{2}},
		{"top-level object, Python", "a.py", "import os\nfrom flask import request\nclass R:\n    def m(self, x):\n        os.system(x)\nr = R()\nr.m(request.args['c'])\n", []int{5}},
		// Unchanged: followed before too.
		{"direct call", "a.php", "<?php\nfunction f($x) { system($x); }\nf($_GET['c']);\n", []int{2}},
		{"$this->m in a method nobody calls", "a.php", "<?php\n" + cls + "  function n() { $this->m($_GET['c']); }\n}\n", []int{3}},
		{"object made in a function", "a.php", "<?php\n" + cls + "}\nfunction g() { $c = new C(); $c->m($_GET['c']); }\n", []int{3}},
		// Known issues: not followed.
		{"callable in a variable", "a.php", "<?php\n" + cls + "  function n() { $cb = array($this, 'm'); call_user_func($cb, $_GET['c']); }\n}\n", nil},
		{"top-level name given two classes", "a.php", "<?php\n" + cls + "}\nclass D { function m($x) { return $x; } }\n$c = new C();\n$c = new D();\n$c->m($_GET['c']);\n", nil},
	}
	for _, c := range cases {
		src := []byte(c.src)
		own, _, _ := e.ScanTimed(LangOf(c.path), c.path, src)
		pr := e.NewProject([]string{c.path}, func(string) ([]byte, error) { return src, nil }, ProjectOptions{})
		prod := taintOnly(auditPathChecked(t, e, pr, c.path, src))
		for _, got := range []struct {
			how string
			fs  []Finding
		}{{"file on its own", taintOnly(own)}, {"product path", prod}} {
			var lines []int
			for _, f := range got.fs {
				lines = append(lines, f.Line)
			}
			if !slices.Equal(lines, c.want) {
				t.Errorf("%s, %s: lines %v, want %v", c.name, got.how, lines, c.want)
			}
		}
	}
}

// TestCallableCallersKeepEdges: a callable a builtin calls gives its target a
// caller (callers, read by crossNeeded only) but no edge: the call graph's
// edges and its strongly connected components, which order the summaries, are
// those of the calls written out. Here b calls a, and a reaches b only through
// call_user_func: a and b stay apart, not one cycle; p and q, which call each
// other, are one.
func TestCallableCallersKeepEdges(t *testing.T) {
	src := "<?php\nclass C {\n  function a($x) { call_user_func(array($this, 'b'), $x); }\n  function b($x) { $this->a($x); system($x); }\n}\ncall_user_func('f', $_GET['c']);\nfunction f($x) { return $x; }\n" +
		"function p($x) { return call_user_func('q', $x) . q($x); }\nfunction q($x) { return p($x); }\n"
	ff := newFileFuncs(collectFuncs(phpTree(t, src), "php"), "php")
	ff.components(&budget{maxTok: 1 << 40, deadline: time.Now().Add(10 * time.Second)})
	wantEdges := map[string][]string{"c::b": {"c::a"}, "p": {"q"}, "q": {"p"}}
	gotEdges := map[string][]string{}
	for k, v := range ff.edges {
		if len(v) > 0 {
			gotEdges[k] = v
		}
	}
	if !maps.EqualFunc(gotEdges, wantEdges, slices.Equal[[]string]) {
		t.Errorf("edges %v, want %v (calls written out only)", gotEdges, wantEdges)
	}
	if ff.comp["c::a"] != -1 || ff.comp["c::b"] != -1 || ff.comp["f"] != -1 {
		t.Errorf("a, b or f recursive (components %v): the callable made an edge", ff.comps)
	}
	if c := ff.comp["p"]; c < 0 || len(ff.comps) != 1 || !slices.Equal(slices.Sorted(slices.Values(ff.comps[c])), []string{"p", "q"}) {
		t.Errorf("components %v, want p and q alone in one", ff.comps)
	}
	if !slices.Contains(ff.callers["c::b"], "c::a") {
		t.Errorf("callers of b %v: the callable in a is not counted", ff.callers["c::b"])
	}
}
