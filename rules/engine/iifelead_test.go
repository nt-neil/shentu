package engine

import "testing"

// A closure called where it is written, after a PHP keyword the grammar lets
// an expression or a statement follow (iifeLead, from php-src's
// zend_language_parser.y): the "(" after the keyword is no call of a name, so
// the closure's parameter takes the call's argument (S-312-3).
func TestIIFEAfterKeyword(t *testing.T) {
	e := engineForTest(t)
	iife := "(function ($a) { include $a; })($_GET['f'])"
	for _, c := range []struct {
		name, body string
		want       bool
	}{
		// new in iifeLead (not reported on integ 23c661d1, but else and do)
		{"clone", "function f() {\n  $o = clone " + iife + ";\n}\nf();", true},
		{"yield from", "function f() {\n  yield from " + iife + ";\n}\nforeach (f() as $v) {}", true},
		{"YIELD FROM in capitals", "function f() {\n  YIELD FROM " + iife + ";\n}\nforeach (f() as $v) {}", true},
		{"break (the grammar's optional_expr)", "function f() {\n  while (true) {\n    break " + iife + ";\n  }\n}\nf();", true},
		{"continue (the grammar's optional_expr)", "function f() {\n  while (true) {\n    continue " + iife + ";\n  }\n}\nf();", true},
		{"else (a statement)", "function f($c) {\n  if ($c) { echo 1; } else " + iife + ";\n}\nf(0);", true},
		{"do (a statement)", "function f() {\n  do " + iife + "; while (false);\n}\nf();", true},
		// in iifeLead before
		{"return", "function f() {\n  return " + iife + ";\n}\nf();", true},
		{"RETURN in capitals", "function f() {\n  RETURN " + iife + ";\n}\nf();", true},
		// a limit: the parser skips a case label's expression, any expression,
		// so nothing in it is read (as on integ; a v0.6 todo)
		{"case (limit: case labels are not read)", "function f($x) {\n  switch ($x) {\n    case " + iife + ":\n      break;\n  }\n}\nf(1);", false},
		// no closure called where it is written: as before
		{"a function named wrap", "function f() {\n  wrap" + iife + ";\n}\nf();", false},
		{"a function named from", "function f() {\n  from" + iife + ";\n}\nf();", false},
		{"a method", "function f($o) {\n  $o->m" + iife + ";\n}\nf(null);", false},
		{"new (a class reference, its arguments)", "function f() {\n  $o = new " + iife + ";\n}\nf();", false},
		{"a closure only defined", "function f() {\n  $g = function ($a) { include $a; };\n}\nf();", false},
	} {
		src := []byte("<?php\n" + c.body + "\n")
		pr := e.NewProject([]string{"a.php"}, func(string) ([]byte, error) { return src, nil }, ProjectOptions{})
		got := false
		for _, f := range taintOnly(auditPath(t, e, pr, "a.php", src)) {
			got = got || f.RuleID == "php-path-traversal-file-include"
		}
		if got != c.want {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.want)
		}
	}
}
