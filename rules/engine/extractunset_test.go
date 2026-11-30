package engine

import (
	"testing"
)

// unset($p) leaves $p undefined, so extract(..., EXTR_SKIP) sets it from the
// array (S-325-1), and so does EXTR_PREFIX_SAME, which finds no collision:
// reported, in a function, a method, a closure's use, for a local, and when
// only one branch unsets it. $p = null is still defined; EXTR_OVERWRITE,
// EXTR_IF_EXISTS and $p read without extract() give what integ gives.
func TestExtractSkipAfterUnset(t *testing.T) {
	e := engineForTest(t)
	for _, c := range []struct {
		name, body string
		want       bool
	}{
		// unset, then EXTR_SKIP: reported (not on integ f5d4f782)
		{"a parameter", "function f($p) {\n  unset($p);\n  extract($_GET, EXTR_SKIP);\n  include $p;\n}\nf('a.php');", true},
		{"two unset at once", "function f($q, $p) {\n  unset($q, $p);\n  extract($_GET, EXTR_SKIP);\n  include $p;\n}\nf(1, 'a.php');", true},
		{"a method's parameter", "class C {\n  function m($p) {\n    unset($p);\n    extract($_GET, EXTR_SKIP);\n    include $p;\n  }\n}\n(new C())->m('a.php');", true},
		{"a local", "function f() {\n  $p = 'a.php';\n  unset($p);\n  extract($_GET, EXTR_SKIP);\n  include $p;\n}\nf();", true},
		{"a closure's use", "function f($p) {\n  (function () use ($p) {\n    unset($p);\n    extract($_GET, EXTR_SKIP);\n    include $p;\n  })();\n}\nf('a.php');", true},
		{"unset on one branch", "function f($p, $c) {\n  if ($c) { unset($p); }\n  extract($_GET, EXTR_SKIP);\n  include $p;\n}\nf('a.php', 1);", true},
		{"a literal array", "function f($p) {\n  unset($p);\n  extract(['p' => $_GET['p']], EXTR_SKIP);\n  include $p;\n}\nf('a.php');", true},
		{"UNSET in capitals (a PHP keyword ignores case)", "function f($p) {\n  UNSET($p);\n  extract($_GET, EXTR_SKIP);\n  include $p;\n}\nf('a.php');", true},
		{"EXTR_PREFIX_SAME after unset (no collision)", "function f($p) {\n  unset($p);\n  extract($_GET, EXTR_PREFIX_SAME, 'x');\n  include $p;\n}\nf('a.php');", true},
		{"EXTR_PREFIX_SAME, a literal array after unset", "function f($p) {\n  unset($p);\n  extract(['p' => $_GET['p']], EXTR_PREFIX_SAME, 'x');\n  include $p;\n}\nf('a.php');", true},
		// not reported, as on integ
		{"no unset", "function f($p) {\n  extract($_GET, EXTR_SKIP);\n  include $p;\n}\nf('a.php');", false},
		{"a local, no unset", "function f() {\n  $p = 'a.php';\n  extract($_GET, EXTR_SKIP);\n  include $p;\n}\nf();", false},
		{"set to null (still defined)", "function f($p) {\n  $p = null;\n  extract($_GET, EXTR_SKIP);\n  include $p;\n}\nf('a.php');", false},
		{"unset after the extract", "function f($p) {\n  extract($_GET, EXTR_SKIP);\n  include $p;\n  unset($p);\n}\nf('a.php');", false},
		{"another variable unset", "function f($p, $q) {\n  unset($q);\n  extract($_GET, EXTR_SKIP);\n  include $p;\n}\nf('a.php', 1);", false},
		{"assigned again after unset", "function f($p) {\n  unset($p);\n  $p = 'b.php';\n  extract($_GET, EXTR_SKIP);\n  include $p;\n}\nf('a.php');", false},
		{"an element unset", "function f($a) {\n  unset($a['k']);\n  extract($_GET, EXTR_SKIP);\n  include $a['p'];\n}\nf(['p' => 'a.php']);", false},
		{"a literal array, no unset", "function f($p) {\n  extract(['p' => $_GET['p']], EXTR_SKIP);\n  include $p;\n}\nf('a.php');", false},
		{"EXTR_PREFIX_SAME, no unset (a collision: x_p is set)", "function f($p) {\n  extract($_GET, EXTR_PREFIX_SAME, 'x');\n  include $p;\n}\nf('a.php');", false},
		// the mark changes nothing else: as on integ
		{"unset, no extract", "function f($p) {\n  unset($p);\n  include $p;\n}\nf('a.php');", false},
		{"unset, EXTR_OVERWRITE", "function f($p) {\n  unset($p);\n  extract($_GET, EXTR_OVERWRITE);\n  include $p;\n}\nf('a.php');", true},
		// a limit (more reports, as on integ): EXTR_IF_EXISTS sets no name unset()
		// removed, but it reads as defined
		{"unset, EXTR_IF_EXISTS", "function f($p) {\n  unset($p);\n  extract($_GET, EXTR_IF_EXISTS);\n  include $p;\n}\nf('a.php');", true},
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
