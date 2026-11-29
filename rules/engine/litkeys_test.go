package engine

import (
	"testing"

	"github.com/nt-neil/shentu/rules"
)

// A foreach key of an array whose keys are all the code's literals is no
// input, even when its values are (litKeys). A key that is input, or an array
// the code may have rewritten where the analysis does not follow, still is.
func TestLitKeysForeach(t *testing.T) {
	arg4 := 4
	e, err := New([]rules.Rule{{ID: "hdr", Lang: "php", Class: "crlf", CWE: "CWE-93", Severity: "medium", Title: "t",
		Sources: []string{"$_POST", "$_GET"}, Sinks: []string{"mail("}, Sanitizers: []string{},
		Args: []rules.Args{{Sinks: []string{"mail("}, Arg: &arg4}}}})
	if err != nil {
		t.Fatal(err)
	}
	loop := "foreach ($u as $k => $v) {\n  mail('a@example.org', 'S', 'B', \"X-Key: {$k}\");\n}"
	for _, c := range []struct {
		name, body string
		want       bool
	}{
		{"[...] with literal keys", "$u = ['db.host' => $_POST['h'], 'db.pass' => $_POST['p']];\n" + loop, false},
		{"array(...) with literal keys", "$u = array('db.host' => $_POST['h'], 3 => $_POST['p']);\n" + loop, false},
		{"literal keys written by literal key since", "$u = ['a' => $_POST['h']];\n$u['b'] = $_POST['p'];\n" + loop, false},
		{"no keys written (a list)", "$u = [$_POST['h'], $_POST['p']];\n" + loop, false},
		{"the value itself is still input", "$u = ['db.host' => $_POST['h']];\nforeach ($u as $k => $v) {\n  mail('a@example.org', 'S', 'B', \"X-Val: {$v}\");\n}", true},
		{"$_POST's keys", "foreach ($_POST as $k => $v) {\n  mail('a@example.org', 'S', 'B', \"X-Key: {$k}\");\n}", true},
		{"array_keys($_GET)", "foreach (array_keys($_GET) as $i => $k) {\n  mail('a@example.org', 'S', 'B', \"X-Key: {$k}\");\n}", true},
		{"then written under a computed key", "$u = ['a' => $_POST['h']];\n$k0 = $_GET['k'];\n$u[$k0] = $_POST['p'];\n" + loop, true},
		{"then given $_POST whole", "$u = ['a' => $_POST['h']];\n$u = $_POST;\n" + loop, true},
		{"extract() in the function", "$u = ['a' => $_POST['h']];\nextract($_POST);\n" + loop, true},
		{"passed by reference to a function that writes keys", "$u = ['a' => $_POST['h']];\nfill($u);\n" + loop + "\n}\nfunction fill(&$a) {\n  $a[$_GET['k']] = 1;", true},
		{"one path written under a computed key with no input", "if (isset($_GET['x'])) {\n  $u = ['a' => $_POST['h']];\n} else {\n  $u = [];\n  $u[$_GET['k']] = 1;\n}\n" + loop, true},
		{"one path an empty literal", "if (isset($_GET['x'])) {\n  $u = ['a' => $_POST['h']];\n} else {\n  $u = [];\n}\n" + loop, false},
		{"then a key from input, the value not", "$u = ['a' => $_POST['h']];\n$u[$_GET['k']] = 1;\n" + loop, true},
		{"a ternary whose other side has a computed key", "$w = [];\n$w[$_GET['k']] = 1;\n$u = isset($_GET['x']) ? ['a' => $_POST['h']] : $w;\n" + loop, true},
		{"one path not literal", "if (isset($_GET['x'])) {\n  $u = ['a' => $_POST['h']];\n} else {\n  $u = $_POST;\n}\n" + loop, true},
		{"a computed key in the literal", "$u = [$_GET['k'] => $_POST['h']];\n" + loop, true},
		{"a spread in the literal", "$u = ['a' => $_POST['h'], ...$_POST];\n" + loop, true},
		{"an interpolated key in the literal", "$k0 = $_GET['k'];\n$u = [\"k{$k0}\" => $_POST['h']];\n" + loop, true},
		{"a heredoc key in the literal", "$k0 = $_GET['k'];\n$u = [<<<EOT\nk{$k0}\nEOT => $_POST['h']];\n" + loop, true},
		{"a copy of an array passed by reference", "$u = ['a' => $_POST['h']];\nfill($u);\n$b = $u;\nforeach ($b as $k => $v) {\n  mail('a@example.org', 'S', 'B', \"X-Key: {$k}\");\n}\n}\nfunction fill(&$a) {\n  $a[$_GET['k']] = 1;", true},
		{"a copy of a literal", "$u = ['a' => $_POST['h']];\n$b = $u;\nforeach ($b as $k => $v) {\n  mail('a@example.org', 'S', 'B', \"X-Key: {$k}\");\n}", false},
		{"a double-quoted key with no variable", "$u = [\"db.host\" => $_POST['h']];\n" + loop, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			src := "<?php\nfunction f() {\n" + c.body + "\n}\nadd_action('wp_ajax_x', 'f');\n"
			pr := e.NewProject([]string{"a.php"}, func(string) ([]byte, error) { return []byte(src), nil }, ProjectOptions{})
			got := false
			for _, f := range taintOnly(auditPath(t, e, pr, "a.php", []byte(src))) {
				got = got || f.RuleID == "hdr"
			}
			if got != c.want {
				t.Errorf("reported %v, want %v", got, c.want)
			}
		})
	}
}

// An array with literal keys given to a function keeps them literal there: a
// foreach over the parameter reads its keys as no input (litKeysArg). Its
// values, and keys the callee or the caller may make input, still are.
func TestLitKeysParam(t *testing.T) {
	arg4 := 4
	e, err := New([]rules.Rule{{ID: "hdr", Lang: "php", Class: "crlf", CWE: "CWE-93", Severity: "medium", Title: "t",
		Sources: []string{"$_POST", "$_GET"}, Sinks: []string{"mail("}, Sanitizers: []string{},
		Args: []rules.Args{{Sinks: []string{"mail("}, Arg: &arg4}}}})
	if err != nil {
		t.Fatal(err)
	}
	keyLoop := "foreach ($u as $k => $v) {\n    mail('a@example.org', 'S', 'B', \"X-Key: {$k}\");\n  }"
	valLoop := "foreach ($u as $k => $v) {\n    mail('a@example.org', 'S', 'B', \"{$k}: {$v}\");\n  }"
	lit := "$u = ['db.host' => $_POST['h'], 'db.pass' => $_POST['p']];\n"
	for _, c := range []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"a method given the array (b3-fx)", map[string]string{"a.php": "<?php\nclass C {\n  public function index() {\n    " + lit + "    $this->lit($u);\n  }\n  private function lit(array $u) {\n  " + keyLoop + "\n  }\n}\n"}, false},
		{"a function given the array", map[string]string{"a.php": "<?php\nfunction f() {\n  " + lit + "  g($u);\n}\nfunction g($u) {\n  " + keyLoop + "\n}\n"}, false},
		{"a function of another file", map[string]string{"a.php": "<?php\nrequire 'b.php';\nfunction f() {\n  " + lit + "  g($u);\n}\n", "b.php": "<?php\nfunction g($u) {\n  " + keyLoop + "\n}\n"}, false},
		{"passed on to a third function", map[string]string{"a.php": "<?php\nfunction f() {\n  " + lit + "  g($u);\n}\nfunction g($u) {\n  h($u);\n}\nfunction h($u) {\n  " + keyLoop + "\n}\n"}, false},
		// still reported
		{"the values (b3-fx raw)", map[string]string{"a.php": "<?php\nfunction f() {\n  " + lit + "  g($u);\n}\nfunction g($u) {\n  " + valLoop + "\n}\n"}, true},
		{"$_POST given", map[string]string{"a.php": "<?php\nfunction f() {\n  g($_POST);\n}\nfunction g($u) {\n  " + keyLoop + "\n}\n"}, true},
		{"a variable holding $_POST", map[string]string{"a.php": "<?php\nfunction f() {\n  $u = $_POST;\n  g($u);\n}\nfunction g($u) {\n  " + keyLoop + "\n}\n"}, true},
		{"a computed key in the array", map[string]string{"a.php": "<?php\nfunction f() {\n  $u = ['a' => $_POST['h'], $_GET['k'] => 1];\n  g($u);\n}\nfunction g($u) {\n  " + keyLoop + "\n}\n"}, true},
		{"the callee writes a computed key first", map[string]string{"a.php": "<?php\nfunction f() {\n  " + lit + "  g($u);\n}\nfunction g($u) {\n  $u[$_GET['k']] = 1;\n  " + keyLoop + "\n}\n"}, true},
		{"the callee replaces the parameter", map[string]string{"a.php": "<?php\nfunction f() {\n  " + lit + "  g($u);\n}\nfunction g($u) {\n  $u = $_POST;\n  " + keyLoop + "\n}\n"}, true},
		{"an array literal written in the call (known limit)", map[string]string{"a.php": "<?php\nfunction f() {\n  g(['db.host' => $_POST['h']]);\n}\nfunction g($u) {\n  " + keyLoop + "\n}\n"}, true},
		{"the caller writes keys by reference before the call", map[string]string{"a.php": "<?php\nfunction f() {\n  " + lit + "  fill($u);\n  g($u);\n}\nfunction fill(&$a) {\n  $a[$_GET['k']] = 1;\n}\nfunction g($u) {\n  " + keyLoop + "\n}\n"}, true},
		{"extract() in the caller", map[string]string{"a.php": "<?php\nfunction f() {\n  " + lit + "  extract($_POST);\n  g($u);\n}\nfunction g($u) {\n  " + keyLoop + "\n}\n"}, true},
		{"a global of the same name", map[string]string{"a.php": "<?php\nfunction f() {\n  global $u;\n  " + lit + "  g($u);\n}\nfunction g($u) {\n  " + keyLoop + "\n}\n"}, true},
		{"a static method given the array", map[string]string{"a.php": "<?php\nclass C {\n  public function index() {\n    " + lit + "    self::lit($u);\n  }\n  private static function lit($u) {\n  " + keyLoop + "\n  }\n}\n"}, false},
		{"a method of the file taking it by reference first", map[string]string{"a.php": "<?php\nclass C {\n  public function index() {\n    " + lit + "    $this->fill($u);\n    $this->lit($u);\n  }\n  private function fill(&$a) {\n    $a[$_GET['k']] = 1;\n  }\n  private function lit($u) {\n  " + keyLoop + "\n  }\n}\n"}, true},
		{"a method of another object given the array first", map[string]string{"a.php": "<?php\nclass C {\n  public function index($o) {\n    " + lit + "    $o->fill($u);\n    $this->lit($u);\n  }\n  private function lit($u) {\n  " + keyLoop + "\n  }\n}\n"}, true},
		{"a class that extends another (the parent's method may take it by reference)", map[string]string{"a.php": "<?php\nclass C extends P {\n  public function index() {\n    " + lit + "    $this->fill($u);\n    $this->lit($u);\n  }\n  private function lit($u) {\n  " + keyLoop + "\n  }\n}\n", "p.php": "<?php\nclass P {\n  protected function fill(&$a) {\n    $a[$_GET['k']] = 1;\n  }\n}\n"}, true},
		{"another class of the file declares the method without a reference", map[string]string{"a.php": "<?php\nclass D {\n  function fill($a) {}\n}\nclass C {\n  use T;\n  public function index() {\n    " + lit + "    $this->fill($u);\n    $this->lit($u);\n  }\n  private function lit($u) {\n  " + keyLoop + "\n  }\n}\n"}, true},
		{"static:: (a subclass may take its place)", map[string]string{"a.php": "<?php\nclass C {\n  public function index() {\n    " + lit + "    static::fill($u);\n    $this->lit($u);\n  }\n  public static function fill($a) {}\n  private function lit($u) {\n  " + keyLoop + "\n  }\n}\n"}, true},
		{"a final method of the file", map[string]string{"a.php": "<?php\nclass C {\n  public function index() {\n    " + lit + "    $this->fill($u);\n    $this->lit($u);\n  }\n  final public function fill($a) {}\n  private function lit($u) {\n  " + keyLoop + "\n  }\n}\n"}, false},
		{"a public method of a final class", map[string]string{"a.php": "<?php\nfinal class C {\n  public function index() {\n    " + lit + "    $this->fill($u);\n    $this->lit($u);\n  }\n  public function fill($a) {}\n  private function lit($u) {\n  " + keyLoop + "\n  }\n}\n"}, false},
		{"a public method a subclass of another file overrides", map[string]string{"a.php": "<?php\nclass C {\n  public function index() {\n    " + lit + "    $this->fill($u);\n    $this->lit($u);\n  }\n  public function fill($a) {}\n  private function lit($u) {\n  " + keyLoop + "\n  }\n}\n", "d.php": "<?php\nclass D extends C {\n  public function fill(&$a) {\n    $a[$_GET['k']] = 1;\n  }\n}\n"}, true},
		{"a public method a subclass of the file overrides", map[string]string{"a.php": "<?php\nclass C {\n  public function index() {\n    " + lit + "    $this->fill($u);\n    $this->lit($u);\n  }\n  public function fill($a) {}\n  private function lit($u) {\n  " + keyLoop + "\n  }\n}\nclass D extends C {\n  public function fill(&$a) {\n    $a[$_GET['k']] = 1;\n  }\n}\n"}, true},
		{"a public method an anonymous class overrides", map[string]string{"a.php": "<?php\nclass C {\n  public function index() {\n    " + lit + "    $this->fill($u);\n    $this->lit($u);\n  }\n  public function fill($a) {}\n  private function lit($u) {\n  " + keyLoop + "\n  }\n}\n$o = new class extends C {\n  public function fill(&$a) {\n    $a[$_GET['k']] = 1;\n  }\n};\n$o->index();\n"}, true},
		{"a protected method", map[string]string{"a.php": "<?php\nclass C {\n  public function index() {\n    " + lit + "    $this->fill($u);\n    $this->lit($u);\n  }\n  protected function fill($a) {}\n  private function lit($u) {\n  " + keyLoop + "\n  }\n}\n"}, true},
		{"a closure rebound to another class (bindTo)", map[string]string{"a.php": "<?php\nclass E {\n  public function fill(&$a) {\n    $a[$_GET['k']] = 1;\n  }\n}\nclass C {\n  public function index() {\n    $g = function () {\n      " + lit + "      $this->fill($u);\n      foreach ($u as $k => $v) {\n        mail('a@example.org', 'S', 'B', \"X-Key: {$k}\");\n      }\n    };\n    $g->bindTo(new E(), E::class)();\n  }\n  private function fill($a) {}\n}\n"}, true},
		{"a closure of a final class rebound (Closure::bind)", map[string]string{"a.php": "<?php\nclass E {\n  public function fill(&$a) {\n    $a[$_GET['k']] = 1;\n  }\n}\nfinal class C {\n  public function index() {\n    $g = function () {\n      " + lit + "      $this->fill($u);\n      foreach ($u as $k => $v) {\n        mail('a@example.org', 'S', 'B', \"X-Key: {$k}\");\n      }\n    };\n    \\Closure::bind($g, new E(), E::class)();\n  }\n  public function fill($a) {}\n}\n"}, true},
		{"self:: in a closure", map[string]string{"a.php": "<?php\nclass E {\n  public static function fill(&$a) {\n    $a[$_GET['k']] = 1;\n  }\n}\nclass C {\n  public function index() {\n    $g = function () {\n      " + lit + "      self::fill($u);\n      foreach ($u as $k => $v) {\n        mail('a@example.org', 'S', 'B', \"X-Key: {$k}\");\n      }\n    };\n    \\Closure::bind($g, null, E::class)();\n  }\n  private static function fill($a) {}\n}\n"}, true},
		{"an arrow function", map[string]string{"a.php": "<?php\nclass C {\n  public function index() {\n    " + lit + "    $g = fn () => $this->fill($u);\n    $g();\n    $this->lit($u);\n  }\n  private function fill($a) {}\n  private function lit($u) {\n  " + keyLoop + "\n  }\n}\n"}, true},
		{"a closure that ended before the call", map[string]string{"a.php": "<?php\nclass C {\n  public function index() {\n    $g = function () { return 1; };\n    " + lit + "    $this->fill($u);\n    $this->lit($u);\n  }\n  private function fill($a) {}\n  private function lit($u) {\n  " + keyLoop + "\n  }\n}\n"}, false},
		{"a closure passed to array_map, bound to another class", map[string]string{"a.php": "<?php\nclass E {\n  public function fill(&$a) {\n    $a[$_GET['k']] = 1;\n  }\n}\nclass C {\n  public function index() {\n    array_map(\\Closure::bind(function ($x) {\n      " + lit + "      $this->fill($u);\n      foreach ($u as $k => $v) {\n        mail('a@example.org', 'S', 'B', \"X-Key: {$k}\");\n      }\n    }, new E(), E::class), [1]);\n  }\n  private function fill($a) {}\n}\n"}, true},
		{"another function has a parameter of the same name", map[string]string{"a.php": "<?php\nfunction f() {\n  " + lit + "  " + keyLoop + "\n}\nfunction other($u) {\n  return $u;\n}\n"}, false},
		{"one caller literal keys, another $_POST", map[string]string{"a.php": "<?php\nfunction f() {\n  " + lit + "  g($u);\n  g($_POST);\n}\nfunction g($u) {\n  " + keyLoop + "\n}\n"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var paths []string
			for p := range c.files {
				paths = append(paths, p)
			}
			pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(c.files[p]), nil }, ProjectOptions{})
			got := false
			for _, p := range paths {
				for _, f := range taintOnly(auditPath(t, e, pr, p, []byte(c.files[p]))) {
					got = got || f.RuleID == "hdr"
				}
			}
			if got != c.want {
				t.Errorf("reported %v, want %v", got, c.want)
			}
		})
	}
}
