package engine

import (
	"sort"
	"strings"
	"testing"
)

// TestReceiverFromReturnOrProperty: a method called on an object whose class
// the code gives through what a function or static method returns, or what a
// private or typed property holds, reaches that class's method (t17).
func TestReceiverFromReturnOrProperty(t *testing.T) {
	e := engineForTest(t)
	meth := "<?php\nclass C {\n  public function get_date($order) {\n    global $wpdb;\n    return $wpdb->get_var(\"SELECT d FROM t ORDER BY d {$order}\");\n  }\n}\n"
	withC := func(extra string) string { return strings.Replace(meth, "class C {\n", "class C {\n"+extra, 1) }
	call := "$c->get_date($_GET['order']);\n"
	// The same-file row has another caller of get_date: with none, crossNeeded
	// skips the summary pass whatever the receiver's type ($c = new C() too).
	rows := []struct {
		name  string
		files map[string]string
		scan  string
		alone bool // reported by the file on its own
		proj  bool // reported on the product path
	}{
		{"$c = get_c(), same file", map[string]string{"a.php": withC("  public function item() { return $this->get_date('d'); }\n") + "function get_c() { return new C(); }\n$c = get_c();\n" + call}, "a.php", true, true},
		{"$c = get_c(), get_c in another file", map[string]string{"a.php": meth + "function get_c() { return new C(); }\n", "b.php": "<?php\n$c = get_c();\n" + call}, "b.php", false, true},
		{"get_c()->m()", map[string]string{"a.php": meth + "function get_c() { return new C(); }\n", "b.php": "<?php\nget_c()->get_date($_GET['order']);\n"}, "b.php", false, true},
		{"C::instance()->m(), return new self", map[string]string{"a.php": withC("  public static function instance() { return new self(); }\n"), "b.php": "<?php\nC::instance()->get_date($_GET['order']);\n"}, "b.php", false, true},
		{"singleton: return self::$instance", map[string]string{"a.php": withC("  private static $instance;\n  public static function instance() {\n    if (null === self::$instance) { self::$instance = new self(); }\n    return self::$instance;\n  }\n"), "b.php": "<?php\n$c = C::instance();\n" + call}, "b.php", false, true},
		{"namespaced class through use", map[string]string{"a.php": strings.Replace(withC("  public static function instance() { return new static(); }\n"), "<?php\n", "<?php\nnamespace App;\n", 1), "b.php": "<?php\nuse App\\C;\n$c = C::instance();\n" + call}, "b.php", false, true},
		{"private $c = new C() in the constructor", map[string]string{"a.php": meth, "b.php": "<?php\nclass D {\n  private $c;\n  public function __construct() { $this->c = new C(); }\n  public function go() { $this->c->get_date($_GET['order']); }\n}\n"}, "b.php", false, true},
		{"typed property private C $c", map[string]string{"a.php": meth, "b.php": "<?php\nclass D {\n  private C $c;\n  public function __construct(C $c) { $this->c = $c; }\n  public function go() { $this->c->get_date($_GET['order']); }\n}\n"}, "b.php", false, true},
		// not typed: known issues, or the class is not certain
		{"get_c returns new C or null", map[string]string{"a.php": meth + "function get_c($x) { if ($x) { return new C(); } return null; }\n", "b.php": "<?php\n$c = get_c(1);\n" + call}, "b.php", false, false},
		{"self::$instance also set to something else", map[string]string{"a.php": withC("  private static $instance;\n  public static function instance() {\n    if (null === self::$instance) { self::$instance = new self(); }\n    return self::$instance;\n  }\n  public static function swap($x) { self::$instance = $x; }\n"), "b.php": "<?php\n$c = C::instance();\n" + call}, "b.php", false, false},
		{"public untyped property", map[string]string{"a.php": meth, "b.php": "<?php\nclass D {\n  public $c;\n  public function __construct() { $this->c = new C(); }\n  public function go() { $this->c->get_date($_GET['order']); }\n}\n"}, "b.php", false, false},
		{"private property also set to a parameter", map[string]string{"a.php": meth, "b.php": "<?php\nclass D {\n  private $c;\n  public function __construct($x) { $this->c = new C(); if ($x) { $this->c = $x; } }\n  public function go() { $this->c->get_date($_GET['order']); }\n}\n"}, "b.php", false, false},
		{"global $c", map[string]string{"a.php": meth + "$c = new C();\n", "b.php": "<?php\nfunction h() {\n  global $c;\n  " + call + "}\n"}, "b.php", false, false},
		{"untyped parameter", map[string]string{"a.php": meth, "b.php": "<?php\nfunction h($c) {\n  " + call + "}\nh(new C());\n"}, "b.php", false, false},
	}
	for _, c := range rows {
		var paths []string
		for p := range c.files {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		src := []byte(c.files[c.scan])
		sqli := func(fs []Finding) bool {
			for _, f := range taintOnly(fs) {
				if strings.Contains(f.RuleID, "sqli") {
					return true
				}
			}
			return false
		}
		alone, _, err := e.ScanTimed(LangOf(c.scan), c.scan, src)
		if err != nil {
			t.Fatal(err)
		}
		if got := sqli(alone); got != c.alone {
			t.Errorf("%s: file alone reported %v, want %v", c.name, got, c.alone)
		}
		pr := e.NewProject(paths, func(x string) ([]byte, error) { return []byte(c.files[x]), nil }, ProjectOptions{})
		if got := sqli(auditPath(t, e, pr, c.scan, src)); got != c.proj {
			t.Errorf("%s: product path reported %v, want %v", c.name, got, c.proj)
		}
	}
}
