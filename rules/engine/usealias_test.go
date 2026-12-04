package engine

import (
	"sort"
	"strings"
	"testing"
)

// #363 review 1: a use alias links to its class or to none, never to another
// class of that name (swapped sinks: the wrong class has the sink, or the
// right one); use function / const, group use and use A, B; foreach ($this as
// against foreach ($this->items as; keywords in any case.
func TestUseAliasLinks(t *testing.T) {
	e := engineForTest(t)
	sinkM := "  public function m($v) {\n    global $wpdb;\n    return $wpdb->get_var(\"SELECT d FROM t ORDER BY d {$v}\");\n  }\n"
	cleanM := "  public function m($v) {\n    return 1;\n  }\n"
	cls := func(ns, name, m string) string {
		return "<?php\nnamespace " + ns + ";\nclass " + name + " {\n" + m + "}\n"
	}
	b := func(head, body string) string { return "<?php\n" + head + body }
	call := "$c->m($_GET['o']);\n"
	D := func(body string) string {
		return "<?php\nclass D {\n  private $c;\n  private $items = [];\n  public function __construct() { $this->c = new A(); }\n" + body + "  public function go() { $this->c->m($_GET['o']); }\n}\n"
	}
	rows := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"A1 use Lib\\K as KK; new KK, Lib\\K sink", map[string]string{"k.php": cls("Lib", "K", sinkM), "b.php": b("use Lib\\K as KK;\n", "$c = new KK();\n"+call)}, true},
		{"A2 Lib\\K clean, Other\\KK sink", map[string]string{"k.php": cls("Lib", "K", cleanM), "x.php": cls("Other", "KK", sinkM), "b.php": b("use Lib\\K as KK;\n", "$c = new KK();\n"+call)}, false},
		{"A3 Lib\\K clean, App\\K sink", map[string]string{"k.php": cls("Lib", "K", cleanM), "x.php": cls("App", "K", sinkM), "b.php": b("use Lib\\K as KK;\n", "$c = new KK();\n"+call)}, false},
		{"A4 use Lib\\K AS KK; new kk (case)", map[string]string{"k.php": cls("Lib", "K", sinkM), "b.php": b("use Lib\\K AS KK;\n", "$c = new kk();\n"+call)}, true},
		{"A5 group use Lib\\{K as KK}, Lib\\K clean, Other\\KK sink", map[string]string{"k.php": cls("Lib", "K", cleanM), "x.php": cls("Other", "KK", sinkM), "b.php": b("use Lib\\{K as KK};\n", "$c = new KK();\n"+call)}, false},
		{"A5b group use Lib\\{K as KK}, Lib\\K sink", map[string]string{"k.php": cls("Lib", "K", sinkM), "b.php": b("use Lib\\{K as KK};\n", "$c = new KK();\n"+call)}, true},
		{"A6 use Lib\\K as KK; use function Lib\\f as KK", map[string]string{"k.php": cls("Lib", "K", sinkM), "b.php": b("use Lib\\K as KK;\nuse function Lib\\f as KK;\n", "$c = new KK();\n"+call)}, true},
		{"A7 ns App; use function Lib\\f as Helper; new Helper (App\\Helper sink)", map[string]string{"h.php": cls("App", "Helper", sinkM), "b.php": "<?php\nnamespace App;\nuse function Lib\\f as Helper;\n$c = new Helper();\n" + call}, true},
		{"A8 use Lib\\K as KK; use const Lib\\X as KK", map[string]string{"k.php": cls("Lib", "K", sinkM), "b.php": b("use Lib\\K as KK;\nuse const Lib\\X as KK;\n", "$c = new KK();\n"+call)}, true},
		{"A9 use Lib\\K as KK, Lib\\L as LL; Lib\\L clean, Other\\LL sink", map[string]string{"k.php": cls("Lib", "K", cleanM), "l.php": cls("Lib", "L", cleanM), "x.php": cls("Other", "LL", sinkM), "b.php": b("use Lib\\K as KK, Lib\\L as LL;\n", "$c = new LL();\n"+call)}, false},
		{"A10 ns App; use Lib\\K as KK; new K (App\\K sink)", map[string]string{"k.php": cls("Lib", "K", cleanM), "x.php": cls("App", "K", sinkM), "b.php": "<?php\nnamespace App;\nuse Lib\\K as KK;\n$c = new K();\n" + call}, true},
		{"A10b ns App; use Lib\\K as KK; new K (Lib\\K sink, App\\K clean)", map[string]string{"k.php": cls("Lib", "K", sinkM), "x.php": cls("App", "K", cleanM), "b.php": "<?php\nnamespace App;\nuse Lib\\K as KK;\n$c = new K();\n" + call}, false},
		{"A11 use Vendor\\K as KK (absent), App\\Models\\K sink", map[string]string{"x.php": cls("App\\Models", "K", sinkM), "b.php": b("use Vendor\\K as KK;\n", "$c = new KK();\n"+call)}, false},
		{"A11b use Vendor\\K (absent, plain), App\\Models\\K sink", map[string]string{"x.php": cls("App\\Models", "K", sinkM), "b.php": b("use Vendor\\K;\n", "$c = new K();\n"+call)}, false},
		{"A12 KK::m static via alias, Lib\\K clean, Other\\KK sink", map[string]string{"k.php": "<?php\nnamespace Lib;\nclass K {\n  public static function m($v) {\n    return 1;\n  }\n}\n", "x.php": "<?php\nnamespace Other;\nclass KK {\n  public static function m($v) {\n    global $wpdb;\n    return $wpdb->get_var(\"SELECT d FROM t ORDER BY d {$v}\");\n  }\n}\n", "b.php": b("use Lib\\K as KK;\n", "KK::m($_GET['o']);\n")}, false},
		{"A13 trait use T { a as b } in class, then new KK", map[string]string{"k.php": cls("Lib", "K", sinkM), "b.php": b("use Lib\\K as KK;\ntrait T { function a() {} }\nclass Z { use T { a as b; } }\n", "$c = new KK();\n"+call)}, true},
		{"A9b use Lib\\K as KK, Lib\\L as LL; Lib\\L sink", map[string]string{"k.php": cls("Lib", "K", cleanM), "l.php": cls("Lib", "L", sinkM), "b.php": b("use Lib\\K as KK, Lib\\L as LL;\n", "$c = new LL();\n"+call)}, true},
		{"A5c group use with a function item, Lib\\K sink", map[string]string{"k.php": cls("Lib", "K", sinkM), "b.php": b("use Lib\\{function f, K as KK};\n", "$c = new KK();\n"+call)}, true},
		{"A5d group use, plain item, Lib\\K clean, Other\\K sink", map[string]string{"k.php": cls("Lib", "K", cleanM), "x.php": cls("Other", "K", sinkM), "b.php": b("use Lib\\{K, L};\n", "$c = new K();\n"+call)}, false},
		{"F3 FOREACH ($this AS $k => &$v) (case)", map[string]string{"a.php": "<?php\nclass A {\n" + sinkM + "}\n", "d.php": D("  public function fill() { FOREACH ($this AS $k => &$v) { $v = 1; } }\n")}, false},
		{"I2 $this->c INSTANCEOF A (case)", map[string]string{"a.php": "<?php\nclass A {\n" + sinkM + "}\n", "d.php": D("  public function ok() { if ($this->c INSTANCEOF A) { return 1; } }\n")}, true},
		{"D0 control D()", map[string]string{"a.php": "<?php\nclass A {\n" + sinkM + "}\n", "d.php": D("")}, true},
		{"F1 foreach ($this->items as $it) (not $this itself)", map[string]string{"a.php": "<?php\nclass A {\n" + sinkM + "}\n", "d.php": D("  public function each() { foreach ($this->items as $it) { echo $it; } }\n")}, true},
		{"F2 foreach ($this as $k => &$v)", map[string]string{"a.php": "<?php\nclass A {\n" + sinkM + "}\n", "d.php": D("  public function fill() { foreach ($this as $k => &$v) { $v = 1; } }\n")}, false},
		{"I1 $this->c instanceof A then ->m", map[string]string{"a.php": "<?php\nclass A {\n" + sinkM + "}\n", "d.php": D("  public function ok() { if ($this->c instanceof A) { return 1; } }\n")}, true},
	}
	for _, c := range rows {
		var paths []string
		for p := range c.files {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		scan := "b.php"
		if _, ok := c.files[scan]; !ok {
			scan = "d.php"
		}
		pr := e.NewProject(paths, func(x string) ([]byte, error) { return []byte(c.files[x]), nil }, ProjectOptions{})
		got := false
		for _, f := range taintOnly(auditPath(t, e, pr, scan, []byte(c.files[scan]))) {
			if strings.Contains(f.RuleID, "sqli") {
				got = true
			}
		}
		if got != c.want {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.want)
		}
	}
}
