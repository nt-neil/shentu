package engine

import (
	"sort"
	"strings"
	"testing"
)

// #363 review 1: a use alias links to its class or to none, never to another
// class of that name (swapped sinks: the wrong class has the sink, or the
// right one); use function / const, group use and use A, B; foreach ($this as
// against foreach ($this->items as; keywords in any case. Review 2: a file
// of several namespaces resolves only names in full; \KK skips use clauses.
// Review 3: a name in full is that class or none; a short name declared
// twice in a file of several namespaces is not indexed.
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
		{"M1 ns A{use Lib\\K as KK} ns B{new KK}, B\\KK sink, Lib\\K clean", map[string]string{"k.php": cls("Lib", "K", cleanM), "x.php": cls("B", "KK", sinkM), "b.php": "<?php\nnamespace A {\nuse Lib\\K as KK;\n}\nnamespace B {\n$c = new KK();\n" + call + "}\n"}, false}, // several namespaces: not resolved (fail closed)
		{"M1b same, Lib\\K sink, B\\KK clean", map[string]string{"k.php": cls("Lib", "K", sinkM), "x.php": cls("B", "KK", cleanM), "b.php": "<?php\nnamespace A {\nuse Lib\\K as KK;\n}\nnamespace B {\n$c = new KK();\n" + call + "}\n"}, false},
		{"M2 ns A; use Lib\\K as KK; ns B; new KK, Lib\\K sink, B\\KK clean", map[string]string{"k.php": cls("Lib", "K", sinkM), "x.php": cls("B", "KK", cleanM), "b.php": "<?php\nnamespace A;\nuse Lib\\K as KK;\nnamespace B;\n$c = new KK();\n" + call}, false},
		{"M2b ns A; ...; ns B; new K (B\\K sink, A\\K clean)", map[string]string{"a.php": cls("A", "K", cleanM), "x.php": cls("B", "K", sinkM), "b.php": "<?php\nnamespace A;\nfunction f() {}\nnamespace B;\n$c = new K();\n" + call}, false}, // several namespaces: not resolved (fail closed)
		{"M3 use Lib\\K as KK; new \\KK (global KK clean, Lib\\K sink)", map[string]string{"k.php": cls("Lib", "K", sinkM), "g.php": "<?php\nclass KK {\n" + cleanM + "}\n", "b.php": b("use Lib\\K as KK;\n", "$c = new \\KK();\n"+call)}, false},
		{"M3b use \\Lib\\K as KK (leading \\), Lib\\K sink", map[string]string{"k.php": cls("Lib", "K", sinkM), "b.php": b("use \\Lib\\K as KK;\n", "$c = new KK();\n"+call)}, true},
		{"M3c new \\Lib\\K fully qualified, Lib\\K sink, App\\K clean, ns App", map[string]string{"k.php": cls("Lib", "K", sinkM), "x.php": cls("App", "K", cleanM), "b.php": "<?php\nnamespace App;\nuse Lib\\K as KK;\n$c = new \\Lib\\K();\n" + call}, true},
		{"M4 ns App; use Lib\\K as Helper; App\\Helper sink, Lib\\K clean", map[string]string{"k.php": cls("Lib", "K", cleanM), "h.php": cls("App", "Helper", sinkM), "b.php": "<?php\nnamespace App;\nuse Lib\\K as Helper;\n$c = new Helper();\n" + call}, false},
		{"M4b same, Lib\\K sink", map[string]string{"k.php": cls("Lib", "K", sinkM), "h.php": cls("App", "Helper", cleanM), "b.php": "<?php\nnamespace App;\nuse Lib\\K as Helper;\n$c = new Helper();\n" + call}, true},
		{"M5 group nested Lib\\{Sub\\K as KK}, Lib\\Sub\\K sink", map[string]string{"k.php": cls("Lib\\Sub", "K", sinkM), "b.php": b("use Lib\\{Sub\\K as KK};\n", "$c = new KK();\n"+call)}, true},
		{"M6 group trailing comma Lib\\{L, K,}", map[string]string{"k.php": cls("Lib", "K", sinkM), "b.php": b("use Lib\\{L, K,};\n", "$c = new K();\n"+call)}, true},
		{"M7 group mixed Lib\\{function f, K as KK}", map[string]string{"k.php": cls("Lib", "K", sinkM), "b.php": b("use Lib\\{function f, K as KK};\n", "$c = new KK();\n"+call)}, true},
		{"M7b group Lib\\{const KK, K as Z}; new KK (Other\\KK clean... none) ", map[string]string{"k.php": cls("Lib", "K", sinkM), "b.php": b("use Lib\\{const X, K as Z};\n", "$c = new Z();\n"+call)}, true},
		{"M8 class Z { use KK; } trait-use after alias", map[string]string{"k.php": cls("Lib", "K", sinkM), "b.php": b("use Lib\\K as KK;\ntrait KT { }\nclass Z { use KT; }\n", "$c = new KK();\n"+call)}, true},
		{"M9 use Lib\\K as KK; in function body closure use ($x)", map[string]string{"k.php": cls("Lib", "K", sinkM), "b.php": b("use Lib\\K as KK;\n$f = function () use ($c) { return 1; };\n", "$c = new KK();\n"+call)}, true},
		{"M10 vendor absent via group Vendor\\{K as KK}, App\\Models\\K sink", map[string]string{"x.php": cls("App\\Models", "K", sinkM), "b.php": b("use Vendor\\{K as KK};\n", "$c = new KK();\n"+call)}, false},
		{"M2c several namespaces, new \\B\\KK in full, B\\KK sink", map[string]string{"k.php": cls("Lib", "K", cleanM), "x.php": cls("B", "KK", sinkM), "b.php": "<?php\nnamespace A;\nuse Lib\\K as KK;\nnamespace B;\n$c = new \\B\\KK();\n" + call}, true},
		{"M3d use Lib\\K; new \\K (global K clean, Lib\\K sink)", map[string]string{"k.php": cls("Lib", "K", sinkM), "g.php": "<?php\nclass K {\n" + cleanM + "}\n", "b.php": b("use Lib\\K;\n", "$c = new \\K();\n"+call)}, false},
		{"R1 multiNS m.php A\\K clean B\\K sink; b.php ns B; new K", map[string]string{"m.php": "<?php\nnamespace A {\nclass K {\n" + cleanM + "}\n}\nnamespace B {\nclass K {\n" + sinkM + "}\n}\n", "b.php": "<?php\nnamespace B;\n$c = new K();\n" + call}, false}, // several namespaces declare K twice: K is not indexed (fail closed)
		{"R1b swapped: A\\K sink B\\K clean; b.php ns B; new K", map[string]string{"m.php": "<?php\nnamespace A {\nclass K {\n" + sinkM + "}\n}\nnamespace B {\nclass K {\n" + cleanM + "}\n}\n", "b.php": "<?php\nnamespace B;\n$c = new K();\n" + call}, false},
		{"R2 use B\\K; new K (A\\K sink, B\\K clean)", map[string]string{"m.php": "<?php\nnamespace A {\nclass K {\n" + sinkM + "}\n}\nnamespace B {\nclass K {\n" + cleanM + "}\n}\n", "b.php": b("use B\\K;\n", "$c = new K();\n"+call)}, false},
		{"R2b use B\\K; new K (A\\K clean, B\\K sink)", map[string]string{"m.php": "<?php\nnamespace A {\nclass K {\n" + cleanM + "}\n}\nnamespace B {\nclass K {\n" + sinkM + "}\n}\n", "b.php": b("use B\\K;\n", "$c = new K();\n"+call)}, false}, // B\\K named in full through use, not indexed: not resolved (fail closed)
		{"R3 new \\B\\K (A\\K sink, B\\K clean)", map[string]string{"m.php": "<?php\nnamespace A {\nclass K {\n" + sinkM + "}\n}\nnamespace B {\nclass K {\n" + cleanM + "}\n}\n", "b.php": b("", "$c = new \\B\\K();\n"+call)}, false},
		{"R4 ns App; new K, App\\K absent, multiNS has A\\K sink", map[string]string{"m.php": "<?php\nnamespace A {\nclass K {\n" + sinkM + "}\n}\nnamespace B {\nclass K {\n" + cleanM + "}\n}\n", "b.php": "<?php\nnamespace App;\n$c = new K();\n" + call}, false},
		{"G1 global in namespace { class K } (single block), new \\K", map[string]string{"g.php": "<?php\nnamespace {\nclass K {\n" + sinkM + "}\n}\n", "b.php": "<?php\nnamespace App;\n$c = new \\K();\n" + call}, true},
		{"G2 global in namespace A{} namespace { class K }, new \\K", map[string]string{"g.php": "<?php\nnamespace A {\nfunction f() {}\n}\nnamespace {\nclass K {\n" + sinkM + "}\n}\n", "b.php": "<?php\nnamespace App;\n$c = new \\K();\n" + call}, false}, // global class in a file of several namespaces: not found (known issue)
		{"G3 new \\K, only App\\Models\\K (sink) exists", map[string]string{"x.php": cls("App\\Models", "K", sinkM), "b.php": "<?php\nnamespace App;\n$c = new \\K();\n" + call}, false},
		{"G4 new \\K, global K clean + Lib\\K sink", map[string]string{"g.php": "<?php\nclass K {\n" + cleanM + "}\n", "k.php": cls("Lib", "K", sinkM), "b.php": "<?php\nnamespace App;\n$c = new \\K();\n" + call}, false},
		{"G5 \\K::m static, only App\\Models\\K (sink)", map[string]string{"x.php": "<?php\nnamespace App\\Models;\nclass K {\n  public static function m($v) {\n    global $wpdb;\n    return $wpdb->get_var(\"SELECT d FROM t ORDER BY d {$v}\");\n  }\n}\n", "b.php": "<?php\nnamespace App;\n\\K::m($_GET['o']);\n"}, false},
		{"D0 control D()", map[string]string{"a.php": "<?php\nclass A {\n" + sinkM + "}\n", "d.php": D("")}, true},
		{"F1 foreach ($this->items as $it) (not $this itself)", map[string]string{"a.php": "<?php\nclass A {\n" + sinkM + "}\n", "d.php": D("  public function each() { foreach ($this->items as $it) { echo $it; } }\n")}, true},
		{"F2 foreach ($this as $k => &$v)", map[string]string{"a.php": "<?php\nclass A {\n" + sinkM + "}\n", "d.php": D("  public function fill() { foreach ($this as $k => &$v) { $v = 1; } }\n")}, false},
		{"I1 $this->c instanceof A then ->m", map[string]string{"a.php": "<?php\nclass A {\n" + sinkM + "}\n", "d.php": D("  public function ok() { if ($this->c instanceof A) { return 1; } }\n")}, true},
	}
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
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
				t.Errorf("reported %v, want %v", got, c.want)
			}
		})
	}
}
