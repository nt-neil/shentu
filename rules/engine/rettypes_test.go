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
		{"global $c, every global assignment new C (wpdbx.go)", map[string]string{"a.php": meth + "$c = new C();\n", "b.php": "<?php\nfunction h() {\n  global $c;\n  " + call + "}\n"}, "b.php", false, true},
		// not typed: known issues, or the class is not certain
		{"get_c returns new C or null", map[string]string{"a.php": meth + "function get_c($x) { if ($x) { return new C(); } return null; }\n", "b.php": "<?php\n$c = get_c(1);\n" + call}, "b.php", false, false},
		{"self::$instance also set to something else", map[string]string{"a.php": withC("  private static $instance;\n  public static function instance() {\n    if (null === self::$instance) { self::$instance = new self(); }\n    return self::$instance;\n  }\n  public static function swap($x) { self::$instance = $x; }\n"), "b.php": "<?php\n$c = C::instance();\n" + call}, "b.php", false, false},
		{"public untyped property", map[string]string{"a.php": meth, "b.php": "<?php\nclass D {\n  public $c;\n  public function __construct() { $this->c = new C(); }\n  public function go() { $this->c->get_date($_GET['order']); }\n}\n"}, "b.php", false, false},
		{"private property also set to a parameter", map[string]string{"a.php": meth, "b.php": "<?php\nclass D {\n  private $c;\n  public function __construct($x) { $this->c = new C(); if ($x) { $this->c = $x; } }\n  public function go() { $this->c->get_date($_GET['order']); }\n}\n"}, "b.php", false, false},
		{"global $c, also set to something else", map[string]string{"a.php": meth + "$c = new C();\nfunction reset_c($x) {\n  global $c;\n  $c = $x;\n}\n", "b.php": "<?php\nfunction h() {\n  global $c;\n  " + call + "}\n"}, "b.php", false, false},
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

// TestReceiverTypesFailClosed (#361 review 1): where the class is not
// certain the receiver stays untyped. new static makes the class the call
// names; a generator gives no class; only a private static property is a
// singleton; an untyped private property is typed only when every mention of
// ->c in the file is $this->c = new X or $this->c->... . In the rows with A
// and B, A::m has the sink and B::m is clean: a report means $this->c was
// taken for A although some write may put a B there.
func TestReceiverTypesFailClosed(t *testing.T) {
	e := engineForTest(t)
	sinkM := "  public function m($v) {\n    global $wpdb;\n    return $wpdb->get_var(\"SELECT d FROM t ORDER BY d {$v}\");\n  }\n"
	cleanM := "  public function m($v) {\n    return 1;\n  }\n"
	S := func(name, extra string) string { return "class " + name + " {\n" + extra + sinkM + "}\n" }
	call := "$c->m($_GET['o']);\n"
	two := func(a, b string) map[string]string {
		return map[string]string{"a.php": "<?php\n" + a, "b.php": "<?php\n" + b}
	}
	P := func(ret, pm, km string) map[string]string {
		return map[string]string{"a.php": "<?php\nclass P {\n  public static function make() { return " + ret + "; }\n" + pm + "}\n", "k.php": "<?php\nclass K extends P {\n" + km + "}\n", "b.php": "<?php\nK::make()->m($_GET['o']);\n"}
	}
	AB := "class A {\n" + sinkM + "}\nclass B {\n" + cleanM + "}\n"
	D := func(body string) string {
		return "class D {\n  private $c;\n  public function __construct() { $this->c = new A(); }\n" + body + "  public function go() { $this->c->m($_GET['o']); }\n}\n"
	}
	rows := []struct {
		name  string
		files map[string]string
		scan  string
		want  bool // reported on the product path
	}{
		// N-361-1: new static is the class the call names
		{"new static, K::make()->m(), K overrides m clean", P("new static()", sinkM, cleanM), "b.php", false},
		{"new static, $c = K::make(), K overrides m clean", map[string]string{"a.php": P("new static()", sinkM, cleanM)["a.php"], "k.php": P("new static()", sinkM, cleanM)["k.php"], "b.php": "<?php\n$c = K::make();\n" + call}, "b.php", false},
		{"new static, P and K in one file", map[string]string{"a.php": "<?php\nclass P {\n  public static function make() { return new static(); }\n" + sinkM + "}\nclass K extends P {\n" + cleanM + "}\nfunction run() { $c = K::make(); " + call + "}\nfunction run2() { $p = new P(); $p->m('x'); }\n"}, "a.php", false},
		{"new static, K::m has the sink", P("new static()", cleanM, sinkM), "b.php", true},
		{"new self, K::make() is a P", P("new self()", sinkM, cleanM), "b.php", true},
		{"new static inherited: C::get()->m()", map[string]string{"a.php": "<?php\nclass P { public static function get() { return new static(); } }\n", "c.php": "<?php\nclass C extends P {\n" + sinkM + "}\n", "b.php": "<?php\nC::get()->m($_GET['o']);\n"}, "b.php", true},
		{"singleton static::$i = new static, K::instance()", map[string]string{"a.php": "<?php\nclass P {\n  private static $i;\n  public static function instance() { if (!static::$i) { static::$i = new static(); } return static::$i; }\n" + sinkM + "}\n", "k.php": "<?php\nclass K extends P {\n" + cleanM + "}\n", "b.php": "<?php\nK::instance()->m($_GET['o']);\n"}, "b.php", false},
		// N-361-2: a generator
		{"yield, then return new B", two(S("B", "")+"function get_c() { yield 1; return new B(); }\n", "$c = get_c();\n"+call), "b.php", false},
		// N-361-3: only a private static property is a singleton
		{"protected static singleton", two(S("C", "  protected static $i = null;\n  public static function instance() { if (!static::$i) { static::$i = new C(); } return static::$i; }\n"), "$c = C::instance();\n"+call), "b.php", false},
		{"public static singleton written outside the class", two(S("C", "  public static $i;\n  public static function instance() { if (!self::$i) { self::$i = new C(); } return self::$i; }\n")+"C::$i = new X();\n", "$c = C::instance();\n"+call), "b.php", false},
		{"private static singleton passed by reference", two(S("C", "  private static $i;\n  public static function instance() { if (!self::$i) { self::$i = new C(); } fill(self::$i); return self::$i; }\n"), "$c = C::instance();\n"+call), "b.php", false},
		{"private static singleton, isset", two(S("C", "  private static $i;\n  public static function instance() { if (!isset(self::$i)) { self::$i = new C(); } return self::$i; }\n"), "$c = C::instance();\n"+call), "b.php", true},
		// S-361-1: constructor promotion
		{"promoted private C $c", two(S("C", ""), "class D {\n  public function __construct(private C $c) {}\n  public function go() { $this->c->m($_GET['o']); }\n}\n"), "b.php", true},
		{"\\App\\get_c(): not followed (known issue)", two("namespace App;\n"+S("C", "")+"function get_c() { return new C(); }\n", "$c = \\App\\get_c();\n"+call), "b.php", false},
		// N-361-4: every mention of ->c
		{"control: only $this->c = new A", two(AB, D("")), "b.php", true},
		{"$this->c = new B in another method", two(AB, D("  public function swap() { $this->c = new B(); }\n")), "b.php", false},
		{"$o->c = new B in a static factory", two(AB, D("  public static function make() { $o = new D(); $o->c = new B(); return $o; }\n")), "b.php", false},
		{"foreach (... as $this->c)", two(AB, D("  public function load() { foreach ([new B()] as $this->c) {} }\n")), "b.php", false},
		{"[$this->c, $y] = [new B, 1]", two(AB, D("  public function load() { [$this->c, $y] = [new B(), 1]; }\n")), "b.php", false},
		{"list($y, $this->c) = $r", two(AB, D("  public function load($r) { list($y, $this->c) = $r; }\n")), "b.php", false},
		{"by-reference fill($this->c)", two(AB+"function fill(&$x) { $x = new B(); }\n", D("  public function load() { fill($this->c); }\n")), "b.php", false},
		{"preg_match(..., $this->c)", two(AB, D("  public function load($s) { preg_match('/x/', $s, $this->c); }\n")), "b.php", false},
		{"a trait in the class", two(AB+"trait T { public function swap() { $this->c = new B(); } }\n", "class D {\n  use T;\n  private $c;\n  public function __construct() { $this->c = new A(); }\n  public function go() { $this->c->m($_GET['o']); }\n}\n"), "b.php", false},
		{"$this->{'c'} = new B", two(AB, D("  public function swap() { $this->{'c'} = new B(); }\n")), "b.php", false},
		{"$this->$n = new B", two(AB, D("  public function swap($n) { $this->$n = new B(); }\n")), "b.php", false},
		{"$that = $this; $that->c = new B", two(AB, D("  public function swap() { $that = $this; $that->c = new B(); }\n")), "b.php", false},
		{"$r = &$this->c; $r = new B", two(AB, D("  public function swap() { $r = &$this->c; $r = new B(); }\n")), "b.php", false},
		{"unset($this->c), __get returns B", two(AB, D("  public function drop() { unset($this->c); }\n  public function __get($n) { return new B(); }\n")), "b.php", false},
		{"$self = new static; $self->c = new B", two(AB, D("  public static function mk() { $self = new static(); $self->c = new B(); return $self; }\n")), "b.php", false},
		{"$this->c = new static", two(AB, D("  public function again() { $this->c = new static(); }\n")), "b.php", false},
		{"return $this->c", two(AB, D("  public function get() { return $this->c; }\n")), "b.php", false},
		// #361 review 2: instanceof reads, foreach ($this, a use alias
		{"singleton: !(self::$i instanceof self)", two(S("C", "  private static $i;\n  public static function instance() { if (!(self::$i instanceof self)) { self::$i = new self(); } return self::$i; }\n"), "$c = C::instance();\n"+call), "b.php", true},
		{"singleton: !isset(self::$i) && !(self::$i instanceof C)", two(S("C", "  private static $i;\n  public static function instance() { if (!isset(self::$i) && !(self::$i instanceof C)) { self::$i = new C(); } return self::$i; }\n"), "$c = C::instance();\n"+call), "b.php", true},
		{"singleton: self::$i ?? (self::$i = new self()) (known issue)", two(S("C", "  private static $i;\n  public static function instance() { return self::$i ?? (self::$i = new self()); }\n"), "$c = C::instance();\n"+call), "b.php", false},
		{"$this->c instanceof A", two(AB, D("  public function ok() { return $this->c instanceof A; }\n")), "b.php", true},
		{"foreach ($this as $k => &$v)", two(AB, D("  public function fill() { foreach ($this as $k => &$v) { $v = new B(); } }\n")), "b.php", false},
		{"use Lib\\K as KK; $c = new KK()", map[string]string{"k.php": "<?php\nnamespace Lib;\nclass K {\n" + sinkM + "}\n", "b.php": "<?php\nuse Lib\\K as KK;\n$c = new KK();\n" + call}, "b.php", true},
		{"use Lib\\K as KK; KK::make()->m()", map[string]string{"a.php": "<?php\nnamespace Lib;\nclass P {\n  public static function make() { return new static(); }\n" + cleanM + "}\n", "k.php": "<?php\nnamespace Lib;\nclass K extends P {\n" + sinkM + "}\n", "b.php": "<?php\nuse Lib\\K as KK;\nKK::make()->m($_GET['o']);\n"}, "b.php", true},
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
		pr := e.NewProject(paths, func(x string) ([]byte, error) { return []byte(c.files[x]), nil }, ProjectOptions{})
		if got := sqli(auditPath(t, e, pr, c.scan, src)); got != c.want {
			t.Errorf("%s: product path reported %v, want %v", c.name, got, c.want)
		}
	}
}
