package engine

import (
	"slices"
	"strconv"
	"testing"
)

// TestTypedPropUncalled: a method no code calls, calling through a property
// whose class the file declares ($this->c->m($_GET['x']), private C $c), is
// followed into that class's method, on its own and on the product path, as
// it is when the method is called and when C is in another file.
func TestTypedPropUncalled(t *testing.T) {
	e := engineForTest(t)
	const (
		c  = "<?php\nclass C {\n  function m($x) { system($x); }\n}\n"
		cs = "class C {\n  function m($x) { system($x); }\n}\n"
	)
	for _, r := range []struct {
		name      string
		files     map[string]string
		own, prod []string
	}{
		{"typed, same file, uncalled", map[string]string{"a.php": c + "class D {\n  private C $c;\n  function n() { $this->c->m($_GET['x']); }\n}\n"},
			[]string{"a.php:3"}, []string{"a.php:3"}},
		{"typed, other file, uncalled", map[string]string{"c.php": c, "a.php": "<?php\nclass D {\n  private C $c;\n  function n() { $this->c->m($_GET['x']); }\n}\n"},
			nil, []string{"c.php:3"}},
		{"typed, same file, called", map[string]string{"a.php": c + "class D {\n  private C $c;\n  function n() { $this->c->m($_GET['x']); }\n}\n(new D())->n();\n"},
			[]string{"a.php:3"}, []string{"a.php:3"}},
		{"constructor promotion", map[string]string{"a.php": c + "class D {\n  function __construct(private C $c) {}\n  function n() { $this->c->m($_GET['x']); }\n}\n"},
			[]string{"a.php:3"}, []string{"a.php:3"}},
		{"private untyped, new in the constructor", map[string]string{"a.php": c + "class D {\n  private $c;\n  function __construct() { $this->c = new C(); }\n  function n() { $this->c->m($_GET['x']); }\n}\n"},
			[]string{"a.php:3"}, []string{"a.php:3"}},
		{"untyped, given another class in another method: not known", map[string]string{"a.php": c + "class S {\n  function m($x) { return 1; }\n}\nclass D {\n  private $c;\n  function __construct() { $this->c = new S(); }\n  function swap() { $this->c = new C(); }\n  function n() { $this->c->m($_GET['x']); }\n}\n"},
			nil, nil},
		{"same property name, two classes, two types", map[string]string{"a.php": "<?php\nclass C1 {\n  function m($x) { system($x); }\n}\nclass C2 {\n  function m($x) { eval($x); }\n}\nclass D {\n  private C1 $p;\n  function n() { $this->p->m($_GET['x']); }\n}\nclass E {\n  private C2 $p;\n  function n() { $this->p->m('fixed'); }\n}\n"},
			[]string{"a.php:3"}, []string{"a.php:3"}},
		{"declared in the parent class: not read", map[string]string{"a.php": c + "class B {\n  protected C $c;\n}\nclass D extends B {\n  function n() { $this->c->m($_GET['x']); }\n}\n"},
			nil, nil},
		{"typed with an interface: no body to follow", map[string]string{"a.php": "<?php\ninterface I {\n  function m($x);\n}\n" + cs + "class D {\n  private I $c;\n  function n() { $this->c->m($_GET['x']); }\n}\n"},
			nil, nil},
		{"anonymous class, its own typed property, uncalled", map[string]string{"a.php": c + "class S {\n  function m($x) { return 1; }\n}\nclass D {\n  private C $c;\n  function run() {\n    return new class {\n      private S $c;\n      function n() { $this->c->m($_GET['x']); }\n    };\n  }\n}\n"},
			nil, nil},
		{"anonymous class, untyped property set in its constructor, called", map[string]string{"a.php": c + "class S {\n  function m($x) { return 1; }\n}\nclass D {\n  private C $c;\n  function run() {\n    $o = new class {\n      private $c;\n      function __construct() { $this->c = new S(); }\n      function n() { $this->c->m($_GET['x']); }\n    };\n    $o->n();\n  }\n}\n(new D())->run();\n"},
			nil, nil},
		{"anonymous class, public property, uncalled", map[string]string{"a.php": c + "class D {\n  private C $c;\n  function run() {\n    return new class {\n      public $c;\n      function n() { $this->c->m($_GET['x']); }\n    };\n  }\n}\n"},
			nil, nil},
		{"two namespaces with ';', short type, uncalled", map[string]string{"a.php": "<?php\nnamespace X;\nclass C {\n  function m($x) { return 1; }\n}\nclass D {\n  private C $c;\n  function n() { $this->c->m($_GET['x']); }\n}\nnamespace Y;\nclass C {\n  function m($x) { system($x); }\n}\n"},
			nil, nil},
		{"two namespaces with ';', short type, called", map[string]string{"a.php": "<?php\nnamespace X;\nclass C {\n  function m($x) { return 1; }\n}\nclass D {\n  private C $c;\n  function n() { $this->c->m($_GET['x']); }\n}\n(new D())->n();\nnamespace Y;\nclass C {\n  function m($x) { system($x); }\n}\n"},
			nil, nil},
		{"two namespaces with braces, short type, uncalled", map[string]string{"a.php": "<?php\nnamespace X {\nclass C {\n  function m($x) { return 1; }\n}\nclass D {\n  private C $c;\n  function n() { $this->c->m($_GET['x']); }\n}\n}\nnamespace Y {\nclass C {\n  function m($x) { system($x); }\n}\n}\n"},
			nil, nil},
		{"two namespaces, sink in the short type's own namespace: short names not read", map[string]string{"a.php": "<?php\nnamespace X;\nclass C {\n  function m($x) { system($x); }\n}\nclass D {\n  private C $c;\n  function n() { $this->c->m($_GET['x']); }\n}\nnamespace Y;\nclass E {\n  function m($x) { return 1; }\n}\n"},
			nil, nil},
		{"readonly anonymous class, its own typed property", map[string]string{"a.php": c + "class S {\n  function m($x) { return 1; }\n}\nclass D {\n  private C $c;\n  function run() {\n    return new readonly class {\n      private S $c;\n      function n() { $this->c->m($_GET['x']); }\n    };\n  }\n}\n"},
			nil, nil},
		{"anonymous class with an attribute and readonly", map[string]string{"a.php": c + "class S {\n  function m($x) { return 1; }\n}\nclass D {\n  private C $c;\n  function run() {\n    return new #[A(1)] readonly class {\n      private S $c;\n      function n() { $this->c->m($_GET['x']); }\n    };\n  }\n}\n"},
			nil, nil},
		{"anonymous class calling a method $this->c(): D's own edge kept", map[string]string{"a.php": c + "class D {\n  private C $c;\n  function n() { $this->c->m($_GET['x']); }\n  function run() {\n    return new class {\n      function c() { return 1; }\n      function k() { return $this->c(); }\n    };\n  }\n}\n"},
			[]string{"a.php:3"}, []string{"a.php:3"}},
		{"two namespaces, full type, an enum of the same name in the other", map[string]string{"a.php": "<?php\nnamespace X;\nclass C {\n  function m($x) { return 1; }\n}\nclass D {\n  private \\X\\C $c;\n  function n() { $this->c->m($_GET['x']); }\n}\nnamespace Y;\nenum C {\n  case A;\n  function m($x) { system($x); }\n}\n"},
			nil, nil},
		{"two namespaces, full type, a readonly class of the same name in the other", map[string]string{"a.php": "<?php\nnamespace X;\nclass C {\n  function m($x) { return 1; }\n}\nclass D {\n  private \\X\\C $c;\n  function n() { $this->c->m($_GET['x']); }\n}\nnamespace Y;\nreadonly class C {\n  function m($x) { system($x); }\n}\n"},
			nil, nil},
		{"two namespaces, full type, a trait of the same name in the other", map[string]string{"a.php": "<?php\nnamespace X;\nclass C {\n  function m($x) { return 1; }\n}\nclass D {\n  private \\X\\C $c;\n  function n() { $this->c->m($_GET['x']); }\n}\nnamespace Y;\ntrait C {\n  function m($x) { system($x); }\n}\n"},
			nil, nil},
		{"control: a local new, uncalled", map[string]string{"a.php": c + "class D {\n  function n() { $k = new C(); $k->m($_GET['x']); }\n}\n"},
			[]string{"a.php:3"}, []string{"a.php:3"}},
	} {
		var paths []string
		for p := range r.files {
			paths = append(paths, p)
		}
		slices.Sort(paths)
		pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(r.files[p]), nil }, ProjectOptions{})
		var own, prod []string
		for _, p := range paths {
			o, _, _ := e.ScanTimed("php", p, []byte(r.files[p]))
			for _, f := range taintOnly(o) {
				own = append(own, f.Path+":"+strconv.Itoa(f.Line))
			}
			for _, f := range taintOnly(auditPathChecked(t, e, pr, p, []byte(r.files[p]))) {
				prod = append(prod, f.Path+":"+strconv.Itoa(f.Line))
			}
		}
		slices.Sort(own)
		slices.Sort(prod)
		own, prod = slices.Compact(own), slices.Compact(prod)
		if !slices.Equal(own, r.own) || !slices.Equal(prod, r.prod) {
			t.Errorf("%s: own %v prod %v, want own %v prod %v", r.name, own, prod, r.own, r.prod)
		}
	}
}
