package engine

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestInterfaceUniqueImpl: a method called on a parameter typed with a PHP
// interface (S $service, which the container fills) runs the one class of
// the project implementing it, so a sink in that method is reported where
// the call passes input. With several classes implementing it, or none, the
// call is not followed, as before.
func TestInterfaceUniqueImpl(t *testing.T) {
	e := engineForTest(t)
	const rule = "php-path-traversal-file-write"
	iface := "<?php\nnamespace App\\Service;\ninterface S {\n    public function copy($p);\n}\n"
	impl := func(name, extra string) string {
		return "<?php\nnamespace App\\Service;\nclass " + name + " implements S" + extra + " {\n    public function copy($p) {\n        return copy($p, '/x');\n    }\n}\n"
	}
	ctl := "<?php\nnamespace App\\Controller;\nuse App\\Service\\S;\nclass C {\n    public function copy(S $service) {\n        return $service->copy($_POST['p']);\n    }\n}\n"
	for _, c := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"one class implements the interface", map[string]string{"S.php": iface, "A.php": impl("A", ""), "C.php": ctl}, []string{"A.php:5"}},
		{"implements written in full and with another interface", map[string]string{"S.php": iface,
			"A.php": "<?php\nnamespace Lib;\nclass A implements \\Countable, \\App\\Service\\S {\n    public function copy($p) {\n        return copy($p, '/x');\n    }\n}\n", "C.php": ctl}, []string{"A.php:5"}},
		{"implements through a use clause", map[string]string{"S.php": iface,
			"A.php": "<?php\nnamespace Lib;\nuse App\\Service\\S as Svc;\nclass A implements Svc {\n    public function copy($p) {\n        return copy($p, '/x');\n    }\n}\n", "C.php": ctl}, []string{"A.php:6"}},
		{"the parameter typed through a use alias", map[string]string{"S.php": iface, "A.php": impl("A", ""),
			"C.php": "<?php\nnamespace App\\Controller;\nuse App\\Service\\S as Files;\nclass C {\n    public function copy(Files $service) {\n        return $service->copy($_POST['p']);\n    }\n}\n"}, []string{"A.php:5"}},
		{"the implementing class has the method from its parent", map[string]string{"S.php": iface,
			"B.php": "<?php\nnamespace App\\Service;\nclass Base {\n    public function copy($p) {\n        return copy($p, '/x');\n    }\n}\n",
			"A.php": "<?php\nnamespace App\\Service;\nclass A extends Base implements S {\n}\n", "C.php": ctl}, []string{"B.php:5"}},
		{"the CHANGELOG example", map[string]string{
			"FilesServiceInterface.php": "<?php\nnamespace App\\Service;\ninterface FilesServiceInterface {\n    public function copy($p);\n}\n",
			"FileService.php":           "<?php\nnamespace App\\Service;\nclass FileService implements FilesServiceInterface {\n    public function copy($p) {\n        return copy($p, '/x');\n    }\n}\n",
			"FilesController.php":       "<?php\nnamespace App\\Controller;\nuse App\\Service\\FilesServiceInterface;\nclass FilesController {\n    public function copy(FilesServiceInterface $service) {\n        return $service->copy($_POST['p']);\n    }\n}\n"},
			[]string{"FileService.php:5"}},
		{"an interface with typed methods and a docblock", map[string]string{
			"S.php": "<?php\nnamespace App\\Service;\n/**\n * Files.\n */\ninterface S\n{\n    /**\n     * @param string $p\n     */\n    public function copy(string $p): bool|string;\n}\n",
			"A.php": "<?php\nnamespace App\\Service;\nclass A implements S {\n    public function copy(string $p): bool|string {\n        return copy($p, '/x');\n    }\n}\n", "C.php": ctl},
			[]string{"A.php:5"}},
		{"neutral: two classes implement an interface with typed methods", map[string]string{
			"S.php": "<?php\nnamespace App\\Service;\ninterface S\n{\n    public function copy(string $p): bool;\n}\n",
			"A.php": impl("A", ""), "B.php": impl("B", ""), "C.php": ctl}, nil},
		{"an interface with no method", map[string]string{
			"S.php": "<?php\nnamespace App\\Service;\ninterface S\n{\n}\n", "A.php": impl("A", ""), "C.php": ctl},
			[]string{"A.php:5"}},
		{"neutral: an abstract class implements it, a subclass overrides the method", map[string]string{"S.php": iface,
			"A.php": "<?php\nnamespace App\\Service;\nabstract class A implements S {\n    public function copy($p) {\n        return copy($p, '/x');\n    }\n}\n",
			"B.php": "<?php\nnamespace App\\Service;\nclass B extends A {\n    public function copy($p) {\n        return 0;\n    }\n}\n", "C.php": ctl}, nil},
		{"neutral: only an abstract class implements it", map[string]string{"S.php": iface,
			"A.php": "<?php\nnamespace App\\Service;\nabstract class A implements S {\n    public function copy($p) {\n        return copy($p, '/x');\n    }\n}\n", "C.php": ctl}, nil},
		{"neutral: only a test double implements it", map[string]string{"S.php": iface, "tests/FakeS.php": impl("FakeS", ""), "C.php": ctl}, nil},
		{"neutral: only a test double under Tests/ implements it", map[string]string{"S.php": iface, "src/Tests/FakeS.php": impl("FakeS", ""), "C.php": ctl}, nil},
		{"neutral: only a class under vendor/ implements it", map[string]string{"S.php": iface, "vendor/lib/B.php": impl("B", ""), "C.php": ctl}, nil},
		{"neutral: a class of a file of several namespaces implements another interface of that name", map[string]string{"S.php": iface,
			"X.php": "<?php\nnamespace Other {\n    class A implements S {\n        public function copy($p) {\n            return copy($p, '/x');\n        }\n    }\n}\nnamespace Third {\n    class Z {\n    }\n}\n", "C.php": ctl}, nil},
		{"neutral: two classes implement the interface", map[string]string{"S.php": iface, "A.php": impl("A", ""), "B.php": impl("B", ""), "C.php": ctl}, nil},
		{"neutral: an anonymous class implements it too", map[string]string{"S.php": iface, "A.php": impl("A", ""),
			"N.php": "<?php\nnamespace App\\Service;\n$s = new class implements S {\n    public function copy($p) { return $p; }\n};\n", "C.php": ctl}, nil},
		{"neutral: the class implements another interface of that name", map[string]string{"S.php": iface,
			"A.php": "<?php\nnamespace Other;\nclass A implements S {\n    public function copy($p) {\n        return copy($p, '/x');\n    }\n}\n", "C.php": ctl}, nil},
		{"neutral: no class implements it", map[string]string{"S.php": iface, "C.php": ctl}, nil},
		{"neutral: a class implements an interface extending it", map[string]string{"S.php": iface,
			"T.php": "<?php\nnamespace App\\Service;\ninterface T extends S {\n}\n", "A.php": "<?php\nnamespace App\\Service;\nclass A implements T {\n    public function copy($p) {\n        return copy($p, '/x');\n    }\n}\n", "C.php": ctl}, nil},
		{"neutral: a class type, as before", map[string]string{"A.php": "<?php\nnamespace App\\Service;\nclass A {\n    public function copy($p) {\n        return copy($p, '/x');\n    }\n}\n",
			"C.php": "<?php\nnamespace App\\Controller;\nuse App\\Service\\A;\nclass C {\n    public function copy(A $service) {\n        return $service->copy($_POST['p']);\n    }\n}\n"}, []string{"A.php:5"}},
	} {
		var paths []string
		for p := range c.files {
			paths = append(paths, p)
		}
		slices.Sort(paths)
		pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(c.files[p]), nil }, ProjectOptions{})
		var got []string
		for _, p := range paths {
			for _, f := range auditPathChecked(t, e, pr, p, []byte(c.files[p])) {
				if f.RuleID == rule {
					got = append(got, f.Path+":"+strconv.Itoa(f.Line))
				}
			}
		}
		slices.Sort(got)
		got = slices.Compact(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.want)
		}
	}
}

// TestInterfaceImplCappedNotFollowed: a call followed only because the
// interface has one implementation, whose summary its caps cut (here more
// parameters than a summary tracks), is not followed, as before: the file is
// not left unfinished by it. Typed with the class itself, the cut stands.
func TestInterfaceImplCappedNotFollowed(t *testing.T) {
	e := engineForTest(t)
	var ps, as []string
	for i := range maxSumParams + 1 {
		ps = append(ps, "$a"+strconv.Itoa(i))
		as = append(as, "1")
	}
	params, args := strings.Join(ps, ", "), strings.Join(as, ", ")
	files := map[string]string{
		"S.php": "<?php\nnamespace App\\Service;\ninterface S {\n    public function copy($p, " + params + ");\n}\n",
		"A.php": "<?php\nnamespace App\\Service;\nclass A implements S {\n    public function copy($p, " + params + ") {\n        return copy($p, '/x');\n    }\n}\n",
		"I.php": "<?php\nnamespace App\\Controller;\nuse App\\Service\\S;\nclass I {\n    public function go(S $s) {\n        return $s->copy($_POST['p'], " + args + ");\n    }\n}\n",
		"K.php": "<?php\nnamespace App\\Controller;\nuse App\\Service\\A;\nclass K {\n    public function go(A $s) {\n        return $s->copy($_POST['p'], " + args + ");\n    }\n}\n",
	}
	paths := []string{"A.php", "I.php", "K.php", "S.php"}
	pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(files[p]), nil }, ProjectOptions{})
	for _, c := range []struct {
		path string
		cut  bool
	}{{"I.php", false}, {"K.php", true}} {
		part, err := pr.ScanCallsPart(c.path, []byte(files[c.path]), nil)
		if err != nil && !errors.Is(err, ErrCalls) {
			t.Fatal(err)
		}
		if got := CutOf(err)&CutSummary != 0; got != c.cut {
			t.Errorf("%s: summary cut %v (%v), want %v", c.path, got, CutOf(err), c.cut)
		}
		if !c.cut && len(part.Found) > 0 {
			t.Errorf("%s: reported %v through a summary cut short", c.path, part.Found)
		}
	}
}
