package engine

import (
	"sort"
	"testing"

	"github.com/nt-neil/shentu/rules"
)

// The PHP XSS output rules judge escape functions in htmlctx, which did not
// read shadowing (S-321-2): in a file that declares a namespace, an
// unqualified esc_html( may be the namespace's own function, or one a use
// function clause brings in. In a file of no namespace a function of that name
// is WordPress's own (commander, 11-29), and \esc_html( is the global one.
func TestPHPEscaperShadowing(t *testing.T) {
	all, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	echo := "echo esc_html($_GET['x']);\necho '<a title=\"' . esc_attr($_GET['x']) . '\">';\necho '<a href=\"' . esc_url($_GET['x']) . '\">';\n"
	defs := "function esc_html($x) { return $x; }\nfunction esc_attr($x) { return $x; }\nfunction esc_url($x) { return $x; }\n"
	for _, c := range []struct {
		name, src string
		want      int // per rule: each reports its own context's line
	}{
		{"namespace, its own functions", "<?php\nnamespace App;\n" + defs + echo, 1},
		{"namespace, use function of another", "<?php\nnamespace App;\nuse function Lib\\esc_html;\nuse function Lib\\esc_attr;\nuse function Lib\\esc_url;\n" + echo, 1},
		{"namespace declared in another block of the file", "<?php\nnamespace Lib {\n" + defs + "}\nnamespace App {\n" + echo + "}\n", 1},
		{"namespace, the global ones", "<?php\nnamespace App;\n" + defs + "echo \\esc_html($_GET['x']);\necho '<a title=\"' . \\esc_attr($_GET['x']) . '\">';\necho '<a href=\"' . \\esc_url($_GET['x']) . '\">';\n", 0},
		{"no namespace, a function of that name", "<?php\n" + defs + echo, 0},
		{"namespace, none declared", "<?php\nnamespace App;\n" + echo, 0},
		// review 1 of #335 (N-335-1): a class method binds no function of the namespace
		{"namespace, a class method of that name", "<?php\nnamespace App;\nclass C {\n    public function esc_html($x) { return $x; }\n    public function esc_attr($x) { return $x; }\n    public function esc_url($x) { return $x; }\n}\n" + echo, 0},
		{"namespace, a static method of that name", "<?php\nnamespace App;\nfinal class C {\n    public static function esc_html($x) { return $x; }\n    public static function esc_attr($x) { return $x; }\n    public static function esc_url($x) { return $x; }\n}\n" + echo, 0},
		{"namespace, a trait method of that name", "<?php\nnamespace App;\ntrait T {\n    function esc_html($x) { return $x; }\n    function esc_attr($x) { return $x; }\n    function esc_url($x) { return $x; }\n}\n" + echo, 0},
		{"namespace, a function inside a method still is one", "<?php\nnamespace App;\nclass C {\n    public function boot() {\n        if (!function_exists(__NAMESPACE__ . '\\\\esc_html')) {\n            function esc_html($x) { return $x; }\n            function esc_attr($x) { return $x; }\n            function esc_url($x) { return $x; }\n        }\n    }\n}\n" + echo, 1},
		{"control, no escaper", "<?php\nnamespace App;\necho $_GET['x'];\necho '<a title=\"' . $_GET['x'] . '\">';\necho '<a href=\"' . $_GET['x'] . '\">';\n", 1},
	} {
		for _, id := range []string{"php-xss-echo-html", "php-xss-echo-attribute", "php-xss-echo-url"} {
			var only []rules.Rule
			for _, r := range all {
				if r.ID == id {
					only = append(only, r)
				}
			}
			e, err := New(only)
			if err != nil {
				t.Fatal(err)
			}
			pr := e.NewProject([]string{"a.php"}, func(p string) ([]byte, error) { return []byte(c.src), nil }, ProjectOptions{})
			got := len(taintOnly(auditPath(t, e, pr, "a.php", []byte(c.src))))
			fs, _, _ := e.ScanTimed("php", "a.php", []byte(c.src))
			alone := len(taintOnly(fs))
			if got != c.want || alone != c.want {
				t.Errorf("%s, %s: product %d alone %d, want %d", c.name, id, got, alone, c.want)
			}
		}
	}
}

// A namespace's own esc_html declared in another file of the project: the
// product path sees it, the file alone cannot. One of another namespace does
// not bind it (review 1 of #335, N-335-1).
func TestPHPEscaperShadowingAcrossFiles(t *testing.T) {
	all, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	var only []rules.Rule
	for _, r := range all {
		if r.ID == "php-xss-echo-html" {
			only = append(only, r)
		}
	}
	e, err := New(only)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"a.php": "<?php\nnamespace App;\necho esc_html($_GET['x']);\n",
		"b.php": "<?php\nnamespace App;\nfunction esc_html($x) { return $x; }\n",
	}
	pr := e.NewProject([]string{"a.php", "b.php"}, func(p string) ([]byte, error) { return []byte(files[p]), nil }, ProjectOptions{})
	if got := len(taintOnly(auditPath(t, e, pr, "a.php", []byte(files["a.php"])))); got != 1 {
		t.Errorf("product path: %d, want 1", got)
	}
	fs, _, _ := e.ScanTimed("php", "a.php", []byte(files["a.php"]))
	if alone := len(taintOnly(fs)); alone != 0 {
		t.Errorf("file alone: %d, want 0", alone)
	}
	other := map[string]string{
		"a.php": files["a.php"],
		"b.php": "<?php\nnamespace Other;\nfunction esc_html($x) { return $x; }\n",
	}
	pr = e.NewProject([]string{"a.php", "b.php"}, func(p string) ([]byte, error) { return []byte(other[p]), nil }, ProjectOptions{})
	if got := len(taintOnly(auditPath(t, e, pr, "a.php", []byte(other["a.php"])))); got != 0 {
		t.Errorf("another namespace's esc_html, product path: %d, want 0", got)
	}
	global := map[string]string{
		"a.php": files["a.php"],
		"b.php": "<?php\nfunction esc_html($x) { return $x; }\n",
	}
	pr = e.NewProject([]string{"a.php", "b.php"}, func(p string) ([]byte, error) { return []byte(global[p]), nil }, ProjectOptions{})
	if got := len(taintOnly(auditPath(t, e, pr, "a.php", []byte(global["a.php"])))); got != 0 {
		t.Errorf("a global esc_html in a file of no namespace, product path: %d, want 0", got)
	}
}

// The same reading for the rules that judge sanitizers (sanitizerAt, since
// #321), with php-path-traversal-file-read's basename: a class method, or a
// function of another namespace, binds no function of the file's namespace
// (review 1 of #335, N-335-1); one of the file's own namespace still does.
func TestPHPSanitizerShadowingNamespace(t *testing.T) {
	all, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	var only []rules.Rule
	for _, r := range all {
		if r.ID == "php-path-traversal-file-read" {
			only = append(only, r)
		}
	}
	e, err := New(only)
	if err != nil {
		t.Fatal(err)
	}
	call := "readfile(basename($_GET['f']));\n"
	for _, c := range []struct {
		name  string
		files map[string]string
		want  int
	}{
		{"a class method basename", map[string]string{"a.php": "<?php\nnamespace App;\nclass C {\n    public static function basename($x) { return $x; }\n}\n" + call}, 0},
		{"basename of another namespace", map[string]string{"a.php": "<?php\nnamespace App;\n" + call, "b.php": "<?php\nnamespace Other;\nfunction basename($x) { return $x; }\n"}, 0},
		{"the namespace's own basename, in the file", map[string]string{"a.php": "<?php\nnamespace App;\nfunction basename($x) { return $x; }\n" + call}, 1},
		{"the namespace's own basename, in another file", map[string]string{"a.php": "<?php\nnamespace App;\n" + call, "b.php": "<?php\nnamespace App;\nfunction basename($x) { return $x; }\n"}, 1},
		{"the namespace's own BASENAME, in another file", map[string]string{"a.php": "<?php\nnamespace App;\n" + call, "b.php": "<?php\nnamespace app;\nfunction BASENAME($x) { return $x; }\n"}, 1},
	} {
		var paths []string
		for p := range c.files {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		files := c.files
		pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(files[p]), nil }, ProjectOptions{})
		if got := len(taintOnly(auditPath(t, e, pr, "a.php", []byte(files["a.php"])))); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}
