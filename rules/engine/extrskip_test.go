package engine

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// EXTR_SKIP leaves a variable already defined as it is: a parameter, and in a
// closure a variable its use (...) captures, whatever the enclosing function
// gave it.
func TestExtractSkipDefined(t *testing.T) {
	e := engineForTest(t)
	scan := func(src []byte) []int {
		pr := e.NewProject([]string{"a.php"}, func(string) ([]byte, error) { return src, nil }, ProjectOptions{})
		var got []int
		for _, f := range taintOnly(auditPath(t, e, pr, "a.php", src)) {
			if f.RuleID == "php-path-traversal-file-include" && !slices.Contains(got, f.Line) {
				got = append(got, f.Line)
			}
		}
		slices.Sort(got)
		return got
	}
	t.Run("fixture g", func(t *testing.T) {
		src, err := os.ReadFile(filepath.Join("testdata", "extfx", "g", "a.php"))
		if err != nil {
			t.Fatal(err)
		}
		// x_k: EXTR_SKIP, the path captured by use: not reported; x_o: no flag:
		// reported at :15; x_s: EXTR_SKIP, the path a parameter: not reported
		if got := scan(src); !slices.Equal(got, []int{15}) {
			t.Errorf("lines %v, want [15]", got)
		}
	})
	for _, c := range []struct {
		name, body string
		want       bool
	}{
		{"a named function's parameter, EXTR_SKIP", "function f($p) {\n  extract($_GET, EXTR_SKIP);\n  include $p;\n}\nf('a.php');", false},
		{"a named function's parameter, no flag", "function f($p) {\n  extract($_GET);\n  include $p;\n}\nf('a.php');", true},
		{"a name defined nowhere, EXTR_SKIP", "function f() {\n  extract($_GET, EXTR_SKIP);\n  include $p;\n}\nf();", true},
		{"use of a name the enclosing function never set, EXTR_SKIP", "function f() {\n  (function () use ($p) {\n    extract($_GET, EXTR_SKIP);\n    include $p;\n  })();\n}\nf();", false},
		{"use of a variable extract() set around the closure, EXTR_SKIP", "function f() {\n  extract($_GET);\n  (function () use ($p) {\n    extract([], EXTR_SKIP);\n    include $p;\n  })();\n}\nf();", true},
		{"use, EXTR_OVERWRITE", "function f($p) {\n  (function () use ($p) {\n    extract($_GET, EXTR_OVERWRITE);\n    include $p;\n  })();\n}\nf('a.php');", true},
		{"use, EXTR_IF_EXISTS", "function f($p) {\n  (function () use ($p) {\n    extract($_GET, EXTR_IF_EXISTS);\n    include $p;\n  })();\n}\nf('a.php');", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			src := []byte("<?php\n" + c.body + "\n")
			if got := len(scan(src)) > 0; got != c.want {
				t.Errorf("reported %v, want %v", got, c.want)
			}
		})
	}
}
