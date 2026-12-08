package tools

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nt-neil/shentu/rules/engine"
)

// A sink two files' calls reach is listed once, with the calls of both in
// Via, whichever file's pass came first (file order, or a retry of a file
// whose calls were cut).
func TestAppCodeAuditViaBothFiles(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	for p, src := range map[string]string{
		"lib.php": "<?php\nfunction run($c) {\n  system($c);\n}\n",
		"a.php":   "<?php\nrequire 'lib.php';\n$x = 1;\nrun($_GET['a']);\n",
		"z.php":   "<?php\nrun($_GET['z']);\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, p), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want := []engine.Site{{Path: filepath.Join(dir, "a.php"), Line: 4}, {Path: filepath.Join(dir, "z.php"), Line: 2}}
	n := 0
	for _, f := range AppCodeAudit(context.Background(), []string{dir}, nil).Findings {
		if f.Kind == "injection" && f.Path == filepath.Join(dir, "lib.php") && f.Line == 3 {
			n++
			if !slices.Equal(f.Via, want) {
				t.Errorf("via %v, want %v", f.Via, want)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d finding(s) at lib.php:3, want 1", n)
	}
}
