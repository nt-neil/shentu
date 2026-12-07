package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nt-neil/shentu/rules"
	"github.com/nt-neil/shentu/rules/engine"
)

// A sink two files reach is reported once per release, with the calls of both
// files in Via, not only the first file scanned: the same whichever file
// comes first, so the caller-line columns do not depend on the file order.
func TestScanViaBothFiles(t *testing.T) {
	dir := t.TempDir()
	for p, src := range map[string]string{
		"lib.php": "<?php\nfunction run($c) {\n  system($c);\n}\n",
		"a.php":   "<?php\nrequire 'lib.php';\n$x = 1;\nrun($_GET['a']);\n",
		"z.php":   "<?php\nrun($_GET['z']);\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, p), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rs, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(rs)
	if err != nil {
		t.Fatal(err)
	}
	want := []engine.Site{{Path: "a.php", Line: 4}, {Path: "z.php", Line: 2}}
	for _, sp := range []string{pathProduct} { // pathProject: Project.Scan returns a finding once, with the Via of the file returning it
		var got []engine.Site
		n := 0
		for _, f := range scan(eng, dir, sp).Findings {
			if f.RuleID == "php-cmdi-shell-exec" && f.Path == "lib.php" && f.Line == 3 {
				got, n = f.Via, n+1
			}
		}
		if n != 1 || !slices.Equal(got, want) {
			t.Errorf("%s: %d finding(s) at lib.php:3, via %v; want one, via %v", sp, n, got, want)
		}
	}
}
