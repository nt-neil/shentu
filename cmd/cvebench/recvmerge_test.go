package main

import (
	"testing"

	"github.com/nt-neil/shentu/rules/engine"
)

// productScan leaves the file's own findings to the filter before merging
// them with the calls pass (as app_code_audit): the calls pass's finding on
// the same line stays, and what the filter left out is counted.
func TestProductScanFiltersOwnFirst(t *testing.T) {
	f := engine.Finding{RuleID: "php-sqli-yii-query", Path: "a.php", Line: 4}
	s := productScan(func(string, []byte) ([]engine.Finding, bool, error) { return []engine.Finding{f}, false, nil },
		func(string, []byte) (engine.CallsPart, error) {
			return engine.CallsPart{Found: []engine.Finding{f}}, nil
		},
		func(fs []engine.Finding) ([]engine.Finding, int) { return nil, len(fs) })("a.php", nil)
	if len(s.found) != 1 || s.ownMethod != 1 {
		t.Errorf("found %v, %d left out; want the calls pass's finding, 1 left out", s.found, s.ownMethod)
	}
	s = productScan(func(string, []byte) ([]engine.Finding, bool, error) { return []engine.Finding{f}, false, nil },
		func(string, []byte) (engine.CallsPart, error) { return engine.CallsPart{}, nil },
		func(fs []engine.Finding) ([]engine.Finding, int) { return nil, len(fs) })("a.php", nil)
	if len(s.found) != 0 || s.ownMethod != 1 {
		t.Errorf("found %v, %d left out; want none, 1 left out", s.found, s.ownMethod)
	}
}

// On the product path cvebench finds Project.FilterOwn and counts what it
// leaves out; the per-file path has no project and reports the line.
func TestScanOwnMethod(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"q.php": "<?php\nclass Q {\n  function where($w) {\n    return $this;\n  }\n}\n",
		"a.php": "<?php\nrequire 'q.php';\n$q = new Q();\n$q->where(\"id = \" . $_GET['id']);\n",
	})
	for _, c := range []struct {
		path string
		want bool
	}{{pathProduct, false}, {pathPerFile, true}} {
		r := scan(testEngine(t), dir, c.path)
		got := onLine(r.Findings, "php-sqli-yii-query", "a.php", 4)
		if got != c.want || c.want == (r.OwnMethod > 0) {
			t.Errorf("%s: reported %v, %d left out; want reported %v", c.path, got, r.OwnMethod, c.want)
		}
	}
}
