package tools

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nt-neil/shentu/rules/engine"
)

const ownWhereRule = "php-sqli-yii-query"

// ownWhere: a.php passes input to the project's own Q::where(), and the
// project names no framework: the file on its own reports it, the project
// leaves it out (engine.Project.FilterOwn).
var ownWhere = map[string]string{
	"q.php": "<?php\nclass Q {\n  function where($w) {\n    return $this;\n  }\n}\n",
	"a.php": "<?php\nrequire 'q.php';\n$q = new Q();\n$q->where(\"id = \" . $_GET['id']);\n",
}

// The audit leaves the file's own finding out once the project is indexed,
// counts it, and does the same from the results it kept (the second audit
// does not scan a.php on its own again).
func TestAppCodeAuditOwnMethod(t *testing.T) {
	k := newKeptAudit(t, ownWhere)
	for i := range 2 {
		k.mu.Lock()
		k.own = nil
		k.mu.Unlock()
		res := AppCodeAudit(context.Background(), []string{k.dir}, nil)
		for _, f := range res.Findings {
			if f.Rule == ownWhereRule {
				t.Errorf("audit %d: %s:%d %s reported", i+1, filepath.Base(f.Path), f.Line, f.Rule)
			}
		}
		if res.InjectionOwnMethod == 0 {
			t.Errorf("audit %d: no finding counted as left out", i+1)
		}
		if i == 1 && slices.Contains(k.own, "a.php") {
			t.Errorf("the second audit scanned a.php on its own again: %v", k.own)
		}
	}
}

// What the project's pass reports on the same line stays: the file's own
// finding is left out before the two are merged, not after.
func TestAppCodeAuditOwnMethodFilterBeforeMerge(t *testing.T) {
	k := newKeptAudit(t, ownWhere)
	calls := projectScan
	projectScan = func(pr *engine.Project, p string, b []byte, skip map[string]bool) (engine.CallsPart, error) {
		res, err := calls(pr, p, b, skip)
		if filepath.Base(p) == "a.php" {
			res.Found = append(res.Found, engine.Finding{RuleID: ownWhereRule, Path: p, Line: 4, Severity: "critical", Tier: "alert"})
		}
		return res, err
	}
	found, _ := k.run()
	if !slices.Contains(found, "a.php:4 "+ownWhereRule) {
		t.Errorf("the project's pass's finding at a.php:4 is gone: %v", found)
	}
}

// Kept results keep the file-alone pass's Sinks by index; results without
// them (kept before) leave every finding in.
func TestPassResultSinks(t *testing.T) {
	e, err := injectionEngine()
	if err != nil {
		t.Fatal(err)
	}
	pr := e.NewProject([]string{"q.php"}, func(p string) ([]byte, error) { return []byte(ownWhere[p]), nil }, engine.ProjectOptions{})
	own, _, err := e.ScanTimed("php", "a.php", []byte(ownWhere["a.php"]))
	if err != nil {
		t.Fatal(err)
	}
	if _, left := pr.FilterOwn(own); left == 0 {
		t.Fatalf("nothing to leave out in %v", own)
	}
	b, err := json.Marshal(&passResult{Found: own, Sinks: keepSinks(own)})
	if err != nil {
		t.Fatal(err)
	}
	var back passResult
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if _, left := pr.FilterOwn(back.found()); left == 0 {
		t.Errorf("read back with Sinks: nothing left out")
	}
	old := passResult{Found: back.Found} // as kept before Sinks
	if kept, left := pr.FilterOwn(old.found()); left != 0 || len(kept) != len(own) {
		t.Errorf("read back without Sinks: %d left out, %d of %d kept", left, len(kept), len(own))
	}
	var f engine.Finding // a finding's own JSON does not hold them
	if fb, err := json.Marshal(own[0]); err != nil || json.Unmarshal(fb, &f) != nil || f.Sinks() != nil || own[0].Sinks() == nil {
		t.Errorf("a finding's JSON holds Sinks: %v", f.Sinks())
	}
}
