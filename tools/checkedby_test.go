package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const clearRoute = `// namespace require of a helper that refuses .. and absolute paths: listed, marked checked_by
const h = require("./helper");
module.exports = function (app) {
  app.get("/f", (req, res) => {
    const r = h.resolveWithin("/srv/files", req.query.name);
    if (!r) { return res.status(400).end(); }
    res.sendFile(r.target);
  });
};
`

const clearHelper = `const path = require("path");
function resolveWithin(base, t) {
  if (typeof t !== "string" || !t) { return null; }
  const n = path.normalize(t);
  if (n.split(path.sep).includes("..") || path.isAbsolute(n)) { return null; }
  const target = path.resolve(base, n);
  const rel = path.relative(path.resolve(base), target);
  if (rel.startsWith("..")) { return null; }
  return { target };
}
module.exports = { resolveWithin };
`

// checkRun is an audit of k's folder: the findings of rule it lists, those
// of them marked checked_by, and whether a summary says so.
func checkRun(t *testing.T, k *keptAudit, rule string) (res CodeAudit, listed, checked int, note bool) {
	t.Helper()
	k.mu.Lock()
	k.own, k.calls = nil, nil
	k.mu.Unlock()
	res = AppCodeAudit(context.Background(), []string{k.dir}, nil)
	for _, f := range listedAll(res) {
		if f.Rule == rule {
			listed++
			if f.CheckedBy != nil {
				checked++
			}
		}
		note = note || f.Kind == "audit" && strings.Contains(f.Detail, "checked_by")
	}
	return res, listed, checked, note
}

// listedAll is every finding the audit lists: Findings, then the ones moved
// to Checked (CodeFinding.Suppressed).
func listedAll(res CodeAudit) []CodeFinding {
	return append(slices.Clone(res.Findings), res.Checked...)
}

const jsSend = "js-path-traversal-send-file"

// A route's file scanned on its own reports the path its helper in another
// file returns; the calls across files show the helper checks it. The finding
// is listed in Checked, marked checked_by with the helper's check and counted
// in injection_findings_checked (A2: every calls pass ran whole); the note
// asks to confirm, it does not call the code safe.
func TestAppCodeAuditChecksAcrossFiles(t *testing.T) {
	k := newKeptAudit(t, map[string]string{"route.js": clearRoute, "helper.js": clearHelper})
	res, listed, checked, note := checkRun(t, k, jsSend)
	if listed != 1 || checked != 1 || note || res.InjectionChecked != 1 {
		t.Fatalf("listed %d checked %d note %v injection_findings_checked %d", listed, checked, note, res.InjectionChecked)
	}
	for _, f := range listedAll(res) {
		if f.Rule != jsSend {
			continue
		}
		c := f.CheckedBy
		if filepath.Base(c.Path) != "helper.js" || c.Kind != "check" || c.Line == 0 || !strings.Contains(c.Note, "confirm") ||
			strings.Contains(c.Note, "safe") || strings.Contains(c.Note, "exclud") || f.Severity != "warning" && f.Severity != "critical" {
			t.Errorf("finding %+v, checked_by %+v", f, c)
		}
	}
	if b, _ := json.Marshal(res); !strings.Contains(string(b), `"checked":[{`) || !strings.Contains(string(b), `"checked_by":{"path":`) ||
		!strings.Contains(string(b), `"suppressed":true`) || !strings.Contains(string(b), `"suppressed_reason":"`) ||
		!strings.Contains(string(b), `"injection_findings_checked":1`) {
		t.Errorf("JSON %s", b)
	}
	if _, listed, checked, _ := checkRun(t, k, jsSend); listed != 1 || checked != 1 || len(k.calls) != 0 {
		t.Errorf("kept results: listed %d checked %d, followed %v", listed, checked, k.calls)
	}
}

var checkPHP = map[string]string{
	"a.php": "<?php\nrequire 'b.php';\n$p = safe_path('/srv/files', $_GET['f']);\nif ($p === false) {\n\texit;\n}\nreadfile($p);\n",
	"b.php": phpHelper("strpos($r, $base . '/') !== 0"),
}

func phpHelper(cond string) string {
	return "<?php\nfunction safe_path($base, $name) {\n\t$r = realpath($base . '/' . $name);\n\tif ($r === false || " + cond + ") {\n\t\treturn false;\n\t}\n\treturn $r;\n}\n"
}

const phpRead = "php-path-traversal-file-read"

// The state kept for the next audit marks the finding again without
// following the calls; once the helper's check is gone the mark goes, and
// once it is back it comes back. PHP's realpath and strpos(...) === 0 against
// the base with a separator is the check.
func TestAppCodeAuditCheckedKept(t *testing.T) {
	k := newKeptAudit(t, checkPHP)
	if _, listed, checked, _ := checkRun(t, k, phpRead); listed != 1 || checked != 1 {
		t.Fatalf("first audit: listed %d checked %d", listed, checked)
	}
	if _, listed, checked, _ := checkRun(t, k, phpRead); listed != 1 || checked != 1 || len(k.calls) != 0 || len(k.own) != 0 {
		t.Errorf("kept results: listed %d checked %d, scanned %v followed %v", listed, checked, k.own, k.calls)
	}
	os.WriteFile(filepath.Join(k.dir, "b.php"), []byte(phpHelper("false")), 0o644)
	if _, listed, checked, note := checkRun(t, k, phpRead); listed != 1 || checked != 0 || note {
		t.Errorf("the check removed: listed %d checked %d note %v", listed, checked, note)
	}
	os.WriteFile(filepath.Join(k.dir, "b.php"), []byte(checkPHP["b.php"]), 0o644)
	if _, listed, checked, _ := checkRun(t, k, phpRead); listed != 1 || checked != 1 {
		t.Errorf("the check back: listed %d checked %d", listed, checked)
	}
}

// Checks that do not hold mark nothing: strpos against the base with no
// separator (/srv/files-old passes), and a strpos result not compared with 0.
func TestAppCodeAuditPHPChecksThatDoNotHold(t *testing.T) {
	for _, cond := range []string{"strpos($r, $base) !== 0", "strpos($r, $base . '/') === false"} {
		t.Run(cond, func(t *testing.T) {
			k := newKeptAudit(t, map[string]string{"a.php": checkPHP["a.php"], "b.php": phpHelper(cond)})
			if _, listed, checked, _ := checkRun(t, k, phpRead); listed != 1 || checked != 0 {
				t.Errorf("listed %d checked %d", listed, checked)
			}
		})
	}
}

// In a file, the findings marked checked_by come after the others of the same
// severity.
func TestAppCodeAuditCheckedAfterOthers(t *testing.T) {
	route := strings.Replace(clearRoute, "    res.sendFile(r.target);\n", "    res.sendFile(r.target);\n    res.sendFile(req.query.raw);\n", 1)
	k := newKeptAudit(t, map[string]string{"route.js": route, "helper.js": clearHelper})
	res, listed, checked, _ := checkRun(t, k, jsSend)
	if listed != 2 || checked != 1 {
		t.Fatalf("listed %d checked %d", listed, checked)
	}
	var order []bool
	for _, f := range listedAll(res) {
		if f.Rule == jsSend {
			order = append(order, f.CheckedBy != nil)
		}
	}
	if order[0] || !order[1] {
		t.Errorf("order (marked?) %v, want the unmarked one first", order)
	}
}

// A line another file's flow reaches unchecked is marked by none (N-SD-9):
// a.php's show() is called with a checked value from a.php and with raw
// input from c.php; the finding at its sink is listed, unmarked.
func TestAppCodeAuditNotCheckedWhenAnotherFileReachesRaw(t *testing.T) {
	k := newKeptAudit(t, map[string]string{
		"a.php": "<?php\nrequire 'b.php';\nfunction show($p) {\n\treadfile($p);\n}\nshow(h($_GET['f']));\n",
		"b.php": "<?php\nfunction h($x) { return basename($x); }\n",
		"c.php": "<?php\nrequire 'a.php';\nshow($_GET['raw']);\n",
	})
	if _, listed, checked, _ := checkRun(t, k, phpRead); listed == 0 || checked != 0 {
		t.Errorf("listed %d checked %d: want listed, not marked", listed, checked)
	}
}
