package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const clearRoute = `// namespace require of a helper that refuses .. and absolute paths: expected not reported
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

// clearRun is an audit of k's folder: the findings of rule it lists, those it
// cleared, and whether a summary says so.
func clearRun(t *testing.T, k *keptAudit, rule string) (listed, cleared int, note bool) {
	t.Helper()
	k.mu.Lock()
	k.own, k.calls = nil, nil
	k.mu.Unlock()
	res := AppCodeAudit(context.Background(), []string{k.dir}, nil)
	for _, f := range res.Findings {
		if f.Rule == rule {
			listed++
		}
		note = note || f.Kind == "audit" && strings.Contains(f.Detail, "were cleared by checks")
	}
	for _, c := range res.Cleared {
		if c.Rule == rule {
			cleared++
		}
	}
	return listed, cleared, note
}

const jsSend = "js-path-traversal-send-file"

// A route's file scanned on its own reports the path its helper in another
// file returns; the calls across files show the helper checks it, and the
// audit leaves the finding out, lists it under cleared and says so.
func TestAppCodeAuditClearsCheckedInAnotherFile(t *testing.T) {
	k := newKeptAudit(t, map[string]string{"route.js": clearRoute, "helper.js": clearHelper})
	if listed, cleared, note := clearRun(t, k, jsSend); listed != 0 || cleared != 1 || !note {
		t.Errorf("listed %d cleared %d note %v", listed, cleared, note)
	}
	// Each cleared finding says where the input was stopped: a check of the helper.
	res := AppCodeAudit(context.Background(), []string{k.dir}, nil)
	if len(res.Cleared) != 1 || filepath.Base(res.Cleared[0].By.Path) != "helper.js" || res.Cleared[0].By.Kind != "check" || res.Cleared[0].By.Line == 0 || res.Cleared[0].By.Rule != jsSend {
		t.Errorf("cleared %+v, want one stopped at a check of helper.js", res.Cleared)
	}
	if b, _ := json.Marshal(res.Cleared); !strings.Contains(string(b), `"by":{"path":`) {
		t.Errorf("JSON %s", b)
	}
	if listed, cleared, _ := clearRun(t, k, jsSend); listed != 0 || cleared != 1 || len(k.calls) != 0 {
		t.Errorf("kept results: listed %d cleared %d, followed %v", listed, cleared, k.calls)
	}
}

var clearPHP = map[string]string{
	"a.php": "<?php\nrequire 'b.php';\n$p = safe_path('/srv/files', $_GET['f']);\nif ($p === false) {\n\texit;\n}\nreadfile($p);\n",
	"b.php": phpHelper("strpos($r, $base . '/') !== 0"),
}

func phpHelper(cond string) string {
	return "<?php\nfunction safe_path($base, $name) {\n\t$r = realpath($base . '/' . $name);\n\tif ($r === false || " + cond + ") {\n\t\treturn false;\n\t}\n\treturn $r;\n}\n"
}

const phpRead = "php-path-traversal-file-read"

// The state kept for the next audit clears the finding again without
// following the calls; once the helper's check is gone it is reported, and
// once it is back cleared again. PHP's realpath and strpos(...) === 0 against
// the base with a separator is the check.
func TestAppCodeAuditClearedKept(t *testing.T) {
	k := newKeptAudit(t, clearPHP)
	if listed, cleared, note := clearRun(t, k, phpRead); listed != 0 || cleared != 1 || !note {
		t.Fatalf("first audit: listed %d cleared %d note %v", listed, cleared, note)
	}
	if listed, cleared, _ := clearRun(t, k, phpRead); listed != 0 || cleared != 1 || len(k.calls) != 0 || len(k.own) != 0 {
		t.Errorf("kept results: listed %d cleared %d, scanned %v followed %v", listed, cleared, k.own, k.calls)
	}
	os.WriteFile(filepath.Join(k.dir, "b.php"), []byte(phpHelper("false")), 0o644)
	if listed, cleared, note := clearRun(t, k, phpRead); listed != 1 || cleared != 0 || note {
		t.Errorf("the check removed: listed %d cleared %d note %v", listed, cleared, note)
	}
	os.WriteFile(filepath.Join(k.dir, "b.php"), []byte(clearPHP["b.php"]), 0o644)
	if listed, cleared, _ := clearRun(t, k, phpRead); listed != 0 || cleared != 1 {
		t.Errorf("the check back: listed %d cleared %d", listed, cleared)
	}
}

// Checks that do not hold keep the finding: strpos against the base with no
// separator (/srv/files-old passes), and a strpos result not compared with 0.
func TestAppCodeAuditPHPChecksThatDoNotHold(t *testing.T) {
	for _, cond := range []string{"strpos($r, $base) !== 0", "strpos($r, $base . '/') === false"} {
		t.Run(cond, func(t *testing.T) {
			k := newKeptAudit(t, map[string]string{"a.php": clearPHP["a.php"], "b.php": phpHelper(cond)})
			if listed, cleared, _ := clearRun(t, k, phpRead); listed != 1 || cleared != 0 {
				t.Errorf("listed %d cleared %d", listed, cleared)
			}
		})
	}
}

// SHENTU_NO_CLEAR=1 keeps the finding, to compare with.
func TestAppCodeAuditNoClear(t *testing.T) {
	t.Setenv("SHENTU_NO_CLEAR", "1")
	for _, c := range []struct {
		files map[string]string
		rule  string
	}{{map[string]string{"route.js": clearRoute, "helper.js": clearHelper}, jsSend}, {clearPHP, phpRead}} {
		k := newKeptAudit(t, c.files)
		if listed, cleared, note := clearRun(t, k, c.rule); listed != 1 || cleared != 0 || note {
			t.Errorf("%s: listed %d cleared %d note %v", c.rule, listed, cleared, note)
		}
	}
}
