package tools

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// A2: a finding of a file on its own that the files' calls pass showed
// checked (checked_by) leaves Findings for Checked, suppressed, only when the
// file's calls pass ran to its end with nothing cut, does not report the line
// itself, and stopped every input reaching it. Missing any of the three, it
// stays in Findings as before.
func TestAppCodeAuditCheckedSuppressed(t *testing.T) {
	// other() declared in two files, neither included: a call of it with
	// input is ambiguous across files, a cut of a.php's calls pass; the
	// checked flow through b.php is still followed
	other := "<?php\nfunction other($v) {\n\treadfile($v);\n}\n"
	cutA := strings.Replace(checkPHP["a.php"], "readfile($p);\n", "readfile($p);\nother($_GET['y']);\n", 1)
	rows := []struct {
		name       string
		rule       string
		files      map[string]string
		findings   int // jsSend findings in Findings
		checked    int // of them with checked_by
		suppressed int // jsSend findings in Checked
	}{
		{"JS checked, nothing cut: moved to Checked", jsSend, map[string]string{"route.js": clearRoute, "helper.js": clearHelper}, 0, 0, 1},
		{"PHP checked, nothing cut: moved to Checked", phpRead, checkPHP, 0, 0, 1},
		{"JS no check in the helper: reported", jsSend, map[string]string{"route.js": clearRoute, "helper.js": strings.Replace(clearHelper, `if (rel.startsWith("..")) { return null; }`, "", 1)}, 1, 0, 0},
		{"PHP no check in the helper: reported", phpRead, map[string]string{"a.php": checkPHP["a.php"], "b.php": phpHelper("false")}, 1, 0, 0},
		{"JS the calls pass reports the line itself: reported", jsSend, map[string]string{"route.js": strings.Replace(clearRoute, "res.sendFile(r.target);", "res.sendFile(req.query.raw ? req.query.raw : r.target);", 1), "helper.js": clearHelper}, 1, 0, 0},
		{"PHP the calls pass was cut (ambiguous call): reported, marked", phpRead, map[string]string{"a.php": cutA, "b.php": checkPHP["b.php"], "d.php": other, "e.php": other}, 1, 1, 0},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			k := newKeptAudit(t, r.files)
			res, _, _, _ := checkRun(t, k, r.rule)
			n, c, s := 0, 0, 0
			for _, f := range res.Findings {
				if f.Rule == r.rule && strings.HasPrefix(f.Path, k.dir) && (strings.HasSuffix(f.Path, "route.js") || strings.HasSuffix(f.Path, "a.php")) {
					n++
					if f.CheckedBy != nil {
						c++
					}
					if f.Suppressed {
						t.Errorf("suppressed finding left in Findings: %+v", f)
					}
				}
			}
			for _, f := range res.Checked {
				if f.Rule == r.rule {
					s++
					if !f.Suppressed || f.SuppressedReason == "" || f.CheckedBy == nil {
						t.Errorf("checked finding without suppressed, reason or checked_by: %+v", f)
					}
				}
			}
			t.Logf("findings %d checked %d suppressed %d injection %d injection_checked %d", n, c, s, res.Injection, res.InjectionChecked)
			if r.findings >= 0 && n != r.findings || r.checked >= 0 && c != r.checked || r.suppressed >= 0 && s != r.suppressed {
				t.Errorf("findings %d checked %d suppressed %d; want %d %d %d (-1: any)", n, c, s, r.findings, r.checked, r.suppressed)
			}
			if s > 0 && res.InjectionChecked != s {
				t.Errorf("injection_findings_checked %d, want %d", res.InjectionChecked, s)
			}
			if held := c; s == 0 && res.InjectionCheckedHeld != held {
				t.Errorf("injection_findings_checked_held %d, want %d (marked, held by the cut)", res.InjectionCheckedHeld, held)
			}
		})
	}
}

// B-364-1: show()'s sink is reached checked (safe_path) and unchecked
// ($_GET['g']). With 5 getp lines before it the calls pass's own finding at
// that line is in Found and nothing is marked; with 25, the per-file cap
// drops it from Found: the pass is not whole, and the line stays in
// Findings, never moved to Checked. S-364-r2-2: nor is it marked checked_by,
// on the first audit, from kept results, one rule at a time or resumed after
// a clock cut (the review's modes).
func TestAppCodeAuditCheckedCapNotWhole(t *testing.T) {
	for _, n := range []int{5, 25} {
		for _, mode := range []string{"kept", "oneRule", "cutAfter1"} {
			t.Run(strconv.Itoa(n)+mode, func(t *testing.T) {
				a := "<?php\nrequire 'b.php';\nrequire 'c.php';\n" + strings.Repeat("readfile(getp());\n", n) +
					"function show($v) {\n\treadfile($v);\n}\nshow(safe_path('/srv/files', $_GET['f']));\nshow($_GET['g']);\n"
				line := 3 + n + 2 // readfile($v)
				k := newKeptAudit(t, map[string]string{"a.php": a, "b.php": checkPHP["b.php"], "c.php": "<?php\nfunction getp() {\n\treturn $_GET['x'];\n}\n"})
				switch mode {
				case "oneRule":
					k.oneRule = true
				case "cutAfter1":
					k.cutAfter = 1
				}
				for run := 1; run <= 5; run++ {
					res, _, _, _ := checkRun(t, k, phpRead)
					listed := false
					for _, f := range res.Findings {
						if f.Rule == phpRead && filepath.Base(f.Path) == "a.php" && f.Line == line {
							listed = true
							if f.CheckedBy != nil {
								t.Errorf("run %d: line %d marked checked_by %+v", run, line, *f.CheckedBy)
							}
						}
					}
					for _, f := range res.Checked {
						if f.Line == line {
							t.Errorf("run %d: line %d moved to checked: %+v", run, line, f)
						}
					}
					if !listed {
						t.Errorf("run %d: line %d not listed in findings", run, line)
					}
				}
			})
		}
	}
}
