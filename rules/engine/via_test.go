package engine

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// TestFindingVia: a sink in another file reached through the scanned file's
// calls lists those calls in Via, sorted and at most maxVia; a sink in the
// file itself, and a file scanned on its own, have none, and their JSON is
// as before.
func TestFindingVia(t *testing.T) {
	e := engineForTest(t)
	const lib = "<?php\nfunction run($c) {\n  system($c);\n}\n"
	many := "<?php\n"
	for i := range 10 {
		many += fmt.Sprintf("run($_GET['c%d']);\n", i)
	}
	for _, c := range []struct {
		name  string
		files map[string]string
		scan  string
		want  map[string]string // path:line of the finding: its Via, "" for none
	}{
		{"two calls reach one sink", map[string]string{"b.php": lib, "a.php": "<?php\nrun($_POST['d']);\n$x = 1;\nrun($_GET['c']);\n"}, "a.php",
			map[string]string{"b.php:3": "a.php:2,a.php:4"}},
		{"a callable passed", map[string]string{"b.php": lib, "a.php": "<?php\ncall_user_func(run(...), $_GET['c']);\n"}, "a.php",
			map[string]string{"b.php:3": "a.php:2"}},
		{"at most maxVia, by line", map[string]string{"b.php": lib, "a.php": many}, "a.php",
			map[string]string{"b.php:3": "a.php:2,a.php:3,a.php:4,a.php:5,a.php:6,a.php:7,a.php:8,a.php:9"}},
		{"a sink in the file itself", map[string]string{"a.php": "<?php\nfunction run($c) {\n  system($c);\n}\nrun($_GET['c']);\n"}, "a.php",
			map[string]string{"a.php:3": ""}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var paths []string
			for p := range c.files {
				paths = append(paths, p)
			}
			pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(c.files[p]), nil }, ProjectOptions{})
			got := map[string]string{}
			for _, f := range taintOnly(auditPathChecked(t, e, pr, c.scan, []byte(c.files[c.scan]))) {
				if f.RuleID != "php-cmdi-shell-exec" {
					continue
				}
				var via []string
				for _, s := range f.Via {
					via = append(via, fmt.Sprintf("%s:%d", s.Path, s.Line))
				}
				got[fmt.Sprintf("%s:%d", f.Path, f.Line)] = strings.Join(via, ",")
				if len(f.Via) == 0 {
					if b, _ := json.Marshal(f); strings.Contains(string(b), `"via"`) {
						t.Errorf("%s:%d: JSON has via: %s", f.Path, f.Line, b)
					}
				}
			}
			for k, v := range c.want {
				if g, ok := got[k]; !ok || g != v {
					t.Errorf("%s: via %q (reported %v), want %q; all %v", k, g, ok, v, got)
				}
			}
		})
	}
	// A file scanned on its own: no Via on any finding.
	for _, src := range []string{"<?php\nfunction run($c) {\n  system($c);\n}\nrun($_GET['c']);\n", "<?php\nrun($_GET['c']);\n"} {
		fs, _, err := e.ScanTimed("php", "a.php", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if i := slices.IndexFunc(fs, func(f Finding) bool { return len(f.Via) > 0 }); i >= 0 {
			t.Errorf("on its own: %+v has Via", fs[i])
		}
	}
}

// MergeVia gives the same Via whichever file's comes first, each capped as a
// scan caps it: the first maxVia of both, by path and line.
func TestMergeViaOrder(t *testing.T) {
	var a, z []Site
	for i := range 10 {
		a = append(a, Site{"a.php", 20 - i})
		z = append(z, Site{"z.php", i + 1})
	}
	a, z = sortVia(a), sortVia(z) // as each file's scan gives them
	want := []Site{{"a.php", 11}, {"a.php", 12}, {"a.php", 13}, {"a.php", 14}, {"a.php", 15}, {"a.php", 16}, {"a.php", 17}, {"a.php", 18}}
	for _, got := range [][]Site{MergeVia(a, z), MergeVia(z, a), MergeVia(MergeVia(nil, z), a), MergeVia(MergeVia(a, a), z)} {
		if !slices.Equal(got, want) {
			t.Errorf("merged %v, want %v", got, want)
		}
	}
	two := []Site{{"z.php", 2}}
	if got := MergeVia(two, []Site{{"a.php", 9}}); !slices.Equal(got, []Site{{"a.php", 9}, {"z.php", 2}}) || MergeVia(nil, nil) != nil {
		t.Errorf("merged %v", got)
	}
}
