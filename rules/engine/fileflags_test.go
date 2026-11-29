package engine

import (
	"testing"
)

// fileFlags is one per scanned file: what one file's extract() decides
// (writtenOtherwise, setsAnyName) never reaches another file scanned by the
// same engine and project, in either order.
func TestFileFlagsPerFile(t *testing.T) {
	e := engineForTest(t)
	const rule = "php-deserialization-wp-maybe-unserialize"
	body := func(extra string) string {
		return "<?php\nadd_action('wp_ajax_x', function () {\n" + extra + "$x = [$_POST['a']];\nmaybe_unserialize($x);\n});\n"
	}
	files := map[string]string{
		"x.php": body("extract($_POST);\n"), // extract() may set $x: an array no more
		"y.php": body(""),                   // $x is the array: maybe_unserialize() of an array is no finding
	}
	reported := func(pr *Project, p string) bool {
		got := false
		for _, f := range taintOnly(auditPath(t, e, pr, p, []byte(files[p]))) {
			got = got || f.RuleID == rule && f.Path == p
		}
		return got
	}
	read := func(p string) ([]byte, error) { return []byte(files[p]), nil }
	alone := map[string]bool{}
	for _, p := range []string{"x.php", "y.php"} {
		alone[p] = reported(e.NewProject([]string{p}, read, ProjectOptions{}), p)
	}
	if !alone["x.php"] || alone["y.php"] {
		t.Fatalf("on their own: x.php %v, y.php %v; want true, false", alone["x.php"], alone["y.php"])
	}
	for i, order := range [][]string{{"x.php", "y.php"}, {"y.php", "x.php"}} {
		pr := e.NewProject(order, read, ProjectOptions{})
		for _, p := range order {
			if got := reported(pr, p); got != alone[p] {
				t.Errorf("order %d (%v): %s reported %v, on its own %v", i, order, p, got, alone[p])
			}
		}
	}
}
