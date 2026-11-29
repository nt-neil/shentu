package engine

import (
	"sort"
	"testing"
)

// Input the code passes on as it is still crosses into another function's
// sink once a call's value is what the call returns: a method that writes its
// parameter into prepare(), called with the request's input directly or
// through a helper of another file that returns it unchanged. (Input that
// comes back only through a call the analysis does not know, get_post($id),
// does not cross: interproc.go, as before this change.)
func TestCallPathInputPassedOnCrossesFunctions(t *testing.T) {
	e := engineForTest(t)
	const method = "<?php\nclass Report {\n  protected function rows( $ids ) {\n    global $wpdb;\n    return $wpdb->get_var( $wpdb->prepare( \"SELECT d FROM t WHERE a = %d AND p IN ( {$ids} )\", 1 ) );\n  }\n"
	for _, c := range []struct {
		name  string
		files map[string]string
	}{
		{"the request's input passed to the method", map[string]string{
			"report.php": method + "  public function show() {\n    $a = $this->rows( '1, 2' );\n    $b = $this->rows( $_GET['ids'] );\n  }\n}\n",
		}},
		{"the input through a helper of another file that returns it unchanged", map[string]string{
			"report.php":  method + "  public function show() {\n    $a = $this->rows( '1, 2' );\n    $b = $this->rows( keep_ids( $_GET['ids'] ) );\n  }\n}\n",
			"helpers.php": "<?php\nfunction keep_ids( $ids ) {\n  if ( '' === $ids ) {\n    return '0';\n  }\n  return $ids;\n}\n",
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var paths []string
			for p := range c.files {
				paths = append(paths, p)
			}
			sort.Strings(paths)
			pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(c.files[p]), nil }, ProjectOptions{})
			got := false
			for _, f := range taintOnly(auditPath(t, e, pr, "report.php", []byte(c.files["report.php"]))) {
				got = got || f.RuleID == "php-sqli-prepare-query-text"
			}
			if !got {
				t.Error("not reported")
			}
		})
	}
}
