package engine

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestWpdbAcrossFiles: a global alias of $wpdb set in another file, a property
// a parent class in another file sets to $wpdb, and a global object of the
// plugin's own class whose method hands its argument to $wpdb, are $wpdb on
// the product path; a file on its own reports what it did before. What only
// shares a name with them, is set to something else anywhere, or prepares
// the query first, is not.
func TestWpdbAcrossFiles(t *testing.T) {
	e := engineForTest(t)
	const (
		page   = "<?php\nfunction page() {\n  $r = new Repo();\n  $r->find($_GET['id']);\n}\n"
		find   = "  function find($id) {\n    return $this->db->get_results(\"SELECT * FROM t WHERE id = $id\");\n  }\n"
		base   = "<?php\nclass Base {\n  protected $db;\n  function __construct() {\n    global $wpdb;\n    $this->db = $wpdb;\n  }\n}\n"
		alias  = "<?php\nfunction boot() {\n  global $wpdb, $mydb;\n  $mydb = $wpdb;\n}\n"
		viaAl  = "<?php\nclass Repo {\n  function find($id) {\n    global $mydb;\n    return $mydb->get_results(\"SELECT * FROM t WHERE id = $id\");\n  }\n}\n"
		wrap   = "<?php\nclass DbWrap {\n  public $db = null;\n  function __construct() {\n    global $wpdb;\n    $this->db = $db = $wpdb;\n  }\n  function select($q) {\n    return $this->db->get_results($q);\n  }\n  function safe($q, $v) {\n    return $this->db->get_results($this->db->prepare($q, $v));\n  }\n}\n"
		load   = "<?php\nglobal $dbw;\n$dbw = new DbWrap();\n"
		caller = "<?php\nfunction page() {\n  global $dbw;\n  return $dbw->select(\"SELECT * FROM t WHERE id = \" . $_GET['id']);\n}\n"
	)
	for _, r := range []struct {
		name      string
		files     map[string]string
		own, prod []string
	}{
		{"global alias set in another file", map[string]string{"boot.php": alias, "repo.php": viaAl, "page.php": page},
			nil, []string{"repo.php:5"}},
		{"global alias, also set to another object", map[string]string{"boot.php": alias + "function later() {\n  global $mydb;\n  $mydb = new Other();\n}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, set to another object at the top of a file", map[string]string{"boot.php": alias, "x.php": "<?php\n$mydb = new Other();\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias name, but a local of the function", map[string]string{"boot.php": alias, "repo.php": "<?php\nclass Repo {\n  function find($id) {\n    $mydb = new Other();\n    return $mydb->get_results(\"SELECT * FROM t WHERE id = $id\");\n  }\n}\n", "page.php": page},
			nil, nil},
		{"property a parent in another file sets", map[string]string{"base.php": base, "repo.php": "<?php\nclass Repo extends Base {\n" + find + "}\n", "page.php": page},
			nil, []string{"repo.php:4"}},
		{"property of the same name, unrelated class", map[string]string{"base.php": base, "repo.php": "<?php\nclass Repo {\n  private $db;\n  function __construct() {\n    $this->db = new Other();\n  }\n" + find + "}\n", "page.php": page},
			nil, nil},
		{"property of the same name, unrelated class, never set", map[string]string{"base.php": base, "repo.php": "<?php\nclass Repo {\n" + find + "}\n", "page.php": page},
			nil, nil},
		{"property the parent sets to $wpdb, the class to something else", map[string]string{"base.php": base, "repo.php": "<?php\nclass Repo extends Base {\n  function __construct() {\n    $this->db = new Other();\n  }\n" + find + "}\n", "page.php": page},
			nil, nil},
		{"property, a parent outside the project", map[string]string{"repo.php": "<?php\nclass Repo extends Outside {\n" + find + "}\n", "page.php": page},
			nil, nil},
		{"global object of a wrapper class, argument to $wpdb as is", map[string]string{"wrap.php": wrap, "load.php": load, "page.php": caller},
			nil, []string{"wrap.php:9"}},
		{"global object of a wrapper class, prepared first", map[string]string{"wrap.php": wrap, "load.php": load, "page.php": strings.Replace(caller, "select(\"SELECT * FROM t WHERE id = \" . $_GET['id'])", "safe(\"SELECT * FROM t WHERE id = %d\", $_GET['id'])", 1)},
			nil, nil},
		{"global object, also set to another class", map[string]string{"wrap.php": wrap, "load.php": load + "function reset() {\n  global $dbw;\n  $dbw = new Other();\n}\n", "page.php": caller},
			nil, nil},
		{"global object name, not declared global", map[string]string{"wrap.php": wrap, "load.php": load, "page.php": strings.Replace(caller, "  global $dbw;\n", "", 1)},
			nil, nil},
	} {
		var paths []string
		for p := range r.files {
			paths = append(paths, p)
		}
		slices.Sort(paths)
		pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(r.files[p]), nil }, ProjectOptions{})
		var own, prod []string
		for _, p := range paths {
			o, _, _ := e.ScanTimed("php", p, []byte(r.files[p]))
			for _, f := range taintOnly(o) {
				own = append(own, f.Path+":"+strconv.Itoa(f.Line))
			}
			for _, f := range taintOnly(auditPathChecked(t, e, pr, p, []byte(r.files[p]))) {
				prod = append(prod, f.Path+":"+strconv.Itoa(f.Line))
			}
		}
		slices.Sort(own)
		slices.Sort(prod)
		own, prod = slices.Compact(own), slices.Compact(prod)
		if !slices.Equal(own, r.own) || !slices.Equal(prod, r.prod) {
			t.Errorf("%s: own %v prod %v, want own %v prod %v", r.name, own, prod, r.own, r.prod)
		}
	}
}
