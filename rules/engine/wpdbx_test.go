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
		sbase  = "<?php\nclass Base {\n  protected static $db;\n  static function init() {\n    global $wpdb;\n    self::$db = $wpdb;\n  }\n}\n"
		sfind  = "  function find($id) {\n    return static::$db->get_results(\"SELECT * FROM t WHERE id = $id\");\n  }\n"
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
		{"global alias, $GLOBALS['mydb'] = another object in a function", map[string]string{"boot.php": alias, "x.php": "<?php\nfunction later() {\n  $GLOBALS['mydb'] = new Other();\n}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, foreach as $mydb at the top of a file", map[string]string{"boot.php": alias, "x.php": "<?php\nforeach ($list as $mydb) {}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, foreach key $mydb", map[string]string{"boot.php": alias, "x.php": "<?php\nforeach ($list as $mydb => $v) {}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, $mydb = &$other", map[string]string{"boot.php": alias, "x.php": "<?php\n$mydb = &$other;\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, list($mydb) =", map[string]string{"boot.php": alias, "x.php": "<?php\nlist($mydb) = [new Other()];\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, [$a, $mydb] =", map[string]string{"boot.php": alias, "x.php": "<?php\n[$a, $mydb] = [1, new Other()];\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, unset($mydb)", map[string]string{"boot.php": alias, "x.php": "<?php\nunset($mydb);\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, static $mydb in a function that declares it global", map[string]string{"boot.php": alias, "x.php": "<?php\nfunction later() {\n  global $mydb;\n  static $mydb;\n}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, catch (E $mydb) at the top of a file", map[string]string{"boot.php": alias, "x.php": "<?php\ntry {\n} catch (Exception $mydb) {\n}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, a closure's use (&$mydb)", map[string]string{"boot.php": alias, "x.php": "<?php\n$f = function () use (&$mydb) {\n  $mydb = new Other();\n};\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, $$name = another object", map[string]string{"boot.php": alias, "x.php": "<?php\n$name = 'mydb';\n$$name = new Other();\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, ${'my' . 'db'} = another object", map[string]string{"boot.php": alias, "x.php": "<?php\n${'my' . 'db'} = new Other();\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, $GLOBALS[$k] = another object", map[string]string{"boot.php": alias, "x.php": "<?php\nfunction later($k) {\n  $GLOBALS[$k] = new Other();\n}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, extract() in another file", map[string]string{"boot.php": alias, "x.php": "<?php\nextract(['mydb' => new Other()]);\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, parse_str() with no result in another file", map[string]string{"boot.php": alias, "x.php": "<?php\nparse_str($q);\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, extract() in a function that declares it global", map[string]string{"boot.php": alias, "x.php": "<?php\nfunction later($o) {\n  global $mydb;\n  extract($o);\n}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, $$name in a function that declares it global", map[string]string{"boot.php": alias, "x.php": "<?php\nfunction later($n) {\n  global $wpdb, $mydb;\n  $$n = 1;\n}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, extract() and $$name in functions that declare no global", map[string]string{"boot.php": alias, "x.php": "<?php\nclass Q {\n  static function get($options) {\n    extract($options);\n    $$k = 1;\n    parse_str($q);\n  }\n}\n", "repo.php": viaAl, "page.php": page},
			nil, []string{"repo.php:5"}},
		{"global alias, a parameter of the same name in another function", map[string]string{"boot.php": alias, "x.php": "<?php\nfunction other($mydb) {\n  $mydb = new Other();\n}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, extract($GLOBALS, EXTR_REFS) in a function", map[string]string{"boot.php": alias, "x.php": "<?php\nfunction later() {\n  extract($GLOBALS, EXTR_REFS);\n  $mydb = new Other();\n}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, written by a builtin's reference parameter", map[string]string{"boot.php": alias, "x.php": "<?php\npreg_match('/x/', $s, $mydb);\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, settype($mydb)", map[string]string{"boot.php": alias, "x.php": "<?php\nsettype($mydb, 'int');\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, the project's function taking it by reference", map[string]string{"boot.php": alias, "x.php": "<?php\nfunction swap(&$x) {\n  $x = new Other();\n}\nswap($mydb);\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, eval()", map[string]string{"boot.php": alias, "x.php": "<?php\neval('$mydb = new Other();');\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, $g = &$GLOBALS", map[string]string{"boot.php": alias, "x.php": "<?php\nfunction later() {\n  $g = &$GLOBALS;\n  $g['mydb'] = new Other();\n}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, $GLOBALS passed whole", map[string]string{"boot.php": alias, "x.php": "<?php\nfunction later() {\n  array_walk($GLOBALS, function (&$v, $k) { if ($k === 'mydb') { $v = new Other(); } });\n}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, extract() with flags not written out", map[string]string{"boot.php": alias, "x.php": "<?php\nfunction later($o, $f) {\n  extract($o, $f);\n}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, in a string", map[string]string{"boot.php": alias, "x.php": "<?php\nfunction later() {\n  global $mydb;\n  echo \"{$mydb->prefix}\";\n}\n", "repo.php": viaAl, "page.php": page},
			nil, nil},
		{"global alias, a local $mydb = $wpdb elsewhere", map[string]string{"boot.php": alias, "x.php": "<?php\nfunction other() {\n  $mydb = $wpdb;\n}\n", "repo.php": viaAl, "page.php": page},
			nil, []string{"repo.php:5"}},
		{"global alias, extract() with written-out flags in a function", map[string]string{"boot.php": alias, "x.php": "<?php\nfunction later($o) {\n  extract($o, EXTR_SKIP | EXTR_PREFIX_ALL);\n}\n", "repo.php": viaAl, "page.php": page},
			nil, []string{"repo.php:5"}},
		{"global alias, parse_str() into a result", map[string]string{"boot.php": alias, "x.php": "<?php\nparse_str($q, $out);\n", "repo.php": viaAl, "page.php": page},
			nil, []string{"repo.php:5"}},
		{"property a parent in another file sets", map[string]string{"base.php": base, "repo.php": "<?php\nclass Repo extends Base {\n" + find + "}\n", "page.php": page},
			nil, []string{"repo.php:4"}},
		{"property of the same name, unrelated class", map[string]string{"base.php": base, "repo.php": "<?php\nclass Repo {\n  private $db;\n  function __construct() {\n    $this->db = new Other();\n  }\n" + find + "}\n", "page.php": page},
			nil, nil},
		{"property of the same name, unrelated class, never set", map[string]string{"base.php": base, "repo.php": "<?php\nclass Repo {\n" + find + "}\n", "page.php": page},
			nil, nil},
		{"property the parent sets to $wpdb, the class to something else", map[string]string{"base.php": base, "repo.php": "<?php\nclass Repo extends Base {\n  function __construct() {\n    $this->db = new Other();\n  }\n" + find + "}\n", "page.php": page},
			nil, nil},
		{"property, a grandchild sets it to something else", map[string]string{"base.php": base, "repo.php": "<?php\nclass Repo extends Base {\n" + find + "}\n", "sub2.php": "<?php\nclass Sub2 extends Repo {\n  function __construct() {\n    $this->db = new Other();\n  }\n}\n", "page.php": page},
			nil, nil},
		{"property, written from outside the class", map[string]string{"base.php": base, "repo.php": "<?php\nclass Repo extends Base {\n" + find + "}\n", "x.php": "<?php\nfunction swap($b) {\n  $b->db = new Other();\n}\n", "page.php": page},
			nil, nil},
		{"property, passed to a function", map[string]string{"base.php": base, "repo.php": "<?php\nclass Repo extends Base {\n" + find + "  function reset() {\n    change($this->db);\n  }\n}\n", "page.php": page},
			nil, nil},
		{"static property set to $wpdb", map[string]string{"base.php": sbase, "repo.php": "<?php\nclass Repo extends Base {\n" + sfind + "}\n", "page.php": page},
			nil, []string{"repo.php:4"}},
		{"static property, Base::$db = another object elsewhere", map[string]string{"base.php": sbase, "repo.php": "<?php\nclass Repo extends Base {\n" + sfind + "}\n", "x.php": "<?php\nBase::$db = new Other();\n", "page.php": page},
			nil, nil},
		{"property, a parent outside the project", map[string]string{"repo.php": "<?php\nclass Repo extends Outside {\n" + find + "}\n", "page.php": page},
			nil, nil},
		{"global object of a wrapper class, argument to $wpdb as is", map[string]string{"wrap.php": wrap, "load.php": load, "page.php": caller},
			nil, []string{"wrap.php:9"}},
		{"global object of a wrapper class, prepared first", map[string]string{"wrap.php": wrap, "load.php": load, "page.php": strings.Replace(caller, "select(\"SELECT * FROM t WHERE id = \" . $_GET['id'])", "safe(\"SELECT * FROM t WHERE id = %d\", $_GET['id'])", 1)},
			nil, nil},
		{"global object, also set to another class", map[string]string{"wrap.php": wrap, "load.php": load + "function reset() {\n  global $dbw;\n  $dbw = new Other();\n}\n", "page.php": caller},
			nil, nil},
		{"global object, also $GLOBALS['dbw'] = another object", map[string]string{"wrap.php": wrap, "load.php": load + "$GLOBALS['dbw'] = new Other();\n", "page.php": caller},
			nil, nil},
		{"global object, $$name written elsewhere", map[string]string{"wrap.php": wrap, "load.php": load, "x.php": "<?php\n$$name = 1;\n", "page.php": caller},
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
