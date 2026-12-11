package engine

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A global variable every assignment gives $wpdb (global $wpdb, $db; $db =
// $wpdb;) is $wpdb where it is used as an object, in the file or another of
// the project, when it is the global one; a property given $wpdb through
// another assignment ($this->db = $db = $wpdb) is $wpdb too (globalWpdb,
// wpdbProps).
func TestWpdbGlobalAlias(t *testing.T) {
	e := engineForTest(t)
	const rule = "php-sqli-wpdb-unprepared"
	php := func(lines ...string) string { return "<?php\n" + strings.Join(lines, "\n") + "\n" }
	boot := php("function boot() {", "  global $wpdb, $db;", "  $db = $wpdb;", "}")
	rows := php("function rows($ids) {", "  global $db;", "  return $db->get_results(\"SELECT * FROM t WHERE id IN (\" . $ids . \")\");", "}")
	call := php("rows($_GET['ids']);")
	for _, c := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"given $wpdb in another file, input from a third",
			map[string]string{"boot.php": boot, "rows.php": rows, "c.php": call}, []string{"rows.php:4"}},
		{"given $wpdb in the same file",
			map[string]string{"rows.php": boot + strings.TrimPrefix(php("function rows() {", "  global $db;", "  return $db->get_results(\"SELECT * FROM t WHERE id = \" . $_GET['id']);", "}"), "<?php\n")},
			[]string{"rows.php:8"}},
		{"given $wpdb outside any function",
			map[string]string{"boot.php": php("global $wpdb;", "$db = $wpdb;"), "rows.php": rows, "c.php": call}, []string{"rows.php:4"}},
		{"given $wpdb through $GLOBALS",
			map[string]string{"boot.php": php("function boot() {", "  global $wpdb;", "  $GLOBALS['db'] = $wpdb;", "}"), "rows.php": rows, "c.php": call}, []string{"rows.php:4"}},
		{"neutral: $GLOBALS gives the global something else",
			map[string]string{"boot.php": boot, "o.php": php("function other() {", "  $GLOBALS['db'] = new Other();", "}"), "rows.php": rows, "c.php": call}, nil},
		{"given $wpdb by reference",
			map[string]string{"boot.php": php("function boot() {", "  global $wpdb, $db;", "  $db = &$wpdb;", "}"), "rows.php": rows, "c.php": call}, []string{"rows.php:4"}},
		{"a property given $wpdb through a local",
			map[string]string{"a.php": php("class D {", "  function __construct() { global $wpdb; $this->db = $db = $wpdb; }",
				"  function rows() { return $this->db->get_results(\"SELECT * FROM t WHERE id = \" . $_GET['id']); }", "}")},
			[]string{"a.php:4"}},
		{"a class property of the same name is not the global",
			map[string]string{"boot.php": boot, "rows.php": php("class C {", "  public $db = null;", "}") + strings.TrimPrefix(rows, "<?php\n"), "c.php": call},
			[]string{"rows.php:7"}},
		{"neutral: another file gives the global something else",
			map[string]string{"boot.php": boot, "o.php": php("function other() {", "  global $db;", "  $db = new Other();", "}"), "rows.php": rows, "c.php": call}, nil},
		{"neutral: a global declared after a condition, given something else",
			map[string]string{"boot.php": boot, "o.php": php("function other($x) {", "  if ($x) global $db;", "  $db = $x;", "}"), "rows.php": rows, "c.php": call}, nil},
		{"neutral: $GLOBALS written with a computed name",
			map[string]string{"boot.php": boot, "o.php": php("function other($k, $v) {", "  $GLOBALS[$k] = $v;", "}"), "rows.php": rows, "c.php": call}, nil},
		{"neutral: extract() in a function declaring the global",
			map[string]string{"boot.php": boot, "o.php": php("function other($a) {", "  global $db;", "  extract($a);", "}"), "rows.php": rows, "c.php": call}, nil},
		{"neutral: the global passed to a function, maybe by reference",
			map[string]string{"boot.php": boot, "o.php": php("function other() {", "  global $db;", "  fill($db);", "}"), "rows.php": rows, "c.php": call}, nil},
		{"the global tested with isset is not written",
			map[string]string{"boot.php": boot, "o.php": php("function other() {", "  global $db;", "  return isset($db);", "}"), "rows.php": rows, "c.php": call}, []string{"rows.php:4"}},
		{"neutral: a closure captures the global by reference and writes it",
			map[string]string{"boot.php": boot, "o.php": php("function other() {", "  global $db;", "  $f = function () use (&$db) { $db = new Other(); };", "  $f();", "}"), "rows.php": rows, "c.php": call}, nil},
		{"neutral: a closure at the top of a file captures the global by reference",
			map[string]string{"boot.php": boot, "o.php": php("$f = function () use ($x, &$db) { $db = new Other(); };"), "rows.php": rows, "c.php": call}, nil},
		{"a closure capturing a local of the same name by reference is not the global",
			map[string]string{"boot.php": boot, "o.php": php("function other() {", "  $db = 1;", "  $f = function () use (&$db) { $db = new Other(); };", "}"), "rows.php": rows, "c.php": call}, []string{"rows.php:4"}},
		{"neutral: a foreach target elsewhere",
			map[string]string{"boot.php": boot, "o.php": php("function other($xs) {", "  global $db;", "  foreach ($xs as $db) {}", "}"), "rows.php": rows, "c.php": call}, nil},
		{"neutral: a local of the same name, not declared global",
			map[string]string{"boot.php": boot, "rows.php": php("function rows($ids) {", "  $db = new Other();", "  return $db->get_results(\"SELECT * FROM t WHERE id IN (\" . $ids . \")\");", "}"), "c.php": call}, nil},
		{"neutral: the local given $wpdb is not a global",
			map[string]string{"boot.php": php("function boot() {", "  global $wpdb;", "  $db = $wpdb;", "}"), "rows.php": rows, "c.php": call}, nil},
		{"neutral: prepare() through the alias is still a sanitizer",
			map[string]string{"boot.php": boot, "rows.php": php("function rows($id) {", "  global $db;", "  return $db->get_results($db->prepare(\"SELECT * FROM t WHERE id = %d\", $id));", "}"), "c.php": call}, nil},
		{"neutral: a property given $wpdb and, through a local, something else",
			map[string]string{"a.php": php("class D {", "  function __construct($o) { global $wpdb; $this->db = $wpdb; $this->db = $x = $o; }",
				"  function rows() { return $this->db->get_results(\"SELECT * FROM t WHERE id = \" . $_GET['id']); }", "}")}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			var paths []string
			for p := range c.files {
				paths = append(paths, p)
			}
			slices.Sort(paths)
			pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(c.files[p]), nil }, ProjectOptions{})
			var got, all []string
			for _, p := range paths {
				for _, f := range auditPath(t, e, pr, p, []byte(c.files[p])) {
					all = append(all, f.Path+":"+strconv.Itoa(f.Line)+" "+f.RuleID)
					if f.RuleID == rule {
						got = append(got, f.Path+":"+strconv.Itoa(f.Line))
					}
				}
			}
			slices.Sort(got)
			got = slices.Compact(got)
			if !slices.Equal(got, c.want) {
				t.Errorf("%s: reported %v, want %v; all: %v", rule, got, c.want, all)
			}
		})
	}
}
