package engine

import (
	"sort"
	"strings"
	"testing"
)

// TestWordPressHooks: apply_filters / do_action with input reaches the sink of
// a callback add_filter / add_action registered for the same hook, in the file
// or in another file of the project.
func TestWordPressHooks(t *testing.T) {
	e := engineForTest(t)
	sink := "  global $wpdb;\n  $wpdb->query(\"SELECT * FROM t WHERE a = '$v'\");\n  return $v;\n"
	cb := "function cb($v) {\n" + sink + "}\n"
	cb2 := "function cb($a, $v = '') {\n" + sink + "}\n"
	cls := func(reg, apply string) string {
		return "class C {\n  public function __construct() {\n    " + reg + "\n  }\n  public function m($v) {\n" + sink +
			"  }\n  public function run() {\n    " + apply + "\n  }\n}\n"
	}
	rows := []struct {
		name  string
		files map[string]string
		scan  string
		alone bool // reported by the file on its own
		proj  bool // reported on the product path (file alone + project)
	}{
		{"add_filter('h', 'cb') + apply_filters", map[string]string{"a.php": "<?php\n" + cb + "add_filter('h', 'cb');\n$r = apply_filters('h', $_GET['x']);\n"}, "a.php", true, true},
		{"add_action + do_action", map[string]string{"a.php": "<?php\n" + cb + "add_action('h', 'cb');\ndo_action('h', $_GET['x']);\n"}, "a.php", true, true},
		{"[$this, 'm'], applied in another method", map[string]string{"a.php": "<?php\n" + cls("add_filter('h', array($this, 'm'));", "return apply_filters('h', $_GET['x']);")}, "a.php", true, true},
		{"[$this, 'm'] in a.php, applied in b.php", map[string]string{"a.php": "<?php\n" + cls("add_filter('h', [$this, 'm']);", "return 1;"), "b.php": "<?php\n$r = apply_filters('h', $_GET['x']);\n"}, "b.php", false, true},
		{"'C::m' in a.php, applied in b.php", map[string]string{"a.php": "<?php\n" + cls("return;", "return 1;") + "add_filter('h', 'C::m');\n", "b.php": "<?php\n$r = apply_filters('h', $_GET['x']);\n"}, "b.php", false, true},
		{"'cb' in a.php, applied in b.php", map[string]string{"a.php": "<?php\n" + cb + "add_filter('h', 'cb');\n", "b.php": "<?php\n$r = apply_filters('h', $_GET['x']);\n"}, "b.php", false, true},
		{"accepted_args 2: the second argument", map[string]string{"a.php": "<?php\n" + cb2 + "add_action('h', 'cb', 10, 2);\ndo_action('h', 'x', $_GET['y']);\n"}, "a.php", true, true},
		{"[self::class, 'm']", map[string]string{"a.php": "<?php\n" + cls("add_filter('h', [self::class, 'm']);", "return apply_filters('h', $_GET['x']);")}, "a.php", true, true},
		{"[static::class, 'm']", map[string]string{"a.php": "<?php\n" + cls("add_filter('h', [static::class, 'm']);", "return apply_filters('h', $_GET['x']);")}, "a.php", true, true},
		{"array(__CLASS__, 'm'), applied in another file", map[string]string{"a.php": "<?php\n" + cls("add_filter('h', array(__CLASS__, 'm'));", "return 1;"), "b.php": "<?php\n$r = apply_filters('h', $_GET['x']);\n"}, "b.php", false, true},
		{"apply_filters_ref_array with a literal list", map[string]string{"a.php": "<?php\n" + cb + "add_filter('h', 'cb');\n$r = apply_filters_ref_array('h', array($_GET['x']));\n"}, "a.php", true, true},
		{"do_action_ref_array, accepted_args 2", map[string]string{"a.php": "<?php\n" + cb2 + "add_action('h', 'cb', 10, 2);\ndo_action_ref_array('h', ['x', &$_GET['y']]);\n"}, "a.php", true, true},
		// not followed
		{"accepted_args 0: no argument", map[string]string{"a.php": "<?php\n" + cb + "add_action('h', 'cb', 10, 0);\ndo_action('h', $_GET['x']);\n"}, "a.php", false, false},
		{"_ref_array with a list in a variable", map[string]string{"a.php": "<?php\n" + cb + "add_filter('h', 'cb');\n$l = array($_GET['x']);\n$r = apply_filters_ref_array('h', $l);\n"}, "a.php", false, false},
		{"_ref_array with keys", map[string]string{"a.php": "<?php\n" + cb + "add_filter('h', 'cb');\n$r = apply_filters_ref_array('h', array('v' => $_GET['x']));\n"}, "a.php", false, false},
		{"'NS\\cb' (known issue)", map[string]string{"a.php": "<?php\nnamespace NS;\n" + cb + "add_filter('h', 'NS\\cb');\n$r = apply_filters('h', $_GET['x']);\n"}, "a.php", false, false},
		{"[new C(), 'm'] (known issue)", map[string]string{"a.php": "<?php\n" + cls("return;", "return 1;") + "add_filter('h', [new C(), 'm']);\n$r = apply_filters('h', $_GET['x']);\n"}, "a.php", false, false},
		{"[$obj, 'm'] (known issue)", map[string]string{"a.php": "<?php\n" + cls("return;", "return 1;") + "$obj = new C();\nadd_filter('h', [$obj, 'm']);\n$r = apply_filters('h', $_GET['x']);\n"}, "a.php", false, false},
		{"accepted_args 1 (default): the second argument is not passed", map[string]string{"a.php": "<?php\n" + cb2 + "add_action('h', 'cb');\ndo_action('h', 'x', $_GET['y']);\n"}, "a.php", false, false},
		{"another hook", map[string]string{"a.php": "<?php\n" + cb + "add_filter('h2', 'cb');\n$r = apply_filters('h', $_GET['x']);\n"}, "a.php", false, false},
		{"a hook name that is not a literal", map[string]string{"a.php": "<?php\n" + cb + "add_filter('h', 'cb');\n$n = 'h';\n$r = apply_filters($n, $_GET['x']);\n"}, "a.php", false, false},
		{"registered, never applied", map[string]string{"a.php": "<?php\n" + cb + "add_filter('h', 'cb');\n"}, "a.php", false, false},
		{"applied without input", map[string]string{"a.php": "<?php\n" + cb + "add_filter('h', 'cb');\n$r = apply_filters('h', 'x');\n"}, "a.php", false, false},
		{"$obj->add_filter is no registration", map[string]string{"a.php": "<?php\n" + cb + "$o->add_filter('h', 'cb');\n$r = apply_filters('h', $_GET['x']);\n"}, "a.php", false, false},
	}
	for _, c := range rows {
		var paths []string
		for p := range c.files {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		src := []byte(c.files[c.scan])
		alone, _, err := e.ScanTimed(LangOf(c.scan), c.scan, src)
		if err != nil {
			t.Fatal(err)
		}
		sqli := func(fs []Finding) bool {
			for _, f := range taintOnly(fs) {
				if strings.Contains(f.RuleID, "sqli") {
					return true
				}
			}
			return false
		}
		pr := e.NewProject(paths, func(x string) ([]byte, error) { return []byte(c.files[x]), nil }, ProjectOptions{})
		if got := sqli(alone); got != c.alone {
			t.Errorf("%s: file alone reported %v, want %v", c.name, got, c.alone)
		}
		if got := sqli(auditPath(t, e, pr, c.scan, src)); got != c.proj {
			t.Errorf("%s: product path reported %v, want %v", c.name, got, c.proj)
		}
	}
}
