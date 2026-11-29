package engine

import (
	"sort"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/rules"
)

// valueKeyRows: input through a PHP array function or parse_str($q, $out),
// in a callee (a summary run) and in the function itself. want is the count
// on the product path (auditPath over a Project), alone the count for the file
// scanned on its own (ScanTimed). The rule is php-crlf-mail-header (its 4th
// argument, sanitizers intval, absint, sanitize_text_field...).
func valueKeyRows() []struct {
	name        string
	src         string
	want, alone int
} {
	mail := func(v string) string { return "mail('a@example.org', 'S', 'B', \"X: \" . " + v + ");" }
	keys := func(v string) string {
		return "foreach (" + v + " as $k => $v) {\n    mail('a@example.org', 'S', 'B', \"X-Key: {$k}\");\n  }"
	}
	lit := "$u = ['db.host' => $_POST['h'], 'db.pass' => $_POST['p']];\n  "
	// callee: f gives g its argument; g holds body
	callee := func(arg, body string) string {
		return "<?php\nfunction f() {\n  " + arg + "\n}\nfunction g($u) {\n  " + body + "\n}\nadd_action('wp_ajax_x', 'f');\n"
	}
	local := func(body string) string {
		return "<?php\nfunction f() {\n  " + body + "\n}\nadd_action('wp_ajax_x', 'f');\n"
	}
	return []struct {
		name        string
		src         string
		want, alone int
	}{
		// a callee: input through an array function is the input, not a guess
		{"callee array_flip, keys (litKeys caller)", callee(lit+"g($u);", keys("array_flip($u)")), 1, 1},
		{"callee array_combine, keys", callee(lit+"g($u);", "$u = array_combine(array_values($u), $u);\n  "+keys("$u")), 1, 1},
		{"callee array_flip of $_POST, keys", callee("g($_POST);", keys("array_flip($u)")), 1, 1},
		{"callee array_merge", callee("g($_POST);", "$w = array_merge($u, []);\n  "+mail("$w['a']")), 1, 1},
		{"callee array_values", callee("g($_POST);", "$w = array_values($u);\n  "+mail("$w[0]")), 1, 1},
		{"callee array_slice", callee("g($_POST);", "$w = array_slice($u, 0);\n  "+mail("$w['a']")), 1, 1},
		{"callee array_keys, values", callee("g($_POST);", "foreach (array_keys($u) as $k) {\n    "+mail("$k")+"\n  }"), 1, 1},
		{"callee array_diff, first argument", callee("g($_POST);", "$w = array_diff($u, ['x']);\n  "+mail("$w['a']")), 1, 1},
		{"callee array_fill_keys, keys", callee("g($_POST);", keys("array_fill_keys($u, 1)")), 1, 1},
		{"caller gives array_merge of input", callee("g(array_merge($_POST, []));", mail("$u['a']")), 1, 1},
		// parse_str($q, $out): the fields of $q
		{"parse_str into a param", callee(lit+"g($u);", "parse_str($_GET['q'], $u);\n  "+keys("$u")), 1, 1},
		{"parse_str, a field", local("parse_str($_GET['q'], $o);\n  " + mail("$o['a']")), 1, 1},
		{"parse_str, keys", local("parse_str($_GET['q'], $o);\n  " + keys("$o")), 1, 1},
		{"parse_str in a callee, a field", callee("g($_GET['q']);", "parse_str($u, $o);\n  "+mail("$o['a']")), 1, 1},
		{"parse_str after line breaks removed (decoding brings them back)", local("$q = str_replace([\"\\r\", \"\\n\"], '', $_GET['q']);\n  parse_str($q, $o);\n  " + mail("$o['a']")), 1, 1},
		// the function itself: as before (weak counts there), one finding each
		{"local array_flip, keys", local(lit + keys("array_flip($u)")), 1, 1},
		{"local array_merge", local("$w = array_merge($_POST, []);\n  " + mail("$w['a']")), 1, 1},
		{"local array_combine, keys", local(lit + "$u = array_combine(array_values($u), $u);\n  " + keys("$u")), 1, 1},
		// a whitelist of the keys: as before
		{"local array_keys then in_array whitelist", local("foreach (array_keys($_POST) as $k) {\n    if (in_array($k, ['a', 'b'], true)) {\n      " + mail("$k") + "\n    }\n  }"), 0, 0},
		{"callee array_keys then in_array whitelist", callee("g($_POST);", "foreach (array_keys($u) as $k) {\n    if (in_array($k, ['a', 'b'], true)) {\n      "+mail("$k")+"\n    }\n  }"), 0, 0},
		// stay as they were: not reported
		{"OK callee literal keys", callee(lit+"g($u);", keys("$u")), 0, 0},
		{"OK callee array_diff, input only in the second", callee("g($_POST);", "$w = array_diff(['a' => 'x'], $u);\n  "+mail("$w['a']")), 0, 0},
		{"OK local array_diff, input only in the second", local("$w = array_diff(['a' => 'x'], $_GET['x']);\n  " + mail("$w['a']")), 0, 0},
		{"OK callee array_intersect, input only in the second", callee("g($_POST);", "$w = array_intersect(['a' => 'x'], $u);\n  "+mail("$w['a']")), 0, 0},
		{"OK callee count", callee("g($_POST);", "$n = count($u);\n  "+mail("$n")), 0, 0},
		{"OK callee strlen", callee("g($_POST['a']);", "$n = strlen($u);\n  "+mail("$n")), 0, 0},
		{"OK callee md5", callee("g($_POST['a']);", "$n = md5($u);\n  "+mail("$n")), 0, 0},
		{"OK callee intval then array_merge", callee("g($_POST['a']);", "$w = array_merge([intval($u)], []);\n  "+mail("$w[0]")), 0, 0},
		{"OK callee array_map intval then array_merge", callee("g($_POST);", "$w = array_merge(array_map('intval', $u), []);\n  "+mail("$w['a']")), 0, 0},
		{"OK sanitize_text_field then array_values", callee("g($_POST['a']);", "$w = array_values([sanitize_text_field($u)]);\n  "+mail("$w[0]")), 0, 0},
		{"OK parse_str of a literal", local("parse_str('a=1', $o);\n  " + mail("$o['a']")), 0, 0},
		{"OK parse_str of an intval", local("parse_str(intval($_GET['q']), $o);\n  " + mail("$o['a']")), 0, 0},
	}
}

func TestValueKeyArrayFuncsAndParseStr(t *testing.T) {
	all, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	var only []rules.Rule
	for _, r := range all {
		if r.ID == "php-crlf-mail-header" {
			only = append(only, r)
		}
	}
	e, err := New(only)
	if err != nil {
		t.Fatal(err)
	}
	count := func(fs []Finding) (n int) {
		for _, f := range taintOnly(fs) {
			if f.RuleID == "php-crlf-mail-header" {
				n++
			}
		}
		return
	}
	for _, r := range valueKeyRows() {
		files := map[string]string{"a.php": r.src}
		var paths []string
		for p := range files {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(files[p]), nil }, ProjectOptions{})
		got := count(auditPath(t, e, pr, "a.php", []byte(r.src)))
		fs, _, _ := e.ScanTimed("php", "a.php", []byte(r.src))
		alone := count(fs)
		if got != r.want || alone != r.alone {
			t.Errorf("%s: product %d alone %d, want %d %d\n%s", r.name, got, alone, r.want, r.alone, strings.TrimSpace(r.src))
		}
	}
}

// The not_array condition (php-deserialization-wp-maybe-unserialize) reads
// the arr mark, which arrayFuncs gives, not passFuncs: these stay as before.
func TestValueKeyNotArrayUnchanged(t *testing.T) {
	all, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	var only []rules.Rule
	for _, r := range all {
		if r.ID == "php-deserialization-wp-maybe-unserialize" {
			only = append(only, r)
		}
	}
	e, err := New(only)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		name        string
		src         string
		want, alone int
	}{
		{"local array_merge, an array", "<?php\nfunction f() {\n  maybe_unserialize(array_merge($_POST, []));\n}\nadd_action('wp_ajax_x', 'f');\n", 0, 0},
		{"local array_values, one value", "<?php\nfunction f() {\n  $w = array_values($_POST);\n  maybe_unserialize($w[0]);\n}\nadd_action('wp_ajax_x', 'f');\n", 1, 1},
		{"callee given array_merge, an array", "<?php\nfunction f() {\n  g(array_merge($_POST, []));\n}\nfunction g($u) {\n  maybe_unserialize($u);\n}\nadd_action('wp_ajax_x', 'f');\n", 0, 0},
		{"callee array_merge, an array", "<?php\nfunction f() {\n  g($_POST);\n}\nfunction g($u) {\n  maybe_unserialize(array_merge($u, []));\n}\nadd_action('wp_ajax_x', 'f');\n", 0, 0},
		{"callee array_values, one value", "<?php\nfunction f() {\n  g($_POST);\n}\nfunction g($u) {\n  $w = array_values($u);\n  maybe_unserialize($w[0]);\n}\nadd_action('wp_ajax_x', 'f');\n", 1, 1}, // 0 on base: one value, maybe a string, as in the function itself,
	} {
		pr := e.NewProject([]string{"a.php"}, func(p string) ([]byte, error) { return []byte(r.src), nil }, ProjectOptions{})
		got := len(taintOnly(auditPath(t, e, pr, "a.php", []byte(r.src))))
		fs, _, _ := e.ScanTimed("php", "a.php", []byte(r.src))
		alone := len(taintOnly(fs))
		if got != r.want || alone != r.alone {
			t.Errorf("%s: product %d alone %d, want %d %d", r.name, got, alone, r.want, r.alone)
		}
	}
}
