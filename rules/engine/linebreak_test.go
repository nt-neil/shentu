package engine

import (
	"testing"

	"github.com/nt-neil/shentu/rules"
)

// A call that removes both line-break characters, in the plainest written
// forms, makes its result clean for a crlf rule only; anything less, or
// anything the forms do not read, leaves it reported.
func TestLineBreakStrip(t *testing.T) {
	arg4 := 4
	e, err := New([]rules.Rule{
		{ID: "hdr", Lang: "php", Class: "crlf", CWE: "CWE-93", Severity: "medium", Title: "t",
			Sources: []string{"$_POST", "$_GET", "$_SERVER['HTTP_HOST']"}, Sinks: []string{"mail("}, Sanitizers: []string{},
			Args: []rules.Args{{Sinks: []string{"mail("}, Arg: &arg4}}},
		{ID: "out", Lang: "php", Class: "xss", CWE: "CWE-79", Severity: "high", Title: "t",
			Sources: []string{"$_POST"}, Sinks: []string{"echo "}, Sanitizers: []string{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, call string
		want       bool // reported
	}{
		// b3-fx engine-strreplace-list
		{"a quote first in the list", `str_replace(array('"', "\r", "\n"), array("'", '', ''), $_POST['name'])`, false},
		{"LF, CR, NUL, >", `str_replace(array("\n", "\r", "\0", '>'), array('', '', '', ''), $_SERVER['HTTP_HOST'])`, false},
		{"[...] and one replacement", `str_replace(["\r", "\n"], '', $_POST['v'])`, false},
		{"str_ireplace", `str_ireplace(["\n", "\r"], ' ', $_POST['v'])`, false},
		{"a shorter replacement list", `str_replace(["\r", "\n", "x"], [''], $_POST['v'])`, false},
		{"strtr with an array", `strtr($_POST['v'], ["\r" => '', "\n" => ' '])`, false},
		{"strtr with from and to", `strtr($_POST['v'], "\r\n", "  ")`, false},
		{"preg_replace of a class", `preg_replace('/[\r\n]+/', '', $_POST['v'])`, false},
		{"preg_replace of \\R", `preg_replace('/\R/', ' ', $_POST['v'])`, false},
		{"preg_replace of \\s", `preg_replace("/\\s+/", ' ', $_POST['v'])`, false},
		{"preg_replace of an alternation", `preg_replace('/\r\n|\r|\n/', '', $_POST['v'])`, false},
		{"preg_replace with limit -1", `preg_replace('/[\r\n]/', '', $_POST['v'], -1)`, false},
		// reported
		{"no removal", `$_POST['v']`, true},
		{"only LF", `str_replace("\n", '', $_POST['v'])`, true},
		{"only LF in a list", `str_replace(["\n"], '', $_POST['v'])`, true},
		{"CRLF as one element", `str_replace(["\r\n"], '', $_POST['v'])`, true},
		{"single-quoted \\r", `str_replace(['\r', "\n"], '', $_POST['v'])`, true},
		{"a replacement with LF", `str_replace(["\r", "\n"], "\n", $_POST['v'])`, true},
		{"another replacement puts CRLF back", `str_replace(["\r", "\n", "x"], ["", "", "\r\n"], $_POST['v'])`, true},
		{"a replacement not literal", `str_replace(["\r", "\n"], $r, $_POST['v'])`, true},
		{"a search list not literal", `str_replace($list, '', $_POST['v'])`, true},
		{"an interpolated element", `str_replace(["\r", "{$n}"], '', $_POST['v'])`, true},
		{"a keyed search list", `str_replace(['a' => "\r", 'b' => "\n"], '', $_POST['v'])`, true},
		{"strtr putting LF in", `strtr($_POST['v'], ["\r" => '', "\n" => '', 'x' => "\n"])`, true},
		{"strtr to shorter than from", `strtr($_POST['v'], "a\r\n", "b")`, true},
		{"strtr to with LF", `strtr($_POST['v'], "\r\nx", "  \n")`, true},
		{"preg_replace anchored", `preg_replace('/^[\r\n]+/', '', $_POST['v'])`, true},
		{"preg_replace negated class", `preg_replace('/[^\r\n]/', '', $_POST['v'])`, true},
		{"preg_replace only LF", `preg_replace('/\n/', '', $_POST['v'])`, true},
		{"preg_replace limit 1", `preg_replace('/[\r\n]/', '', $_POST['v'], 1)`, true},
		{"preg_replace e modifier", `preg_replace('/[\r\n]/e', "''", $_POST['v'])`, true},
		{"preg_replace back reference", `preg_replace('/([\r\n])/', '$1', $_POST['v'])`, true},
		{"preg_replace_callback", `preg_replace_callback('/[\r\n]/', function ($m) { return ''; }, $_POST['v'])`, true},
		{"preg_replace replacement with LF", `preg_replace('/\r/', "\n", $_POST['v'])`, true},
		{"preg_replace pattern not literal", `preg_replace($p, '', $_POST['v'])`, true},
		{"preg_replace with a pattern list", `preg_replace(['/\r/', '/\n/'], '', $_POST['v'])`, true},
		{"preg_replace x modifier with raw breaks", "preg_replace(\"/\r|\n/x\", '', $_POST['v'])", true},
		{"preg_replace A modifier", `preg_replace('/[\r\n]/A', '', $_POST['v'])`, true},
		{"preg_replace escaped backslashes in a class", `preg_replace('/[\\\\r\\\\n]/', '', $_POST['v'])`, true},
		{"preg_replace a range in a class", `preg_replace('/[\r-\n]/', '', $_POST['v'])`, true},
		{"preg_replace a hex escape in a class", `preg_replace('/[\x0d\x0a]/', '', $_POST['v'])`, true},
		{"preg_replace with i and u", `preg_replace('/[\r\n]+/iu', '', $_POST['v'])`, false},
		// review 1 of #320
		{"a nowdoc search list", "str_replace([<<<'A'\n\\r\nA, <<<'B'\n\\n\nB], '', $_POST['v'])", true},
		{"a heredoc search list", "str_replace([<<<A\n\\r\nA, <<<B\n\\n\nB], '', $_POST['v'])", true},
		{"urldecode after", `urldecode(str_replace(["\r", "\n"], '', $_POST['v']))`, true},
		{"rawurldecode after", `rawurldecode(preg_replace('/\R/', '', $_POST['v']))`, true},
		{"base64_decode after", `base64_decode(str_replace(["\r", "\n"], '', $_POST['v']))`, true},
		{"stripcslashes after", `stripcslashes(str_replace(["\r", "\n"], '', $_POST['v']))`, true},
		{"trim after (any function)", `trim(str_replace(["\r", "\n"], '', $_POST['v']))`, true},
		{"two calls, one break each (known limit)", `str_replace("\r", '', str_replace("\n", '', $_POST['v']))`, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			src := "<?php\nfunction f($r, $list, $n, $p) {\n  $v = " + c.call + ";\n  mail('a@example.org', 'S', 'B', 'X-Ref: ' . $v);\n}\nadd_action('wp_ajax_x', 'f');\n"
			got := false
			for _, f := range taintOnly(mustScan(t, e, src)) {
				got = got || f.RuleID == "hdr"
			}
			if got != c.want {
				t.Errorf("reported %v, want %v", got, c.want)
			}
		})
	}
	// Whole files: a namespace, use function, decoding later, implode.
	for _, c := range []struct {
		name, src string
		want      bool
	}{
		{"a namespace with its own str_replace", "<?php\nnamespace App;\nfunction str_replace($a, $b, $c) { return $c; }\nfunction f() {\n  $v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  mail('a@example.org', 'S', 'B', 'X-Ref: ' . $v);\n}\nadd_action('wp_ajax_x', 'App\\\\f');\n", true},
		{"use function of str_replace", "<?php\nuse function Lib\\str_replace;\nfunction f() {\n  $v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  mail('a@example.org', 'S', 'B', 'X-Ref: ' . $v);\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"a namespace calling \\str_replace", "<?php\nnamespace App;\nfunction f() {\n  $v = \\str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  mail('a@example.org', 'S', 'B', 'X-Ref: ' . $v);\n}\n", false},
		{"decoded later in a variable", "<?php\nfunction f() {\n  $v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  $w = urldecode($v);\n  mail('a@example.org', 'S', 'B', 'X-Ref: ' . $w);\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"headers joined with implode (no exception: #320 review 2)", "<?php\nfunction f() {\n  $n = str_replace(array('\"', \"\\r\", \"\\n\"), array(\"'\", '', ''), $_POST['name']);\n  $h = array();\n  $h[] = 'From: \"' . $n . '\" <blog@example.org>';\n  mail('a@example.org', 'S', 'B', implode(\"\\r\\n\", $h));\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"headers joined, then decoded", "<?php\nfunction f() {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $h[] = 'From: ' . $n;\n  mail('a@example.org', 'S', 'B', urldecode(implode(\"\\r\\n\", $h)));\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"a raw header added after the cleaned one", "<?php\nfunction f($glue) {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $h[] = 'From: ' . $n;\n  $h[] = $_POST['x'];\n  mail('a@example.org', 'S', 'B', implode(\"\\r\\n\", $h));\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"the array mapped by urldecode first", "<?php\nfunction f($glue) {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $h[] = 'From: ' . $n;\n  $h = array_map('urldecode', $h);\n  mail('a@example.org', 'S', 'B', implode(\"\\r\\n\", $h));\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"the array mapped into another first", "<?php\nfunction f($glue) {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $h[] = 'From: ' . $n;\n  $g = array_map('urldecode', $h);\n  mail('a@example.org', 'S', 'B', implode(\"\\r\\n\", $g));\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"the array walked by reference first", "<?php\nfunction f($glue) {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $h[] = 'From: ' . $n;\n  array_walk($h, function (&$x) { $x = urldecode($x); });\n  mail('a@example.org', 'S', 'B', implode(\"\\r\\n\", $h));\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"the array sorted first", "<?php\nfunction f($glue) {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $h[] = 'From: ' . $n;\n  sort($h);\n  mail('a@example.org', 'S', 'B', implode(\"\\r\\n\", $h));\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"a reference to the array rewrites it", "<?php\nfunction f($glue) {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $h[] = 'From: ' . $n;\n  $r = &$h;\n  $r[0] = urldecode($r[0]);\n  mail('a@example.org', 'S', 'B', implode(\"\\r\\n\", $h));\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"a function taking the array by reference", "<?php\nfunction f($glue) {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $h[] = 'From: ' . $n;\n  dec($h);\n  mail('a@example.org', 'S', 'B', implode(\"\\r\\n\", $h));\n}\nfunction dec(&$a) {\n  $a[0] = urldecode($a[0]);\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"extract() after the strip", "<?php\nfunction f($glue) {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  extract($_GET);\n  mail('a@example.org', 'S', 'B', 'X-Ref: ' . $v);\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"a literal header beside the cleaned one", "<?php\nfunction f($glue) {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $h[] = 'MIME-Version: 1.0';\n  $h[] = 'From: ' . $n;\n  mail('a@example.org', 'S', 'B', implode(\"\\r\\n\", $h));\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"headers under a literal key", "<?php\nfunction f($glue) {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $data = array('headers' => array());\n  $data['headers'][] = 'From: ' . $n;\n  mail('a@example.org', 'S', 'B', implode(\"\\r\\n\", $data['headers']));\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"a glue not literal", "<?php\nfunction f($glue) {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $h[] = 'From: ' . $n;\n  mail('a@example.org', 'S', 'B', implode($glue, $h));\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"a nested element of a stripped array", "<?php\nfunction f($glue) {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $a = str_replace([\"\\r\", \"\\n\"], '', $_POST['arr']);\n  mail('a@example.org', 'S', 'B', 'X-Ref: ' . $a['x']['y']);\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"the keys of a stripped array", "<?php\nfunction f($glue) {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $a = str_replace([\"\\r\", \"\\n\"], '', $_POST);\n  foreach ($a as $k => $x) {\n    mail('a@example.org', 'S', 'B', 'X-Ref: ' . $k);\n  }\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"a global another function rewrites", "<?php\nfunction f() {\n  global $v;\n  $v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  g();\n  mail('a@example.org', 'S', 'B', 'X-Ref: ' . $v);\n}\nfunction g() {\n  global $v;\n  $v = $_GET['raw'];\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"a group use of a function", "<?php\nuse Lib\\{function str_replace};\nfunction f() {\n  $v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  mail('a@example.org', 'S', 'B', 'X-Ref: ' . $v);\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"a property another method rewrites", "<?php\nclass C {\n  public $h;\n  public function f() {\n    $this->h = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n    $this->dec();\n    mail('a@example.org', 'S', 'B', 'X-Ref: ' . $this->h);\n  }\n  private function dec() {\n    $this->h = urldecode($this->h);\n  }\n}\n", true},
		{"a static property", "<?php\nclass C {\n  public static $h;\n  public static function f() {\n    self::$h = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n    mail('a@example.org', 'S', 'B', 'X-Ref: ' . self::$h);\n  }\n}\n", true},
		{"a property of another object", "<?php\nfunction f($o) {\n  $o->h = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  mail('a@example.org', 'S', 'B', 'X-Ref: ' . $o->h);\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		// review 1 of #328: interpolation keeps the mark, as concatenation does
		{"interpolated with braces", "<?php\nfunction f() {\n  $v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  mail('a@example.org', 'S', 'B', \"X-Ref: {$v}\");\n}\nadd_action('wp_ajax_x', 'f');\n", false},
		{"interpolated plain", "<?php\nfunction f() {\n  $v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  mail('a@example.org', 'S', 'B', \"X-Ref: $v\");\n}\nadd_action('wp_ajax_x', 'f');\n", false},
		{"interpolated beside a raw value", "<?php\nfunction f() {\n  $v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  mail('a@example.org', 'S', 'B', \"X-Ref: {$v} {$_POST['raw']}\");\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"interpolated, then decoded", "<?php\nfunction f() {\n  $v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  mail('a@example.org', 'S', 'B', urldecode(\"X-Ref: {$v}\"));\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"appended with .= after concatenation", "<?php\nfunction f() {\n  $c = 'A=1';\n  $v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  $c .= 'K=' . $v;\n  mail('a@example.org', 'S', 'B', $c);\n}\nadd_action('wp_ajax_x', 'f');\n", false},
		{"appended with .= after interpolation", "<?php\nfunction f() {\n  $c = 'A=1';\n  $v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  $c .= PHP_EOL . \"K={$v}\";\n  mail('a@example.org', 'S', 'B', $c);\n}\nadd_action('wp_ajax_x', 'f');\n", false},
		{"appended with .= to a value that held input", "<?php\nfunction f() {\n  $c = $_POST['raw'];\n  $v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  $c .= $v;\n  mail('a@example.org', 'S', 'B', $c);\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"a raw value appended with .= to a cleaned one", "<?php\nfunction f() {\n  $c = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  $c .= $_POST['raw'];\n  mail('a@example.org', 'S', 'B', $c);\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"a cleaned property interpolated", "<?php\nclass C {\n  public $v;\n  public function f() {\n    $this->v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n    mail('a@example.org', 'S', 'B', \"X-Ref: {$this->v}\");\n  }\n}\n", true},
		{"interpolated: a cleaned part, CRLF, a raw part", "<?php\nfunction f() {\n  $clean = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  mail('a@example.org', 'S', 'B', \"{$clean}\\r\\n{$_GET['x']}\");\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"a cleaned value copied, then a raw one appended with .=", "<?php\nfunction f() {\n  $clean = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  $h = $clean;\n  $h .= $_GET['x'];\n  mail('a@example.org', 'S', 'B', $h);\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"given to preg_replace as its replacement (any function: known limit)", "<?php\nfunction f() {\n  $v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\n  $c = preg_replace('/^K=.*/m', \"K={$v}\", 'K=1');\n  mail('a@example.org', 'S', 'B', $c);\n}\nadd_action('wp_ajax_x', 'f');\n", true},
		{"one header raw beside a cleaned one", "<?php\nfunction f() {\n  $n = str_replace([\"\\r\", \"\\n\"], '', $_POST['name']);\n  $h = array();\n  $h[] = 'From: ' . $n;\n  $h[] = 'X-Raw: ' . $_POST['raw'];\n  mail('a@example.org', 'S', 'B', implode(\"\\r\\n\", $h));\n}\nadd_action('wp_ajax_x', 'f');\n", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := false
			for _, f := range taintOnly(mustScan(t, e, c.src)) {
				got = got || f.RuleID == "hdr"
			}
			if got != c.want {
				t.Errorf("reported %v, want %v", got, c.want)
			}
		})
	}
	// The same call is no sanitizer for another class.
	src := "<?php\n$v = str_replace([\"\\r\", \"\\n\"], '', $_POST['v']);\necho $v;\n"
	got := false
	for _, f := range taintOnly(mustScan(t, e, src)) {
		got = got || f.RuleID == "out"
	}
	if !got {
		t.Error("an xss rule took the line-break removal as its sanitizer")
	}
}

func mustScan(t *testing.T, e *Engine, src string) []Finding {
	t.Helper()
	fs, _, err := e.ScanTimed("php", "a.php", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return fs
}
