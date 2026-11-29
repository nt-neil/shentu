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
			Sources: []string{"$_POST", "$_SERVER['HTTP_HOST']"}, Sinks: []string{"mail("}, Sanitizers: []string{},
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
