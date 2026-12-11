package engine

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A value written from the request under a literal key (update_option('k',
// $_POST['k'])) is input where the same key is read (get_option('k')), in
// any file of the project, for a rule whose sanitizers it did not pass; a
// finding only that read makes names the write (storekeys.go).
func TestStoredInput(t *testing.T) {
	e := engineForTest(t)
	const (
		write    = "php-path-traversal-file-write"
		include  = "php-path-traversal-file-include"
		xss      = "php-xss-echo-html"
		attr     = "php-xss-echo-attribute"
		sqli     = "php-sqli-wpdb-unprepared"
		redirect = "php-open-redirect-redirect"
	)
	php := func(lines ...string) string { return "<?php\n" + strings.Join(lines, "\n") + "\n" }
	avatar := php("function save($id) {", "  $p = sanitize_text_field( wp_unslash( $_POST['avatar'] ) );", "  update_user_meta( $id, 'avatar_path', $p );", "}")
	tpl := func(v string) string { return php("function save() {", "  update_option( 'tpl', "+v+" );", "}") }
	inc := php("function show() {", "  include get_option( 'tpl' );", "}")
	echoed := php("function show() {", "  echo get_option( 'tpl' );", "}")
	inAttr := php("function show() {", "  echo '<div data-c=\"' . get_option( 'tpl' ) . '\">';", "}")
	query := php("function q() {", "  global $wpdb;", "  $wpdb->get_results( \"SELECT * FROM t WHERE c = '\" . get_option( 'tpl' ) . \"'\" );", "}")
	for _, c := range []struct {
		name   string
		rule   string
		files  map[string]string
		want   []string
		stored []string // of the findings wanted: the writes each names
	}{
		{"meta written from the request, read into unlink in another file", write,
			map[string]string{"w.php": avatar, "r.php": php("function drop($id) {", "  $old = get_user_meta( $id, 'avatar_path', true );", "  unlink( $old );", "}")},
			[]string{"r.php:4"}, []string{"r.php:4 w.php:4 avatar_path"}},
		{"neutral: the same write is sanitized for echo (sanitize_text_field)", xss,
			map[string]string{"w.php": avatar, "r.php": php("function show($id) {", "  echo get_user_meta( $id, 'avatar_path', true );", "}")}, nil, nil},
		{"an option written from the request, read into include", include,
			map[string]string{"w.php": tpl("$_POST['tpl']"), "r.php": inc}, []string{"r.php:3"}, []string{"r.php:3 w.php:3 tpl"}},
		{"read in a file without a sink, passed to another file's include", include,
			map[string]string{"w.php": tpl("$_POST['tpl']"), "r.php": php("function show() {", "  render( get_option( 'tpl' ) );", "}"),
				"h.php": php("function render($f) {", "  include $f;", "}")},
			[]string{"h.php:3"}, nil},
		{"read after a nonce check", include,
			map[string]string{"w.php": tpl("$_POST['tpl']"), "r.php": php("function show() {", "  check_admin_referer( 'show' );", "  include get_option( 'tpl' );", "}")},
			[]string{"r.php:4"}, nil},
		{"input in the file itself names no write", include,
			map[string]string{"w.php": tpl("$_POST['tpl']"), "r.php": php("function show() {", "  $t = get_option( 'tpl' );", "  include $_GET['f'];", "}")},
			[]string{"r.php:4"}, []string{"r.php:4"}},
		{"neutral: a constant written", include, map[string]string{"w.php": tpl("'default.php'"), "r.php": inc}, nil, nil},
		{"neutral: a cast written", include, map[string]string{"w.php": tpl("(int) $_POST['tpl']"), "r.php": inc}, nil, nil},
		{"neutral: a number written", include, map[string]string{"w.php": tpl("absint( $_POST['tpl'] )"), "r.php": inc}, nil, nil},
		{"neutral: the request only in a condition", include, map[string]string{"w.php": tpl("empty( $_POST['x'] ) ? 'a.php' : 'b.php'"), "r.php": inc}, nil, nil},
		{"neutral: a comparison written", include, map[string]string{"w.php": tpl("$_POST['x'] === 'yes'"), "r.php": inc}, nil, nil},
		{"neutral: sanitized for the rule before the write", include, map[string]string{"w.php": tpl("basename( $_POST['tpl'] )"), "r.php": inc}, nil, nil},
		{"neutral: sanitized through a local before the write", include,
			map[string]string{"w.php": php("function save() {", "  $t = basename( $_POST['tpl'] );", "  update_option( 'tpl', $t );", "}"), "r.php": inc}, nil, nil},
		{"neutral: a key read but never written", include, map[string]string{"r.php": inc}, nil, nil},
		{"neutral: another key, a variable of the same name", include,
			map[string]string{"w.php": php("function save() {", "  $v = $_POST['v'];", "  update_option( 'a', $v );", "}"),
				"r.php": php("function show() {", "  $v = get_option( 'b' );", "  include $v;", "}")}, nil, nil},
		{"neutral: a key made at run time", include,
			map[string]string{"w.php": php("function save($k) {", "  update_option( 'tpl_' . $k, $_POST['tpl'] );", "}"), "r.php": inc}, nil, nil},
		{"neutral: the request picks an element of a fixed list", include,
			map[string]string{"w.php": tpl("$pages[ $_POST['page'] ]"), "r.php": inc}, nil, nil},
		// a character whitelist on the way in (charkeep.go)
		{"neutral: only #, digits and capitals kept, into an attribute", attr,
			map[string]string{"w.php": tpl("preg_replace( '/[^\\#0-9A-Z]/', '', strtoupper( sanitize_text_field( $_POST['c'] ) ) )"), "r.php": inAttr}, nil, nil},
		{"sanitize_text_field alone into an attribute", attr,
			map[string]string{"w.php": tpl("strtoupper( sanitize_text_field( $_POST['c'] ) )"), "r.php": inAttr}, []string{"r.php:3"}, nil},
		{"neutral: a key's characters kept, included", include,
			map[string]string{"w.php": tpl("preg_replace( '/[^a-z0-9_-]+/', '', $_POST['tpl'] )"), "r.php": inc}, nil, nil},
		{"neutral: \\w and - kept, case folded, included", include,
			map[string]string{"w.php": tpl("preg_replace( '/[^\\w-]/i', '', $_POST['tpl'] )"), "r.php": inc}, nil, nil},
		{"neutral: the whitelist through a local", include,
			map[string]string{"w.php": php("function save() {", "  $t = preg_replace( '/[^a-z0-9_-]/', '', $_POST['tpl'] );", "  update_option( 'tpl', trim( $t ) );", "}"), "r.php": inc}, nil, nil},
		{"neutral: letters, space and = kept, echoed as text", xss,
			map[string]string{"w.php": tpl("preg_replace( '/[^a-z =]/', '', $_POST['tpl'] )"), "r.php": echoed}, nil, nil},
		{"the same whitelist into an attribute: space and = are enough", attr,
			map[string]string{"w.php": tpl("preg_replace( '/[^a-z =]/', '', $_POST['tpl'] )"), "r.php": inAttr}, []string{"r.php:3"}, nil},
		{"a whitelist keeping . and / into include", include,
			map[string]string{"w.php": tpl("preg_replace( '/[^a-z.\\/]/', '', $_POST['tpl'] )"), "r.php": inc}, []string{"r.php:3"}, nil},
		{"neutral: digits kept, into SQL", sqli,
			map[string]string{"w.php": tpl("preg_replace( '/[^0-9]/', '', $_POST['tpl'] )"), "r.php": query}, nil, nil},
		{"a name's characters kept, into SQL: unquoted it is a column", sqli,
			map[string]string{"w.php": tpl("preg_replace( '/[^a-z0-9_]/', '', $_POST['tpl'] )"), "r.php": query}, []string{"r.php:4"}, nil},
		{"& and ; kept, into an attribute: entities decode there", attr,
			map[string]string{"w.php": tpl("preg_replace( '/[^a-z0-9&;#]/', '', $_POST['tpl'] )"), "r.php": inAttr}, []string{"r.php:3"}, nil},
		{"the reading file decodes hex: the kept digits make anything", include,
			map[string]string{"w.php": tpl("preg_replace( '/[^a-f0-9]/', '', $_POST['tpl'] )"), "r.php": php("function show() {", "  include hex2bin( get_option( 'tpl' ) );", "}")},
			[]string{"r.php:3"}, []string{"r.php:3 w.php:3 tpl"}},
		{"the reading file names a decoder as a callback", include,
			map[string]string{"w.php": tpl("preg_replace( '/[^a-f0-9]/', '', $_POST['tpl'] )"), "r.php": php("function show() {", "  $f = array_map( 'hex2bin', array( get_option( 'tpl' ) ) );", "  include $f[0];", "}")},
			[]string{"r.php:4"}, nil},
		// every value a local is given counts, in any block (N-474-1)
		{"the whitelist in one branch only", xss,
			map[string]string{"w.php": php("function save($strict) {", "  $c = $_POST['tpl'];", "  if ( $strict ) {", "    $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  }", "  update_option( 'tpl', $c );", "}"), "r.php": echoed},
			[]string{"r.php:3"}, nil},
		{"the request appended after the whitelist", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  $c .= $_POST['more'];", "  update_option( 'tpl', $c );", "}"), "r.php": echoed},
			[]string{"r.php:3"}, nil},
		{"a sanitizer in one branch only", include,
			map[string]string{"w.php": php("function save($strict) {", "  $t = $_POST['tpl'];", "  if ( $strict ) {", "    $t = basename( $_POST['tpl'] );", "  }", "  update_option( 'tpl', $t );", "}"), "r.php": inc},
			[]string{"r.php:3"}, nil},
		{"the local written by list() too", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  list( $c ) = $rows;", "  update_option( 'tpl', $c );", "}"), "r.php": echoed},
			[]string{"r.php:3"}, nil},
		{"neutral: the whitelist in both branches", xss,
			map[string]string{"w.php": php("function save($strict) {", "  if ( $strict ) {", "    $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  } else {", "    $c = preg_replace( '/[^0-9]/', '', $_POST['tpl'] );", "  }", "  update_option( 'tpl', $c );", "}"), "r.php": echoed},
			nil, nil},
		{"a closure given the local by reference", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  $f = function () use ( &$c ) { $c = $_POST['raw']; };", "  $f();", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"preg_match fills the local", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  preg_match( '/(.*)/', $_POST['raw'], $c );", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"sscanf fills the local", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  sscanf( $_POST['raw'], '%s', $c );", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"parse_str fills the local", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  parse_str( $_POST['raw'], $c );", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"a function of the project fills it by reference", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  fill( $c );", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"extract in the function", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  extract( $_POST );", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"parse_str with one argument in the function", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  parse_str( $_SERVER['QUERY_STRING'] );", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"mb_parse_str with one argument in the function", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  MB_PARSE_STR( $_SERVER['QUERY_STRING'] );", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"parse_str into an array leaves the whitelist", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  parse_str( $_SERVER['QUERY_STRING'], $q );", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, nil, nil},
		{"assert given code as a string in the function", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  assert( '$c = $_POST[\"raw\"] || true' );", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"a variable variable in the function", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  $n = 'c';", "  $$n = $_POST['raw'];", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"include in the function", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  include 'more.php';", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"global: the other path's value is not known", xss,
			map[string]string{"w.php": php("function save($strict) {", "  global $c;", "  if ( $strict ) {", "    $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  }", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"a parameter of the same name", xss,
			map[string]string{"w.php": php("function save($c) {", "  if ( $c === 'x' ) {", "    $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  }", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"code outside any function", xss,
			map[string]string{"w.php": php("$c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "update_option( 'tpl', $c );"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"$GLOBALS in the function", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  $GLOBALS['c'] = $_POST['raw'];", "  update_option( 'tpl', $c );", "}"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"neutral: the local only assigned, reassigned from itself and stored", xss,
			map[string]string{"w.php": php("function save() {", "  $c = preg_replace( '/[^a-z]/', '', $_POST['tpl'] );", "  $c = trim( $c );", "  update_option( 'tpl', trim( $c ) );", "}"), "r.php": echoed}, nil, nil},
		{"neutral: the reading file url-decodes, no % kept", include,
			map[string]string{"w.php": tpl("preg_replace( '/[^a-f0-9]/', '', $_POST['tpl'] )"), "r.php": php("function show() {", "  $q = urldecode( $_GET['q'] );", "  include get_option( 'tpl' );", "}")},
			nil, nil},
		{"letters and space kept, into SQL", sqli,
			map[string]string{"w.php": tpl("preg_replace( '/[^a-z ]/', '', $_POST['tpl'] )"), "r.php": query}, []string{"r.php:4"}, nil},
		{"a call after the whitelist undoes it (html_entity_decode)", xss,
			map[string]string{"w.php": tpl("html_entity_decode( preg_replace( '/[^a-z&;#0-9]/', '', $_POST['tpl'] ) )"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"a limit: only the first match removed", xss,
			map[string]string{"w.php": tpl("preg_replace( '/[^a-z]/', '', $_POST['tpl'], 1 )"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"replaced by something else", xss,
			map[string]string{"w.php": tpl("preg_replace( '/[^a-z]/', '-', $_POST['tpl'] )"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"the e modifier: not read", xss,
			map[string]string{"w.php": tpl("preg_replace( '/[^a-z]/e', '', $_POST['tpl'] )"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"a pattern with a variable: not read", xss,
			map[string]string{"w.php": tpl("preg_replace( \"/[^a-z$x]/\", '', $_POST['tpl'] )"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"a pattern that is not one negated class", xss,
			map[string]string{"w.php": tpl("preg_replace( '/[<>]/', '', $_POST['tpl'] )"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"the request as the pattern, not the subject", xss,
			map[string]string{"w.php": tpl("preg_replace( $_POST['tpl'], '', 'abc' )"), "r.php": echoed}, []string{"r.php:3"}, nil},
		{"a rule outside the families read: no whitelist counts", redirect,
			map[string]string{"w.php": tpl("preg_replace( '/[^a-z]/', '', $_POST['tpl'] )"), "r.php": php("function go() {", "  wp_redirect( get_option( 'tpl' ) );", "}")}, []string{"r.php:3"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			var paths []string
			for p := range c.files {
				paths = append(paths, p)
			}
			slices.Sort(paths)
			pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(c.files[p]), nil }, ProjectOptions{})
			var got, stored, all []string
			for _, p := range paths {
				for _, f := range auditPath(t, e, pr, p, []byte(c.files[p])) {
					at := f.Path + ":" + strconv.Itoa(f.Line)
					all = append(all, at+" "+f.RuleID)
					if f.RuleID != c.rule {
						continue
					}
					got = append(got, at)
					s := at
					for _, w := range f.Stored {
						s += " " + w.Path + ":" + strconv.Itoa(w.Line) + " " + w.Key
					}
					stored = append(stored, s)
				}
			}
			slices.Sort(got)
			got = slices.Compact(got)
			if !slices.Equal(got, c.want) {
				t.Errorf("%s: reported %v, want %v; all: %v", c.rule, got, c.want, all)
			}
			if c.stored != nil && !slices.Equal(stored, c.stored) {
				t.Errorf("%s: stored %v, want %v", c.rule, stored, c.stored)
			}
		})
	}
}

// classKeep reads one negated character class: the bytes it keeps.
func TestClassKeep(t *testing.T) {
	for _, c := range []struct {
		re, want string
		ok       bool
	}{
		{`/[^#0-9A-F]/`, "#0123456789ABCDEF", true},
		{`/[^\#a-c]+/`, "#abc", true},
		{`/[^a-c]/i`, "ABCabc", true},
		{`#[^a\-]#`, "-a", true},
		{`/[^-a]/`, "-a", true},
		{`/[^\d_]/u`, "0123456789_", true},
		{`/[^\s]/`, "\t\n\v\f\r ", true},
		{`~[^a/]~`, "/a", true},
		{`/[^a/]/`, "", false}, // the class ends at the unescaped delimiter
		{`/[^a]/e`, "", false},
		{`/[^a]/x`, "", false},
		{`/[^[:alpha:]]/`, "", false},
		{`/[^\pL]/u`, "", false},
		{`/[^a]b/`, "", false},
		{`/[a-z]/`, "", false},
		{`/[^]/`, "", false},
		{`(^[a])`, "", false},
		{`/[^z-a]/`, "", false},
	} {
		got, ok := classKeep(c.re)
		if got != c.want || ok != c.ok {
			t.Errorf("classKeep(%q) = %q, %v; want %q, %v", c.re, got, ok, c.want, c.ok)
		}
	}
}
