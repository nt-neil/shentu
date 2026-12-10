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
		write   = "php-path-traversal-file-write"
		include = "php-path-traversal-file-include"
		xss     = "php-xss-echo-html"
	)
	php := func(lines ...string) string { return "<?php\n" + strings.Join(lines, "\n") + "\n" }
	avatar := php("function save($id) {", "  $p = sanitize_text_field( wp_unslash( $_POST['avatar'] ) );", "  update_user_meta( $id, 'avatar_path', $p );", "}")
	tpl := func(v string) string { return php("function save() {", "  update_option( 'tpl', "+v+" );", "}") }
	inc := php("function show() {", "  include get_option( 'tpl' );", "}")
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
