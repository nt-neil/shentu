package engine

import (
	"slices"
	"testing"
)

// A value PHP's printf or sprintf writes only with a numeric conversion (%d,
// %u, %f ...) is a number in the text, whatever it held: nothing of the input
// reaches the page or the query. A value written with %s or %c anywhere in the
// format, a format not known in full, and the other languages' formatting
// still report.
func TestPrintfNumberConversion(t *testing.T) {
	e := engineForTest(t)
	const js = "const express = require('express');\nconst app = express();\n"
	const py = "from flask import Flask, request\napp = Flask(__name__)\n"
	for _, c := range []struct {
		name, lang, path, src string
		want                  []int
	}{
		// what goes: a number
		{"printf %d of the input (no finding)", "php", "a.php",
			"<?php\nprintf('%d items', $_POST['a']);\n", nil},
		{"_n with %1$d in both strings (no finding)", "php", "a.php",
			"<?php\n$t = $_POST['a'];\nprintf(_n('%1$d item', '%1$d items', $t), $t);\n", nil},
		{"the dashboard shape: _n, %1$d and an escaped %2$s (no finding)", "php", "a.php",
			"<?php\n$t = $_POST['a'];\nprintf(_n('%1$d item <a href=\"%2$s\">', '%1$d items <a href=\"%2$s\">', $t), $t, esc_url($_GET['u']));\n", nil},
		{"sprintf %u echoed (no finding)", "php", "a.php",
			"<?php\necho '<p>' . sprintf('%u', $_GET['n']) . '</p>';\n", nil},
		{"sprintf %05.2f into a query (no finding)", "php", "a.php",
			"<?php\n$q = sprintf('SELECT * FROM t WHERE p > %05.2f', $_GET['p']);\nmysqli_query($c, $q);\n", nil},
		{"%'*10d custom padding (no finding)", "php", "a.php",
			"<?php\nprintf(\"%'*10d\", $_GET['n']);\n", nil},
		{"esc_html__ format, %x (no finding)", "php", "a.php",
			"<?php\nprintf(esc_html__('Code %x', 'd'), $_GET['n']);\n", nil},
		{"format in a variable assigned a literal (no finding)", "php", "a.php",
			"<?php\nfunction t() {\n  $f = 'Total: %d';\n  printf($f, $_GET['n']);\n}\n", nil},
		{"__ with a literal domain (no finding)", "php", "a.php",
			"<?php\nprintf(__('Total %d', 'dom'), $_GET['n']);\n", nil},
		{"_x with a literal context and domain (no finding)", "php", "a.php",
			"<?php\nprintf(_x('%d', 'count', 'dom'), $_GET['n']);\n", nil},
		{"esc_attr__ with a literal domain (no finding)", "php", "a.php",
			"<?php\nprintf(esc_attr__('%d', 'dom'), $_GET['n']);\n", nil},
		{"_n, only the count is the input: it picks a string, it is not written (no finding)", "php", "a.php",
			"<?php\nprintf(_n('%d item', '%d items', $_GET['n'], 'dom'), 5);\n", nil},
		{"_nx, only the count is the input (no finding)", "php", "a.php",
			"<?php\nprintf(_nx('%d item', '%d items', $_GET['n'], 'cart', 'dom'), 5);\n", nil},
		{"_nx, the count is the input (no finding)", "php", "a.php",
			"<?php\n$t = $_POST['a'];\nprintf(_nx('%d item', '%d items', $t, 'cart', 'dom'), $t);\n", nil},
		{"%% is no placeholder (no finding)", "php", "a.php",
			"<?php\nprintf('%d%% done', $_GET['n']);\n", nil},
		// what still reports (precision proposal 1.4)
		{"%s next to %d", "php", "a.php",
			"<?php\nprintf('%d: %s', $_GET['n'], $_GET['x']);\n", []int{2}},
		{"one value as %1$d and %1$s", "php", "a.php",
			"<?php\nprintf('%1$d %1$s', $_GET['x']);\n", []int{2}},
		{"numbered out of order: the input is %1$s", "php", "a.php",
			"<?php\nprintf('%2$d %1$s', $_GET['x'], 1);\n", []int{2}},
		{"%c writes a character", "php", "a.php",
			"<?php\nprintf('%c', $_GET['n']);\n", []int{2}},
		{"format from a parameter", "php", "a.php",
			"<?php\nfunction f($fmt) {\n  printf($fmt, $_GET['x']);\n}\n", []int{3}},
		{"format with a part not written out", "php", "a.php",
			"<?php\n$w = get_option('w');\nprintf('%' . $w . 'd', $_GET['x']);\n", []int{3}},
		{"_n strings that differ", "php", "a.php",
			"<?php\n$n = 2;\nprintf(_n('%d item', '%s items', $n), $_GET['x']);\n", []int{3}},
		{"_n strings that differ, the count is the input", "php", "a.php",
			"<?php\nprintf(_n('%d item', '%s items', $_GET['x']), $_GET['x']);\n", []int{2}},
		{"Laravel __ puts the input into the format", "php", "a.php",
			"<?php\nmysqli_query($c, sprintf(__('SELECT %d :name', ['name' => $_GET['x']]), 5));\n", []int{2}},
		{"__ domain from the input", "php", "a.php",
			"<?php\nprintf(__('%d', $_GET['d']), 5);\n", []int{2}},
		{"__ with an array of literals: the values are not known to be literal", "php", "a.php",
			"<?php\nprintf(__('%d :name', ['name' => 'x']), $_GET['n']);\n", []int{2}},
		{"_x context from the input", "php", "a.php",
			"<?php\nprintf(_x('%d', $_GET['c']), 5);\n", []int{2}},
		{"esc_html__ domain from the input", "php", "a.php",
			"<?php\nmysqli_query($c, sprintf(esc_html__('SELECT %d', $_GET['d']), 5));\n", []int{2}},
		{"esc_attr__ domain from the input", "php", "a.php",
			"<?php\nmysqli_query($c, sprintf(esc_attr__('SELECT %d', $_GET['d']), 5));\n", []int{2}},
		{"_n domain from the input", "php", "a.php",
			"<?php\n$n = 2;\nprintf(_n('%d item', '%d items', $n, $_GET['d']), $n);\n", []int{3}},
		{"_nx context from the input", "php", "a.php",
			"<?php\n$n = 2;\nprintf(_nx('%d item', '%d items', $n, $_GET['c'], 'dom'), $n);\n", []int{3}},
		{"format variable written through a reference", "php", "a.php",
			"<?php\nfunction t() {\n  $f = '%d';\n  $g = &$f;\n  $g = '%s';\n  printf($f, $_GET['n']);\n}\n", []int{6}},
		{"format variable that is global", "php", "a.php",
			"<?php\nfunction t() {\n  global $f;\n  $f = '%d';\n  u();\n  printf($f, $_GET['n']);\n}\n", []int{6}},
		{"format variable in the global scope", "php", "a.php",
			"<?php\n$f = '%d';\nu();\nprintf($f, $_GET['n']);\n", []int{4}},
		{"format variable and extract()", "php", "a.php",
			"<?php\nfunction t($o) {\n  $f = '%d';\n  extract($o);\n  printf($f, $_GET['n']);\n}\n", []int{5}},
		{"format variable inside __ and extract()", "php", "a.php",
			"<?php\nfunction t($o) {\n  $f = '%d';\n  extract($o);\n  printf(__($f, 'dom'), $_GET['n']);\n}\n", []int{5}},
		// Line 3's $x is the input as sent; the scan does not follow a value
		// assigned in an argument, so the call is reported as before.
		{"a value assigned in the call", "php", "a.php",
			"<?php\nprintf('%d', $x = $_GET['x']);\necho $x;\n", []int{2}},
		{"a value assigned in the call, in parentheses", "php", "a.php",
			"<?php\nprintf('%d', ($x = $_GET['x']) + 1);\necho $x;\n", []int{2}},
		{"the format is the input", "php", "a.php",
			"<?php\nprintf($_GET['f'], 1);\n", []int{2}},
		{"sprintf %s into a query", "php", "a.php",
			"<?php\n$q = sprintf('SELECT * FROM t WHERE p = %s', $_GET['p']);\nmysqli_query($c, $q);\n", []int{3}},
		{"a spread fills unknown places", "php", "a.php",
			"<?php\n$a = $_GET['a'];\nprintf('%d %s', ...$a);\n", []int{3}},
		{"a value no placeholder names", "php", "a.php",
			"<?php\nprintf('%d', 1, $_GET['x']);\n", []int{2}},
		{"a placeholder PHP does not take", "php", "a.php",
			"<?php\nprintf('%y %d', $_GET['x']);\n", []int{2}},
		{"a path rule still reports %s", "php", "a.php",
			"<?php\n$p = sprintf('/var/logs/%d/%s', $_GET['n'], $_GET['f']);\n$t = file_get_contents($p);\n", []int{3}},
		{"JavaScript util.format is not read", "js", "a.js",
			js + "const util = require('util');\napp.get('/x', (req, res) => {\n  res.send(util.format('%d', req.query.x) + req.query.y);\n});\n", []int{5}},
		{"Python % format is not read", "python", "a.py",
			py + "@app.route('/x')\ndef x():\n    cur.execute('SELECT * FROM t WHERE a = %d' % request.args['n'])\n", []int{5}},
	} {
		t.Run(c.name, func(t *testing.T) {
			own, _, _ := e.ScanTimed(c.lang, c.path, []byte(c.src))
			var got []int
			for _, f := range own {
				got = append(got, f.Line)
			}
			slices.Sort(got)
			got = slices.Compact(got)
			if !slices.Equal(got, c.want) {
				t.Errorf("reported lines %v (%v), want %v", got, own, c.want)
			}
		})
	}
}

func TestFmtNum(t *testing.T) {
	for _, c := range []struct {
		f     string
		nargs int
		want  []bool
	}{
		{"%d", 2, []bool{false, true}},
		{"%s", 2, []bool{false, false}},
		{"%d %s", 3, []bool{false, true, false}},
		{"%1$d %1$s", 2, []bool{false, false}},
		{"%2$d %1$s", 3, []bool{false, false, true}},
		{"%c", 2, []bool{false, false}},
		{"%1$s %d", 2, []bool{false, false}},       // numbered and in order mixed: %d takes the first value too (PHP counts only unnumbered ones)
		{"%2$d %s", 3, []bool{false, false, true}}, // %s is the first value, %2$d the second
		{"%'.10d|%-+5.1e|%05X", 4, []bool{false, true, true, true}},
		{"%d%%", 2, []bool{false, true}},
		{"%d", 3, []bool{false, true, false}}, // the third value is not written
		{"%y", 2, nil},
		{"%0$d", 2, nil},
		{"%d %d", 2, nil}, // the second names no value
		{"%", 2, nil},
	} {
		if got := fmtNum(c.f, c.nargs); !slices.Equal(got, c.want) {
			t.Errorf("fmtNum(%q, %d) = %v, want %v", c.f, c.nargs, got, c.want)
		}
	}
}
