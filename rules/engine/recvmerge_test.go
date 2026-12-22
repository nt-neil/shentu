package engine

import (
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/nt-neil/shentu/rules"
)

// A method sink of a rule with receivers that the file on its own reports is
// left out once the project is indexed, as the project's pass leaves it out
// (Project.FilterOwn, on the product path: ScanTimed, FilterOwn, then
// ScanCallsPart). Q declares where() and having(); the project names no
// framework.
func TestFilterOwnMethodSinks(t *testing.T) {
	q := "<?php\nclass Q {\n  function where($w) {\n    return $this;\n  }\n  function having($h) {\n    return $this;\n  }\n}\n"
	qWhere := "<?php\nclass Q {\n  function where($w) {\n    return $this;\n  }\n}\n"
	a := "<?php\nrequire 'q.php';\n$q = new Q();\n$q->where(\"id = \" . $_GET['id']);\n"
	both := "<?php\nrequire 'q.php';\n$q = new Q();\n$q->where(\"id = \" . $_GET['id'])->having(\"n = \" . $_GET['n']);\n"
	lib := "<?php\nrequire 'q.php';\nfunction find($id) {\n  $q = new Q();\n  $q->where(\"id = \" . $id);\n}\n"
	unknown := "<?php\nfunction find($q) {\n  $id = $_GET['id'];\n  $q->where(\"id = \" . $id);\n}\n"
	const yii, ci = "php-sqli-yii-query", "php-sqli-codeigniter-query"
	for _, c := range []struct {
		name    string
		files   map[string]string // a.php, q.php and more; "" content: the file cannot be read
		library bool
		want    []string // the receivers rules at a.php:4 (lib: a.php:5)
	}{
		{"the project's own where(), no framework named", map[string]string{"a.php": a, "q.php": q}, false, nil},
		{"library mode: a parameter into the project's own where()", map[string]string{"a.php": lib, "q.php": q}, true, nil},
		{"composer.json requires yiisoft/yii2", map[string]string{"a.php": a, "q.php": q, "composer.json": `{"require": {"yiisoft/yii2": "~2.0"}}`}, false, []string{yii}},
		{"a vendor/ path of yiisoft/yii2", map[string]string{"a.php": a, "q.php": q, "vendor/yiisoft/yii2/README.md": "Yii 2"}, false, []string{yii}},
		{"a file that cannot be read: the index is not complete", map[string]string{"a.php": a, "q.php": q, "gone.php": ""}, false, []string{yii}},
		{"one line, two sinks, having() not the project's", map[string]string{"a.php": both, "q.php": qWhere}, false, []string{yii}},
		{"one line, two sinks, both the project's", map[string]string{"a.php": both, "q.php": q}, false, nil},
		// A deliberate trade-off, so that a change to it is seen: the project
		// is judged as a whole (ownMethodOnly), not the receiver. $q may be of
		// a library that code outside the files scanned provides; as the files
		// name none and a class of theirs declares where(), nothing is reported.
		{"the receiver's class is not known, no framework named: left out", map[string]string{"a.php": unknown, "q.php": q}, false, nil},
		{"the receiver's class is not known, a framework named", map[string]string{"a.php": unknown, "q.php": q, "composer.json": `{"require": {"yiisoft/yii2": "~2.0"}}`}, false, []string{yii}},
		{"the receiver's class is not known, no class declares where()", map[string]string{"a.php": unknown}, false, []string{yii}},
		// codeigniter-query yields ->where( to yii-query; yii-query left out,
		// the line is CodeIgniter's again, and the project names CodeIgniter.
		{"the rule a finding yielded to is left out", map[string]string{"a.php": a, "q.php": q, "m.php": "<?php\nclass M extends CI_Model {\n}\n"}, false, []string{ci}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := engineForTest(t)
			e.Library = c.library
			var paths []string
			for p := range c.files {
				paths = append(paths, p)
			}
			slices.Sort(paths)
			read := func(p string) ([]byte, error) {
				if c.files[p] == "" {
					return nil, errors.New("unreadable")
				}
				return []byte(c.files[p]), nil
			}
			at := "a.php:4"
			if c.library {
				at = "a.php:5"
			}
			pr := e.NewProject(paths, read, ProjectOptions{})
			got, all := recvAt(taintOnly(auditPath(t, e, pr, "a.php", []byte(c.files["a.php"]))), at)
			if !slices.Equal(got, c.want) {
				t.Errorf("receivers rules at %s: %v, want %v; all: %v", at, got, c.want, all)
			}
			// The file on its own, with no project, reports as before.
			own, _, err := e.ScanTimed("php", "a.php", []byte(c.files["a.php"]))
			if err != nil {
				t.Fatal(err)
			}
			kept, left := (*Project)(nil).FilterOwn(own)
			if alone, _ := recvAt(kept, at); len(alone) == 0 || left != 0 || len(kept) != len(own) {
				t.Errorf("the file alone: %v at %s, %d left out; want some reported, none left out", alone, at, left)
			}
		})
	}
}

// recvAt lists the rules with receivers reporting at (path:line), and all
// findings.
func recvAt(fs []Finding, at string) (got, all []string) {
	for _, f := range fs {
		l := f.Path + ":" + strconv.Itoa(f.Line)
		all = append(all, l+" "+f.RuleID)
		if l == at && recvRules[f.RuleID] {
			got = append(got, f.RuleID)
		}
	}
	slices.Sort(got)
	return got, all
}

var recvRules = map[string]bool{"php-sqli-yii-query": true, "php-sqli-codeigniter-query": true, "php-sqli-drupal-db-query": true,
	"php-sqli-joomla-query": true, "php-sqli-doctrine-query-text": true, "php-nosqli-mongo-query": true}

// FilterOwn keeps a finding that does not say its sink calls: one of the
// project's pass, or one read back from JSON (no Sinks), or one whose line was
// also reported through a sink that is not a method. It counts what it
// leaves out.
func TestFilterOwnKeepsWhatItCannotWeigh(t *testing.T) {
	rs, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(rs)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"q.php": "<?php\nclass Q {\n  function where($w) {\n    return $this;\n  }\n}\n"}
	pr := e.NewProject([]string{"q.php"}, func(p string) ([]byte, error) { return []byte(files[p]), nil }, ProjectOptions{})
	f := func(methods ...string) Finding {
		x := Finding{RuleID: "php-sqli-yii-query", Path: "a.php", Line: 4}
		if methods != nil {
			x.SetSinks(&OwnSinks{Methods: methods})
		}
		return x
	}
	for _, c := range []struct {
		name string
		f    Finding
		keep bool
	}{
		{"where(), the project's own", f("where"), false},
		{"no Sinks (another pass, or read back from JSON)", f(), true},
		{"no sink calls recorded", f([]string{}...), true},
		{"where() and a sink that is not a method", f("where", ""), true},
		{"a method the project does not declare", f("andWhere"), true},
	} {
		kept, left := pr.FilterOwn([]Finding{c.f})
		if (len(kept) == 1) != c.keep || left != 1-len(kept) {
			t.Errorf("%s: kept %d, left out %d; want kept %v", c.name, len(kept), left, c.keep)
		}
	}
}
