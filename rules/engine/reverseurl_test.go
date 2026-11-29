package engine

import (
	"errors"
	"testing"
)

// Tornado's self.reverse_url(name, *args) builds a path of the site, each
// argument escaped into it (/ too): a redirect to it goes nowhere else, also
// when an argument came from the request (taguette 1.5.2 views.py:468). Given
// as the default of the request's own target, or on another object, it
// cleans nothing.
func TestReverseURLRedirect(t *testing.T) {
	e := engineForTest(t)
	h := "import tornado.web\nfrom .base import BaseHandler\nfrom . import database\n\nclass ProjectAdd(BaseHandler):\n    def post(self):\n"
	base := "import tornado.web\n\nclass BaseHandler(tornado.web.RequestHandler):\n    pass\n"
	one := func(body string) map[string]string {
		return map[string]string{"views.py": "import tornado.web\n\nclass H(tornado.web.RequestHandler):\n    def post(self):\n" + body}
	}
	for _, c := range []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"a route built from a record the request named (taguette :468)", map[string]string{"views.py": h + "        name = self.get_body_argument('name')\n        project = database.Project(name=name)\n        return self.redirect(self.reverse_url('project', project.id))\n", "base.py": base, "database.py": "class Project:\n    def __init__(self, name):\n        self.name = name\n"}, false},
		{"a route built from a request argument", one("        return self.redirect(self.reverse_url('project', self.get_body_argument('id')))\n"), false},
		{"the request's target, a route only as the default", one("        return self.redirect(self.get_argument('next', '') or self.reverse_url('index'))\n"), true},
		{"another object's reverse_url", one("        app = self.application\n        return self.redirect(app.reverse_url('project', self.get_body_argument('id')))\n"), true},
		{"a route plus the request's own text (a fixed start: the rule's leading condition, with or without this)", one("        return self.redirect(self.reverse_url('index') + self.get_argument('rest'))\n"), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var paths []string
			for p := range c.files {
				paths = append(paths, p)
			}
			pr := e.NewProject(paths, func(p string) ([]byte, error) { return []byte(c.files[p]), nil }, ProjectOptions{})
			src := []byte(c.files["views.py"])
			own, _, err := e.ScanTimed("python", "views.py", src)
			if err != nil && !errors.Is(err, ErrCalls) {
				t.Fatal(err)
			}
			part, err := pr.ScanCallsPart("views.py", src, nil)
			if err != nil && !errors.Is(err, ErrCalls) {
				t.Fatal(err)
			}
			got := false
			for _, f := range append(own, part.Found...) {
				got = got || f.RuleID == "python-open-redirect-redirect"
			}
			if got != c.want {
				t.Errorf("reported %v, want %v", got, c.want)
			}
		})
	}
}
