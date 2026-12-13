package engine

import (
	"testing"
)

// N-499-1: an argument passed by name is held to a fixed prefix (leading) by
// its value, not by the name in front of it: redirect(to='/a?' + q) starts
// with a fixed path, as redirect('/a?' + q) does.
func TestNamedArgLeading(t *testing.T) {
	m := engineForTest(t)
	for _, c := range []struct {
		name, path, rule, src string
		want                  bool
	}{
		{"python to= input", "a.py", "python-open-redirect-redirect",
			"from django.shortcuts import redirect\ndef v(request):\n    return redirect(to=request.GET['q'])\n", true},
		{"python to= fixed prefix", "a.py", "python-open-redirect-redirect",
			"from django.shortcuts import redirect\ndef v(request):\n    return redirect(to='/a?' + request.GET['q'])\n", false},
		{"python url= f-string prefix", "a.py", "python-open-redirect-redirect",
			"from starlette.responses import RedirectResponse\ndef v(request):\n    return RedirectResponse(url=f\"/a?{request.query_params['n']}\")\n", false},
		{"php to: input", "a.php", "php-open-redirect-redirect",
			"<?php\nfunction f() {\n    return redirect(status: 302, to: $_GET['q']);\n}\n", true},
		{"php to: fixed prefix", "a.php", "php-open-redirect-redirect",
			"<?php\nfunction f() {\n    return redirect(status: 302, to: '/a?' . $_GET['q']);\n}\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			pr := m.NewProject([]string{c.path}, func(string) ([]byte, error) { return []byte(c.src), nil }, ProjectOptions{})
			got := false
			for _, f := range taintOnly(auditPath(t, m, pr, c.path, []byte(c.src))) {
				got = got || f.RuleID == c.rule && f.Line == 3
			}
			if got != c.want {
				t.Errorf("%s at %s:3: reported %v, want %v", c.rule, c.path, got, c.want)
			}
		})
	}
}
