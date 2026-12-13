package engine

import (
	"fmt"
	"slices"
	"testing"
)

// php-open-redirect-redirect-response yields to php-open-redirect-redirect:
// both list $this->redirect( as a sink, so a line both report through that
// call was listed twice. As app_code_audit scans (auditPath): the file on its
// own, then what the project adds.
func TestRedirectResponseYields(t *testing.T) {
	e := engineForTest(t)
	const r, rr = "php-open-redirect-redirect", "php-open-redirect-redirect-response"
	cases := []struct {
		name, src string
		want      []string // line:rule
	}{
		{"$this->redirect( with $_GET: the redirect rule's only",
			"<?php\nclass Admin {\n    public function go() {\n        $this->redirect($_GET['next']);\n    }\n}\n",
			[]string{"4:" + r}},
		{"$this->redirect( with $request->get: the redirect rule's only",
			"<?php\nclass LoginController extends AbstractController {\n    public function done(Request $request) {\n        return $this->redirect($request->get('next'));\n    }\n}\n",
			[]string{"4:" + r}},
		{"the redirect rule's sanitizer: the response rule still reports",
			"<?php\nclass Admin {\n    public function go() {\n        $this->redirect(wp_validate_redirect($_GET['next']));\n    }\n}\n",
			[]string{"4:" + rr}},
		{"a Symfony RedirectResponse: the response rule's (control)",
			"<?php\nclass LoginController extends AbstractController {\n    public function done(Request $request) {\n        return new RedirectResponse($request->query->get('next'));\n    }\n}\n",
			[]string{"4:" + rr}},
		{"same line, another sink: both stay",
			"<?php\nclass Admin {\n    public function go() {\n        wp_redirect($_GET['a']); $x = new RedirectResponse($_GET['b']);\n    }\n}\n",
			[]string{"4:" + r, "4:" + rr}},
		{"another line: both stay",
			"<?php\nclass Admin {\n    public function go() {\n        wp_redirect($_GET['a']);\n        return new RedirectResponse($_GET['b']);\n    }\n}\n",
			[]string{"4:" + r, "5:" + rr}},
	}
	for _, c := range cases {
		read := func(string) ([]byte, error) { return []byte(c.src), nil }
		pr := e.NewProject([]string{"src/Admin.php"}, read, ProjectOptions{})
		var got []string
		for _, f := range auditPath(t, e, pr, "src/Admin.php", []byte(c.src)) {
			if k := fmt.Sprintf("%d:%s", f.Line, f.RuleID); f.CWE == "CWE-601" && !slices.Contains(got, k) {
				got = append(got, k)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.want)
		}
	}
}
