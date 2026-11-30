package engine

import (
	"testing"

	"github.com/nt-neil/shentu/rules"
)

// An empty string literal ("", b"") in a file made nameShadowedAs("", recv),
// the check of a module call's head (importedModuleCall), find the empty name
// in it: every sanitizer read through a module (werkzeug.utils.secure_filename)
// was then no sanitizer in that file. A head bound again is still read so.
func TestEmptyStringNoShadow(t *testing.T) {
	all, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	var only []rules.Rule
	for _, r := range all {
		if r.ID == "python-path-traversal-send-file" {
			only = append(only, r)
		}
	}
	e, err := New(only)
	if err != nil {
		t.Fatal(err)
	}
	src := func(imp, extra string) string {
		return imp + "\nfrom flask import request, send_file\n\n@app.route('/f')\ndef f():\n    " + extra +
			"\n    return send_file(werkzeug.utils.secure_filename(request.args.get('n')))\n"
	}
	for _, r := range []struct {
		name, src string
		want      int
	}{
		{"empty string", src("import werkzeug.utils", "sep = ''"), 0},
		{"empty bytes", src("import werkzeug.utils", "sep = b''"), 0},
		{"no empty string (control)", src("import werkzeug.utils", "sep = 'x'"), 0},
		{"empty string, head bound again", src("import werkzeug.utils\nimport fake\nwerkzeug = fake", "sep = ''"), 1},
		{"empty string, head imported from elsewhere", src("import evil as werkzeug", "sep = ''"), 1},
		{"empty string, no import", src("", "sep = ''"), 1},
	} {
		pr := e.NewProject([]string{"a.py"}, func(p string) ([]byte, error) { return []byte(r.src), nil }, ProjectOptions{})
		n := 0
		for _, f := range taintOnly(auditPath(t, e, pr, "a.py", []byte(r.src))) {
			if f.RuleID == "python-path-traversal-send-file" {
				n++
			}
		}
		if n != r.want {
			t.Errorf("%s: %d, want %d\n%s", r.name, n, r.want, r.src)
		}
	}
}
