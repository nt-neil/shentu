package engine

import (
	"slices"
	"testing"
)

// Python reads strings written one after another ('abc' 'def') as one
// string: a literal condition takes them as a string written in the code.
func TestPyAdjacentStringsLiteral(t *testing.T) {
	e := engineForTest(t)
	const secret, shell = "python-hardcoded-secret-credentials", "python-cmdi-shell-built"
	head := "import os\nimport jwt\nimport psycopg2\nfrom flask import Flask\napp = Flask(__name__)\n"
	for _, c := range []struct {
		name, rule, body string
		want             []int
	}{
		{"jwt key as two strings", secret, "def f(u):\n    return jwt.encode({'sub': u}, 'abc' 'defghijk', algorithm='HS256')\n", []int{7}},
		{"jwt key as strings over lines", secret, "def f(u):\n    return jwt.encode({'sub': u}, ('abc'\n                                    'defghijk'), algorithm='HS256')\n", []int{7}},
		{"connect password as two strings", secret, "def f(h):\n    return psycopg2.connect(host=h, password='pa' 'ssword123')\n", []int{7}},
		{"a module constant of two strings", secret, "KEY = 'abc' 'defghijk'\ndef f(u):\n    return jwt.encode({'sub': u}, KEY, algorithm='HS256')\n", []int{8}},
		{"neutral: a string and an f-string", secret, "def f(u, k):\n    return jwt.encode({'sub': u}, 'abc' f'{k}', algorithm='HS256')\n", nil},
		{"neutral: a key read from a name", secret, "def f(u, k):\n    return jwt.encode({'sub': u}, k, algorithm='HS256')\n", nil},
		{"one string: as before", secret, "def f(u):\n    return jwt.encode({'sub': u}, 'abcdefghijk', algorithm='HS256')\n", []int{7}},
		{"shell line as two strings: written in the code", shell, "def f():\n    os.system('ls ' '-la')\n", nil},
		{"neutral: shell line with a name added", shell, "def f(a):\n    os.system('ls ' + a)\n", []int{7}},
		{"neutral: shell line as a string and an f-string", shell, "def f(a):\n    os.system('ls ' f'{a}')\n", []int{7}},
	} {
		fs, err := e.Scan("python", "a.py", []byte(head+c.body))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var got []int
		for _, f := range fs {
			if f.RuleID == c.rule {
				got = append(got, f.Line)
			}
		}
		slices.Sort(got)
		got = slices.Compact(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.want)
		}
	}
}
