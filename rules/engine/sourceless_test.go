package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/rules"
)

// sourcelessLines builds an engine of one rule without sources and returns the
// lines it reports in src, for the file on its own and on the product path.
func sourcelessLines(t *testing.T, r rules.Rule, path, src string) (own, prod []int) {
	t.Helper()
	r.ID, r.Class, r.CWE, r.Severity, r.Title = "x", "misconfig", "CWE-295", "medium", "t"
	r.Sources, r.Sanitizers = []string{}, []string{}
	e, err := New([]rules.Rule{r})
	if err != nil {
		t.Fatal(err)
	}
	b := []byte(src)
	fs, _, _ := e.ScanTimed(LangOf(path), path, b)
	for _, f := range fs {
		own = append(own, f.Line)
	}
	pr := e.NewProject([]string{path}, func(string) ([]byte, error) { return b, nil }, ProjectOptions{})
	for _, f := range auditPathChecked(t, e, pr, path, b) {
		prod = append(prod, f.Line)
	}
	return own, prod
}

// TestSourcelessFragmentSinks: a sink of a rule without sources may be a code
// fragment that is no call, an assignment or an option in an object literal,
// matched where it is written; with a leading ".", receiver_from applies to
// its receiver.
func TestSourcelessFragmentSinks(t *testing.T) {
	fromSession := []rules.Args{{ReceiverFrom: []string{"requests.Session(", "Session("}}}
	cases := []struct {
		name, lang, path, sink, src string
		args                        []rules.Args
		want                        []int
	}{
		{"member set to a literal", "python", "a.py", ".verify = False", "import requests\ns = requests.Session()\ns.verify = False\nok = s.verify == False\n", nil, []int{3}},
		{"member set to a constant", "python", "a.py", ".verify_mode = ssl.CERT_NONE", "import ssl\nctx = ssl.create_default_context()\nctx.verify_mode = ssl.CERT_NONE\n", nil, []int{3}},
		{"name set to a name", "python", "a.py", "ssl._create_default_https_context = ssl._create_unverified_context", "import ssl\nssl._create_default_https_context = ssl._create_unverified_context\n", nil, []int{2}},
		{"environment variable set", "js", "a.js", "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'", "process.env.NODE_TLS_REJECT_UNAUTHORIZED = \"0\";\nif (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {}\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';\n", nil, []int{1}},
		{"option in an object literal", "js", "a.js", "rejectUnauthorized: false", "const o = { rejectUnauthorized: false };\nnew W(u, 'p', { followRedirects: true, rejectUnauthorized: false });\nf({ tls: { rejectUnauthorized: false } });\ng({ rejectUnauthorized: true });\n", nil, []int{1, 2, 3}},
		{"receiver from requests.Session", "python", "a.py", ".verify = False", "import requests\ndef f():\n    s = requests.Session()\n    s.verify = False\n    return s\n", fromSession, []int{4}},
		{"receiver from an imported Session", "python", "a.py", ".verify = False", "from requests import Session\ns = Session()\ns.verify = False\n", fromSession, []int{3}},
		{"receiver of another class", "python", "a.py", ".verify = False", "import argparse\nargs = argparse.Namespace()\nargs.verify = False\n", fromSession, nil},
		{"self, not a session", "python", "a.py", ".verify = False", "class C:\n    def __init__(self):\n        self.verify = False\n", fromSession, nil},
		// Known issue (receiver_from): a receiver bound by with ... as is not followed.
		{"receiver bound by with", "python", "a.py", ".verify = False", "import requests\nwith requests.Session() as s:\n    s.verify = False\n", fromSession, nil},
	}
	for _, c := range cases {
		args := c.args
		for i := range args {
			args[i].Sinks = []string{c.sink}
		}
		own, prod := sourcelessLines(t, rules.Rule{Lang: c.lang, Sinks: []string{c.sink}, Args: args}, c.path, c.src)
		if !slices.Equal(own, c.want) || !slices.Equal(prod, c.want) {
			t.Errorf("%s: on its own %v, product path %v, want %v", c.name, own, prod, c.want)
		}
	}
}

// TestWhenAtTop: when_at = "top" takes a when fragment only as an argument
// itself or as an element or key of a literal argument, not inside what
// either holds; without it the fragment counts anywhere among the arguments.
func TestWhenAtTop(t *testing.T) {
	two := 2
	cases := []struct {
		name, lang, path, sink, when, src string
		arg                               *int
		top, any                          []int // lines with when_at = "top", and without
	}{
		{"keyword argument", "python", "a.py", "requests.post(", "verify=False", "import requests\nrequests.post(u, verify=False)\n", nil, []int{2}, []int{2}},
		{"inside a dict() argument", "python", "a.py", "requests.post(", "verify=False", "import requests\nrequests.post(u, json=dict(verify=False))\n", nil, nil, []int{2}},
		{"inside another call", "python", "a.py", "requests.get(", "verify=False", "import requests\nrequests.get(u, headers=g(a, verify=False))\n", nil, nil, []int{2}},
		{"key of an object argument", "js", "a.js", "https.request(", "rejectUnauthorized: false", "const https = require('https');\nhttps.request(u, { method: 'GET', rejectUnauthorized: false });\n", nil, []int{2}, []int{2}},
		{"key of a nested object", "js", "a.js", "https.request(", "rejectUnauthorized: false", "const https = require('https');\nhttps.request(u, { tls: { rejectUnauthorized: false } });\n", nil, nil, []int{2}},
		{"another argument than arg", "js", "a.js", "https.request(", "rejectUnauthorized: false", "const https = require('https');\nhttps.request({ rejectUnauthorized: false }, u);\n", &two, nil, []int{2}},
		{"the argument arg", "js", "a.js", "https.request(", "rejectUnauthorized: false", "const https = require('https');\nhttps.request(u, { rejectUnauthorized: false });\n", &two, []int{2}, []int{2}},
	}
	for _, c := range cases {
		for _, at := range []string{"top", ""} {
			want := c.top
			if at == "" {
				want = c.any
			}
			r := rules.Rule{Lang: c.lang, Sinks: []string{c.sink}, Args: []rules.Args{{Arg: c.arg, When: []string{c.when}, WhenAt: at}}}
			own, prod := sourcelessLines(t, r, c.path, c.src)
			if !slices.Equal(own, want) || !slices.Equal(prod, want) {
				t.Errorf("%s, when_at %q: on its own %v, product path %v, want %v", c.name, at, own, prod, want)
			}
		}
	}
}

func TestWhenAtChecked(t *testing.T) {
	for _, c := range []struct {
		a    rules.Args
		want string
	}{
		{rules.Args{When: []string{"verify=False"}, WhenAt: "start"}, `when_at "start" is not top`},
		{rules.Args{WhenAt: "top"}, "when_at needs when"},
	} {
		_, err := New([]rules.Rule{{ID: "x", Lang: "python", Class: "misconfig", CWE: "CWE-295", Severity: "medium", Title: "t", Sinks: []string{"requests.get("}, Sources: []string{}, Sanitizers: []string{}, Args: []rules.Args{c.a}}})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("args %+v: error %v, want %q", c.a, err, c.want)
		}
	}
}
