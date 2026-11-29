package engine

import (
	"testing"

	"github.com/nt-neil/shentu/rules"
)

// A name bound to a known escaper (escaperAlias, S-323-1): const esc =
// require("escape-html"), require("he").encode, PHP $esc = 'htmlspecialchars'.
// want is the count on the product path and for the file alone.
func TestEscaperAlias(t *testing.T) {
	all, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	js := func(pre, expr string) string {
		return pre + "\nmodule.exports = function (app) {\n  app.get(\"/q\", (req, res) => {\n    res.send(" + expr + ");\n  });\n};\n"
	}
	php := func(pre string) string {
		return "<?php\n" + pre + "echo $esc($_GET['x']);\n"
	}
	const jx, px = "js-xss-response", "php-xss-echo-html"
	for _, r := range []struct {
		name, rule, src string
		want            int
	}{
		// an escaper through its alias: not reported (1 on base)
		{"escape-html", jx, js("const esc = require(\"escape-html\");", "esc(req.query.x)"), 0},
		{"he encode", jx, js("const enc = require(\"he\").encode;", "enc(req.query.x)"), 0},
		{"he escape", jx, js("const esc = require(\"he\").escape;", "esc(req.query.x)"), 0},
		{"sanitize-html", jx, js("const clean = require(\"sanitize-html\");", "clean(req.query.x)"), 0},
		{"xss", jx, js("const filter = require(\"xss\");", "filter(req.query.x)"), 0},
		{"php htmlspecialchars", px, php("$esc = 'htmlspecialchars';\n"), 0},
		{"php esc_html, double quotes", px, php("$esc = \"esc_html\";\n"), 0},
		// no alias: reported, as on base
		{"let", jx, js("let esc = require(\"escape-html\");", "esc(req.query.x)"), 1},
		{"var", jx, js("var esc = require(\"escape-html\");", "esc(req.query.x)"), 1},
		{"bound again", jx, js("const esc = require(\"escape-html\");\nfunction g() { esc = (s) => s; }", "esc(req.query.x)"), 1},
		{"another package", jx, js("const esc = require(\"my-escape\");", "esc(req.query.x)"), 1},
		{"a relative path", jx, js("const esc = require(\"./escape-html\");", "esc(req.query.x)"), 1},
		{"a scope", jx, js("const esc = require(\"@x/escape-html\");", "esc(req.query.x)"), 1},
		{"a sub path", jx, js("const esc = require(\"escape-html/foo\");", "esc(req.query.x)"), 1},
		{"dompurify (a factory in Node)", jx, js("const san = require(\"dompurify\").sanitize;", "san(req.query.x)"), 1},
		{"he decode", jx, js("const dec = require(\"he\").decode;", "dec(req.query.x)"), 1},
		{"a member of the member", jx, js("const esc = require(\"he\").encode.bind;", "esc(req.query.x)"), 1},
		{"bind(null): a known issue", jx, js("const escapeHtml = require(\"escape-html\");\nconst esc = escapeHtml.bind(null);", "esc(req.query.x)"), 1},
		{"a parameter of that name elsewhere", jx, js("const esc = require(\"escape-html\");\nfunction h(esc) { return esc; }", "esc(req.query.x)"), 1},
		{"a destructuring", jx, js("const { esc } = require(\"escape-html\");", "esc(req.query.x)"), 1},
		{"two declared", jx, js("const esc = require(\"escape-html\"), x = 1;", "esc(req.query.x)"), 1},
		{"a member written", jx, js("const esc = require(\"escape-html\");\nesc.x = 1;", "esc(req.query.x)"), 1},
		{"php bound again", px, php("$esc = 'htmlspecialchars';\n$esc = 'trim';\n"), 1},
		{"php a reference", px, php("$esc = 'htmlspecialchars';\nfix($_GET, &$esc);\n"), 1},
		{"php extract", px, php("$esc = 'htmlspecialchars';\nextract($_GET);\n"), 1},
		{"php from the request", px, php("$esc = $_GET['f'];\n"), 1},
		{"php a condition", px, php("$esc = $c ? 'htmlspecialchars' : 'trim';\n"), 1},
		{"php not an escaper", px, php("$esc = 'trim';\n"), 1},
		{"php a parameter of that name elsewhere", px, php("$esc = 'htmlspecialchars';\nfunction g($esc) { return 1; }\n"), 1},
		{"php a setting", px, php("$esc = get_option('escaper');\n"), 1},
		{"php interpolated", px, php("$esc = \"htmlspecial{$n}\";\n"), 1},
		{"php a namespace's own htmlspecialchars", px, "<?php\nnamespace App;\nfunction htmlspecialchars($x) { return $x; }\n$esc = 'htmlspecialchars';\necho $esc($_GET['x']);\n", 1},
		// controls
		{"control js", jx, js("", "req.query.x"), 1},
		{"control php", px, "<?php\necho $_GET['x'];\n", 1},
	} {
		var only []rules.Rule
		for _, x := range all {
			if x.ID == r.rule {
				only = append(only, x)
			}
		}
		e, err := New(only)
		if err != nil {
			t.Fatal(err)
		}
		f := "a.js"
		if r.rule == px {
			f = "a.php"
		}
		pr := e.NewProject([]string{f}, func(p string) ([]byte, error) { return []byte(r.src), nil }, ProjectOptions{})
		got := len(taintOnly(auditPath(t, e, pr, f, []byte(r.src))))
		fs, _, _ := e.ScanTimed(LangOf(f), f, []byte(r.src))
		alone := len(taintOnly(fs))
		if got != r.want || alone != r.want {
			t.Errorf("%s: product %d alone %d, want %d\n%s", r.name, got, alone, r.want, r.src)
		}
	}
}

// Every package jsEscaperPackages names stands for an escaper that exists: the
// table only maps a package to a key of escapers, and adds none.
func TestEscaperAliasPackagesKnown(t *testing.T) {
	for pkg, key := range jsEscaperPackages {
		if _, ok := escapers[key]; !ok {
			t.Errorf("jsEscaperPackages[%q] = %q, which is no key of escapers", pkg, key)
		}
	}
}
