package engine

import (
	"testing"

	"github.com/nt-neil/shentu/rules"
)

// S-446-5: named_all reads PHP's named arguments; a rule of another language
// with it is refused at load, not left to do nothing.
func TestNamedAllPHPOnly(t *testing.T) {
	one := 1
	rule := func(lang string) []rules.Rule {
		return []rules.Rule{{ID: "x", Lang: lang, Class: "open-redirect", Severity: "medium", Title: "t", Sources: []string{"$_GET"}, Sinks: []string{"redirect("},
			Args: []rules.Args{{Arg: &one, NamedAll: true}}}}
	}
	if _, err := New(rule("php")); err != nil {
		t.Errorf("php: %v", err)
	}
	for _, lang := range []string{"python", "js", "go"} {
		if _, err := New(rule(lang)); err == nil {
			t.Errorf("%s with named_all: accepted", lang)
		}
	}
}
