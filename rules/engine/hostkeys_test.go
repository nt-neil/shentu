package engine

import (
	"strings"
	"testing"

	"github.com/nt-neil/shentu/rules"
)

// host_keys: a route array literal counts by the values under the keys that
// decide the host; anything the engine cannot read as such is read whole.
func TestHostKeys(t *testing.T) {
	one := 1
	e, err := New([]rules.Rule{{
		ID: "php-test-redirect", Lang: "php", Class: "open-redirect", Severity: "medium", Title: "t",
		Sources: []string{"$_GET"}, Sinks: []string{"->redirect("},
		Args: []rules.Args{{Arg: &one, Leading: true, HostKeys: []string{"_host", "_port", "_base", "_full", "_scheme"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, call string
		want       bool
	}{
		{"a string URL", "$this->redirect($_GET['u'])", true},
		{"a route array, input in the path", "$this->redirect(['action' => 'edit', 5, $_GET['id']])", false},
		{"a route array, input in the query", "$this->redirect(['action' => 'index', '?' => ['page' => $_GET['p']]])", false},
		{"array() form", "$this->redirect(array('action' => 'edit', 5, $_GET['id']))", false},
		{"_host", "$this->redirect(['_host' => $_GET['h'], 'action' => 'index'])", true},
		{"_host in array()", "$this->redirect(array('_host' => $_GET['h']))", true},
		{"_scheme", "$this->redirect(['_scheme' => $_GET['s'], 'action' => 'index'])", true},
		{"_full written out", "$this->redirect(['_full' => true, 'action' => 'view', 5, $_GET['id']])", false},
		{"a spread", "$this->redirect(['_full' => true, ...$_GET['r']])", true},
		{"a constant key", "$this->redirect([HOST_KEY => $_GET['h']])", true},
		{"a variable key", "$this->redirect([$k => $_GET['h']])", true},
		{"a key built from strings", "$this->redirect(['_ho' . 'st' => $_GET['h']])", true},
		{"a variable holding the array", "$r = ['action' => 'edit', $_GET['id']];\n$this->redirect($r)", true},
		{"in parentheses", "$this->redirect((['action' => 'edit', 5, $_GET['id']]))", false},
		{"Yii's route first", "$this->redirect([$_GET['r'], 'id' => 1])", true},
		{"a double-quoted key", "$this->redirect([\"_host\" => $_GET['h']])", true},
		{"a key with an escape", "$this->redirect([\"\\x5fhost\" => $_GET['h']])", true},
		{"a key with an interpolation", "$this->redirect([\"_h{$s}\" => $_GET['h']])", true},
		{"a double-quoted key elsewhere", "$this->redirect([\"action\" => 'edit', 5, $_GET['id']])", false},
		{"_port", "$this->redirect(['controller' => 'Pages', '_port' => $_GET['p']])", true},
		{"_base", "$this->redirect(['controller' => 'Pages', '_base' => $_GET['b']])", true},
		{"the first value without a key, later: $route[0]", "$this->redirect(['action' => 'edit', $_GET['id']])", true},
		{"under the key 0", "$this->redirect(['id' => 5, 0 => $_GET['r']])", true},
		{"under the key '0'", "$this->redirect(['id' => 5, '0' => $_GET['r']])", true},
		{"under the key \"0\"", "$this->redirect(['id' => 5, \"0\" => $_GET['r']])", true},
		{"a number key other than 0", "$this->redirect(['id' => 5, 1 => $_GET['r']])", true},
		{"a key '1'", "$this->redirect(['id' => 5, '1' => $_GET['r']])", true},
		{"a key '00'", "$this->redirect(['id' => 5, '00' => $_GET['r']])", true},
		{"a key '-1'", "$this->redirect(['id' => 5, '-1' => $_GET['r']])", true},
		{"a key with a digit later", "$this->redirect(['id' => 5, 'a1' => $_GET['r']])", false},
	} {
		fs, err := e.Scan("php", "a.php", []byte("<?php\n"+c.call+";\n"))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if got := len(fs) > 0; got != c.want {
			t.Errorf("%s: reported %v, want %v (%v)", c.name, got, c.want, fs)
		}
	}
	for _, lang := range []string{"python", "js"} {
		if _, err := New([]rules.Rule{{ID: "x", Lang: lang, Class: "open-redirect", Severity: "medium", Title: "t", Sources: []string{"request.args"}, Sinks: []string{"redirect("},
			Args: []rules.Args{{Arg: &one, HostKeys: []string{"_host"}}}}}); err == nil {
			t.Errorf("%s with host_keys: accepted", lang)
		}
	}
	if _, err := New([]rules.Rule{{ID: "x", Lang: "php", Class: "open-redirect", Severity: "medium", Title: "t", Sources: []string{"$_GET"}, Sinks: []string{"->redirect("},
		Args: []rules.Args{{HostKeys: []string{"_host"}}}}}); err == nil || !strings.Contains(err.Error(), "host_keys") {
		t.Errorf("host_keys without arg or name: want a host_keys error, got %v", err)
	}
}
