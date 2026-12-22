package engine

import "testing"

func TestBoundKeys(t *testing.T) {
	m := engineForTest(t)
	w := func(body string) string {
		return "<?php\nclass C {\n  function f($q) {\n    $in = $_GET['q'];\n" + body + "\n  }\n}\n"
	}
	for _, c := range []struct {
		name, body string
		want       bool
	}{
		{"safe literal", "    return $q->where(['status' => $in]);", false},
		{"safe var", "    $c = ['Posts.status' => 1];\n    $c['Posts.title LIKE'] = '%' . $in . '%';\n    return $q->where($c);", false},
		{"safe array()", "    $c = array('id' => $in, 'x >=' => 3);\n    return $q->where($c);", false},
		{"key from request", "    $c = [$in => 1];\n    return $q->where($c);", true},
		{"key variable in literal", "    $k = $in;\n    $c = ['a' => 1, $k => 2];\n    return $q->where($c);", true},
		{"sql string", "    $c = 'title = ' . $in;\n    return $q->where($c);", true},
		{"unkeyed raw", "    $c = ['title = ' . $in];\n    return $q->where($c);", true},
		{"yii operator", "    $c = ['like', 'name', $in];\n    return $q->where($c);", true},
		{"raw expression", "    $c = ['a' => new Expression('x = ' . $in)];\n    return $q->where($c);", true},
		{"array_merge", "    $c = array_merge(['a' => 1], $_GET);\n    return $q->where($c);", true},
		{"array_merge lit", "    $c = array_merge(['a' => 1], ['b' => $in]);\n    return $q->where($c);", true},
		{"nested OR", "    $c = ['OR' => ['t LIKE ' . $in]];\n    return $q->where($c);", true},
		{"nested OR write", "    $c = [];\n    $c['OR'] = ['t LIKE ' . $in];\n    return $q->where($c);", true},
		{"append", "    $c = ['a' => 1];\n    $c[] = 'x = ' . $in;\n    return $q->where($c);", true},
		{"addCondition joins values as SQL", "    $c = ['a' => 'x = ' . $in];\n    return $q->addCondition($c);", true},
		{"expression object in a variable", "    $e = new Expression('x = ' . $in);\n    $c = ['a' => $e];\n    return $q->where($c);", true},
		{"expression call in a variable", "    $e = $q->newExpr('x = ' . $in);\n    $c = [];\n    $c['a'] = $e;\n    return $q->where($c);", true},
		{"literal continued on the next line", "    $c = ['a' => 1]\n        + $_GET;\n    return $q->where($c);", true},
		{"value continued on the next line", "    $c = ['a' => 1];\n    $c['b'] = 'x'\n        . $in;\n    return $q->where($c);", false},
		{"param", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			src := w(c.body)
			if c.name == "param" {
				src = "<?php\nclass C {\n  function f($q, $c) {\n    return $q->where($c);\n  }\n  function g($q) {\n    $this->f($q, ['a' => $_GET['q']]);\n  }\n}\n"
			}
			path := "a.php"
			pr := m.NewProject([]string{path}, func(string) ([]byte, error) { return []byte(src), nil }, ProjectOptions{})
			got := false
			for _, f := range taintOnly(auditPath(t, m, pr, path, []byte(src))) {
				if f.RuleID == "php-sqli-yii-query" {
					got = true
				}
			}
			if got != c.want {
				t.Errorf("yii reported %v, want %v\n%s", got, c.want, src)
			}
		})
	}
}
