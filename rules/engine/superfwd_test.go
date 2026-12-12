package engine

import "testing"

// In library mode, a Python override handing its parameters to the parent's
// method of the same name (def raw(self, ...): return super().raw(...)) is no
// sink of its own: nltk's CorpusReader.raw() reads corpus files. A call of the
// override elsewhere still is, and so is anything else: super() calling
// another method, a method of another name, request input outside library
// mode.
func TestSuperForward(t *testing.T) {
	plain := engineForTest(t)
	lib := engineForTest(t)
	lib.Library = true
	const rule = "python-sqli-orm-raw-query"
	cls := "from django.db import models\n\nclass M(models.Manager):\n"
	for _, c := range []struct {
		name, src string
		lib       bool
		want      bool
	}{
		{"override forwards to super", cls + "    def raw(self, raw_query, params=()):\n        return super().raw(\"SELECT * FROM t WHERE a = \" + raw_query, params)\n", true, false},
		{"nltk shape", "class CategorizedCorpusReader(CorpusReader):\n    def _resolve(self, fileids, categories):\n        return fileids or categories\n\n    def raw(self, fileids=None, categories=None):\n        return super().raw(\"SELECT * FROM t WHERE a = \" + self._resolve(fileids, categories))\n", true, false},
		// The override's callers still reach the parent's call.
		{"the override called with built SQL", cls + "    def raw(self, raw_query, params=()):\n        return super().raw(raw_query, params)\n\n    def find(self, name):\n        return self.raw(\"SELECT * FROM t WHERE a = \" + name)\n", true, true},
		{"the override called with request input", cls + "    def raw(self, raw_query, params=()):\n        return super().raw(raw_query, params)\n\ndef view(request):\n    return M().raw(\"SELECT * FROM t WHERE a = '%s'\" % request.GET['q'])\n", false, true},
		{"Manager.raw elsewhere", cls + "    def raw(self, raw_query, params=()):\n        return super().raw(raw_query, params)\n\ndef view(request):\n    return User.objects.raw(\"SELECT * FROM t WHERE a = '%s'\" % request.GET['q'])\n", false, true},
		// Not a forward of the same name.
		{"super() calling another method", cls + "    def raw(self, raw_query):\n        return super().query_raw(\"SELECT * FROM t WHERE a = \" + raw_query)\n", true, true},
		{"a method of another name", cls + "    def find(self, raw_query):\n        return super().raw(\"SELECT * FROM t WHERE a = \" + raw_query)\n", true, true},
		{"super with arguments", cls + "    def raw(self, raw_query):\n        return super(M, self).raw(\"SELECT * FROM t WHERE a = \" + raw_query)\n", true, true},
		{"another receiver", cls + "    def raw(self, raw_query):\n        return self.db.raw(\"SELECT * FROM t WHERE a = \" + raw_query)\n", true, true},
		{"a function, not a method", "def raw(raw_query):\n    return super().raw(\"SELECT * FROM t WHERE a = \" + raw_query)\n", true, true},
		{"request input outside library mode", cls + "    def raw(self, raw_query):\n        return super().raw(\"SELECT * FROM t WHERE a = '%s'\" % request.GET['q'])\n", false, true},
	} {
		e := plain
		if c.lib {
			e = lib
		}
		fs, err := e.Scan("python", "a.py", []byte(c.src))
		got := false
		for _, f := range fs {
			if f.RuleID == rule {
				got = true
			}
		}
		if err != nil || got != c.want {
			t.Errorf("%s: reported %v (err %v), want %v", c.name, got, err, c.want)
		}
	}
}
