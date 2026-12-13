package engine

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
)

// Library mode reports input embedded in a larger string. A helper with no
// source, sink or sanitizer of the rule used to be left without a summary, and
// its result was taken as the argument as is: SQL built from a parameter by a
// helper and handed to the sink was never reported.
func TestLibraryHelperEmbeds(t *testing.T) {
	lib := engineForTest(t)
	lib.Library = true
	P := "<?php\nclass Q {\n  public function find($id) { return $this->db->query($this->buildWhere($id)); }\n"
	B := "<?php\nclass Q {\n  public function find($id) { return $this->db->query($this->h(\"SELECT * FROM t WHERE id = \" . $id)); }\n"
	cases := []struct {
		name, src string
		want      int
	}{
		{"helper interpolates", P + "  private function buildWhere($id) { return \"SELECT * FROM t WHERE id = $id\"; }\n}\n", 3},
		{"helper concatenates", P + "  private function buildWhere($id) { return 'SELECT * FROM t WHERE id = ' . $id; }\n}\n", 3},
		{"helper sprintf", P + "  private function buildWhere($id) { return sprintf('SELECT * FROM t WHERE id = %s', $id); }\n}\n", 3},
		{"helper implode", P + "  private function buildWhere($id) { return 'SELECT * FROM t WHERE ' . implode(' AND ', [$id, 'a = 1']); }\n}\n", 3},
		{"helper array then string", P + "  private function buildWhere($id) { $p = ['SELECT * FROM t WHERE id =', $id]; return implode(' ', $p); }\n}\n", 3},
		{"two helpers", P + "  private function buildWhere($id) { return 'SELECT * FROM t WHERE ' . $this->cond($id); }\n  private function cond($id) { return \"id = $id\"; }\n}\n", 3},
		{"helper reassigns, then returns", P + "  private function buildWhere($id) { $s = 'SELECT * FROM t'; $s .= \" WHERE id = $id\"; return $s; }\n}\n", 3},
		{"helper with an unrelated call", P + "  private function buildWhere($id) { intval(0); return \"SELECT * FROM t WHERE id = $id\"; }\n}\n", 3},
		{"helper returns a count", P + "  private function buildWhere($id) { return count($id); }\n}\n", 0},
		{"helper returns a constant", P + "  private function buildWhere($id) { return 'SELECT * FROM t'; }\n}\n", 0},
		{"helper casts", P + "  private function buildWhere($id) { return (int) $id; }\n}\n", 0},
		{"helper returns the argument as is", P + "  private function buildWhere($id) { return $id; }\n}\n", 0},
		// Only a parameter built into the string as it is counts: a call around it is the helper's business.
		{"helper quotes an escaped argument", P + "  private function buildWhere($id) { return \"'\" . addslashes($id) . \"'\"; }\n}\n", 0},
		{"helper uses the argument as the format", P + "  private function buildWhere($id) { return sprintf($id, 1); }\n}\n", 0},
		{"helper returns an element of the argument", P + "  private function buildWhere($id) { return 'SELECT * FROM t WHERE id = ' . $id['v']; }\n}\n", 3},
		{"helper copies the argument, then builds", P + "  private function buildWhere($id) { $v = $id; return \"SELECT * FROM t WHERE id = $v\"; }\n}\n", 3},
		// The caller builds the string; a helper that tidies it gives it back (N-480-1).
		{"caller builds, helper trims", B + "  private function h($s) { return trim($s); }\n}\n", 3},
		{"caller builds, helper trims a trailing semicolon", B + "  private function h($s) { return rtrim($s, ';'); }\n}\n", 3},
		{"caller builds, helper squeezes spaces", B + "  private function h($s) { return preg_replace('/ +/', ' ', $s); }\n}\n", 3},
		{"caller builds, helper replaces a prefix", B + "  private function h($s) { return str_replace('#__', $this->prefix, $s); }\n}\n", 3},
		{"caller builds, helper casts to string", B + "  private function h($s) { return (string) $s; }\n}\n", 3},
		{"caller builds, helper defaults with ??", B + "  private function h($s) { return $s ?? ''; }\n}\n", 3},
		{"caller builds, helper defaults with ?:", B + "  private function h($s) { return $s ?: ''; }\n}\n", 3},
		{"caller builds, helper returns it in a branch", B + "  private function h($s) { return is_string($s) ? $s : ''; }\n}\n", 3},
		{"caller builds, helper returns another helper's argument as is", B + "  private function h($s) { return $this->g($s); }\n  private function g($s) { return $s; }\n}\n", 3},
		{"caller builds, helper trims into a local", B + "  private function h($s) { $s = trim($s); return $s; }\n}\n", 3},
		// An argument by name is looked up only if the callee says so; a nested function that names it may give it back (N-480-2, N-480-3).
		{"caller builds, helper trims by name", B + "  private function h($s) { return trim(string: $s); }\n}\n", 3},
		{"caller builds, helper replaces a prefix by name", B + "  private function h($s) { return str_replace(search: '#__', replace: 'p_', subject: $s); }\n}\n", 3},
		{"caller builds, helper returns it from a closure", B + "  private function h($s) { $f = function() use ($s) { return $s; }; return $f(); }\n}\n", 3},
		{"caller builds, helper returns it from an arrow function", B + "  private function h($s) { return (fn() => $s)(); }\n}\n", 3},
		{"caller builds, helper looks it up", B + "  private function h($s) { return $this->map[$s]; }\n}\n", 0},
		// A parameter the helper assigns to or iterates over is built into the result as far as the summary knows (N-480-4, fail closed).
		{"helper reassigns the parameter with itself", P + "  private function buildWhere($id) { $id = sprintf('SELECT * FROM t WHERE id = %s', $id); return $id; }\n}\n", 3},
		{"helper appends to the parameter", P + "  private function buildWhere($id) { $id .= ' LIMIT 1'; return $id; }\n}\n", 3},
		{"helper appends each element", P + "  private function buildWhere($ids) { $b = 'SELECT * FROM t WHERE 1'; foreach ($ids as $v) { $b .= ' OR id = ' . $v; } return $b; }\n}\n", 3},
		{"helper appends each key", P + "  private function buildWhere($ids) { $b = 'SELECT * FROM t WHERE 1'; foreach ($ids as $k => $v) { $b .= ' OR ' . $k; } return $b; }\n}\n", 3},
		{"helper destructures into the parameter", P + "  private function buildWhere($id) { list($a, $id) = [1, 'SELECT * FROM t WHERE id = ' . $id]; return $id; }\n}\n", 3},
	}
	other := []struct {
		name, lang, src string
		want            int
	}{
		{"python helper formats", "python", "def find(kind):\n    cursor.execute(build(kind))\n\ndef build(kind):\n    return \"SELECT * FROM t WHERE k = '%s'\" % kind\n", 2},
		{"python helper returns a length", "python", "def find(kind):\n    cursor.execute(build(kind))\n\ndef build(kind):\n    return len(kind)\n", 0},
		{"js helper builds code", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  return 'with (' + v + ') { return 1 }'\n}\n", 2},
		{"python helper uses the argument as the format", "python", "def find(kind):\n    cursor.execute(build(kind))\n\ndef build(kind):\n    return kind % ('a',)\n", 0},
		{"python helper looks up from a string it builds", "python", "def find(kind):\n    cursor.execute(build(kind))\n\ndef build(kind):\n    return registry.lookup('k_' + kind)\n", 0},
		{"python helper returns a tuple", "python", "def find(kind):\n    sql, p = build(kind)\n    cursor.execute(sql, p)\n\ndef build(kind):\n    return ('SELECT * FROM t WHERE k = %s', kind)\n", 0},
		// A call on the argument is not shown to be a lookup: the quoted name counts (fail closed).
		{"python helper quotes a replaced argument", "python", "def find(kind):\n    _run(kind)\n\ndef _run(kind):\n    cursor.execute('SELECT * FROM ' + quote(kind))\n\ndef quote(s):\n    return '\"' + s.replace('\"', '\"\"') + '\"'\n", 5},
		{"python helper joins the argument", "python", "def find(cols):\n    cursor.execute(build(cols))\n\ndef build(cols):\n    return 'SELECT ' + ', '.join(cols) + ' FROM t'\n", 2},
		{"js helper joins a mapped argument", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  return 'return [' + v.map((c) => '\"' + c + '\"').join(', ') + ']'\n}\n", 2},
		{"js helper joins a mapped argument in a template", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  return `return [${v === undefined ? '' : v.map((c) => `\"${c}\"`).join(', ')}]`\n}\n", 2},
		{"python caller builds, helper strips", "python", "def find(kind):\n    cursor.execute(h('SELECT * FROM t WHERE k = ' + kind))\n\ndef h(s):\n    return s.strip()\n", 2},
		{"python caller builds, helper casts to str", "python", "def find(kind):\n    cursor.execute(h('SELECT * FROM t WHERE k = ' + kind))\n\ndef h(s):\n    return str(s)\n", 2},
		{"js caller builds, helper trims", "js", "function template(v) {\n  return Function('obj', h('return ' + v))\n}\nfunction h(s) {\n  return s.trim()\n}\n", 2},
		{"js caller builds, helper casts to String", "js", "function template(v) {\n  return Function('obj', h('return ' + v))\n}\nfunction h(s) {\n  return String(s)\n}\n", 2},
		{"python caller builds, helper substitutes by name", "python", "import re\n\ndef find(kind):\n    cursor.execute(h('SELECT * FROM t WHERE k = ' + kind))\n\ndef h(s):\n    return re.sub(r'\\s+', ' ', string=s)\n", 4},
		{"python caller builds, helper returns it from a nested def", "python", "def find(kind):\n    cursor.execute(h('SELECT * FROM t WHERE k = ' + kind))\n\ndef h(s):\n    def inner():\n        return s\n    return inner()\n", 2},
		{"js caller builds, helper returns it from a nested function", "js", "function template(v) {\n  return Function('obj', h('return ' + v))\n}\nfunction h(s) {\n  function inner() { return s }\n  return inner()\n}\n", 2},
		{"python helper appends each element", "python", "def find(kind):\n    cursor.execute(build(kind))\n\ndef build(kinds):\n    s = 'SELECT * FROM t WHERE 1'\n    for k in kinds:\n        s += ' OR k = ' + k\n    return s\n", 2},
		{"python helper joins a comprehension over it", "python", "def find(kind):\n    cursor.execute(build(kind))\n\ndef build(kinds):\n    return 'SELECT * FROM t WHERE ' + ' OR '.join(['k = ' + k for k in kinds])\n", 2},
		{"js helper maps over it", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  const parts = v.map((c) => c + ',')\n  return 'return [' + parts + ']'\n}\n", 2},
		{"php helper references the parameter", "php", "<?php\nclass Q {\n  public function find($id) { return $this->db->query($this->buildWhere($id)); }\n  private function buildWhere($id) { $r = &$id; $r = 'SELECT * FROM t WHERE id = ' . $r; return $id; }\n}\n", 3},
		{"js helper appends each element", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  let s = 'return ['\n  for (const c of v) { s += c + ',' }\n  return s\n}\n", 2},
		{"js helper calls a method on the argument", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  return 'return ' + v.trim()\n}\n", 0},
	}
	other = append(other, libIterRows...)
	other = append(other, libCopyRows...)
	other = append(other, libSpreadRows...)
	for _, c := range other {
		fs, _ := lib.Scan(c.lang, "f", []byte(c.src))
		got := 0
		if len(fs) > 0 {
			got = fs[0].Line
		}
		if got != c.want {
			t.Errorf("%s: reported line %d, want %d (%+v)", c.name, got, c.want, fs)
		}
	}
	for _, c := range cases {
		fs, err := lib.Scan("php", "f", []byte(c.src))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		got := 0
		for _, f := range fs {
			if f.RuleID == "php-sqli-string-concat" || got == 0 {
				got = f.Line
			}
		}
		if got != c.want {
			t.Errorf("%s: reported line %d, want %d (%+v)", c.name, got, c.want, fs)
		}
	}
}

// libIterRows: a helper going over its parameter by a chained call (Object.keys,
// Array.from), by index, or with reduce / itertools: the caller's string stays
// built in (library mode only; TestLibraryIterUsualMode keeps the usual mode).
var libIterRows = []struct {
	name, lang, src string
	want            int
}{
	{"js helper appends its keys", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  let s = 'return ['\n  Object.keys(v).forEach((c) => { s += c + ',' })\n  return s\n}\n", 2},
	{"js helper maps over a copy", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  const parts = Array.from(v).map((c) => c + ',')\n  return 'return [' + parts + ']'\n}\n", 2},
	{"js helper appends by index", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  let s = 'return ['\n  for (let i = 0; i < v.length; i++) { s += v[i] + ',' }\n  return s\n}\n", 2},
	{"php helper appends by index", "php", "<?php\nclass Q {\n  public function find($id) { return $this->db->query($this->buildWhere($id)); }\n  private function buildWhere($ids) { $s = 'SELECT * FROM t WHERE 1'; for ($i = 0; isset($ids[$i]); $i++) { $s .= ' OR id = ' . $ids[$i]; } return $s; }\n}\n", 3},
	{"python helper reduces it", "python", "import functools\n\ndef find(kind):\n    cursor.execute(build(kind))\n\ndef build(kinds):\n    return functools.reduce(lambda s, k: s + ' OR k = ' + k, kinds, 'SELECT * FROM t WHERE 1')\n", 4},
	{"python helper reduces it (imported)", "python", "from functools import reduce\n\ndef find(kind):\n    cursor.execute(build(kind))\n\ndef build(kinds):\n    return reduce(lambda s, k: s + ' OR k = ' + k, kinds, 'SELECT * FROM t WHERE 1')\n", 4},
	{"python helper chains it", "python", "import itertools\n\ndef find(kind):\n    cursor.execute(build(kind))\n\ndef build(kinds):\n    return 'SELECT * FROM t WHERE k IN (' + ', '.join(itertools.chain(['0'], kinds)) + ')'\n", 4},
}

// libCopyRows: a JS helper that only defaults its parameter (p = p || {})
// gives it back; anything more, or a copy by name, still counts as built in
// (library mode only; TestLibraryIterUsualMode keeps the usual mode).
var libCopyRows = []struct {
	name, lang, src string
	want            int
}{
	{"js helper defaults it to an empty object", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  v = v || {}\n  return v\n}\n", 0},
	{"js helper defaults it to an empty array", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  v = v || []\n  return v\n}\n", 0},
	{"js helper spreads it with a bundler helper by name", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  v = __spreadValues({}, v)\n  return v\n}\n", 2},
	{"js helper defaults it, then lodash deep-copies it", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  v = v || {}\n  return _.cloneDeepWith(v, (e) => {\n    if (typeof e === \"object\") {\n      return e\n    }\n  })\n}\n", 0},
	{"js helper defaults it to a name", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  v = v || defaults\n  return v\n}\n", 2},
	{"js helper defaults it to an object with fields", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  v = v || { raw: true }\n  return v\n}\n", 2},
	{"js helper sets it from another name", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  v = other || {}\n  return v\n}\n", 2},
	{"js helper spreads it with fields", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  v = __spreadValues({ raw: true }, v)\n  return v\n}\n", 2},
	{"js helper spreads it with another argument", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  v = __spreadValues({}, v, extra)\n  return v\n}\n", 2},
	{"js helper spreads a field of it", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  v = __spreadValues({}, v.where)\n  return v\n}\n", 2},
	{"js helper deep-copies it by name", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  v = Utils.cloneDeep(v)\n  return v\n}\n", 2},
	{"js helper spreads it into an object", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  v = { ...v }\n  return v\n}\n", 2},
	{"python helper defaults it", "python", "import copy\n\ndef find(kind):\n    cursor.execute(build(kind))\n\ndef build(kind):\n    kind = kind or {}\n    return kind\n", 4},
	{"python helper copies it", "python", "import copy\n\ndef find(kind):\n    cursor.execute(build(kind))\n\ndef build(kind):\n    kind = copy.deepcopy(kind)\n    return kind\n", 4},
}

// libSpreadPrelude is a bundler's (esbuild) object spread helpers, as it writes
// them at the top of each file: __spreadValues copies b into a key by key.
const libSpreadPrelude = "var __defProp = Object.defineProperty;\n" +
	"var __defProps = Object.defineProperties;\n" +
	"var __getOwnPropDescs = Object.getOwnPropertyDescriptors;\n" +
	"var __getOwnPropSymbols = Object.getOwnPropertySymbols;\n" +
	"var __hasOwnProp = Object.prototype.hasOwnProperty;\n" +
	"var __propIsEnum = Object.prototype.propertyIsEnumerable;\n" +
	"var __defNormalProp = (obj, key, value) => key in obj ? __defProp(obj, key, { enumerable: true, configurable: true, writable: true, value }) : obj[key] = value;\n" +
	"var __spreadValues = (a, b) => {\n" +
	"  for (var prop in b || (b = {}))\n" +
	"    if (__hasOwnProp.call(b, prop))\n" +
	"      __defNormalProp(a, prop, b[prop]);\n" +
	"  if (__getOwnPropSymbols)\n" +
	"    for (var prop of __getOwnPropSymbols(b)) {\n" +
	"      if (__propIsEnum.call(b, prop))\n" +
	"        __defNormalProp(a, prop, b[prop]);\n" +
	"    }\n" +
	"  return a;\n" +
	"};\n" +
	"var __spreadProps = (a, b) => __defProps(a, __getOwnPropDescs(b));\n"

// libSpreadRows: a function that only copies its parameter key by key into the
// object it returns (libCopied) gives back a copy: not built into a string, but
// carrying the input, so a caller that joins it into a string is reported.
// Anything else in the loops or the function, or a name the file does not
// resolve, still counts as built in (library mode only; TestLibraryIterUsualMode
// keeps the usual mode).
var libSpreadRows = []struct {
	name, lang, src string
	want            int
}{
	{"js bundler spread copies it", "js", libSpreadPrelude + "function template(v) {\n  return Function('obj', __spreadValues({}, v))\n}\n", 0},
	{"js bundler spread copies it, then constant fields", "js", libSpreadPrelude + "function template(v) {\n  return Function('obj', __spreadProps(__spreadValues({}, v), { raw: true }))\n}\n", 0},
	{"js loop copies it into an object", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  const o = {}\n  for (const k in v) if (v.hasOwnProperty(k)) o[k] = v[k]\n  return o\n}\n", 0},
	{"js bundler spread copy joined into a string", "js", libSpreadPrelude + "function template(v) {\n  return Function('obj', 'return ' + __spreadValues({}, v))\n}\n", 21},
	{"js bundler spread copy's field joined into a string", "js", libSpreadPrelude + "function template(v) {\n  return Function('obj', 'return ' + __spreadValues({}, v).where)\n}\n", 21},
	{"js bundler spread, then a field joined from it", "js", libSpreadPrelude + "function template(v) {\n  return Function('obj', __spreadProps(__spreadValues({}, v), { raw: 'x' + v.y }))\n}\n", 21},
	{"js bundler spread assigned back to it", "js", libSpreadPrelude + "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  v = __spreadValues({}, v)\n  return v\n}\n", 21},
	{"js bundler spread whose second loop pushes", "js", strings.Replace(libSpreadPrelude, "        __defNormalProp(a, prop, b[prop]);\n", "        a.list.push(b[prop]);\n", 1) + "function template(v) {\n  return Function('obj', __spreadValues({}, v))\n}\n", 21},
	{"js bundler spread whose setter builds a string", "js", strings.Replace(libSpreadPrelude, ": obj[key] = value;", ": obj[key] = 'x' + value;", 1) + "function template(v) {\n  return Function('obj', __spreadValues({}, v))\n}\n", 21},
	{"js loop copy joined into a string", "js", "function template(v) {\n  return Function('obj', 'return ' + body(v).x)\n}\nfunction body(v) {\n  const o = {}\n  for (const k in v) o[k] = v[k]\n  return o\n}\n", 2},
	{"js loop guarded by a name the file does not set", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  const o = {}\n  for (const k in v) if (has.call(v, k)) o[k] = v[k]\n  return o\n}\n", 2},
	{"js loop copies it, then returns it", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  const o = {}\n  for (const k in v) o[k] = v[k]\n  return v\n}\n", 2},
	{"js loop pushes its values", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  const o = []\n  for (const k in v) o.push(v[k])\n  return o.join(',')\n}\n", 2},
	{"js loop joins its keys", "js", "function template(v) {\n  return Function('obj', body(v))\n}\nfunction body(v) {\n  let s = ''\n  for (const k in v) s += k\n  return s\n}\n", 2},
}

// A project scanned in library mode and in the usual mode (either order) gives
// the usual mode the findings it gives on its own: library mode works out
// summaries the usual mode leaves to the default, and they are kept apart.
func TestLibraryModeKeepsProjectModes(t *testing.T) {
	files := map[string]string{
		// pick returns its second argument: its summary makes $_GET['x'] drop out, the
		// default (no summary, as the usual mode leaves it) keeps it.
		"app/c.php": "<?php\nfunction show($db) {\n    $db->query('SELECT * FROM t WHERE c = ' . pick($_GET['x'], 'id'));\n}\n",
		"app/h.php": "<?php\nfunction pick($a, $b) {\n    return $b;\n}\n",
	}
	read := func(p string) ([]byte, error) { return []byte(files[p]), nil }
	paths := []string{"app/c.php", "app/h.php"}
	scan := func(e *Engine, pr *Project) string {
		var out []string
		for _, p := range paths {
			// the pass that follows calls through the project, where its summaries are kept
			part, err := pr.ScanCallsPart(p, []byte(files[p]), nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range part.Found {
				out = append(out, fmt.Sprintf("%s %s:%d", f.RuleID, f.Path, f.Line))
			}
		}
		sort.Strings(out)
		return strings.Join(out, "\n")
	}
	e := engineForTest(t)
	alone := scan(e, e.NewProject(paths, read, ProjectOptions{}))
	if alone == "" {
		t.Fatal("the usual mode reports nothing: the fixture no longer tells the modes apart")
	}
	pr := e.NewProject(paths, read, ProjectOptions{})
	e.Library = true
	scan(e, pr)
	e.Library = false
	if got := scan(e, pr); got != alone {
		t.Errorf("usual mode after library mode on the same project:\n%s\nwant:\n%s", got, alone)
	}
	pr = e.NewProject(paths, read, ProjectOptions{})
	scan(e, pr)
	e.Library = true
	lib := scan(e, pr)
	e.Library = false
	if got := scan(e, pr); got != alone {
		t.Errorf("usual mode after usual then library mode:\n%s\nwant:\n%s", got, alone)
	}
	e2 := engineForTest(t)
	e2.Library = true
	if want := scan(e2, e2.NewProject(paths, read, ProjectOptions{})); lib != want {
		t.Errorf("library mode after the usual mode on the same project:\n%s\nwant:\n%s", lib, want)
	}
}

// The usual mode reports libIterRows and libCopyRows as before library mode
// counted them.
func TestLibraryIterUsualMode(t *testing.T) {
	e := engineForTest(t)
	want := map[string]int{}
	for _, c := range slices.Concat(libIterRows, libCopyRows, libSpreadRows) {
		fs, _ := e.Scan(c.lang, "f", []byte(c.src))
		got := 0
		if len(fs) > 0 {
			got = fs[0].Line
		}
		if got != want[c.name] {
			t.Errorf("%s: usual mode reported line %d, want %d (%+v)", c.name, got, want[c.name], fs)
		}
	}
}
