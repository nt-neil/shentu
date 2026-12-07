package engine

import (
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Stop is where a flow of input was stopped on its way to a sink, as the
// project's calls pass saw it: a sanitizer the value went through, or a check
// it passed. AnnotateChecked marks a finding of the file on its own with one
// (Finding.CheckedBy): a check seen across files, for the reader to confirm.
// No finding is left out for it.
type Stop struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Rule string `json:"rule"`
	Kind string `json:"kind"` // "sanitizer" or "check"
	What string `json:"what"` // the rule's sanitizer pattern, or the check's text
}

// Evidence is a sink line of the file the calls pass reached only with values
// a Stop made clean.
type Evidence struct {
	Rule string `json:"rule"`
	Path string `json:"path"`
	Line int    `json:"line"`
	By   Stop   `json:"by"`
}

// stopAt records a stop at line of the analysed file and returns its number
// (0: none recorded, outside a project). A sanitizer whose name the project
// may bind to something else (sanitizerShadowed) is no stop.
func (a *analysis) stopAt(line int, kind, what string) int32 {
	if a.proj == nil {
		return 0
	}
	p := a.proj
	s := Stop{Path: a.file, Line: line, Rule: a.r.rule.ID, Kind: kind, What: what}
	if n, ok := p.stopIdx[s]; ok {
		return n
	}
	if p.stopIdx == nil {
		p.stopIdx = map[Stop]int32{}
	}
	p.stops = append(p.stops, s)
	n := int32(len(p.stops))
	p.stopIdx[s] = n
	return n
}

// evidence records that the sink at l was reached only by values stop made
// clean (the first stop seen holds).
func (a *analysis) evidence(l loc, stop int32) {
	if a.proj == nil || stop == 0 || a.proj.evid == nil {
		return
	}
	k := a.r.rule.ID + "\x00" + l.path + "\x00" + strconv.Itoa(l.line)
	if _, ok := a.proj.evid[k]; !ok {
		a.proj.evid[k] = stop
	}
}

// evidenceOf lists the evidence the last calls pass recorded at the sinks of
// path.
func (p *Project) evidenceOf(path string) []Evidence {
	var out []Evidence
	for _, k := range slices.Sorted(maps.Keys(p.evid)) {
		n := p.evid[k]
		rule, rest, _ := strings.Cut(k, "\x00")
		i := strings.LastIndexByte(rest, 0)
		if i < 0 || rest[:i] != path || n <= 0 || int(n) > len(p.stops) {
			continue
		}
		line, _ := strconv.Atoi(rest[i+1:])
		out = append(out, Evidence{Rule: rule, Path: path, Line: line, By: p.stops[n-1]})
	}
	return out
}

// firstStop is the stop of a value made of two: the first one known.
func firstStop(x, y int32) int32 {
	if x != 0 {
		return x
	}
	return y
}

// sanitizerStop is the Stop of a sanitizer call at t[i:end] (pattern s, its
// "(" at open, -1 for a cast): one, when what it is given holds input and its
// name surely is the sanitizer's; the operand's own stop when it holds none.
func (a *analysis) sanitizerStop(st state, t []Token, i, end int, s *pat, open int) int32 {
	if a.proj == nil {
		return 0
	}
	var operand []Token
	if open >= 0 {
		if c := closeOf(t, open); c > open {
			operand = t[open+1 : c]
		}
	} else if i+len(s.toks) < end {
		operand = t[i+len(s.toks) : end]
	}
	ov, ok := a.peek(st, operand)
	if !ok {
		return 0
	}
	if !ov.taint {
		return ov.stop
	}
	if a.sanitizerShadowed(t, i, s) != notShadowed {
		return 0 // not surely the sanitizer the rule means (unknown counts here): no mark
	}
	return a.stopAt(t[i].Line, "sanitizer", s.raw)
}

// peek reads whether tokens hold input, a second time and for a Stop only:
// with no summaries and no project (a call in them is read as an unknown
// call, none is worked out or followed into another file), and on a copy of
// the budget, so the second look changes no summary, cap, cut or result of
// the scan.
func (a *analysis) peek(st state, toks []Token) (val, bool) {
	for _, tk := range toks {
		if tk.Kind == Func {
			return val{}, false // a function literal: its body is not read here
		}
	}
	b, sc, proj := a.b, a.sc, a.proj
	if b != nil {
		c := *b
		c.charged = nil
		a.b = &c
	}
	a.sc, a.proj = nil, nil
	v := a.anyOf(st, splitTop(toks, isComma), false)
	a.b, a.sc, a.proj = b, sc, proj
	return v, true
}

// checkStop is the Stop of a check (cond) that made input clean: none when a
// built-in predicate it calls (startsWith, strpos, in_array: predicates) may
// be bound to something else in the project. A validator of the project's own
// is read from its code (its summary).
func (a *analysis) checkStop(cond []Token) int32 {
	if a.proj == nil {
		return 0
	}
	for j := 0; j+1 < len(cond); j++ {
		if cond[j].Kind == Ident && cond[j+1].op("(") && predicates[cond[j].Text] && a.predicateShadowed(cond[j].Text) {
			return 0
		}
	}
	var b strings.Builder
	for j, tk := range cond {
		if j > 0 && !tight(cond[j-1], tk) {
			b.WriteByte(' ')
		}
		text := tk.Text
		if tk.Kind == Str {
			q := "\""
			if tk.Flags&flagPHPSingle != 0 {
				q = "'"
			}
			text = q + text + q
		}
		b.WriteString(text)
		if b.Len() > 80 {
			break
		}
	}
	what := b.String()
	if len(what) > 80 {
		what = what[:80] + "..."
	}
	return a.stopAt(cond[0].Line, "check", what)
}

// tight reports whether no space goes between two tokens of a check's text:
// around ., ->, ::, after ( [ ! and before ) ] , (path.relative(b, x).startsWith("..")).
func tight(prev, tk Token) bool {
	switch {
	case tk.op(".") || tk.op("->") || tk.op("::") || tk.op("?.") || tk.op(")") || tk.op("]") || tk.op(",") || tk.op("("):
		return true
	case prev.op(".") || prev.op("->") || prev.op("::") || prev.op("?.") || prev.op("(") || prev.op("[") || prev.op("!"):
		return true
	}
	return false
}

// sanitizerShadowed reports whether the sanitizer matched at t[i] may not be
// the one the rule means (N-SD-4): its name, or the object it is called on,
// is bound by the project itself.
func (a *analysis) sanitizerShadowed(t []Token, i int, s *pat) shadowState {
	// the function the pattern calls: the name before its first "(", not
	// an argument it spells out (url.parse(req.url: parse, on url)
	name, recv := "", ""
	end := len(s.toks)
	for k, tk := range s.toks {
		if tk.op("(") {
			end = k
			break
		}
	}
	for k := end - 1; k >= 0; k-- {
		if s.toks[k].Kind == Ident || s.toks[k].Kind == Var {
			name = s.toks[k].Text
			if k >= 2 && (s.toks[k-1].op(".") || s.toks[k-1].op("->") || s.toks[k-1].op("::")) && s.toks[k-2].Kind == Ident {
				recv = s.toks[k-2].Text
			}
			break
		}
	}
	if name == "" {
		return notShadowed // a cast or an operator: (int), typeof
	}
	return a.nameShadowed(t, i, name, recv)
}

// nameShadowed reports whether a call of name at t[i] may reach something the
// file or the project binds to that name instead of the sanitizer or built-in
// the rule means: such a match is no sanitizer (sanitizerAt) and no Stop.
// The call's own receiver counts (x.name(...), A::name(...)), else the
// pattern's (recv). Read as an allowlist of the occurrences in the file: of
// the name, a call or its import under the same name from a module outside
// the project (from m import name, const { name } = require('m'), import {
// name } from 'm'), which matters only for a call with no receiver; of the
// receiver, a member read, a part of a dotted name, or its import. Any other
// occurrence (a definition, a parameter, an assignment, a loop target, a key,
// a string), a file binding names dynamically (dynamicBinds), a name written
// as a member (x.name =, String.prototype.name =) anywhere in the project (in
// the file alone: in the file), or an import from the project or under
// another name: shadowed. PHP: \name(...) is the global function; an
// unqualified call in a file that declares a namespace is shadowed when a
// function of that name is declared in any namespace (of the project, or of
// the file alone).
func (a *analysis) nameShadowed(t []Token, i int, name, recv string) shadowState {
	if i >= 1 && a.php && t[i-1].op(`\`) && !(i >= 2 && t[i-2].Kind == Ident) {
		return notShadowed // \basename(): PHP's own
	}
	if i >= 2 && (t[i-1].op(".") || t[i-1].op("->") || t[i-1].op("::")) && t[i-2].Kind == Ident {
		recv = t[i-2].Text // the call's own receiver
	}
	return a.nameShadowedAs(name, recv)
}

// moduleSanitizerAt matches, at the "." of a member call in a value's chain
// (t[j]), a sanitizer the rule writes as a bare name called on a module the
// file imports from outside the project (werkzeug.utils.secure_filename(x)),
// when that name is not shadowed: where its call ends.
func (a *analysis) moduleSanitizerAt(t []Token, j int) (int, bool) {
	if a.php || a.raw || j+2 >= len(t) || !t[j].op(".") || t[j+1].Kind != Ident || !t[j+2].op("(") {
		return 0, false
	}
	for _, s := range a.r.sanitizers {
		if s.member || len(s.toks) != 2 || s.toks[0].Kind != Ident || !s.at(t, j+1, false) {
			continue // a bare name and its "(" only: secure_filename(
		}
		mod, ok := a.importedModuleCall(t, j+1)
		if !ok || !slices.Contains(sanitizerModules[a.lang()][t[j+1].Text], mod) || a.sanitizerShadowed(t, j+1, s) != notShadowed {
			return 0, false // only a module the name is known to come from: re.escape is no html escape
		}
		end, _ := a.patEnd(t, j+1, s)
		return end, true
	}
	return 0, false
}

// sanitizerModules are, per language and bare sanitizer name, the modules
// that name is known to come from as the rules mean it (moduleSanitizerAt):
// the same name elsewhere may do something else (re.escape escapes a regex,
// not markup; urllib.parse.quote is no shell quoting), so any other module is
// no sanitizer. A name not listed here (quote) is never read through a module.
var sanitizerModules = map[string]map[string][]string{
	"python": {
		"secure_filename":    {"werkzeug.utils", "werkzeug"},
		"escape":             {"html", "markupsafe", "flask", "jinja2", "django.utils.html", "markupsafe.Markup"},
		"conditional_escape": {"django.utils.html"},
		"basename":           {"os.path", "posixpath", "ntpath"},
		// the modules of rule patterns written through a name the code
		// conventionally binds (qualifiedSanitizerImported): sa.text( is
		// sqlalchemy's after import sqlalchemy as sa, escape.url_escape( is
		// tornado's after from tornado import escape
		"text":           {"sqlalchemy"},
		"literal_column": {"sqlalchemy"},
		"url_escape":     {"tornado.escape"},
		"xhtml_escape":   {"tornado.escape"},
		"json_encode":    {"tornado.escape"},
	},
}

// qualifiedSanitizerImported reports, for a Python sanitizer pattern written
// with its module (html.escape(, os.path.basename(, sa.text(), whether the
// call at t[i] is of a module the file imports from outside the project
// (importedModuleCall) that is the pattern's own: the module, with the dotted
// names the call goes through (import os, then os.path.basename(x); from os
// import path, then path.basename(x)), is the pattern's prefix, or one
// sanitizerModules lists for the name. Anything else is no sanitizer: a
// project's own html.py, import re as html, import html.parser as html,
// html = re, a parameter html, or no import at all (fail closed). A pattern
// with no module (escape(, .startswith() is not concerned, nor any other
// language (a JS or PHP receiver may be an object or a class).
func (a *analysis) qualifiedSanitizerImported(t []Token, i int, s *pat) bool {
	if !a.py {
		return true
	}
	prefix, name, ok := dottedCallPattern(s)
	if !ok {
		return true
	}
	mod, ok := a.importedModuleCall(t, i+2*strings.Count(prefix, ".")+2)
	return ok && (mod == prefix || slices.Contains(sanitizerModules["python"][name], mod))
}

// dottedCallPattern splits a pattern written as a dotted name and its "("
// (os.path.basename() into its prefix (os.path) and name (basename).
func dottedCallPattern(s *pat) (prefix, name string, ok bool) {
	n := len(s.toks)
	if n < 4 || n%2 != 0 || !s.toks[n-1].op("(") {
		return "", "", false
	}
	var parts []string
	for k := 0; k < n-1; k++ {
		if k%2 == 0 && s.toks[k].Kind != Ident || k%2 == 1 && !s.toks[k].op(".") {
			return "", "", false
		}
		if k%2 == 0 {
			parts = append(parts, s.toks[k].Text)
		}
	}
	return strings.Join(parts[:len(parts)-1], "."), parts[len(parts)-1], true
}

// importedModuleCall returns the module a call at t[i] is a member of, when
// that is a module the file imports from outside the project, through a
// dotted name: werkzeug.utils.secure_filename(x) after import werkzeug.utils
// is of werkzeug.utils, utils.secure_filename(x) after from werkzeug import
// utils too.
func (a *analysis) importedModuleCall(t []Token, i int) (string, bool) {
	if i < 2 || !t[i-1].op(".") || t[i-2].Kind != Ident {
		return "", false
	}
	h := i - 2
	for h >= 2 && t[h-1].op(".") && t[h-2].Kind == Ident {
		h -= 2
	}
	if h > 0 && memberOp(a.php, t[h-1]) {
		return "", false // x.y.name(): a value's member
	}
	var fi *fileIndex
	if a.proj != nil {
		fi = a.proj.files[a.file]
	} else {
		fi = a.localIndex()
	}
	if fi == nil {
		return "", false
	}
	m, ok := fi.Imports[t[h].Text]
	if !ok || m.Module == "" || strings.HasPrefix(m.Module, ".") {
		return "", false
	}
	if fi.Lang == "python" && a.pyImportBinds(t[h].Text) > 1 {
		return "", false // from evil import html in a function, import html below: which one binds it here is not read
	}
	if a.proj != nil && a.proj.module(a.file, fi.Lang, m.Module, "") != "" {
		return "", false // a module of the project
	}
	if a.nameShadowedAs("", t[h].Text) != notShadowed {
		return "", false // the head bound again (html = mylib, a parameter html): not surely the import
	}
	mod := m.Module
	if m.Name != "" {
		mod += "." + m.Name // from werkzeug import utils
	}
	for k := h + 2; k < i-1; k += 2 {
		mod += "." + t[k].Text // werkzeug . utils
	}
	return mod, true
}

// pyImportBinds returns how many different modules the import statements of
// the Python file bind name to (import m, import a.b as m, from p import m):
// fileIndex.Imports keeps the last one only, while the one a call reads at run
// time depends on where it runs (review 1 of #334, N-334-2).
func (a *analysis) pyImportBinds(name string) int {
	fl := a.flags()
	if fl.pyBinds == nil {
		fl.pyBinds = map[string]map[string]bool{}
		t := a.ftoks
		for i := 0; i < len(t); i++ {
			if !t[i].word("import") && !t[i].word("from") {
				continue // any import or from starts one, after a colon or a semicolon too (review 2, N-334-4)
			}
			j := i
			for j < len(t) && t[j].Kind != Newline && !t[j].op(";") {
				j++
			}
			fi := &fileIndex{Lang: "python"}
			indexPython(t[i:j], fi)
			for _, local := range slices.Sorted(maps.Keys(fi.Imports)) {
				m := fi.Imports[local]
				if fl.pyBinds[local] == nil {
					fl.pyBinds[local] = map[string]bool{}
				}
				fl.pyBinds[local][m.Module+"\x00"+m.Name] = true
			}
			i = j // from m import n: its import is no statement of its own
		}
	}
	return len(fl.pyBinds[name])
}

// predicateShadowed is nameShadowed for a check's built-in predicate
// (startsWith, strpos): its receiver, if any, is the value checked, not where
// the function comes from, so only the name counts.
func (a *analysis) predicateShadowed(name string) bool {
	return a.nameShadowedAs(name, "") != notShadowed
}

// shadowState is what nameShadowed found: the name is bound only as the rule
// means it, bound to something else, or not read at all (the file's tokens or
// index not at hand). A sanitizer reads unknown as not shadowed, as before
// shadowing was read (sanitizerAt); a Stop and a module call read it as
// shadowed (no mark, no new sanitizer).
type shadowState uint8

const (
	notShadowed shadowState = iota
	isShadowed
	shadowUnknown
)

func (a *analysis) nameShadowedAs(name, recv string) shadowState {
	k := a.file + "\x00" + name + "\x00" + recv
	if a.proj != nil {
		p := a.proj
		fi := p.files[a.file]
		if fi == nil {
			return shadowUnknown
		}
		if b, ok := p.shadow[k]; ok {
			return b
		}
		b := p.shadowed(a.file, fi, name, recv)
		if p.shadow == nil {
			p.shadow = map[string]shadowState{}
		}
		p.shadow[k] = b
		return b
	}
	fl := a.flags()
	if b, ok := fl.shadow[k]; ok {
		return b
	}
	b := a.shadowedAlone(name, recv)
	if fl.shadow == nil {
		fl.shadow = map[string]shadowState{}
	}
	fl.shadow[k] = b
	return b
}

func shadowOf(b bool) shadowState {
	if b {
		return isShadowed
	}
	return notShadowed
}

// shadowedAlone is nameShadowed for a file scanned on its own: what the file
// itself shows (its tokens, its imports, the members it writes).
func (a *analysis) shadowedAlone(name, recv string) shadowState {
	t := a.ftoks
	if len(t) == 0 {
		return shadowUnknown
	}
	fi := a.localIndex()
	members := map[string]bool{}
	for _, n := range memberWrites(t) {
		members[n] = true
	}
	return shadowOf(shadowedIn(t, fi, name, recv, func(n string) bool { return members[n] }, func(imp) bool { return false }, func(string) bool { return false }))
}

// localIndex is the index of the analysed file alone (its imports), made once.
func (a *analysis) localIndex() *fileIndex {
	fl := a.flags()
	if fl.index == nil {
		lang := "js"
		switch {
		case a.php:
			lang = "php"
		case a.py:
			lang = "python"
		}
		fi := &fileIndex{Lang: lang}
		switch lang {
		case "php":
			indexPHP(a.ftoks, fi)
		case "python":
			indexPython(a.ftoks, fi)
		default:
			indexJS(a.ftoks, fi)
		}
		fl.index = fi
	}
	return fl.index
}

func (p *Project) shadowed(f string, fi *fileIndex, name, recv string) shadowState {
	t := p.tokensOf(f, fi.Lang)
	if t == nil {
		return shadowUnknown
	}
	anyNS := func(lname string) bool {
		for k := range p.funcs["php"] {
			if strings.EqualFold(k, lname) || strings.HasSuffix(strings.ToLower(k), `\`+lname) {
				return true
			}
		}
		return false
	}
	return shadowOf(shadowedIn(t, fi, name, recv, p.memberWritten, func(m imp) bool { return p.module(f, fi.Lang, m.Module, "") != "" }, anyNS))
}

// shadowedIn is nameShadowed's reading of one file's tokens t (index fi):
// member reports a name written as a member, project an import of a module
// of the project, phpFunc a PHP function of that name (lower case) declared
// in some namespace.
func shadowedIn(t []Token, fi *fileIndex, name, recv string, member func(string) bool, project func(imp) bool, phpFunc func(string) bool) bool {
	if fi.Lang == "php" {
		if fi.Namespace != "" && phpFunc(strings.ToLower(name)) {
			return true // an unqualified call in a namespace: maybe the namespace's own
		}
	} else if member(name) || recv != "" && member(recv) {
		return true
	}
	if dynamicBinds(t, fi.Lang) {
		return true
	}
	recvMod := "" // the module an alias stands for (import markupsafe as m): sys.modules['markupsafe'] = x binds it too
	if m, ok := fi.Imports[recv]; ok && recv != "" && fi.Lang == "python" && m.Name == "" && m.Module != recv {
		recvMod = m.Module
	}
	for j := range t {
		if t[j].Kind == Str && (name != "" && t[j].Text == name || recv != "" && t[j].Text == recv || recvMod != "" && t[j].Text == recvMod) && fi.Lang != "php" && !moduleSpec(t, j) {
			return true // globals()['name'], { "name": ... }, sys.modules['markupsafe']
		}
		if t[j].Kind != Ident {
			continue
		}
		switch {
		case t[j].Text == name && memberOfValue(t, j, fi.Lang):
			// $term->count, Foo::count: a member of another value, which binds
			// nothing to the bare name
		case fi.Lang == "js" && objectKey(t, j):
			// { path: "/docs" }, { escape: true }: a key of an object literal binds no name
		case t[j].Text == name && fi.Lang == "php" && fi.Namespace == "" && at(t, j-1).word("function"):
			// PHP has one global function per name: function wp_send_json() in a file of no
			// namespace is that function itself (WordPress defines it so), not another one
		case t[j].Text == name && recv == "":
			if !called(t, j) && !importedPlain(t, j) {
				return true
			}
		case t[j].Text == name && fi.Lang == "php":
			if !called(t, j) {
				return true // function name() in a file whose calls are A::name(): not the class's, but a local one
			}
		case recv != "" && t[j].Text == recv:
			if !at(t, j+1).op(".") && !at(t, j-1).op(".") && !at(t, j+1).op("::") && !at(t, j+1).op("->") && !importedModule(t, j) {
				return true
			}
		}
	}
	if recv != "" {
		if m, ok := fi.Imports[recv]; ok && (fi.Lang != "python" && m.Name != "" || project(m) || strings.HasPrefix(m.Module, ".")) {
			return true // JS: a module imported whole only; Python: from pkg import mod too
		}
		return false
	}
	if m, ok := fi.Imports[name]; ok {
		return m.Name != name || project(m)
	}
	return false
}

// memberOfValue reports a name at t[j] that is a member of some other value
// in PHP: after ->, ?-> or :: (read or written: PHP cannot bind a function
// name again at run time, so $term->count = 1 leaves count( as it is).
// Python and JavaScript members are read as before (a Python member read was
// withdrawn after review 2 of #329: the forms that write one are too many to
// tell apart from a read; fail closed).
func memberOfValue(t []Token, j int, lang string) bool {
	return lang == "php" && (at(t, j-1).op("->") || at(t, j-1).op("?->") || at(t, j-1).op("::"))
}

// objectKey reports a key of a JavaScript object literal at t[j]: { name: v }
// or { a, name: v }, the innermost open bracket before it a "{" (not a
// parameter list: function f(a, path: string) in TypeScript binds path). Not a
// destructuring target ({ a: name } = obj puts name after the colon) and not
// the shorthand { name } (which can be one). Python is not read so: an
// annotated parameter (def f(a, path: str)) looks the same.
func objectKey(t []Token, j int) bool {
	if !(at(t, j-1).op("{") || at(t, j-1).op(",")) || !at(t, j+1).op(":") {
		return false
	}
	depth := 0
	for k := j - 1; k >= 0; k-- {
		switch {
		case t[k].op(")") || t[k].op("]") || t[k].op("}"):
			depth++
		case t[k].op("(") || t[k].op("["):
			if depth == 0 {
				return false
			}
			depth--
		case t[k].op("{"):
			if depth == 0 {
				return true
			}
			depth--
		}
	}
	return false
}

// moduleSpec reports a string naming a module: require('path'), from 'path',
// import 'path'.
func moduleSpec(t []Token, j int) bool {
	return at(t, j-1).op("(") && at(t, j-2).word("require") && at(t, j+1).op(")") || at(t, j-1).word("from") || at(t, j-1).word("import")
}

// importedPlain reports an import of the name at t[i] under its own name:
// Python from m import a, name, b (no "as" after it); JavaScript const { name }
// = require('m') and import { name } from 'm' (no rename).
func importedPlain(t []Token, i int) bool {
	if at(t, i+1).word("as") || at(t, i+1).op(":") || at(t, i-1).word("as") || at(t, i-1).op(":") {
		return false
	}
	// Back to the statement's import: across lines only inside the import's
	// parentheses (from m import (\n  a,\n  name,\n)), or after a comma that ends
	// a line (from m import a, \<newline> name: outside parentheses only a
	// backslash lets a line end there). A name on a line of its own after an
	// import is not imported by it.
	paren := false
	for j := i - 1; j >= 0; j-- {
		if t[j].Line != t[j+1].Line && (paren || !t[j].op(",") && !t[j].op("(")) {
			break // the "(" and its import keep to one line
		}
		if t[j].word("import") {
			for k := j - 1; k >= 0 && t[k].Line == t[j].Line; k-- {
				if t[k].word("from") {
					return true // from m import name
				}
			}
			return false
		}
		if t[j].op("(") {
			if paren {
				break // a second "(": not an import list
			}
			paren = true
			continue
		}
		if !(t[j].Kind == Ident || t[j].op(",")) {
			break
		}
	}
	if !(at(t, i-1).op("{") || at(t, i-1).op(",")) || !(at(t, i+1).op("}") || at(t, i+1).op(",")) {
		return false
	}
	c := i
	for c < len(t) && !t[c].op("}") {
		c++
	}
	return at(t, c+1).op("=") && at(t, c+2).word("require") || at(t, c+1).word("from") // const { name } = require('m'), import { name } from 'm'
}

// importedModule reports an import of a module as the name at t[i]: Python
// import name; JavaScript const name = require('m'), import name from 'm',
// import * as name from 'm'.
func importedModule(t []Token, i int) bool {
	switch {
	case at(t, i-1).word("import") && !at(t, i+1).op("."):
		return true
	case at(t, i+1).op("=") && at(t, i+2).word("require") && (at(t, i-1).word("const") || at(t, i-1).word("let") || at(t, i-1).word("var")):
		return true
	case at(t, i-1).word("as") && at(t, i-2).op("*") && at(t, i-3).word("import"):
		return true
	case at(t, i-1).word("import") && at(t, i+1).word("from"):
		return true
	case at(t, i-1).word("from") && at(t, i+1).word("import"):
		return true // Python: from flask import Flask reads the module, binding no name flask
	case at(t, i-1).word("as") && at(t, i-2).Kind == Ident:
		// Python: import flask as fl, import werkzeug.exceptions as wx, from p import m as x,
		// import a as n, b as x, from p import (a, m as x): back over the import's
		// items (a, a.b, a as n) to "import"; not with ... as, except ... as
		k := i - 2
		for {
			for at(t, k-1).op(".") && at(t, k-2).Kind == Ident {
				k -= 2
			}
			if at(t, k-1).word("import") || at(t, k-1).op("(") && at(t, k-2).word("import") {
				return true
			}
			if !at(t, k-1).op(",") || at(t, k-2).Kind != Ident {
				return false
			}
			k -= 2
			if at(t, k-1).word("as") && at(t, k-2).Kind == Ident {
				k -= 2 // a as n
			}
		}
	}
	return false
}
