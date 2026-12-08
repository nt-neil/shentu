package engine

import (
	"slices"
	"strings"
)

// recvDefs maps, for one file, a name to what the code says it holds: the
// right side of each assignment to it (x = ..., self.x = ..., with or without
// an annotation), the annotation of a parameter or variable of that name
// (db: Database), and what a with statement binds it to (with X() as x,
// async with too). A tuple target (a, b = X, Y, nested or with a trailing
// comma too) takes the item at its place when both sides have as many items,
// and nothing otherwise (a, b = f()); (a) = X is a = X.
// self.x and cls.x are kept as "self.x". The receiver condition of [[args]]
// follows a receiver back through these.
func recvDefs(toks []Token) map[string][][]Token {
	defs := map[string][][]Token{}
	tupled := map[int]bool{}      // targets of a tuple assignment, read where the line starts
	stmt := func(i int) []Token { // the rest of the line, or of the bracketed expression
		depth := 0
		j := i
		for ; j < len(toks); j++ {
			if depth == 0 && (j > i && toks[j].Line != toks[j-1].Line || toks[j].op(";") || toks[j].Kind == Newline) {
				break
			}
			switch {
			case toks[j].op("(") || toks[j].op("[") || toks[j].op("{"):
				depth++
			case toks[j].op(")") || toks[j].op("]") || toks[j].op("}"):
				if depth == 0 {
					return toks[i:j]
				}
				depth--
			}
			if j-i > 256 {
				break
			}
		}
		return toks[i:j]
	}
	for i := 0; i < len(toks); i++ {
		// from pkg.mod import a, b as c / import pkg.mod as m: the module path is
		// what the name holds, but only for the standard library and well-known
		// packages that are not MongoDB (notMongo). A module of the project
		// itself (from app.db import mongo, from .db import mongo) or any other
		// package says nothing about it, so the name stays unknown.
		if toks[i].word("from") && lineStart(toks, i) {
			line := stmt(i)
			k := 1
			for k < len(line) && !line[k].word("import") {
				k++
			}
			if k >= len(line) || k == 1 || !notMongo[line[1].Text] {
				continue
			}
			mod := line[1:k]
			for _, part := range splitTop(stripParens(line[k+1:]), isComma) {
				if n := len(part); n > 0 && part[n-1].Kind == Ident {
					// the module and the name imported from it, also under an
					// alias: from jinja2.sandbox import SandboxedEnvironment as SE
					defs[part[n-1].Text] = append(defs[part[n-1].Text], append(slices.Clone(mod), part[0]))
				}
			}
			continue
		}
		if toks[i].word("import") && lineStart(toks, i) {
			for _, part := range splitTop(stmt(i+1), isComma) {
				if n := len(part); n > 0 && part[n-1].Kind == Ident && notMongo[part[0].Text] {
					name := part[0].Text
					if n > 2 && part[n-2].word("as") {
						name = part[n-1].Text
					}
					defs[name] = append(defs[name], part)
				}
			}
			continue
		}
		if toks[i].word("with") && (lineStart(toks, i) || i > 0 && toks[i-1].word("async") && lineStart(toks, i-1)) {
			// with A() as a, B() as b: ... (the header ends at the colon)
			line := stmt(i + 1)
			for j, t := range line {
				if t.op(":") && splitTopEnd(line, j) {
					line = line[:j]
					break
				}
			}
			for _, part := range splitTop(stripParens(line), isComma) {
				if n := len(part); n > 2 && part[n-1].Kind == Ident && part[n-2].word("as") {
					defs[part[n-1].Text] = append(defs[part[n-1].Text], part[:n-2])
				}
			}
			continue
		}
		if (toks[i].Kind == Ident || toks[i].op("(") || toks[i].op("[")) && lineStart(toks, i) {
			tupleDefs(toks, i, stmt, defs, tupled)
		}
		if i+2 >= len(toks) || toks[i].Kind != Ident || tupled[i] {
			continue
		}
		key, k := toks[i].Text, i+1
		if (key == "self" || key == "cls") && toks[i+1].op(".") && toks[i+2].Kind == Ident {
			if i > 0 && toks[i-1].op(".") {
				continue
			}
			key, k = "self."+toks[i+2].Text, i+3
		} else if i > 0 && toks[i-1].op(".") {
			continue // a member of something else
		}
		if k >= len(toks) {
			continue
		}
		switch {
		case toks[k].op("="):
			if k+1 < len(toks) {
				defs[key] = append(defs[key], stmt(k+1))
			}
		case toks[k].op(":"): // an annotation: a parameter, or a variable declared with its type
			// (not the colon ending "if x in ALLOWED:")
			if k+1 < len(toks) && (i == 0 || lineStart(toks, i) || toks[i-1].op("(") || toks[i-1].op(",")) {
				ann := stmt(k + 1)
				for j, t := range ann {
					if t.op(",") || t.op("=") {
						ann = ann[:j]
						break
					}
				}
				defs[key] = append(defs[key], ann)
			}
		}
	}
	return defs
}

// splitTopEnd reports whether the colon at line[j] is outside brackets.
func splitTopEnd(line []Token, j int) bool {
	depth := 0
	for _, t := range line[:j] {
		switch {
		case isOpen(t):
			depth++
		case isClose(t):
			depth--
		}
	}
	return depth == 0
}

// tupleDefs reads a tuple assignment at a line's start, a, b = X, Y (also
// self.a, b = ..., (a, b) = (X, Y), [a, b] = [X, Y], a trailing comma
// a, b, = X, Y, and a nested target (a, b), c = (X, Y), Z): each name takes
// the item at its place when both sides have as many, none otherwise. A name
// alone in brackets, (a) = X, is a = X. The targets are marked in tupled, so
// the last of them is not read again as b = X, Y.
func tupleDefs(toks []Token, i int, stmt func(int) []Token, defs map[string][][]Token, tupled map[int]bool) {
	tg, j, ok := tupleTargets(toks, i, -1, toks[i].Line)
	if !ok || j+1 >= len(toks) || !toks[j].op("=") || !tg.tuple && len(tg.sub) != 1 {
		return
	}
	if !tg.tuple && tg.sub[0].key != "" && !toks[i].op("(") {
		return // a = X, self.a = X: read where the name is
	}
	tg.mark(tupled)
	tg.bind(stripParens(stmt(j+1)), defs)
}

// tupleTarget is one target of an assignment: a name (key, at its token) or
// a bracketed list of targets (sub); tuple says the list has a comma, so
// (a) is the name a and (a,) a tuple of one.
type tupleTarget struct {
	key   string
	at    int
	sub   []tupleTarget
	tuple bool
}

// tupleTargets reads the targets from toks[i] up to the bracket closing at
// end (-1: up to "=" on the line), returning the list, where it stopped and
// whether every item is a name, self.x or a bracketed list of such.
func tupleTargets(toks []Token, i, end, line int) (tupleTarget, int, bool) {
	var tg tupleTarget
	j := i
	for {
		if j >= len(toks) || toks[j].Line != line {
			return tg, j, false
		}
		switch {
		case toks[j].op("(") || toks[j].op("["):
			c := closeOf(toks, j)
			if c < 0 || c >= len(toks) {
				return tg, j, false
			}
			sub, k, ok := tupleTargets(toks, j+1, c, line)
			if !ok || k != c {
				return tg, j, false
			}
			if toks[j].op("[") {
				sub.tuple = true // [a] = [X] unpacks a list of one
			} else if !sub.tuple && len(sub.sub) == 1 {
				sub = sub.sub[0] // (a) is a
			}
			tg.sub = append(tg.sub, sub)
			j = c + 1
		case (toks[j].Text == "self" || toks[j].Text == "cls") && j+2 < len(toks) && toks[j+1].op(".") && toks[j+2].Kind == Ident:
			tg.sub = append(tg.sub, tupleTarget{key: "self." + toks[j+2].Text, at: j})
			j += 3
		case toks[j].Kind == Ident && !toks[j].word("self") && !toks[j].word("cls") && !(j+1 < len(toks) && toks[j+1].op(".")):
			tg.sub = append(tg.sub, tupleTarget{key: toks[j].Text, at: j})
			j++
		default:
			return tg, j, false
		}
		if j < len(toks) && (end >= 0 && j == end || end < 0 && toks[j].op("=")) {
			return tg, j, true
		}
		if j >= len(toks) || !toks[j].op(",") {
			return tg, j, false
		}
		tg.tuple = true
		if j++; j < len(toks) && (end >= 0 && j == end || end < 0 && toks[j].op("=")) {
			return tg, j, true // a, b, =
		}
	}
}

func (tg tupleTarget) mark(tupled map[int]bool) {
	if tg.key != "" {
		tupled[tg.at] = true
	}
	for _, s := range tg.sub {
		s.mark(tupled)
	}
}

// bind gives each name of tg the item of rhs at its place: a name the whole
// of rhs, a list rhs's items one by one when there are as many (a trailing
// comma, X, Y, adds none), its names nothing otherwise.
func (tg tupleTarget) bind(rhs []Token, defs map[string][][]Token) {
	if tg.key != "" {
		defs[tg.key] = append(defs[tg.key], rhs)
		return
	}
	if !tg.tuple && len(tg.sub) == 1 {
		tg.sub[0].bind(rhs, defs)
		return
	}
	rhs = stripParens(rhs)
	list := len(rhs) >= 2 && rhs[0].op("[") && closeOf(rhs, 0) == len(rhs)-1
	if list {
		rhs = rhs[1 : len(rhs)-1]
	}
	items := splitTop(rhs, isComma)
	if n := len(items); n > 1 && len(items[n-1]) == 0 {
		items = items[:n-1]
	}
	// a, = f() unpacks what f returns: one item counts only when rhs is a
	// tuple or a list (X, or [X])
	if len(items) != len(tg.sub) || len(items) == 1 && !list && len(splitTop(rhs, isComma)) == 1 {
		return
	}
	for n := range tg.sub {
		if len(items[n]) == 0 {
			return
		}
	}
	for n, s := range tg.sub {
		s.bind(items[n], defs)
	}
}

// fileRecvDefs is recvDefs for a Python file kept by a project, so an analysis
// of one of its functions made from another file (analysisFor) reads this
// file's names, not the caller's. Other languages have no receiver rules.
func fileRecvDefs(lang string, toks []Token) map[string][][]Token {
	if lang != "python" {
		return nil
	}
	return recvDefs(toks)
}

// recvIs reports whether the receiver of a method sink may be one of the kinds
// the patterns name: one appears in it, or in what its root (x, self.x) is
// assigned, annotated or imported with in the file, followed a few steps. A
// root the file says nothing about (db imported with a relative import, a
// parameter without a type, a name from another file) may be one; a literal
// or a name the file ties only to other things is not.
func (a *analysis) recvIs(ps []*pat, recv []Token) bool {
	if a.rdefs == nil {
		a.rdefs = recvDefs(a.ftoks)
	}
	seen := map[string]bool{}
	var is func(t []Token, depth int) bool
	is = func(t []Token, depth int) bool {
		for i := range t {
			for _, p := range ps {
				if p.at(t, i, false) {
					return true
				}
			}
		}
		if depth >= 4 || len(t) == 0 || t[0].Kind != Ident {
			return false
		}
		key := t[0].Text
		if (key == "self" || key == "cls") && len(t) > 2 && t[1].op(".") && t[2].Kind == Ident {
			key = "self." + t[2].Text
		}
		if seen[key] {
			return false
		}
		seen[key] = true
		ds, ok := a.rdefs[key]
		if !ok {
			return depth == 0 // the receiver's own root not known here: it may be a collection
		}
		for _, d := range ds {
			if is(d, depth+1) {
				return true
			}
		}
		return false
	}
	return is(recv, 0)
}

// recvMadeBy is the receiver_from condition: the receiver, or what its root
// is assigned or imported with in the file (followed as recvIs does), names
// one of from; or else nothing on the way is a call of a class (a capitalised
// name: Engine(), Engine(debug=True)) or a value of another known package
// (engines['django'], Engine.get_default() after from django.template import
// ...), and the receiver's last name is one of names. A receiver made by
// another class, by another package or by one of the rule's sanitizers
// (jinja_env = SandboxedEnvironment() at the top of the file, used in a
// function; SE() after from jinja2.sandbox import SandboxedEnvironment as SE)
// is not one. One the file says nothing about, an attribute (app.jinja_env)
// or what a function returns (make_env()) is one only by its last name.
func (a *analysis) recvMadeBy(from []*pat, names []string, recv []Token) bool {
	if a.rdefs == nil {
		a.rdefs = recvDefs(a.ftoks)
	}
	seen := map[string]bool{}
	var walk func(t []Token, depth int) (made, other bool)
	walk = func(t []Token, depth int) (bool, bool) {
		for i := range t {
			for _, p := range a.r.sanitizers {
				if p.at(t, i, false) {
					return false, true
				}
			}
		}
		for i := range t {
			for _, p := range from {
				if p.at(t, i, false) {
					return true, false
				}
			}
		}
		if len(t) == 0 || t[0].Kind != Ident {
			return false, len(t) > 0 // a literal
		}
		key := t[0].Text
		self := (key == "self" || key == "cls") && len(t) > 2 && t[1].op(".") && t[2].Kind == Ident
		if self {
			key = "self." + t[2].Text
		}
		if notMongo[key] {
			return false, true // a value of another known package: engines['django'], Engine.get_default() after from django.template import ...
		}
		if len(t) > 1 && t[1].op(".") && !(self && len(t) == 3) && !slices.ContainsFunc(t, func(x Token) bool { return x.op("(") || x.op("[") }) {
			return false, false // app.jinja_env: an attribute, whatever its root holds
		}
		if memberClassCall(t) {
			// mylib.Engine(): an object of another class, made through its
			// module; unless the module is one the rule names, under another
			// name (import jinja2 as j2; j2.Environment()).
			if depth < 4 && !seen[key] {
				seen[key] = true
				for _, d := range a.rdefs[key] {
					if m, _ := walk(d, depth+1); m {
						return true, false
					}
				}
			}
			return false, true
		}
		call := len(t) > 1 && t[1].op("(")
		class := call && t[0].Text[0] >= 'A' && t[0].Text[0] <= 'Z'
		if call && !class {
			return false, false // what a function returns is not known here (make_env(), environment_cls(**options))
		}
		if depth >= 4 || seen[key] {
			return false, class
		}
		seen[key] = true
		other := class
		for _, d := range a.rdefs[key] {
			m, o := walk(d, depth+1)
			if m {
				return true, false
			}
			other = other || o
		}
		return false, other
	}
	made, other := walk(recv, 0)
	if made || other {
		return made
	}
	for i := len(recv) - 1; i >= 0; i-- {
		if recv[i].Kind == Ident {
			return slices.Contains(names, recv[i].Text)
		}
	}
	return false
}

// recvSurely reports whether the receiver of a method sink is surely an object
// of one of the classes the patterns name (PHP): new Class(...) itself, or a
// variable the file binds only to such objects (recvClasses). The file read
// is the one the code is in, also when the function is analysed from a
// caller in another file (fileCtx.rcls).
func (a *analysis) recvSurely(ps []*pat, recv []Token) bool {
	t := stripParens(recv)
	if cls, ok := newClassOf(t); ok {
		return classIn(ps, cls)
	}
	if len(t) != 1 || t[0].Kind != Var {
		return false
	}
	for _, p := range ps {
		if len(p.toks) == 1 && p.toks[0].Kind == Var && p.toks[0].Text == t[0].Text {
			return true // not_receiver names the object itself: $wpdb
		}
	}
	if a.rcls == nil {
		a.rcls = recvClasses(a.ftoks)
	}
	cs := a.rcls[t[0].Text]
	for _, c := range cs {
		if !classIn(ps, c) {
			return false
		}
	}
	return len(cs) > 0
}

func classIn(ps []*pat, cls string) bool {
	tk := []Token{{Kind: Ident, Text: cls}}
	for _, p := range ps {
		if p.at(tk, 0, false) {
			return true
		}
	}
	return false
}

// fileRecvClasses is recvClasses for a PHP file kept by a project.
func fileRecvClasses(lang string, toks []Token) map[string][]string {
	if lang != "php" {
		return nil
	}
	return recvClasses(toks)
}

// recvClasses maps each PHP variable the file binds only to new objects to the
// classes it is given: every occurrence of the name in the file is an
// assignment of new Class or new Class(...) as a statement of its own
// ($q = new WP_Query;), a call or read through it ($q->...), or the whole
// argument of a call (update_post_thumbnail_cache($q)) not declared in the
// file with a parameter by reference. Any other occurrence (a parameter, its
// default value included, global, foreach ... as, list(), use, &, another
// value) leaves the name out: what it holds is not known. The file is read as
// a whole, so a name of the same spelling in another function counts too, and
// assignments are not followed from one name to another. A callee declared in
// another file that takes the object by reference is not seen (README).
func recvClasses(toks []Token) map[string][]string {
	out := map[string][]string{}
	if len(toks) == 0 {
		return out
	}
	byRef := declaredByRef(toks)
	bad := map[string]bool{}
	for i, tk := range toks {
		if tk.Kind != Var || bad[tk.Text] {
			continue
		}
		switch {
		case i+1 < len(toks) && toks[i+1].op("->"):
		case passedToCall(toks, i, byRef):
		case i+1 < len(toks) && toks[i+1].op("=") && statementStart(toks, i):
			j := i + 2
			for depth := 0; j < len(toks) && !(depth == 0 && toks[j].op(";")); j++ {
				if isOpen(toks[j]) {
					depth++
				} else if isClose(toks[j]) {
					if depth--; depth < 0 {
						break
					}
				}
			}
			if cls, ok := newClassOf(stripParens(toks[i+2 : j])); ok {
				out[tk.Text] = append(out[tk.Text], cls)
			} else {
				bad[tk.Text] = true
			}
		default:
			bad[tk.Text] = true
		}
	}
	for v := range bad {
		delete(out, v)
	}
	return out
}

// statementStart reports whether the token at i starts a statement: first in
// the file, or after ; { } (not a parameter's default value, f($q = ...),
// &$q or $o->q).
func statementStart(toks []Token, i int) bool {
	return i == 0 || toks[i-1].op(";") || toks[i-1].op("{") || toks[i-1].op("}")
}

// passedToCall reports whether the variable at i is a whole argument of a
// call: f($q), $o->m($a, $q), not a function's parameter, list($q), use ($q),
// array($q) = ..., and not to a function or method the file declares with a
// parameter by reference (byRef).
func passedToCall(toks []Token, i int, byRef map[string]bool) bool {
	if i == 0 || i+1 >= len(toks) || !(toks[i-1].op("(") || toks[i-1].op(",")) || !(toks[i+1].op(")") || toks[i+1].op(",")) {
		return false
	}
	depth := 0
	for j := i - 1; j >= 0 && i-j < 256; j-- {
		switch {
		case isClose(toks[j]):
			depth++
		case isOpen(toks[j]) && depth > 0:
			depth--
		case isOpen(toks[j]):
			if !toks[j].op("(") || j == 0 || toks[j-1].Kind != Ident {
				return false // (...) of an expression, [...], {...}
			}
			name := strings.ToLower(toks[j-1].Text)
			if name == "function" || name == "fn" || name == "list" || name == "use" || name == "array" || name == "unset" ||
				j > 1 && (toks[j-2].word("function") || toks[j-2].word("fn") || toks[j-2].op("&")) {
				return false // a declaration, a destructuring or a closure's use list
			}
			return !byRef[name]
		}
	}
	return false
}

// declaredByRef returns the functions and methods (lower case) the file
// declares with a parameter by reference.
func declaredByRef(t []Token) map[string]bool {
	out := map[string]bool{}
	for i := 0; i+2 < len(t); i++ {
		if !t[i].word("function") {
			continue
		}
		k := i + 1
		if t[k].op("&") {
			k++ // function &name(: returns by reference
		}
		if k+1 >= len(t) || t[k].Kind != Ident || !t[k+1].op("(") {
			continue
		}
		c := closeOf(t, k+1)
		for j := k + 2; j < c; j++ {
			if t[j].op("&") {
				out[strings.ToLower(t[k].Text)] = true
				break
			}
		}
	}
	return out
}

// newClassOf returns the class of new Class or new Class(...), and nothing
// more (\Class too): not new Class\Sub, new Class()->member, new Class() . $x.
func newClassOf(t []Token) (string, bool) {
	if len(t) < 2 || t[0].Kind != Ident || !strings.EqualFold(t[0].Text, "new") {
		return "", false
	}
	k := 1
	if t[k].op("\\") {
		k++
	}
	if k >= len(t) || t[k].Kind != Ident {
		return "", false
	}
	if k+1 < len(t) && !(t[k+1].op("(") && closeOf(t, k+1) == len(t)-1) {
		return "", false
	}
	return t[k].Text, true
}

func lineStart(toks []Token, i int) bool {
	return i == 0 || toks[i-1].Line != toks[i].Line || toks[i-1].Kind == Newline || toks[i-1].Kind == Indent || toks[i-1].Kind == Dedent
}

// notMongo are top-level Python modules of the standard library and well-known
// packages that hold no MongoDB client: a name imported from one is not a
// collection.
var notMongo = words("os posixpath ntpath re json sys io pathlib shutil glob fnmatch subprocess string typing " +
	"collections itertools functools operator datetime time calendar logging urllib http xml html csv base64 " +
	"binascii hashlib hmac secrets random math statistics decimal fractions tempfile zipfile tarfile gzip bz2 " +
	"lzma pickle copy uuid enum abc dataclasses contextlib inspect ast textwrap unicodedata email mimetypes " +
	"socket ssl sqlite3 configparser argparse warnings traceback threading multiprocessing asyncio concurrent " +
	"queue struct codecs gettext locale difflib pprint shlex platform signal weakref heapq bisect array " +
	"django flask werkzeug jinja2 markupsafe starlette fastapi pydantic sqlalchemy requests httpx urllib3 " +
	"bs4 lxml yaml rest_framework celery numpy pandas PIL")

// memberClassCall reports whether t is the call of a capitalised member and
// nothing else: mod.Engine(...), pkg.mod.Engine(...).
func memberClassCall(t []Token) bool {
	p := slices.IndexFunc(t, func(x Token) bool { return x.op("(") })
	if p < 3 || closeOf(t, p) != len(t)-1 {
		return false
	}
	for k := 0; k < p; k++ {
		if k%2 == 0 && t[k].Kind != Ident || k%2 == 1 && !t[k].op(".") {
			return false
		}
	}
	last := t[p-1].Text
	return p%2 == 1 && last[0] >= 'A' && last[0] <= 'Z'
}
