package engine

import (
	"maps"
	"slices"
	"strings"
)

// A global variable can hold $wpdb too: global $wpdb, $db; $db = $wpdb; in
// one function, then global $db; $db->query($sql) in another, often of
// another file. globalWpdb rewrites such a variable, where it is used as an
// object (followed by ->) and is the global one (written outside any function
// and class, or declared global in its function), to $wpdb, so the rules'
// $wpdb sinks and sanitizers match it, as wpdbProps does for a property.
//
// Only a variable every assignment of the global gives $wpdb is rewritten:
// wpdbGlobalFacts lists, for a file, the globals it gives $wpdb and those it
// gives anything else (another value, a reference, a foreach target, a
// destructuring, $GLOBALS['name'] = ...). In a project the files' lists are
// put together (Project.wpdbNames); a file scanned alone has its own.
// A local variable of the same name, not declared global, is another one.

// wpdbGlobalFacts returns the global variables the file gives $wpdb, those it
// gives anything else, and whether it uses some global other than $wpdb as an
// object (so may query through one: fileIndex.Sinks counts the $wpdb rules).
// A write it cannot name fails closed: $GLOBALS[$k] = ..., or a variable
// variable, extract() or parse_str() without a result where globals are in
// reach, gives "*" (every global) or every global the function declares; a
// global passed as an argument may be written by the callee (a reference).
func wpdbGlobalFacts(toks []Token) (alias, other []string, obj bool) {
	g := newPHPGlobals(toks)
	as, ot := map[string]bool{}, map[string]bool{}
	unnamed := func(i int) { // a write to some global the file does not name
		switch {
		case g.fn[i] < 0 && g.scope[i] == "":
			ot["*"] = true
		case g.fn[i] >= 0:
			for _, n := range slices.Sorted(maps.Keys(g.decl[g.fn[i]])) {
				ot[n] = true
			}
		}
	}
	for i, t := range toks {
		if t.Text == "$" && t.Kind != Str || (t.word("extract") || t.word("parse_str") && !callHasComma(toks, g.cl, i)) && i+1 < len(toks) && toks[i+1].op("(") &&
			!(i > 0 && (memberOp(true, toks[i-1]) || toks[i-1].word("function"))) {
			unnamed(i)
			continue
		}
		if t.Kind != Var || t.Text == "$this" || i > 0 && (memberOp(true, toks[i-1]) || toks[i-1].op("$")) {
			continue
		}
		name := t.Text
		if name == "$GLOBALS" {
			if i+1 >= len(toks) || !toks[i+1].op("[") {
				continue
			}
			// $GLOBALS['db'] = ...: the global db, from anywhere
			if i+3 < len(toks) && toks[i+2].Kind == Str && toks[i+3].op("]") && len(toks[i+2].Parts) == 0 {
				if n := strings.Trim(toks[i+2].Text, "'\""); n != "" && n != "wpdb" {
					globalWrite(toks, g.cl, i, i+4, "$"+n, as, ot)
				}
				continue
			}
			if c := g.cl[i+1]; c+1 < len(toks) && (toks[c+1].Kind == Op && phpAssignOps[toks[c+1].Text] || toks[c+1].op("[")) {
				ot["*"] = true // $GLOBALS[$k] = ...
			}
			continue
		}
		if outer, ok := g.useByRef(toks, i); ok && name != "$wpdb" && g.globalIn(outer, i, name) {
			ot[name] = true // function () use (&$db) { $db = ...; }: the closure may write the global
			continue
		}
		if name == "$wpdb" || !g.global(i, name) {
			continue
		}
		if i+1 < len(toks) && toks[i+1].op("->") {
			obj = true
		}
		if i > 0 && i+1 < len(toks) && (toks[i-1].op("(") || toks[i-1].op(",")) && (toks[i+1].op(")") || toks[i+1].op(",")) && !byValue(toks, g.cl, i) {
			ot[name] = true // f($db): maybe by reference
			continue
		}
		globalWrite(toks, g.cl, i, i+1, name, as, ot)
	}
	for _, n := range slices.Sorted(maps.Keys(as)) {
		if !ot[n] && !ot["*"] {
			alias = append(alias, n)
		}
	}
	return alias, slices.Sorted(maps.Keys(ot)), obj
}

// callHasComma reports whether the call at toks[i] (name, then "(") has more
// than one argument.
func callHasComma(toks []Token, cl []int, i int) bool {
	if i+1 >= len(toks) || !toks[i+1].op("(") {
		return false
	}
	for j := i + 2; j < cl[i+1] && j < len(toks); j++ {
		switch {
		case isOpen(toks[j]):
			j = cl[j]
		case toks[j].op(","):
			return true
		}
	}
	return false
}

// byValue reports whether the argument at toks[i] goes to a construct that
// does not write it: isset, empty, or a test is_*().
func byValue(toks []Token, cl []int, i int) bool {
	for j := i - 1; j > 0 && i-j < 256; j-- {
		if isClose(toks[j]) {
			continue
		}
		if toks[j].op("(") && cl[j] > i {
			n := toks[j-1]
			return n.word("isset") || n.word("empty") || n.Kind == Ident && strings.HasPrefix(strings.ToLower(n.Text), "is_")
		}
	}
	return false
}

// globalWrite records the write, if any, of the global name at toks[i:end]
// (end: the token after it).
func globalWrite(toks []Token, cl []int, i, end int, name string, as, ot map[string]bool) {
	if indirectWrite(toks, cl, i) {
		ot[name] = true
		return
	}
	if end >= len(toks) || toks[end].Kind != Op || !phpAssignOps[toks[end].Text] {
		return
	}
	if toks[end].Text == "=" && wpdbRHS(toks, end+1) {
		as[name] = true
	} else {
		ot[name] = true
	}
}

// wpdbRHS reports whether what is assigned from toks[k] on is $wpdb, alone up
// to the end of the statement: = $wpdb;, = &$wpdb;, or through other plain
// assignments, = $db = $wpdb; or = $this->db = $wpdb;.
func wpdbRHS(toks []Token, k int) bool {
	for range 8 {
		if k < len(toks) && toks[k].op("&") {
			k++
		}
		if k >= len(toks) {
			return false
		}
		if toks[k].Kind == Var && toks[k].Text == "$wpdb" {
			return k+1 == len(toks) || toks[k+1].op(";")
		}
		n := 0
		switch {
		case toks[k].Kind == Var && !(k+1 < len(toks) && (toks[k+1].op("->") || toks[k+1].op("::"))):
			n = 1
		default:
			if _, m := wpdbPropAt(toks, k); m > 0 {
				n = m
			}
		}
		if n == 0 || k+n >= len(toks) || !toks[k+n].op("=") {
			return false
		}
		k += n + 1
	}
	return false
}

// phpGlobals tells, for a token, the function it is written in and the
// names that function declares global.
type phpGlobals struct {
	cl    []int
	scope []string // class scope (phpClassScopes)
	fn    []int    // index of the { of the innermost function body, -1 outside any
	decl  map[int]map[string]bool
}

func newPHPGlobals(toks []Token) *phpGlobals {
	g := &phpGlobals{cl: closers(toks), decl: map[int]map[string]bool{}}
	g.scope, _, _ = phpClassScopes(toks, g.cl)
	g.fn = phpFuncBodies(toks, g.cl)
	for i, t := range toks {
		if !t.word("global") || i+1 >= len(toks) || toks[i+1].Kind != Var || i > 0 && (memberOp(true, toks[i-1]) || toks[i-1].word("function") || toks[i-1].word("const")) {
			continue
		}
		for j := i + 1; j < len(toks) && !toks[j].op(";"); j++ {
			if toks[j].Kind == Var {
				if g.decl[g.fn[i]] == nil {
					g.decl[g.fn[i]] = map[string]bool{}
				}
				g.decl[g.fn[i]][toks[j].Text] = true
			}
		}
	}
	return g
}

// global reports whether the variable at toks[i] is the global one.
func (g *phpGlobals) global(i int, name string) bool {
	if g.fn[i] < 0 {
		return g.scope[i] == "" // outside any function: global, unless in a class body (a property)
	}
	return g.decl[g.fn[i]][name]
}

// globalIn reports whether name, at toks[i], is the global one in the
// function whose body opens at fn (-1: outside any function).
func (g *phpGlobals) globalIn(fn, i int, name string) bool {
	if fn < 0 {
		return g.scope[i] == ""
	}
	return g.decl[fn][name]
}

// useByRef reports whether the variable at toks[i] is captured by reference in
// a closure's use (&$x) list, and gives the function the closure is written
// in (the index of its body's {, -1 outside any): there the variable is the
// enclosing scope's.
func (g *phpGlobals) useByRef(toks []Token, i int) (int, bool) {
	if i < 2 || !toks[i-1].op("&") {
		return 0, false
	}
	for j := i - 2; j > 0 && i-j < 64; j-- {
		if !toks[j].op("(") {
			continue
		}
		if g.cl[j] < i || !toks[j-1].word("use") {
			return 0, false
		}
		for k := j - 2; k >= 0 && j-k < 256; k-- {
			if toks[k].word("function") {
				if k == 0 {
					return -1, true
				}
				return g.fn[k-1], true
			}
		}
		return 0, false
	}
	return 0, false
}

// phpFuncBodies gives each token the index of the { opening the innermost
// function (named, method or closure: its header and body) it is in, -1
// outside any. An arrow
// function (fn() =>) has no body of its own here.
func phpFuncBodies(toks []Token, cl []int) []int {
	fn := make([]int, len(toks))
	for i := range fn {
		fn[i] = -1
	}
	for i, t := range toks {
		if !t.word("function") || i > 0 && (memberOp(true, toks[i-1]) || toks[i-1].op("::")) {
			continue
		}
		j := i + 1
		for j < len(toks) && j-i < 8 && !toks[j].op("(") {
			j++
		}
		if j >= len(toks) || !toks[j].op("(") {
			continue
		}
		j = cl[j] + 1
		for j < len(toks) && j-i < 256 && !toks[j].op("{") && !toks[j].op(";") {
			if toks[j].op("(") { // use (...)
				j = cl[j]
			}
			j++
		}
		if j >= len(toks) || !toks[j].op("{") {
			continue
		}
		end := min(cl[j], len(toks)-1)
		for k := i; k <= end; k++ {
			fn[k] = j // its parameters too; an inner function, met later, marks its own
		}
	}
	return fn
}

// globalWpdb rewrites the globals of names used as objects to $wpdb.
func globalWpdb(toks []Token, names map[string]bool) []Token {
	if len(names) == 0 || !hasVarIn(toks, names) {
		return toks
	}
	var g *phpGlobals
	var out []Token
	for i, t := range toks {
		if t.Kind != Var || !names[t.Text] || i+1 >= len(toks) || !toks[i+1].op("->") ||
			i > 0 && (memberOp(true, toks[i-1]) || toks[i-1].op("::") || toks[i-1].op("$")) {
			continue
		}
		if g == nil {
			g = newPHPGlobals(toks)
		}
		if !g.global(i, t.Text) {
			continue
		}
		if out == nil {
			out = slices.Clone(toks)
		}
		out[i] = Token{Kind: Var, Text: "$wpdb", Line: t.Line}
	}
	if out == nil {
		return toks
	}
	return out
}

// wpdbGlobalNames is the file's own aliases, for a file scanned alone.
func wpdbGlobalNames(toks []Token) map[string]bool {
	alias, _, _ := wpdbGlobalFacts(toks)
	if len(alias) == 0 {
		return nil
	}
	m := map[string]bool{}
	for _, n := range alias {
		m[n] = true
	}
	return m
}

func hasVarIn(toks []Token, names map[string]bool) bool {
	return slices.ContainsFunc(toks, func(t Token) bool { return t.Kind == Var && names[t.Text] })
}
