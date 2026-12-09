package engine

import (
	"cmp"
	"slices"
	"sort"
)

// fileScopes holds the function bodies of a file, as nested ranges of its
// tokens (ftoks), worked out once per file. A range is recorded only where a
// function's extent is certain: a Python def, a JavaScript function, method
// or arrow function with a { body }. Any other code (a lambda, an arrow
// function with an expression body, a class body, a block) counts as part of
// the scope around it, so a name bound there is taken to reach further than
// it does, never less. It serves boundOtherwise alone.
type fileScopes struct {
	sc   []scope
	cl   []int                   // closers of the file's tokens
	lift map[int]map[string]bool // Python: the names a function declares global or nonlocal
}

// scope is ftoks[lo:hi], its parameters included; parent is the index of
// the scope around it, -1 for the file.
type scope struct{ lo, hi, parent int }

func (a *analysis) scopes() *fileScopes {
	fl := a.flags()
	if fl.scopes == nil {
		fl.scopes = buildScopes(a.ftoks, a.py)
	}
	return fl.scopes
}

func buildScopes(t []Token, py bool) *fileScopes {
	cl := closers(t)
	fs := &fileScopes{cl: cl}
	open := make([]int, len(t)) // for each closing bracket, the one it closes
	for i := range open {
		open[i] = -1
	}
	for i, c := range cl {
		if c < len(t) && isOpen(t[i]) {
			open[c] = i
		}
	}
	add := func(lo, hi int) {
		if hi > lo && hi <= len(t) {
			fs.sc = append(fs.sc, scope{lo, hi, -1})
		}
	}
	var encl []int // JavaScript: for each token, the bracket open innermost around it (-1: none)
	if !py {
		encl = make([]int, len(t))
		var stack []int
		for i, tk := range t {
			encl[i] = -1
			if len(stack) > 0 {
				encl[i] = stack[len(stack)-1]
			}
			switch {
			case isOpen(tk):
				stack = append(stack, i)
			case isClose(tk) && len(stack) > 0:
				stack = stack[:len(stack)-1]
			}
		}
	}
	for i := 0; i < len(t); i++ {
		if py && t[i].word("lambda") {
			add(i, exprEnd(t, cl, i+1, true)) // lambda m, text: ...
			continue
		}
		if py {
			if !t[i].word("def") || i+2 >= len(t) || !t[i+2].op("(") || cl[i+2] >= len(t) {
				continue
			}
			k := cl[i+2] + 1 // the ":" closing the header, after any "-> T"
			for k < len(t) && !t[k].op(":") && t[k].Kind != Newline && !isOpen(t[k]) {
				k++
			}
			if k >= len(t) || !t[k].op(":") {
				continue
			}
			if k+2 < len(t) && t[k+1].Kind == Newline && t[k+2].Kind == Indent {
				d, m := 0, k+2
				for ; m < len(t); m++ {
					if t[m].Kind == Indent {
						d++
					} else if t[m].Kind == Dedent {
						if d--; d == 0 {
							break
						}
					}
				}
				add(i, min(m+1, len(t)))
				continue
			}
			m := k + 1 // def f(x): return x
			for m < len(t) && t[m].Kind != Newline {
				m++
			}
			add(i, min(m+1, len(t)))
			continue
		}
		switch {
		case t[i].word("function"):
			p := i + 1
			for p < len(t) && (t[p].op("*") || t[p].Kind == Ident) {
				p++
			}
			if p < len(t) && t[p].op("(") && cl[p]+1 < len(t) && t[cl[p]+1].op("{") && cl[cl[p]+1] < len(t) {
				add(i, cl[cl[p]+1]+1)
			}
		case t[i].op("=>") && i > 0 && i+1 < len(t):
			lo := i - 1 // x => ...
			if t[lo].op(")") {
				lo = open[lo] // (x, y) => ...
			} else if t[lo].Kind != Ident {
				lo = -1
			}
			switch {
			case lo < 0:
			case t[i+1].op("{") && cl[i+1] < len(t):
				add(lo, cl[i+1]+1)
			case !t[i+1].op("{"):
				add(lo, exprEnd(t, cl, i+1, false)) // x => x.trim()
			}
		case t[i].Kind == Ident && !jsHeadWords[t[i].Text] && i+1 < len(t) && t[i+1].op("(") && cl[i+1]+1 < len(t) &&
			t[cl[i+1]+1].op("{") && cl[cl[i+1]+1] < len(t) && (i == 0 || !t[i-1].op(".") && !t[i-1].op("?.") && !t[i-1].word("function")) &&
			(t[cl[i+1]+1].Line == t[cl[i+1]].Line || memberAt(t, open, encl, i)):
			// m(x) {...} in a class or an object literal. With the { on a later
			// line (Allman), only a member at the top of a class body or an
			// object literal: init() then { var exec } on the next lines is a
			// call and a block (S-420-2, S-420b-1).
			add(i, cl[cl[i+1]+1]+1)
		}
	}
	// In order of where they start (the outer first where two start
	// together), the one around a scope is the last earlier one still open.
	// The ranges nest: each ends at a bracket that closes, a Dedent or the
	// end of an expression found, and a body whose end is unsure (an
	// unclosed bracket, exprEnd past its cap) is no scope at all.
	slices.SortStableFunc(fs.sc, func(x, y scope) int { return cmp.Or(x.lo-y.lo, y.hi-x.hi) })
	var stack []int // the scopes open at the one taken next
	for k := range fs.sc {
		for len(stack) > 0 && fs.sc[stack[len(stack)-1]].hi <= fs.sc[k].lo {
			stack = stack[:len(stack)-1]
		}
		if len(stack) > 0 {
			fs.sc[k].parent = stack[len(stack)-1]
		}
		stack = append(stack, k)
	}
	if py {
		for i := 0; i+1 < len(t); i++ {
			if !t[i].word("global") && !t[i].word("nonlocal") || i > 0 && t[i-1].Kind != Newline && t[i-1].Kind != Indent && t[i-1].Kind != Dedent && !t[i-1].op(";") && !t[i-1].op(":") {
				continue
			}
			s := fs.at(i)
			if s < 0 {
				continue
			}
			for j := i + 1; j < len(t) && (t[j].Kind == Ident || t[j].op(",")); j++ {
				if t[j].Kind == Ident {
					if fs.lift == nil {
						fs.lift = map[int]map[string]bool{}
					}
					if fs.lift[s] == nil {
						fs.lift[s] = map[string]bool{}
					}
					fs.lift[s][t[j].Text] = true
				}
			}
		}
	}
	return fs
}

// memberAt reports whether t[i] starts a member at the top of a class body
// or an object literal: the bracket around it is a { that opens one, and it
// follows the start of the body, a member before it, or a modifier.
func memberAt(t []Token, open, encl []int, i int) bool {
	o := encl[i]
	if o < 0 || !t[o].op("{") {
		return false
	}
	if p := t[i-1]; !(p.op("{") || p.op(";") || p.op("}") || p.op(",") || p.op("*") || memberWords[p.Text] && p.Kind == Ident) {
		return false
	}
	if objectLit(t, o) {
		return true
	}
	jumped, ext := false, false
	for k, n := o-1, 0; k >= 0 && n < backCap; k, n = k-1, n+1 {
		switch tk := t[k]; {
		case tk.word("class"):
			// class A extends B {, not x.class; a group only after extends
			return (k == 0 || !t[k-1].op(".") && !t[k-1].op("?.")) && (!jumped || ext)
		case tk.op(")") && open[k] >= 0:
			k, jumped = open[k], true // extends mixin(B)
		case tk.word("extends"):
			ext = true
		case tk.Kind == Ident && !jsHeadWords[tk.Text] || tk.op(".") || tk.op(",") || tk.op("<") || tk.op(">"):
		default:
			return false
		}
	}
	return false
}

// objectLit reports whether the { at t[o] opens an object literal: it stands
// where a value goes. A ":" is no proof (a label or a case can come before a
// block), nor is a "return" on an earlier line (the { starts a block there).
func objectLit(t []Token, o int) bool {
	if o == 0 {
		return false
	}
	p := t[o-1]
	return p.op("=") || p.op("(") || p.op(",") || p.op("[") || p.op("?") || p.op("||") || p.op("&&") || p.op("??") ||
		p.word("return") && p.Line == t[o].Line
}

// memberWords may stand before a class member's name.
var memberWords = map[string]bool{"static": true, "async": true, "get": true, "set": true, "public": true, "private": true,
	"protected": true, "readonly": true, "override": true, "abstract": true}

// exprEnd returns where the expression from t[i] ends, the body of a lambda
// or of an arrow function written without braces: before a comma or ";" at
// its own depth or the bracket that closes around it, at a Python line's
// end, or at a JavaScript line break between two values, where a statement
// with no semicolon ends. -1 when unsure: a bracket in it that nothing
// closes, or more than exprEndCap tokens, and then the body is no scope
// (N-420-1): a scope that ran on would take in bindings written after it.
// Reaching the file's end is an end.
func exprEnd(t []Token, cl []int, i int, py bool) int {
	for k, n := i, 0; k < len(t); k, n = k+1, n+1 {
		switch tk := t[k]; {
		case n > exprEndCap:
			return -1 // longer than code is written: unsure (N-420-1)
		case isOpen(tk):
			if cl[k] >= len(t) {
				return -1 // a bracket nothing closes: unsure
			}
			k = cl[k] // over the brackets, in one step
		case isClose(tk):
			return k
		case tk.op(",") || tk.op(";") || tk.Kind == Newline || tk.Kind == Indent || tk.Kind == Dedent:
			return k
		case !py && k > i && tk.Line > t[k-1].Line && tk.Kind != Op && (t[k-1].Kind != Op || isClose(t[k-1])):
			return k
		}
	}
	return len(t)
}

// exprEndCap bounds the tokens exprEnd steps over, so nested arrow
// functions on hostile input cost no more than this each.
const exprEndCap = 512

// jsHeadWords: words followed by (...) { that do not start a method.
var jsHeadWords = map[string]bool{"if": true, "for": true, "while": true, "switch": true, "catch": true, "with": true,
	"function": true, "return": true, "typeof": true, "await": true, "yield": true, "new": true, "delete": true, "void": true,
	"else": true, "do": true, "in": true, "of": true, "instanceof": true, "case": true, "throw": true}

// at returns the innermost scope that holds the token at index i, -1 for
// the file.
func (fs *fileScopes) at(i int) int {
	// The last scope to start at or before i, then out through the scopes
	// around it to the first that still holds i.
	k := sort.Search(len(fs.sc), func(k int) bool { return fs.sc[k].lo > i }) - 1
	for k >= 0 && i >= fs.sc[k].hi {
		k = fs.sc[k].parent
	}
	return k
}

// within reports whether scope s is scope o or one inside it.
func (fs *fileScopes) within(s, o int) bool {
	if o < 0 {
		return true
	}
	for ; s >= 0; s = fs.sc[s].parent {
		if s == o {
			return true
		}
	}
	return false
}

// bindAt returns the scope a binding of name at index i belongs to: the one
// holding it, or the file for a Python name the function declares global or
// nonlocal (the file reaches further than the function around it holds).
func (fs *fileScopes) bindAt(i int, name string) int {
	s := fs.at(i)
	if s >= 0 && fs.lift[s][name] {
		return -1
	}
	return s
}
