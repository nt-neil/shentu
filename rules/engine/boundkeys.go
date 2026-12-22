package engine

import "strings"

// boundKeysArg (bound_keys) reports whether arg is an array literal, or a
// variable of the function the file writes only as one, every element of
// which has a string literal key and a value that is no array literal and no
// expression object: ['status' => $in], $c['Posts.no'] = $in. Anything else
// (a value without a key, a number key, $c[] =, $c[$k] =, a spread, a call's
// result, a parameter, a reference) does not.
func (a *analysis) boundKeysArg(arg []Token) bool {
	arg = stripParens(arg)
	if len(arg) == 0 {
		return false
	}
	if lit, ok := arrLitInner(arg); ok {
		return a.boundElems(lit)
	}
	if len(arg) != 1 || arg[0].Kind != Var || arg[0].Text == "$this" {
		return false
	}
	name := arg[0].Text
	for _, p := range a.curParams {
		if p == name {
			return false
		}
	}
	t := a.ftoks
	if a.writtenOtherwise(name) || a.arrDynamic() || globalScoped(t, name) || newBound(t, name) {
		return false // a reference, foreach target, extract(), $$k, the global scope, an object
	}
	writes := 0
	for i := 0; i < len(t); i++ {
		if t[i].Kind != Var || t[i].Text != name {
			continue
		}
		j := i + 1
		if i > 0 && j < len(t) && (t[j].op(",") || t[j].op(")")) && (t[i-1].op("(") || t[i-1].op(",") || t[i-1].op("&")) {
			if !(t[i-1].op("(") && t[j].op(")") && i >= 2 && t[i-2].Kind == Ident && whereSink[strings.ToLower(t[i-2].Text)] && i >= 3 && t[i-3].op("->")) {
				return false // passed whole to a call that may take it by reference: only the where sinks themselves
			}
			continue
		}
		if j < len(t) && t[j].op("[") {
			c := closeOf(t, j)
			if c < 0 {
				return false
			}
			e := c // the last index of $c['a']['b']...
			for e+1 < len(t) && t[e+1].op("[") {
				if e = closeOf(t, e+1); e < 0 {
					return false
				}
			}
			if e+1 < len(t) && isAssignOp(t[e+1]) {
				if e != c {
					return false // $c['a']['b'] = $in: under a key that holds a group
				}
				if !(c == j+2 && t[j+1].Kind == Str && len(t[j+1].Parts) == 0 && t[c+1].op("=")) {
					return false // $c[] =, $c[$k] =, $c[0] =, $c['a']['b'] =, $c['a'] .=
				}
				if !a.boundValue(stmtToSemi(t, c+2)) {
					return false
				}
				writes++
			}
			continue
		}
		if j < len(t) && isAssignOp(t[j]) {
			if !t[j].op("=") {
				return false
			}
			rest := stmtToSemi(t, j+1)
			lit, ok := arrLitInner(rest)
			if !ok || !a.boundElems(lit) {
				return false
			}
			writes++
		}
	}
	return writes > 0
}

// arrLitInner returns what is between the brackets of [...] or array(...) when
// e is that literal and nothing more.
func arrLitInner(e []Token) ([]Token, bool) {
	e = stripParens(e)
	switch {
	case len(e) >= 2 && e[0].op("["):
		if closeOf(e, 0) == len(e)-1 {
			return e[1 : len(e)-1], true
		}
	case len(e) >= 3 && e[0].word("array") && e[1].op("("):
		if closeOf(e, 1) == len(e)-1 {
			return e[2 : len(e)-1], true
		}
	}
	return nil, false
}

func (a *analysis) boundElems(inner []Token) bool {
	for _, e := range splitTop(inner, isComma) {
		if len(e) == 0 {
			continue
		}
		if !(len(e) >= 3 && e[0].Kind == Str && len(e[0].Parts) == 0 && e[1].op("=>")) {
			return false // no key, a number key, a computed key, ...$a
		}
		if !a.boundValue(e[2:]) {
			return false
		}
	}
	return true
}

// boundValue: a value no array literal (a nested condition group: 'OR' => [...])
// and no expression object (new Expression(...), ->newExpr(...)), nor a
// variable the file assigns one ($e = new Expression(...); 'a' => $e).
func (a *analysis) boundValue(v []Token) bool {
	if len(v) == 0 {
		return false
	}
	if _, ok := arrLitInner(v); ok {
		return false
	}
	for _, tk := range v {
		if exprTok(tk) || tk.Kind == Var && tk.Text != "$this" && a.mayHoldExpr(tk.Text) {
			return false
		}
	}
	return true
}

func exprTok(tk Token) bool {
	return tk.word("new") || tk.Kind == Ident && strings.Contains(strings.ToLower(tk.Text), "expr")
}

// mayHoldExpr reports whether the file assigns variable name an object or an
// expression anywhere: new, or a value naming expr.
func (a *analysis) mayHoldExpr(name string) bool {
	t := a.ftoks
	if newBound(t, name) {
		return true
	}
	for i := 0; i+1 < len(t); i++ {
		if t[i].Kind == Var && t[i].Text == name && isAssignOp(t[i+1]) {
			for _, tk := range stmtToSemi(t, i+2) {
				if exprTok(tk) {
					return true
				}
			}
		}
	}
	return false
}

// stmtToSemi returns the expression starting at t[i] up to the ";" that ends
// its statement, line breaks included ($c = ['a' => 1]
// + $other;), or up to a bracket closing outside it.
func stmtToSemi(t []Token, i int) []Token {
	depth := 0
	for j := i; j < len(t); j++ {
		switch {
		case isOpen(t[j]):
			depth++
		case isClose(t[j]):
			if depth == 0 {
				return t[i:j]
			}
			depth--
		case depth == 0 && t[j].op(";"):
			return t[i:j]
		}
	}
	return t[i:]
}

var whereSink = map[string]bool{"where": true, "andwhere": true, "orwhere": true, "having": true}
