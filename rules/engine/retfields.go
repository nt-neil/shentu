package engine

import (
	"maps"
	"slices"
)

// A JavaScript helper that returns an object literal ({ full, name: x }) is
// summarised per key as well as whole, so that a caller reading one key
// (r.full, const { full } = f(...), f(...).full) gets what that key holds and
// not what the other keys hold. Every other use of the result (r itself, r[k],
// a key the literal does not have) still reads the whole value.

// objFields splits an object literal of plain keys into its keys' values:
// { a, b: x, "c": y }. ok is false for anything else: no literal, a spread,
// a computed key, a method or a getter.
func objFields(t []Token) (map[string][]Token, bool) {
	t = stripParens(t)
	if len(t) < 2 || !t[0].op("{") || closeOf(t, 0) != len(t)-1 {
		return nil, false
	}
	out := map[string][]Token{}
	for _, p := range splitTop(inside(t, 0, len(t)-1), isComma) {
		switch {
		case len(p) == 0:
			// a trailing comma
		case len(p) == 1 && p[0].Kind == Ident:
			out[p[0].Text] = p
		case len(p) > 2 && p[1].op(":") && (p[0].Kind == Ident || p[0].Kind == Str && len(p[0].Parts) == 0 && identName(p[0].Text)) && !funcValue(p[2:]):
			out[p[0].Text] = p[2:]
		default:
			return nil, false
		}
	}
	return out, true
}

// identName reports whether a quoted key is written as a plain name could be
// ("full"), so that it is the same key as r.full.
func identName(s string) bool {
	for i, c := range s {
		if !(c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return s != ""
}

// funcValue reports whether a key's value is a function (a literal, an arrow
// function, async ...): what calling it returns is not the value of the key.
func funcValue(t []Token) bool {
	for _, x := range t {
		if x.Kind == Func || x.word("function") || x.word("async") || x.op("=>") {
			return true
		}
	}
	return false
}

// keyReadsOnly reports whether every use of name in the file, other than its
// declaration (const name = ...), reads a key of it (name.k, not called, not
// written) or only tests it (!name, if (name), name && x,
// name ? x : y, name === null): so the object r = f(x) gives is never aliased, spread, passed
// on or changed in a way the state does not see, and r.k keeps what f put
// there. Any other name of the file that happens to be the same is a use too.
func keyReadsOnly(t []Token, name string) bool {
	cmp := func(x Token) bool { return x.op("===") || x.op("!==") || x.op("==") || x.op("!=") }
	// r && x and r ? x : y give r only when it is falsy; r || x, x && r and
	// x || r can give r itself, so they count as other uses
	tests := func(prev, next Token) bool { return next.op("&&") || next.op("?") || cmp(next) || cmp(prev) }
	for i, x := range t {
		if x.Kind != Ident || x.Text != name || i > 0 && memberOp(false, t[i-1]) {
			continue
		}
		var prev, next Token
		if i > 0 {
			prev = t[i-1]
		}
		if i+1 < len(t) {
			next = t[i+1]
		}
		switch {
		case isAssignOp(next) && next.Text == "=" && prev.Kind == Ident && declWords[prev.Text]:
			// const r = ...: the declaration. Writing r again (r = ..., in this
			// function or in a closure that may run later) is another use.
		case memberOp(false, next) && i+2 < len(t) && t[i+2].Kind == Ident:
			j := i + 3
			for j+1 < len(t) && (memberOp(false, t[j]) && t[j+1].Kind == Ident || t[j].op("[")) {
				if t[j].op("[") {
					j = closeOf(t, j) + 1
				} else {
					j += 2
				}
			}
			if j < len(t) && (t[j].op("(") || isAssignOp(t[j]) || t[j].op("++") || t[j].op("--")) {
				return false // r.k(...) may change r; r.k = ... and r.k.x = ..., here or in a closure, change it
			}
		case prev.op("!") || prev.word("typeof") || tests(prev, next):
		case prev.op("(") && next.op(")") && i > 1 && (t[i-2].word("if") || t[i-2].word("while")):
		case declWords[prev.Text] && prev.Kind == Ident && (next.op(";") || next.op(",") || isAssignOp(next)):
		default:
			return false
		}
	}
	return true
}

// retFields records, for the summary being made, the value of each key of
// the object a return gives, input or not (a key made clean keeps its Stop).
// A return carrying input that is no such literal makes the keys unknown for
// the whole function.
func (a *analysis) retFields(st state, rest []Token, taint bool) {
	fs, ok := objFields(rest)
	if !ok {
		a.summ.fieldsBad = a.summ.fieldsBad || taint
		return
	}
	if a.summ.fields == nil {
		a.summ.fields = map[string]val{}
	}
	for _, k := range slices.Sorted(maps.Keys(fs)) { // in key order: expr may hit the work cap
		t := fs[k]
		a.summ.fields[k] = or(a.summ.fields[k], a.expr(st, t, false))
	}
}

// field is the summary of what key k of the function's result carries, for
// callVal: nil when the function's returns are not all literals with known
// keys, or none of them has k (then the whole result is read).
func (s *summary) field(k string) *summary {
	fr, ok := s.fields[k]
	if !ok || s.fieldsBad || s.capped {
		return nil
	}
	return &summary{params: s.params, rest: s.rest, ret: fr.ret, retWeak: fr.retWeak, retEmb: fr.retEmb, retSrc: fr.retSrc, retStop: fr.retStop}
}

// fieldRet is what one key of the result carries, as summary's ret fields do
// for the whole result.
type fieldRet struct {
	ret, retWeak, retEmb uint64
	retSrc               bool
	retStop              []int32
}

func (f *fieldRet) equal(o *fieldRet) bool {
	return f.ret == o.ret && f.retWeak == o.retWeak && f.retEmb == o.retEmb && f.retSrc == o.retSrc && slices.Equal(f.retStop, o.retStop)
}

// addFields adds one run's keys to the summary's: bit is the parameter i the
// run gave input (0 for the run with the rule's sources).
func (s *summary) addFields(r *summRun, bit uint64, i int) {
	if s.fieldsBad {
		return
	}
	if r.fieldsBad {
		s.fields, s.fieldsBad = nil, true
		return
	}
	for _, k := range slices.Sorted(maps.Keys(r.fields)) {
		v := r.fields[k]
		if s.fields == nil {
			s.fields = map[string]*fieldRet{}
		}
		f := s.fields[k]
		if f == nil {
			f = &fieldRet{}
			s.fields[k] = f
		}
		switch {
		case bit == 0:
			f.retSrc = f.retSrc || v.taint && !v.weak
		case v.taint:
			f.ret |= bit
			if v.weak {
				f.retWeak |= bit
			}
			if v.emb {
				f.retEmb |= bit
			}
		case v.stop != 0:
			for len(f.retStop) <= i {
				f.retStop = append(f.retStop, 0)
			}
			f.retStop[i] = v.stop
		}
	}
}

// assignFields: after r = f(x) or { full, n: m } = f(x), with f's result an
// object literal of known keys, r.full (or full) holds only what that key
// holds. assign has already given the target the whole value: r itself, and
// a key the summary does not know, keep reading it.
func (a *analysis) assignFields(st state, lhs, rhs []Token) {
	if a.raw {
		return
	}
	for len(lhs) > 0 && lhs[0].Kind == Ident && declWords[lhs[0].Text] {
		lhs = lhs[1:]
	}
	if len(rhs) > 0 && rhs[0].word("await") {
		rhs = rhs[1:]
	}
	if len(rhs) < 3 || rhs[0].Kind != Ident {
		return
	}
	open := 1
	if !rhs[1].op("(") {
		if len(rhs) < 5 || !memberOp(false, rhs[1]) || rhs[2].Kind != Ident || !rhs[3].op("(") {
			return
		}
		open = 3
	}
	if closeOf(rhs, open) != len(rhs)-1 {
		return
	}
	sum := a.callSummary(rhs, open-1, a.calleeKey(rhs, open-1))
	if sum == nil || len(sum.fields) == 0 {
		return
	}
	args := callArgs(rhs, open)
	if names, ok := objFields(lhs); ok {
		for _, k := range slices.Sorted(maps.Keys(names)) { // in key order: callVal may hit the work cap
			tg := names[k]
			if fs := sum.field(k); fs != nil && len(tg) == 1 && tg[0].Kind == Ident {
				a.setTarget(st, tg, a.callVal(st, fs, args), "=", false)
			}
		}
		return
	}
	if len(lhs) != 1 || lhs[0].Kind != Ident || !keyReadsOnly(a.ftoks, lhs[0].Text) {
		return // r.k keeps what f put there only while nothing else can reach r
	}
	key := lhs[0].Text
	for _, k := range slices.Sorted(maps.Keys(sum.fields)) {
		if fs := sum.field(k); fs != nil {
			v := a.callVal(st, fs, args)
			st[key+sepCh+"."+k] = entry{taint: v.taint, emb: v.emb, weak: v.weak, stop: v.stop}
		}
	}
}
