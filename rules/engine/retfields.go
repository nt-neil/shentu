package engine

import "slices"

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
		case len(p) > 2 && p[1].op(":") && (p[0].Kind == Ident || p[0].Kind == Str && len(p[0].Parts) == 0):
			out[p[0].Text] = p[2:]
		default:
			return nil, false
		}
	}
	return out, true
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
	for k, t := range fs {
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
	for k, v := range r.fields {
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
		for k, tg := range names {
			if fs := sum.field(k); fs != nil && len(tg) == 1 && tg[0].Kind == Ident {
				a.setTarget(st, tg, a.callVal(st, fs, args), "=", false)
			}
		}
		return
	}
	key, _, ok := a.pathKey(lhs)
	if !ok {
		return
	}
	for k := range sum.fields {
		if fs := sum.field(k); fs != nil {
			v := a.callVal(st, fs, args)
			st[key+sepCh+"."+k] = entry{taint: v.taint, emb: v.emb, weak: v.weak, stop: v.stop}
		}
	}
}
