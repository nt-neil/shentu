package engine

import (
	"maps"
	"slices"
	"strings"
)

// Library mode reports input only where it is embedded in a larger string
// (analysis.hits). A helper's summary says its result embeds a parameter only
// when one of its returns builds that parameter into a string itself:
// concatenation, interpolation, sprintf or format, join or implode, with the
// parameter as an operand as it is (an element or property of it counts; a
// call made on it or around it does not), or a local the function sets that
// way and returns. A helper that looks something up from its parameter,
// escapes or quotes it, or returns an object or a tuple built from it may
// still carry the input, but not as text embedded in a string.

// libComposed returns the parameters of fi that a return builds into a string,
// those the function uses only to look something up, those a function
// declared in it names (libFlat), and those it assigns to or iterates over
// (libMoved: counted as built into the string too).
func (a *analysis) libComposed(fi *fnInfo) (composed, flat, nested, moved map[string]bool) {
	of := map[string]string{} // a parameter, or a local set to one as it is: the parameter
	for _, p := range fi.params {
		if p != "" {
			of[p] = p
		}
	}
	assigned := map[string][][]Token{} // a local's assigned values
	var rets [][]Token
	ownStmts(fi.f.body, 0, func(t []Token) {
		if len(t) > 1 && t[0].word("return") {
			rets = append(rets, trimSemi(t[1:]))
			return
		}
		if len(t) > 2 && (t[0].Kind == Var || t[0].Kind == Ident) && (t[1].op("=") || a.php && t[1].op(".=")) {
			rhs := trimSemi(t[2:])
			if t[1].op(".=") {
				// $s .= $p: the parameter joins the string
				rhs = append([]Token{{Kind: Str}, {Kind: Op, Text: "."}}, rhs...)
			}
			assigned[t[0].Text] = append(assigned[t[0].Text], rhs)
		}
	})
	for _, l := range slices.Sorted(maps.Keys(assigned)) { // in name order: $y = $x after $x = $p comes out the same every time
		if _, isP := of[l]; isP {
			continue
		}
		for _, rhs := range assigned[l] {
			if len(rhs) == 1 && of[rhs[0].Text] != "" && a.isParam(rhs, 0, of) {
				of[l] = of[rhs[0].Text] // $x = $p
			}
		}
	}
	c := &composer{a: a, of: of, assigned: assigned, out: map[string]bool{}}
	for _, e := range rets {
		c.in(e, 0)
	}
	flat, nested = a.libFlat(fi, of)
	moved = a.libMoved(fi, of)
	for _, p := range fi.params {
		if moved[p] {
			c.out[p] = true
			flat[p] = false
		}
	}
	return c.out, flat, nested, moved
}

// libMoved returns the parameters the body assigns to or iterates over: on the
// left of an assignment (=, .=, +=, ++, an element of it, list() or [...] or a
// tuple), a loop variable or the name after as, after & (a reference, or a
// parameter declared by reference), an argument a PHP built-in writes to; or
// what foreach, for ... in/of, a comprehension or a callback method (map,
// forEach, array_map, ...) goes over. What they hold at the return is not
// followed, so they count as built into it (fail closed).
func (a *analysis) libMoved(fi *fnInfo, of map[string]string) map[string]bool {
	out := map[string]bool{}
	for k, x := range fi.f.params {
		if a.php && x.op("&") && k+1 < len(fi.f.params) && of[fi.f.params[k+1].Text] != "" {
			out[of[fi.f.params[k+1].Text]] = true // function f(&$p)
		}
	}
	ownStmtList(fi.f.body, 0, func(s *stmt) {
		r := trimSemi(s.toks)
		if s.loop == "each" || s.loop == "in" || s.loop == "for" {
			// foreach ($a as $k => $v), for k in a, for (const k of a), for (i = 0;
			// i < p.length; i++): the header without its keyword; the list is gone
			// over (by index too), the names are assigned
			for k := range r {
				if a.isParam(r, k, of) {
					out[of[r[k].Text]] = true
				}
			}
			return
		}
		if len(r) == 3 && r[1].op("=") && of[r[0].Text] != "" && of[r[0].Text] == of[r[2].Text] {
			return // $x = $p: x is p (of)
		}
		if a.copiedTo(r, of) {
			return // p = cloneDeep(p): p is still p, only copied
		}
		for k := range r {
			if a.isParam(r, k, of) && (a.assignedAt(r, k) || a.iteratedAt(r, k)) {
				out[of[r[k].Text]] = true
			}
		}
	})
	return out
}

// copiedTo reports whether r reassigns a parameter (or a name that is it) to a
// plain copy of itself: p = Utils.cloneDeep(p), p = structuredClone(p),
// p = Object.assign({}, p), p = {...p}, p = [...p]; p = copy.deepcopy(p),
// p = copy.copy(p), p = dict(p), p = list(p). The copy holds what p held, so
// p is still p. Anything more (another argument, a field, part of p) is not
// a copy (fail closed).
func (a *analysis) copiedTo(r []Token, of map[string]string) bool {
	if len(r) < 5 || !r[1].op("=") || of[r[0].Text] == "" || a.php {
		return false
	}
	t, v := r[2:], ""
	js := !a.py
	switch {
	case len(t) == 4 && t[1].op("(") && t[3].op(")") && t[0].Kind == Ident:
		// cloneDeep(p), structuredClone(p); deepcopy(p), dict(p), list(p)
		if n := t[0].Text; n == "cloneDeep" || n == "deepcopy" || js && n == "structuredClone" || a.py && (n == "dict" || n == "list") {
			v = t[2].Text
		}
	case len(t) == 6 && t[0].Kind == Ident && t[1].op(".") && t[3].op("(") && t[5].op(")"):
		// X.cloneDeep(p), X.deepcopy(p); _.clone(p), lodash.clone(p), Utils.clone(p); copy.copy(p)
		x, n := t[0].Text, t[2].Text
		if n == "cloneDeep" || n == "deepcopy" || js && n == "clone" && (x == "_" || x == "lodash" || x == "Utils") || a.py && x == "copy" && n == "copy" {
			v = t[4].Text
		}
	case js && len(t) == 9 && t[0].Text == "Object" && t[1].op(".") && t[2].Text == "assign" && t[3].op("(") && t[4].op("{") && t[5].op("}") && t[6].op(",") && t[8].op(")"):
		v = t[7].Text // Object.assign({}, p)
	case js && len(t) == 4 && t[1].op("...") && (t[0].op("{") && t[3].op("}") || t[0].op("[") && t[3].op("]")):
		v = t[2].Text // {...p}, [...p]
	}
	return v != "" && of[v] == of[r[0].Text]
}

// assignOp reports whether x assigns (=, .=, +=, ??=, :=, ...), not compares.
func assignOp(x Token) bool {
	if x.Kind != Op || !strings.HasSuffix(x.Text, "=") {
		return false
	}
	switch x.Text {
	case "==", "===", "!=", "!==", "<=", ">=", "<>":
		return false
	}
	return true
}

// byRefArg lists PHP built-ins that write to an argument (0-based position).
var byRefArg = map[string]int{
	"preg_match": 2, "preg_match_all": 2, "parse_str": 1, "mb_parse_str": 1, "settype": 0,
	"array_push": 0, "array_unshift": 0, "array_splice": 0, "array_shift": 0, "array_pop": 0, "array_walk": 0,
	"sort": 0, "rsort": 0, "usort": 0, "uasort": 0, "uksort": 0, "ksort": 0, "krsort": 0, "asort": 0, "arsort": 0, "shuffle": 0,
}

// assignedAt reports whether the parameter at e[k] (or an element of it) is
// assigned to there.
func (a *analysis) assignedAt(e []Token, k int) bool {
	if k > 0 && (e[k-1].op("++") || e[k-1].op("--")) {
		return true
	}
	if a.php && k > 0 && e[k-1].op("&") && (k < 2 || !(e[k-2].Kind == Var || e[k-2].Kind == Ident || e[k-2].Kind == Num || e[k-2].Kind == Str || isClose(e[k-2]))) {
		return true // &$p: a reference to it
	}
	end, ok := a.operandEnd(e, k)
	if !ok {
		end = k + 1
	}
	o := openAround(e, k)
	if end < len(e) && (e[end].op("++") || e[end].op("--")) {
		return true
	}
	if end < len(e) && assignOp(e[end]) {
		// f(p=1) in Python names a keyword argument
		return a.php || !(o >= 0 && e[o].op("(") && (e[k-1].op("(") || e[k-1].op(",")) && e[end].op("="))
	}
	// list($a, $p) = ..., [$a, $p] = ..., ({a, p} = ...), a, p = ...
	j := end
	for j < len(e) && (e[j].op(",") || e[j].Kind == Var || e[j].Kind == Ident && !e[j].word("in") && !e[j].word("of") && !e[j].word("as")) {
		j++
	}
	if o < 0 && j > end && j < len(e) && assignOp(e[j]) {
		return true // a, p = ... (Python, at the top)
	}
	if o >= 0 && (e[o].op("[") && (o == 0 || !(e[o-1].Kind == Var || e[o-1].Kind == Ident && !listWord(e[o-1]) || isClose(e[o-1]))) ||
		e[o].op("(") && o > 0 && e[o-1].word("list") || e[o].op("{") || e[o].op("(") && !a.php) {
		if c := closeOf(e, o); c+1 < len(e) && assignOp(e[c+1]) {
			return true
		}
	}
	// a loop variable, or the name after as: foreach ($a as $k => &$p), for a, p in ..., for (const p of ...), with ... as p
	for j := k - 1; j >= 0; j-- {
		x := e[j]
		switch {
		case x.word("as") || x.word("for"):
			return true
		case x.word("const") || x.word("let") || x.word("var"):
			return j >= 2 && e[j-1].op("(") && e[j-2].word("for")
		case x.op(",") || x.op("=>") || x.op("&") || x.op("[") || x.op("(") || x.op("{") || x.Kind == Var || x.Kind == Ident && !x.word("in") && !x.word("of"):
			continue
		}
		break
	}
	if a.php && o >= 1 && e[o].op("(") && e[o-1].Kind == Ident {
		if n, ok := byRefArg[strings.ToLower(e[o-1].Text)]; ok && argPos(e, o, k) == n {
			return true
		}
	}
	return false
}

// iterMethod lists the methods and functions that go over a list they are given.
var iterMethod = map[string]bool{"forEach": true, "map": true, "flatMap": true, "reduce": true, "reduceRight": true, "filter": true}
var iterFunc = map[string]bool{"array_map": true, "array_walk": true, "array_walk_recursive": true, "array_filter": true, "array_reduce": true, "map": true, "filter": true}

// iterOf lists the JS calls whose result lists what they are given:
// Object.keys(p).forEach(...), Array.from(p).map(...).
var iterOf = map[string]string{"keys": "Object", "values": "Object", "entries": "Object", "from": "Array"}

// iteratedAt reports whether the parameter at e[k] is what a loop, a
// comprehension or a callback method goes over.
func (a *analysis) iteratedAt(e []Token, k int) bool {
	// a comprehension or generator (Python): [... for x in p], (... for x in p)
	// (loop headers are their statements': libMoved)
	for j := k - 1; j >= 1 && !a.php; j-- {
		if e[j].word("in") && slices.ContainsFunc(e[:j], func(x Token) bool { return x.word("for") }) {
			return true
		}
	}
	o := openAround(e, k)
	// p.map(...), p.forEach(...): the chain from the parameter up to the method;
	// Object.keys(p).forEach(...): from the call that lists it
	from := k + 1
	if !a.php && o >= 3 && e[o].op("(") && e[o-2].op(".") && iterOf[e[o-1].Text] != "" && e[o-3].Text == iterOf[e[o-1].Text] && argPos(e, o, k) == 0 {
		from = closeOf(e, o) + 1
	}
	for j := from; !a.php && j+2 < len(e) && (e[j].op(".") || e[j].op("?.")); j += 2 {
		if iterMethod[e[j+1].Text] && e[j+2].op("(") {
			return true
		}
		if e[j+1].Kind != Ident {
			break
		}
	}
	if o < 1 || !e[o].op("(") || e[o-1].Kind != Ident {
		return false
	}
	if iterFunc[strings.ToLower(e[o-1].Text)] {
		return true // array_map(f, $p), map(f, p)
	}
	// Python: reduce(f, p), functools.reduce(f, p), itertools.chain(p, ...)
	return a.py && (e[o-1].Text == "reduce" || o >= 3 && e[o-2].op(".") && e[o-3].Text == "itertools")
}

// libFlat returns the parameters that the body uses only to look something up:
// as an index (m[p]), an argument of new, a dict key, or an argument (by
// position or by name) a summarized callee does not give back as it is (or
// looks up with itself). Any other use, anywhere in the body (a call on it or
// around it, a cast, ??, ?:, a branch, a copy into an array or another local, a
// function or closure declared in it that names it), and the parameter is not
// flat: what the function returns may be the argument's text, so the caller's
// string stays embedded (callVal). The heads of if and while (without an
// assignment) and throw or raise give nothing back.
func (a *analysis) libFlat(fi *fnInfo, of map[string]string) (flat, nested map[string]bool) {
	flat, nested = map[string]bool{}, map[string]bool{}
	for _, p := range fi.params {
		if p != "" {
			flat[p] = true
		}
	}
	ownStmts(fi.f.body, 0, func(t []Token) {
		if len(t) == 0 || t[0].word("throw") || t[0].word("raise") {
			return
		}
		if (t[0].word("if") || t[0].word("elif") || t[0].word("elseif") || t[0].word("while")) && !hasOp(t, "=") {
			return
		}
		if r := trimSemi(t); len(r) == 3 && r[1].op("=") && of[r[0].Text] != "" && of[r[0].Text] == of[r[2].Text] {
			return // $x = $p: x is p (of)
		}
		if a.copiedTo(trimSemi(t), of) {
			return // p = cloneDeep(p)
		}
		a.flatScan(t, of, flat)
	})
	nestedUses(fi.f.body, 0, of, nested)
	for _, p := range fi.params {
		if nested[p] {
			flat[p] = false
		}
	}
	return flat, nested
}

// nestedUses sets in out each parameter that a function declared in ss (a
// closure, an arrow function, its use list, a nested def) names anywhere.
func nestedUses(ss []*stmt, depth int, of map[string]string, out map[string]bool) {
	if depth > maxNest {
		return
	}
	for _, s := range ss {
		fs := s.funcs
		if s.fn != nil {
			fs = append(slices.Clip(fs), s.fn)
		}
		for _, f := range fs {
			namesIn(f.uses, of, out)
			allStmts(f.body, depth+1, func(t []Token) { namesIn(t, of, out) })
		}
		nestedUses(s.body, depth+1, of, out)
		nestedUses(s.els, depth+1, of, out)
		nestedUses(s.orelse, depth+1, of, out)
		for _, h := range s.handlers {
			nestedUses(h, depth+1, of, out)
		}
		for _, c := range s.cases {
			nestedUses(c, depth+1, of, out)
		}
	}
}

// allStmts calls f on each statement of ss, the bodies of the functions they
// declare included.
func allStmts(ss []*stmt, depth int, f func([]Token)) {
	if depth > maxNest {
		return
	}
	for _, s := range ss {
		f(s.toks)
		for _, g := range s.funcs {
			f(g.uses)
			allStmts(g.body, depth+1, f)
		}
		if s.fn != nil {
			allStmts(s.fn.body, depth+1, f)
		}
		allStmts(s.body, depth+1, f)
		allStmts(s.els, depth+1, f)
		allStmts(s.orelse, depth+1, f)
		for _, h := range s.handlers {
			allStmts(h, depth+1, f)
		}
		for _, c := range s.cases {
			allStmts(c, depth+1, f)
		}
	}
}

// namesIn sets in out each parameter t names, in its strings too.
func namesIn(t []Token, of map[string]string, out map[string]bool) {
	for _, x := range t {
		for _, p := range x.Parts {
			namesIn(p.Toks, of, out)
		}
		if p := of[x.Text]; p != "" && (x.Kind == Var || x.Kind == Ident) {
			out[p] = true
		}
	}
}

func hasOp(t []Token, op string) bool {
	for _, x := range t {
		if x.op(op) {
			return true
		}
	}
	return false
}

// flatScan marks not flat each parameter that e uses other than to look up.
func (a *analysis) flatScan(e []Token, of map[string]string, flat map[string]bool) {
	for k, x := range e {
		for _, p := range x.Parts {
			a.flatScan(p.Toks, of, flat)
		}
		if p := of[x.Text]; p != "" && a.isParam(e, k, of) && !a.lookupAt(e, k) {
			flat[p] = false
		}
	}
}

// lookupAt reports whether the parameter at e[k] is used there only to look up.
func (a *analysis) lookupAt(e []Token, k int) bool {
	end, ok := a.operandEnd(e, k)
	if !ok || end != k+1 {
		return false // a call made on it, or an element or property of it
	}
	if end < len(e) && e[end].op("=") {
		return true // assigned to (what it held is gone), or the name of a keyword argument
	}
	var left, right Token
	if k > 0 {
		left = e[k-1]
	}
	if end < len(e) {
		right = e[end]
	}
	if left.op("[") && right.op("]") && k >= 2 && (e[k-2].Kind == Var || e[k-2].Kind == Ident && !listWord(e[k-2]) || e[k-2].op("]")) {
		return true // m[p]
	}
	start := k // the argument's start: get(id=p) and find(id: $p) are arguments too, by name
	if k >= 3 && (!a.php && left.op("=") || a.php && left.op(":")) && e[k-2].Kind == Ident && (e[k-3].op("(") || e[k-3].op(",")) {
		start = k - 2
	}
	whole := start > 0 && (e[start-1].op("(") || e[start-1].op(",")) && (right.op(")") || right.op(","))
	o := openAround(e, k)
	if o < 0 {
		return false
	}
	if !a.php && e[o].op("{") && right.op(":") && (left.op("{") || left.op(",")) {
		return true // {p: ...}
	}
	if !whole || o < 1 || !e[o].op("(") || e[o-1].Kind != Ident {
		return false
	}
	if o >= 2 && e[o-2].word("new") {
		return true // new X($p)
	}
	s := a.callSummary(e, o-1, a.calleeKey(e, o-1))
	if s == nil {
		return false
	}
	idx := a.argIndex(s, callArgs(e, o))
	pos := argPos(e, o, start)
	if pos >= len(idx) || idx[pos] < 0 {
		return pos < len(idx) && idx[pos] == noParam // an argument it takes no parameter for
	}
	bit := uint64(1) << idx[pos]
	return s.ret&bit == 0 || s.retFlat&bit != 0
}

// listWord reports whether x is a word after which [ opens a list, not an index.
func listWord(x Token) bool {
	for _, w := range []string{"return", "yield", "in", "of", "else", "and", "or", "not", "await", "case", "echo", "print", "is"} {
		if x.word(w) {
			return true
		}
	}
	return false
}

type composer struct {
	a        *analysis
	of       map[string]string
	assigned map[string][][]Token
	out      map[string]bool
}

// in adds the parameters that e builds into a string directly; depth 0 is a
// return, 1 the value of a local it returns or joins.
func (c *composer) in(e []Token, depth int) {
	a := c.a
	if depth == 0 && len(e) == 1 && (e[0].Kind == Var || e[0].Kind == Ident) && c.of[e[0].Text] == "" {
		for _, rhs := range c.assigned[e[0].Text] {
			c.in(rhs, 1) // $sql = "..." . $p; return $sql;
		}
	}
	for k, x := range e {
		for _, p := range x.Parts {
			// "...$p...", f"...{p}...", `...${p}...`: the interpolation is the parameter,
			// or ends in it after a ? or : (`${x === undefined ? '*' : cols.map(...).join(', ')}`)
			for j := range p.Toks {
				if (j == 0 || p.Toks[j-1].op("?") || p.Toks[j-1].op(":")) && a.isParam(p.Toks, j, c.of) {
					if end, ok := a.operandEnd(p.Toks, j); ok && end == len(p.Toks) {
						c.out[c.of[p.Toks[j].Text]] = true
					}
				}
			}
		}
		if x.Kind != Var && x.Kind != Ident || k > 0 && (memberOp(a.php, e[k-1]) || e[k-1].op(".") && !a.php) {
			continue
		}
		end, ok := a.operandEnd(e, k)
		if !ok {
			continue
		}
		if p := c.of[x.Text]; p != "" && a.isParam(e, k, c.of) {
			if a.joinedHere(e, k, end) || a.inJoinedArray(e, k, end) || c.forwarded(e, k, end) {
				c.out[p] = true
			}
			continue
		}
		if depth == 0 && end == k+1 && a.joinedHere(e, k, end) {
			// implode(' ', $parts): a local array that holds a parameter as an element
			for _, rhs := range c.assigned[x.Text] {
				for j := range rhs {
					if p := c.of[rhs[j].Text]; p != "" && a.isParam(rhs, j, c.of) {
						if end2, ok := a.operandEnd(rhs, j); ok && a.arrayElem(rhs, j, end2) {
							c.out[p] = true
						}
					}
				}
			}
		}
	}
}

// arrayElem reports whether e[k:end] is a whole element of an array literal.
func (a *analysis) arrayElem(e []Token, k, end int) bool {
	o := openAround(e, k)
	if o < 0 {
		return false
	}
	left, right := e[k-1], Token{}
	if end < len(e) {
		right = e[end]
	}
	if !(left.op("[") || left.op("(") || left.op(",")) || !(right.op("]") || right.op(")") || right.op(",")) {
		return false
	}
	return e[o].op("[") || a.php && e[o].op("(") && o > 0 && e[o-1].Kind == Ident && strings.EqualFold(e[o-1].Text, "array")
}

// inJoinedArray reports whether e[k:end] is an element of an array literal
// that implode or join joins: implode(' AND ', [$id, 'a = 1']).
func (a *analysis) inJoinedArray(e []Token, k, end int) bool {
	if !a.arrayElem(e, k, end) {
		return false
	}
	o := openAround(e, k)
	if e[o].op("(") { // array(...)
		o--
	}
	c := closeOf(e, o+boolInt(e[o].Kind == Ident))
	return a.joinedHere(e, o, c+1)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// forwarded reports whether e[k:end] is a whole argument of a call to a function
// whose summary says its result builds that argument into a string.
func (c *composer) forwarded(e []Token, k, end int) bool {
	a := c.a
	if k == 0 || !(e[k-1].op("(") || e[k-1].op(",")) || end >= len(e) || !(e[end].op(")") || e[end].op(",")) {
		return false
	}
	o := openAround(e, k)
	if o < 1 || !e[o].op("(") || e[o-1].Kind != Ident {
		return false
	}
	s := a.callSummary(e, o-1, a.calleeKey(e, o-1))
	if s == nil {
		return false
	}
	pos := argPos(e, o, k)
	idx := a.argIndex(s, callArgs(e, o))
	return pos < len(idx) && idx[pos] >= 0 && s.retEmb&(1<<idx[pos]) != 0
}

// ownStmts calls f on each statement of the body, its nested blocks included,
// but not the bodies of the functions it declares.
func ownStmts(ss []*stmt, depth int, f func([]Token)) {
	ownStmtList(ss, depth, func(s *stmt) { f(s.toks) })
}

// ownStmtList is ownStmts with the statement itself.
func ownStmtList(ss []*stmt, depth int, f func(*stmt)) {
	if depth > maxNest {
		return
	}
	for _, s := range ss {
		f(s)
		ownStmtList(s.body, depth+1, f)
		ownStmtList(s.els, depth+1, f)
		ownStmtList(s.orelse, depth+1, f)
		for _, h := range s.handlers {
			ownStmtList(h, depth+1, f)
		}
		for _, c := range s.cases {
			ownStmtList(c, depth+1, f)
		}
	}
}

// isParam reports whether e[k] names a parameter (not a property of the same name).
func (a *analysis) isParam(e []Token, k int, of map[string]string) bool {
	x := e[k]
	if a.php {
		if x.Kind != Var || of[x.Text] == "" {
			return false
		}
	} else if x.Kind != Ident || of[x.Text] == "" {
		return false
	}
	return k == 0 || !memberOp(a.php, e[k-1]) && !(e[k-1].op(".") && !a.php)
}

// operandEnd returns the end of the operand that starts with the parameter at
// e[k]: its elements and properties are part of it ($p['a'], $p->a, p.a, p[0]).
// A call on it ends it as not an operand as it is (p.strip(), $p->esc()),
// except a JavaScript or Python chain that ends in .join(...), which does
// build a string from it.
func (a *analysis) operandEnd(e []Token, k int) (int, bool) {
	j := k + 1
	for j < len(e) {
		switch {
		case e[j].op("["):
			j = closeOf(e, j) + 1
		case j+1 < len(e) && e[j+1].Kind == Ident && (memberOp(a.php, e[j]) || !a.php && e[j].op(".")):
			if j+2 < len(e) && e[j+2].op("(") {
				if a.php {
					return 0, false
				}
				c := closeOf(e, j+2)
				if e[j+1].Text == "join" {
					return c + 1, true // p.map(...).join(', ')
				}
				j = c + 1
				continue
			}
			j += 2
		default:
			if j > k+1 && !a.php && e[j-1].op(")") {
				return 0, false // p.strip(): a call made on it, not followed by join
			}
			return j, true
		}
	}
	if j > k+1 && !a.php && e[j-1].op(")") {
		return 0, false
	}
	return j, true
}

// joinedHere reports whether the operand e[k:end] is built into a string where
// it stands: next to a concatenation, as a value of sprintf, format or %, or as
// what implode or join join. The format string itself is not such a value.
func (a *analysis) joinedHere(e []Token, k, end int) bool {
	if end > k+1 && !a.php && e[end-1].op(")") {
		return true // the .join(...) chain of operandEnd
	}
	var left, right Token
	if k > 0 {
		left = e[k-1]
	}
	if end < len(e) {
		right = e[end]
	}
	if a.php {
		if left.op(".") || right.op(".") {
			return true
		}
	} else if (left.op("+") || right.op("+")) && hasTopStr(e) {
		return true
	}
	if a.py && left.op("%") && k >= 2 && e[k-2].Kind == Str {
		return true // "..." % p
	}
	// A whole argument of a call: which call, and which argument.
	if !(left.op("(") || left.op(",")) || !(right.op(")") || right.op(",")) {
		return false
	}
	o := openAround(e, k)
	if o < 1 {
		return false
	}
	idx := argPos(e, o, k)
	name := e[o-1]
	switch {
	case a.py && name.op("%") || a.py && o >= 2 && e[o-1].op("%"):
		return o >= 2 && e[o-2].Kind == Str // "..." % (a, p)
	case name.Kind != Ident:
		return false
	}
	method := o >= 2 && (memberOp(a.php, e[o-2]) || !a.php && e[o-2].op("."))
	switch n := name.Text; {
	case a.php && !method && (n == "sprintf" || n == "vsprintf"):
		return idx >= 1
	case a.php && !method && (n == "implode" || n == "join"):
		return true
	case !a.php && method && (n == "format" || n == "join"):
		return true // "...{}".format(p), ", ".join(p)
	}
	return false
}

// openAround returns the index of the bracket that encloses e[k], or -1.
func openAround(e []Token, k int) int {
	depth := 0
	for j := k - 1; j >= 0; j-- {
		switch {
		case isClose(e[j]):
			depth++
		case isOpen(e[j]):
			if depth == 0 {
				return j
			}
			depth--
		}
	}
	return -1
}

// hasTopStr reports whether e has a string literal outside any bracket.
func hasTopStr(e []Token) bool {
	depth := 0
	for _, x := range e {
		switch {
		case isOpen(x):
			depth++
		case isClose(x):
			depth--
		case depth == 0 && x.Kind == Str:
			return true
		}
	}
	return false
}

// argPos returns which argument of the call opened at e[open] holds e[pos].
func argPos(e []Token, open, pos int) int {
	n, depth := 0, 0
	for k := open + 1; k < pos && k < len(e); k++ {
		switch {
		case isOpen(e[k]):
			depth++
		case isClose(e[k]):
			depth--
		case depth == 0 && e[k].op(","):
			n++
		}
	}
	return n
}
