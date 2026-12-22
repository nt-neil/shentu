package engine

import (
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// The analysis walks one function at a time, statement by statement, in order. It
// keeps a state: which variables (and member or index paths such as $user->lang)
// hold user input. Two layers share the walk:
//
//   - layer A: a sink whose dangerous argument contains a source, not wrapped in
//     one of the rule's sanitizers, is reported;
//   - layer B: an assignment from a tainted value taints the variable; taint
//     flows through concatenation, interpolation, calls, array and member access;
//     a sanitizer's result is clean; a check that rejects or replaces a value
//     (an allowlist, a type check, a path containment check) makes it clean on
//     the paths where the check holds. A sink reached by a tainted variable is
//     reported.
//
// Closures see the variables of the code around them; calls to other functions
// of the same file go through summaries (interproc.go).

const sepCh = "\x1f" // separates the parts of a path key: "$user" sepCh ".lang"

type entry struct {
	taint bool
	src   bool // the key is a source expression a check made clean (req.body.email)
	sep   bool // the value ends with a path separator ($base = realpath(...) . DIRECTORY_SEPARATOR)
	san   bool // the value was made by a sanitizer (env = SandboxedEnvironment())
	pre   bool // the value starts with a fixed part ($p = WP_PLUGIN_DIR . '/' . $name)
	raw   bool // the value came from input, even through a sanitizer ($n = basename($_GET['n']))
	emb   bool // the input is embedded in a larger string ("WHERE id = " . $id), not passed as is
	weak  bool // all the input came through the result of a call the analysis does not know (get_post($id))
	arr   bool // PHP: the value is an array, on every path that taints it (array(...), [...], explode()): maybe_unserialize() returns it as is
	keys  bool // an array tainted only by what was written under literal keys ($q['a'] = $in): another literal key it does not hold reads clean (get)
	ext   bool // tainted only by extract() of input, which sets strings and arrays: a property of it ($wpdb->prefix) holds no input (postfix)
	// litKeys (PHP): an array every key of which is a literal (['db.host' =>
	// $in], array(...), [], written by literal key since), on every path, with
	// input in it or not: a foreach over it binds keys that are no input (loop).
	// Any write under a computed key clears it.
	litKeys bool
	stop    int32 // clean, but made so from input at this Stop (stops.go)
	lb      bool  // every tainted part had its line breaks removed (linebreak.go)
}

type state map[string]entry

func (s state) clone() state {
	if s == nil {
		return state{}
	}
	return maps.Clone(s)
}

// get returns the entry of key or of its longest stored prefix. A literal key
// an array tainted only through other literal keys does not hold reads clean:
// after $q['category'] = $in, $q['callback'] carries no input, while $q and
// $q[$k] do.
func (s state) get(key string) (entry, bool) {
	below := "" // the part of key right under k
	for k := key; k != ""; {
		if e, ok := s[k]; ok {
			if e.keys && e.taint && strings.HasPrefix(below, "[") && below != "[*]" {
				e.taint, e.raw, e.emb, e.weak, e.arr = false, false, false, false, false
			}
			return e, true
		}
		i := strings.LastIndex(k, sepCh)
		if i < 0 {
			break
		}
		below, k = k[i+len(sepCh):], k[:i]
	}
	return entry{}, false
}

// del removes key and every path under it.
func (s state) del(key string) {
	under := key + sepCh
	for k := range s {
		if k == key || strings.HasPrefix(k, under) {
			delete(s, k)
		}
	}
}

// merge joins the states of two paths: tainted on either path is tainted.
func merge(x, y state) state { return mergeInto(x.clone(), y) }

// mergeInto is merge written into x, for a caller that owns x and does not
// use it after: the keys only y holds are worked out from x as it was, before
// any key of x changes.
func mergeInto(x, y state) state {
	if x == nil {
		x = state{}
	}
	look := func(s state, k string, src bool) entry {
		if e, ok := s.get(k); ok {
			return e
		}
		if x, ok := extractEntry(s, k); ok {
			return x // a variable extract() of input may have set on that path (context.go)
		}
		return entry{taint: src, src: src, raw: src}
	}
	both := func(a, b entry) entry {
		return entry{taint: a.taint || b.taint, src: a.src || b.src, sep: a.sep && b.sep, san: a.san && b.san, pre: a.pre && b.pre,
			raw: a.raw || b.raw, emb: a.emb || b.emb, weak: weakOf(a.taint, a.weak, b.taint, b.weak), arr: weakOf(a.taint, a.arr, b.taint, b.arr),
			keys:    (a.taint || b.taint) && (!a.taint || a.keys) && (!b.taint || b.keys), // tainted only under literal keys on every path that taints it
			ext:     (a.taint || b.taint) && (!a.taint || a.ext) && (!b.taint || b.ext),
			litKeys: a.litKeys && b.litKeys} // every path, not only the tainted ones: $u = [] then $u[$k] = 1 on one
	}
	type add struct {
		k string
		e entry
	}
	var adds []add
	for k, e := range y {
		if _, ok := x[k]; !ok && !strings.HasPrefix(k, urlKey) {
			adds = append(adds, add{k, both(look(x, k, e.src), e)})
		}
	}
	for k, e := range x {
		if _, ok := y[k]; !ok && strings.HasPrefix(k, urlKey) {
			delete(x, k) // a URL object on one path only is not one after the join (urlguard.go)
			continue
		}
		x[k] = both(e, look(y, k, e.src))
	}
	for _, d := range adds {
		x[d.k] = d.e
	}
	return x
}

type val struct {
	taint, san, pre, raw, emb, weak, arr, litKeys, lb bool
	stop                                              int32 // clean, but made so from input at this Stop (stops.go)
} // lb: every tainted part had its line breaks removed (linebreak.go); pre, raw: see entry; set by assign only; arr: as weak, every tainted part; litKeys: every part

// weakOf is the weak flag of a value with two tainted-or-not parts: weak when
// some part is tainted and every tainted part is weak.
func weakOf(t1, w1, t2, w2 bool) bool { return (t1 || t2) && (!t1 || w1) && (!t2 || w2) }

const (
	noExit    uint8 = iota
	breakExit       // break: ends a switch case or a loop
	softExit        // continue
	hardExit        // return, throw, exit, abort()
)

type analysis struct {
	r           *crule
	php         bool
	py          bool
	js          bool
	b           *budget
	kw          map[string]bool   // words that are keywords in this language
	seed        []*paramSeed      // the values a callback's parameters are called with (whenSeeds, pcallSeeds), for the next function analysed
	curParams   []string          // the parameters of the function being analysed (the innermost), by name: $callback(...) of one is no other file's
	curMoved    map[string]bool   // ... those its body assigns again ($cb = wrap($cb)): no longer what the caller passed
	curGiven    map[string]bool   // ... in a summary's run, those given input (guardedParams)
	curUnset    map[string]bool   // ... in a summary's run, those the body unsets (guardedParams)
	laravelVars map[string]bool   // per PHP variable, whether it may be Laravel's request (laravelRequest)
	phpUses     map[string]string // PHP: short class name (lower case) to the name a use statement gives it (phpUseOther)
	branchBlock bool              // the next block is an if's branch, whose request aliases the if joins (block, sIf)
	sumCut      Cut               // why the last summary own worked out was capped (interproc.go, cut.go)
	mws         map[*fn]bool      // Koa middleware: the functions app.use(fn) registers (reqalias.go koaMiddleware)
	seen        map[loc]bool
	lines       []loc
	// sinkSpans: per line reported, the sink calls that reported it, as
	// spanText (yields.go); "" for a line reported through a summary or a
	// text sink. span is the call about to be reported.
	sinkSpans map[loc][]string
	span      string
	// sinkMeths: per line reported, like sinkSpans, the method each sink call
	// named when it was a method sink ("" for any other); meth is the one about
	// to be reported. Project.FilterOwn reads them (recvmerge.go).
	sinkMeths map[loc][]string
	meth      string
	guards    []map[string]bool // per enclosing loop: keys a rejecting check validated
	depth     int
	nested    int  // functions defined inside the one analysed: their returns are not its returns
	raw       bool // evaluating whether a value came from input at all: sanitizers do not clean

	// via: per line reported in another file through a summary, the calls in
	// this file that reach it (Finding.Via); viaAt is the call being reported.
	via   map[loc][]loc
	viaAt loc

	sc      *summaries    // this rule's function summaries for the file (interproc.go)
	summ    *summRun      // set while a function body is analysed for its summary
	lib     bool          // library mode: public parameters are input, and only embedded input is reported
	nest    int           // summaries worked out inside one another to here (own)
	heights *int          // the highest summary used by the summary being worked out (own)
	routes  map[*fn]*seed // functions a framework calls with request data, and which parameters carry it (routes.go)
	hooks   []hookRef     // PHP: the file's add_filter / add_action registrations (hooks.go)

	noSrc     bool            // the rule's sources are off (a summary run for parameters)
	noStore   bool            // the project's stored input is no source (storekeys.go): the run telling which findings only it makes
	storedHit map[string]bool // the stored keys read as a source, "kind\x00key" (storedAt)
	decs      map[string]bool // the decoders the file calls (decoders, charkeep.go); nil before it is read
	cls       string          // class of the method being analysed, and its parent
	parent    string
	sfuncs    []*fn // the function literals of the statement being analysed
	// cparents: the classes the file declares and the parents they extend
	// (routes.go, extending), built on first use
	cparents map[string]string
	cproj    *Project // the project, for those classes' parents in other files, also in the pass that follows no calls

	lits    map[string][]Token // values written in the code, kept for argument conditions (context.go)
	extLits map[string]bool    // a name every value written in the code gives is an extension ('.png'): fixedExtEnd
	arrRef  map[string]bool    // names whose arr mark cannot be believed (arrUnsure)
	atsDefs map[string][]Token // $r = shortcode_atts(<array>, ...): the array, for extract($r) (context.go)
	arrs    map[string][]Token // x = <value with no input> in the function being analysed, for litArray (context.go)
	locals  map[string]bool    // names of the file's own functions and methods (context.go)
	defs    map[string]string  // PHP: define('NAME', 'text') in this file (context.go)
	fname   string             // name of the function being analysed

	refDecls map[string][][]refParam // the file's declarations by name, read once (mayTakeRef)
	refFor   *Token                  // the first of the tokens refDecls was read from

	file   string                       // the file analysed, for findings and for calls into other files
	proj   *Project                     // the project the file belongs to, or nil (project.go)
	types  map[string]string            // variable → class of the object assigned to it ($x = new Foo)
	retCls map[string]string            // PHP: summaries key → the class every return of the function makes (rettypes.go)
	props  map[string]map[string]string // PHP: class (lower case) → property ($p) → its class (rettypes.go)

	ftoks  []Token              // the file's tokens, for the receiver condition (receiver.go)
	enums  map[string]bool      // classes the file declares as enums (routes.go enumTyped), made when first needed
	fflags *fileFlags           // what ftoks says of the file, shared by every analysis of it (fileFlags)
	rdefs  map[string][][]Token // what names of the file are assigned or annotated with, built on first use
	hprops *handleProps         // the file's property table for the handle condition, built on first use (handle.go)
	rcls   map[string][]string  // PHP: variables the file binds only to new objects, and their classes (recvClasses), built on first use
	colls  map[string]bool      // names the file binds once, at the top, to a collection (urlguard.go collectionName), built on use
	fregs  *fnRegions           // the file's function literals (urlcapture.go), built on use
	ifacts map[string]bool      // JavaScript: "m:" modules the file imports, "w:" names it uses (imports.go), built on first use or kept by the project

	// reqs: JavaScript names holding a route handler's request or a part of
	// it, and the paths they stand for (reqalias.go), per function.
	reqs map[string][]string
	// mcp: JavaScript names holding an MCP tool handler's parameter, the
	// tool's arguments (fnMCP), per function. They are no HTTP request,
	// whatever they are named: the rules' request sources (request.params,
	// req.body) do not match at them.
	mcp map[string]bool
}

// loc is a place a sink is reached: a line of a file.
type loc struct {
	path string
	line int
}

func (a *analysis) report(line int) { a.reportSink(loc{a.file, line}, false) }

// reportSink reports a sink reached at line; emb tells whether the input was
// embedded in a larger string, which a summary keeps for library mode.
func (a *analysis) reportSink(l loc, emb bool) {
	sp, m := a.span, a.meth
	a.span, a.meth = "", ""
	if a.summ != nil {
		a.summ.lines[l] = true
		if emb {
			a.summ.emb[l] = true
		}
		return
	}
	if a.sinkSpans != nil {
		a.sinkSpans[l] = append(a.sinkSpans[l], sp)
	}
	if a.sinkMeths != nil {
		a.sinkMeths[l] = append(a.sinkMeths[l], m)
	}
	if a.via != nil && a.viaAt.line > 0 && l.path != a.file && !slices.Contains(a.via[l], a.viaAt) {
		a.via[l] = append(a.via[l], a.viaAt)
	}
	if !a.seen[l] {
		a.seen[l] = true
		a.lines = append(a.lines, l)
	}
}

// ---- statements ----

func (a *analysis) block(ss []*stmt, st state) (state, uint8) {
	branch := a.branchBlock // an if's branch: the if joins its branches itself (sIf)
	a.branchBlock = false
	if a.reqs != nil && !branch {
		// a block may not run, or run on one path only (a branch, a loop's
		// body): after it a name holds a request where it did before it or at
		// its end (reqalias.go)
		before := maps.Clone(a.reqs)
		defer func() { unionReqs(a.reqs, before) }()
	}
	for _, s := range ss {
		if !a.b.step() {
			return st, noExit
		}
		var e uint8
		st, e = a.stmt(s, st)
		if e != noExit {
			return st, e
		}
	}
	return st, noExit
}

func (a *analysis) stmt(s *stmt, st state) (state, uint8) {
	defer func(old []*fn) { a.sfuncs = old }(a.sfuncs)
	a.sfuncs = s.funcs // the function literals its Func tokens name (mapSanAt)
	seeds := a.whenSeeds(st, s.toks, s.funcs)
	for f, ps := range a.pcallSeeds(st, s.toks, s.funcs) {
		if seeds == nil {
			seeds = map[*fn][]*paramSeed{}
		}
		seeds[f] = append(seeds[f], ps...)
	}
	for _, f := range s.funcs {
		a.seed = seeds[f]
		a.function(f, st)
	}
	a.seed = nil
	switch s.kind {
	case sSimple:
		a.sinks(st, s.toks)
		if a.summ != nil && a.nested == 0 && len(s.toks) > 0 && s.toks[0].word("return") {
			// a closure's return is not the function's: it is the closure's value,
			// which reaches the function's result only as an expression
			rv := a.expr(st, s.toks[1:], false)
			a.summ.ret = or(a.summ.ret, rv)
			if a.js {
				a.retFields(st, s.toks[1:], rv.taint)
			}
			// What a return that can be true checks: values that still held a
			// parameter's input there ($c = 'id'; return in_array($c, ...) checks
			// nothing passed in). A closure's return is not one of these.
			if rest := s.toks[1:]; !(len(rest) == 1 && falsy(rest)) {
				set := map[string]bool{}
				if _, cleaned := a.cleans(st, rest, true); len(cleaned) > 0 {
					for _, k := range cleaned {
						if st[k].taint {
							set[k] = true
						}
					}
				}
				a.guardedParams(st, set)
				a.summ.checks = append(a.summ.checks, set)
			}
		}
		a.assignStmt(st, s.toks)
		a.urlCallsStmt(st, s.toks)
		a.assertStmt(st, s.toks)
		a.raisingCheckStmt(st, s.toks)
		a.nonceStmt(st, s.toks)
		a.contentTypeStmt(st, s.toks)
		a.stripKeys(st, s.toks)
		a.markAssign(st, s.toks)
		a.extractStmt(st, s.toks)
		a.unsetStmt(st, s.toks)
		a.outParamStmt(st, s.toks)
		a.recordLit(st, s.toks)
		a.atsAssign(st, s.toks)
		return st, a.exitOf(s.toks)
	case sIf:
		a.sinks(st, s.toks)
		a.condAssign(st, s.toks)
		a.outParamStmt(st, s.toks)
		t1, _ := a.refine(st, s.toks, true)
		a.nonceCond(t1, s.toks, true)
		// request aliases (reqalias.go): each branch starts from what held
		// before the if, and after it a name holds what it held at the end of a
		// branch that does not return or throw (the else path being the state
		// before, without an else); a name reassigned on every branch is no
		// longer followed
		var r0, rT map[string][]string
		if a.reqs != nil {
			r0 = maps.Clone(a.reqs)
			a.branchBlock = true
		}
		t1, e1 := a.block(s.body, t1)
		if r0 != nil {
			rT, a.reqs = a.reqs, maps.Clone(r0)
		}
		t2, g2 := a.refineInPlace(st, s.toks, false) // st is not used after this
		a.nonceCond(t2, s.toks, false)
		e2 := noExit
		if len(s.els) > 0 {
			a.branchBlock = r0 != nil
			t2, e2 = a.block(s.els, t2)
		}
		if r0 != nil {
			// only a branch that leaves the function drops out: one ending in
			// break or continue carries its aliases on to the loop's end
			switch rE := a.reqs; {
			case e1 == hardExit && e2 != hardExit:
				a.reqs = rE
			case e2 == hardExit && e1 != hardExit:
				a.reqs = rT
			default:
				unionReqs(rE, rT)
				a.reqs = rE
			}
		}
		if e1 == hardExit && len(a.guards) > 0 {
			for _, k := range g2 {
				a.guards[len(a.guards)-1][k] = true
			}
		}
		switch {
		case e1 != noExit && e2 != noExit:
			return t1, min(e1, e2)
		case e1 != noExit:
			return t2, noExit
		case e2 != noExit:
			return t1, noExit
		}
		return mergeInto(t1, t2), noExit // t1 is the true branch's own copy
	case sLoop:
		return a.loop(s, st), noExit
	case sWith:
		for _, item := range splitTop(s.toks, isComma) {
			x, tg := item, []Token(nil)
			if i := indexTop(item, 0, isWord("as")); i > 0 {
				x, tg = item[:i], item[i+1:]
			}
			a.sinks(st, x)
			v := a.expr(st, x, false)
			for _, t := range a.targetList(tg) {
				a.setTarget(st, t, v, "=", false)
			}
		}
		return a.block(s.body, st)
	case sBlock:
		a.sinks(st, s.toks)
		if s.alt {
			t, e := a.block(s.body, st.clone())
			if e != noExit {
				return st, noExit
			}
			return merge(st, t), noExit
		}
		return a.block(s.body, st)
	case sTry:
		return a.try(s, st)
	case sSwitch:
		return a.switchStmt(s, st)
	case sFunc:
		if a.summ == nil || s.fn == nil || s.fn.name == "" { // named functions have summaries of their own
			a.function(s.fn, st)
		}
	}
	return st, noExit
}

// closureScope: a PHP closure has a scope of its own, which sees only the
// variables of its use (...): what extract() of input may have set around it
// reaches the closure through those, and its own parameters and other names
// are not the input (the markers are dropped).
func closureScope(x state, f *fn) {
	for _, u := range f.uses {
		if u.Kind != Var {
			continue
		}
		if _, ok := x[u.Text]; !ok {
			if e, ok := extractEntry(x, u.Text); ok {
				x[u.Text] = e
			} else {
				x[u.Text] = entry{} // defined in the closure, null if the enclosing scope never set it: EXTR_SKIP keeps it
			}
		}
	}
	for k := range x {
		if strings.HasPrefix(k, extractKey) {
			delete(x, k)
		}
	}
}

// try: the body may stop at any statement, so a handler starts from what the
// state was before or after it; the code after continues from every path that
// did not exit.
func (a *analysis) try(s *stmt, st state) (state, uint8) {
	s1, e1 := a.block(s.body, st.clone())
	if e1 == noExit && len(s.orelse) > 0 {
		s1, e1 = a.block(s.orelse, s1)
	}
	from := merge(st, s1)
	var outs []state
	exit := hardExit
	if e1 == noExit {
		outs = append(outs, s1)
	} else {
		exit = min(exit, e1)
	}
	for i, h := range s.handlers {
		in := from.clone()
		if i < len(s.catchVars) && s.catchVars[i] != "" {
			a.setTarget(in, []Token{{Kind: Var, Text: s.catchVars[i]}}, val{}, "=", false) // the exception object the catch binds
		}
		sh, eh := a.block(h, in)
		if eh == noExit {
			outs = append(outs, sh)
		} else {
			exit = min(exit, eh)
		}
	}
	out, e := mergeAll(outs), noExit
	if out == nil {
		out, e = from, exit
	}
	if len(s.els) > 0 {
		var ef uint8
		if out, ef = a.block(s.els, out); ef != noExit {
			return out, ef
		}
	}
	return out, e
}

// switchStmt: each case is entered from the state before the switch or by
// falling through from the case above it, in one pass.
func (a *analysis) switchStmt(s *stmt, st state) (state, uint8) {
	a.sinks(st, s.toks)
	var outs []state
	var fall state // state falling into the next case, nil when the case above exited
	exit := hardExit
	for _, c := range s.cases {
		in := st.clone()
		if fall != nil {
			in = merge(st, fall)
		}
		x, e := a.block(c, in)
		fall = nil
		switch e {
		case noExit:
			fall = x
		case breakExit:
			outs = append(outs, x)
		default:
			exit = min(exit, e)
		}
	}
	if fall != nil {
		outs = append(outs, fall)
	}
	if !s.hasDefault {
		outs = append(outs, st)
	}
	if out := mergeAll(outs); out != nil {
		return out, noExit
	}
	return st, exit
}

func mergeAll(ss []state) state {
	if len(ss) == 0 {
		return nil
	}
	out := ss[0]
	for _, x := range ss[1:] {
		out = merge(out, x)
	}
	return out
}

func (a *analysis) function(f *fn, st state) {
	if f == nil {
		return
	}
	if a.depth > maxNest {
		a.b.tooDeep() // too deeply nested to follow
		return
	}
	x := state{}
	if !f.fresh {
		x = st.clone()
		if a.php && !f.arrow {
			closureScope(x, f)
		}
	}
	for _, p := range f.params {
		if p.Kind == Var || p.Kind == Ident {
			x.del(p.Text)
		}
	}
	for _, sd := range a.seed {
		if name := paramName(f.params, sd.param); name != "" {
			v := sd.v
			if e, ok := x[name]; ok && e.taint && !v.taint {
				continue // two seeds of one parameter: the tainted one holds
			}
			x[name] = entry{taint: v.taint, san: v.san, pre: v.pre, raw: v.raw, emb: v.emb, weak: v.weak, stop: v.stop, lb: v.lb} // no arr: a callback is given the collection's values, not the collection
		}
	}
	a.seed = nil
	if a.php && !f.fresh {
		for _, p := range fnParamNames(f) {
			if _, ok := x[p]; !ok && p != "" {
				x[p] = entry{} // a parameter is the caller's value, not what extract() set around the closure
			}
		}
	}
	curParams, curMoved := a.curParams, a.curMoved
	arrs, atsDefs := a.arrs, a.atsDefs // what a function assigns is its own: another function's $defaults says nothing here
	a.arrs, a.atsDefs = nil, nil       // a PHP named function sees nothing of the code around it
	if !f.fresh {
		a.arrs, a.atsDefs = maps.Clone(arrs), maps.Clone(atsDefs) // a closure or arrow function sees the enclosing scope's
	}
	defer func() { a.arrs, a.atsDefs = arrs, atsDefs }()
	a.curParams = fnParamNames(f)
	a.curMoved = paramsMoved(f.body, a.curParams)
	defer func() { a.curParams, a.curMoved = curParams, curMoved }()
	a.libParams(f, x)
	a.routeParams(f, x)
	cls, parent, fname, types := a.cls, a.parent, a.fname, a.types
	if f.method {
		a.cls, a.parent = f.class, f.parent
	}
	if f.name != "" {
		a.fname = f.name
	}
	if f.fresh || f.name != "" {
		a.types = map[string]string{}
	} else {
		a.types = maps.Clone(types)
	}
	a.paramTypes(f)
	reqs, mcp := a.reqs, a.mcp
	a.reqs, a.mcp = a.fnReqs(f, reqs), a.fnMCP(f, mcp)
	defer func() { a.cls, a.parent, a.fname, a.types, a.reqs, a.mcp = cls, parent, fname, types, reqs, mcp }()
	a.depth++
	a.nested++
	a.block(f.body, x)
	a.nested--
	a.depth--
}

func (a *analysis) loop(s *stmt, st state) state {
	body := s.body
	var targets, iter, cond []Token
	keyed := false // foreach ($a as $k => $v)
	switch s.loop {
	case "for":
		parts := splitTop(s.toks, isSemi)
		a.sinks(st, s.toks)
		a.assignStmt(st, parts[0])
		if len(parts) > 1 {
			cond = parts[1]
		}
		if len(parts) > 2 && len(parts[2]) > 0 {
			body = append(append([]*stmt(nil), body...), &stmt{kind: sSimple, toks: parts[2]})
		}
	case "each":
		if i := indexTop(s.toks, 0, isWord("as")); i > 0 {
			iter = s.toks[:i]
			keyed = len(splitTop(s.toks[i+1:], isOp("=>"))) == 2
			for _, side := range splitTop(s.toks[i+1:], isOp("=>")) {
				targets = append(targets, side...)
				targets = append(targets, Token{Kind: Op, Text: ","})
			}
		}
	case "in":
		h := s.toks
		for len(h) > 0 && h[0].Kind == Ident && (declWords[h[0].Text] || h[0].Text == "await") {
			h = h[1:]
		}
		in := indexTop(h, 0, func(t Token) bool { return t.word("in") || !a.py && t.word("of") })
		if in > 0 {
			targets, iter = h[:in], h[in+1:]
		}
	case "while":
		a.sinks(st, s.toks)
		cond = s.toks
	}
	var iv val
	if iter != nil {
		a.sinks(st, iter)
		iv = a.expr(st, iter, false)
	}
	tl := a.targetList(targets)
	bind := func(x state) {
		for k, t := range tl {
			v := iv
			v.arr = false // a key or one value of the collection, of any kind
			v.lb = false  // a key, or an element of a nested array, str_replace did not strip
			switch {
			case k == 0 && keyed && a.keysTainted(x, iter):
				v = val{taint: true} // the keys of a cleaned array are still the input's (context.go)
			case k == 0 && keyed && iv.litKeys && a.litKeysSure(iter):
				v = val{} // ['db.host' => $in]: the keys are the code's literals, only the values input
			}
			a.setTarget(x, t, v, "=", false)
		}
	}
	enter := func(x state) state {
		if cond != nil {
			x, _ = a.refine(x, cond, true)
			return x
		}
		return x.clone()
	}
	bind(st)
	a.guards = append(a.guards, map[string]bool{})
	s1, _ := a.block(body, enter(st))
	m := mergeInto(st, s1) // st and m are not used after their merge
	bind(m)
	s2, _ := a.block(body, enter(m))
	out := mergeInto(m, s2)
	checked := a.guards[len(a.guards)-1]
	a.guards = a.guards[:len(a.guards)-1]
	// Every member was checked and a bad one rejects the whole input (raise,
	// return), so the collection itself is validated after the loop.
	if root := a.rootKey(iter); root != "" {
		for _, t := range tl {
			if k, _, ok := a.pathKey(t); ok && checked[k] {
				out[root] = entry{}
			}
		}
	}
	return out
}

var declWords = map[string]bool{"const": true, "let": true, "var": true, "global": true, "static": true,
	"public": true, "private": true, "protected": true, "readonly": true, "final": true}

var exitCalls = map[string]bool{"abort": true, "wp_die": true, "exit": true, "die": true,
	"wp_send_json": true, "wp_send_json_error": true, "wp_send_json_success": true} // these die after sending

func (a *analysis) exitOf(t []Token) uint8 {
	if len(t) == 0 || t[0].Kind != Ident {
		return noExit
	}
	switch t[0].Text {
	case "return", "throw", "raise":
		return hardExit
	case "break":
		return breakExit
	case "continue":
		return softExit
	case "exit", "die":
		if a.php {
			return hardExit
		}
	}
	if len(t) > 1 && t[1].op("(") && exitCalls[t[0].Text] && closers(t)[1] == len(t)-1 {
		return hardExit // the call is the statement: not abort(403) if x else None, die() or f()
	}
	if len(t) > 3 && (t[0].Text == "sys" || t[0].Text == "process") && t[1].op(".") && t[2].word("exit") && t[3].op("(") && closers(t)[3] == len(t)-1 {
		return hardExit // the call is the statement, as for exitCalls
	}
	if a.py && a.moduleAbort(t) {
		return hardExit // bottle.abort(400), werkzeug.exceptions.abort(404)
	}
	if a.js && len(t) > 3 && (t[0].Text == "ctx" || t[0].Text == "this") && t[1].op(".") && t[2].word("throw") && t[3].op("(") && closers(t)[3] == len(t)-1 {
		return hardExit // Koa: ctx.throw(400) throws, ending the request
	}
	return noExit
}

// abortModules are the modules whose abort(...) raises, ending the request.
var abortModules = map[string]bool{"bottle": true, "flask": true, "werkzeug.exceptions": true}

// moduleAbort reports whether a Python statement is a call of abort through
// the module it comes from (bottle.abort(400), werkzeug.exceptions.abort(403)),
// the name before it resolved through the file's imports: not a value's
// abort (resp.abort(), bottle = Obj()), nor a module of the project; and the
// call is the whole statement, as for exitCalls.
func (a *analysis) moduleAbort(t []Token) bool {
	k := 0
	for k+2 < len(t) && t[k].Kind == Ident && t[k+1].op(".") {
		k += 2
	}
	if k == 0 || k+1 >= len(t) || !t[k].word("abort") || !t[k+1].op("(") || closers(t)[k+1] != len(t)-1 {
		return false // the call is the statement: not flask.abort(403) if x else None
	}
	mod, ok := a.importedModuleCall(t, k)
	return ok && abortModules[mod]
}

// ---- assignments ----

func isAssignOp(t Token) bool {
	if t.Kind != Op {
		return false
	}
	switch t.Text {
	case "=", ".=", "+=", "-=", "*=", "/=", "%=", "??=", "||=", "&&=", "|=", "&=", "^=", "**=", "<<=", ">>=", ":=":
		return true
	}
	return false
}

func (a *analysis) assignStmt(st state, t []Token) {
	decl := false
	for len(t) > 0 && t[0].Kind == Ident && declWords[t[0].Text] {
		t, decl = t[1:], true
	}
	if a.php {
		// $x = $_GET['a'] or die(); assigns $_GET['a']: "or", "and", "xor" bind looser than "=".
		t = splitTop(t, func(x Token) bool { return x.word("or") || x.word("and") || x.word("xor") })[0]
	}
	if a.js && decl {
		for _, d := range splitTop(t, isComma) {
			a.assign(st, d)
		}
		return
	}
	a.assign(st, t)
}

func (a *analysis) assign(st state, t []Token) (val, bool) {
	k := indexTop(t, 0, isAssignOp)
	if k <= 0 {
		return val{}, false
	}
	lhs, rhs := t[:k], t[k+1:]
	if a.py {
		if c := indexTop(lhs, 0, isOp(":")); c > 0 {
			lhs = lhs[:c]
		}
	}
	var v val
	var sep bool
	if indexTop(rhs, 0, isAssignOp) > 0 {
		v, sep = a.assign(st, rhs)
	} else {
		v, sep = a.expr(st, rhs, false), a.sepEnd(st, rhs)
		if a.r.leading { // only a leading condition reads these
			v.pre = a.fixedStart(st, rhs)
			v.raw = v.taint || a.rawInput(st, rhs)
		}
	}
	cls := a.newClass(rhs)
	if cls == "" && a.php {
		cls = a.callClass(stripParens(rhs)) // $c = get_c(), $c = C::instance() (rettypes.go)
	}
	tl := a.targetList(lhs)
	tv := v
	if len(tl) != 1 || isOpen(lhs[0]) || lhs[0].word("list") || lhs[0].word("array") {
		tv.arr = false // [$a, $b] = $arr: each one value of it, of any kind
	}
	for _, tg := range tl {
		a.setTarget(st, tg, tv, t[k].Text, sep)
		if len(a.r.handleRaw) > 0 {
			if key, _, ok := a.pathKey(tg); ok {
				a.handleAssign(st, key, rhs, t[k].Text)
			}
		}
		a.sourceParts(st, tg, rhs, t[k].Text)
		a.sourceNot(st, tg, rhs, t[k].Text)
		if key, _, ok := a.pathKey(tg); ok {
			if t[k].Text == "=" && a.canonical(st, rhs) {
				st[canonKey+key] = entry{san: true}
			} else if _, had := st[canonKey+key]; had {
				delete(st, canonKey+key)
			}
			if a.php {
				a.setRealOf(st, key, rhs, t[k].Text == "=")
			}
			a.setURLOf(st, key, rhs, t[k].Text == "=", tg[0].Line)
			a.urlWrite(st, key, v)
			if a.js {
				a.setRelative(st, key, rhs, t[k].Text == "=")
				if rel, base, ok := urlRelative(rhs); ok && t[k].Text == "=" {
					// u = new URL(a, base): the path and query are a's when a
					// starts with "/" or a scheme, the base giving the origin only
					// (a Host header there is not in u.pathname)
					rv := a.urlPath(st, rel, base)
					if a.urlSourced(stripParens(rhs)) {
						rv = or(rv, val{taint: !a.nonced(st)})
					}
					for _, m := range urlPathParts {
						st[key+sepCh+"."+m] = entry{taint: rv.taint, san: rv.san, raw: rv.raw, emb: rv.emb, weak: rv.weak}
					}
				}
			}
		}
		if cls != "" && len(tg) == 1 {
			a.setType(tg[0].Text, cls)
		}
	}
	a.reqAssign(st, lhs, rhs, t[k].Text)
	if a.js && t[k].Text == "=" && !v.taint {
		a.memberTargets(st, lhs, stripParens(rhs))
	}
	if a.js && t[k].Text == "=" && len(tl) > 0 {
		a.assignFields(st, lhs, rhs) // const r = f(x): r.full is what f's result holds under full (retfields.go)
	}
	return v, sep
}

// memberTargets: const { name, arguments: args } = call.params gives args the
// value of call.params.arguments when that member holds input and call.params
// as a whole does not (an MCP tool's arguments, which a route model makes
// input by member). Only an object pattern taken from a plain path is read so;
// a nested pattern reads the member under it ({ params: { arguments } } = call).
func (a *analysis) memberTargets(st state, lhs, rhs []Token) {
	for len(lhs) > 0 && lhs[0].Kind == Ident && declWords[lhs[0].Text] {
		lhs = lhs[1:]
	}
	if len(lhs) < 2 || !lhs[0].op("{") || closeOf(lhs, 0) != len(lhs)-1 {
		return
	}
	if _, _, ok := a.pathKey(rhs); !ok {
		return
	}
	for _, el := range splitTop(lhs[1:len(lhs)-1], isComma) {
		if len(el) == 0 || el[0].Kind != Ident {
			continue // ...rest, [computed]: no one member
		}
		member := append(append(append([]Token{}, rhs...), Token{Kind: Op, Text: "."}), el[0])
		tg := el
		if c := indexTop(el, 0, isOp(":")); c >= 0 {
			tg = el[c+1:]
		}
		if d := indexTop(tg, 0, isOp("=")); d >= 0 {
			tg = tg[:d]
		}
		if len(tg) > 0 && tg[0].op("{") {
			a.memberTargets(st, tg, member)
			continue
		}
		if len(tg) != 1 || tg[0].Kind != Ident {
			continue
		}
		if len(a.reqs[tg[0].Text]) > 0 {
			continue // const { headers } = r, r the request: an alias of r.headers (reqalias.go), route_not and all
		}
		if mv := a.expr(st, member, false); mv.taint {
			a.setTarget(st, tg, mv, "=", false)
		}
	}
}

// sourceParts: after $f = $_FILES['doc'], with the source $_FILES[*]['name'],
// $f['name'] is input; the rest of $f ($f['tmp_name']) is not.
func (a *analysis) sourceParts(st state, tg, rhs []Token, op string) {
	if a.noSrc || op != "=" {
		return
	}
	rhs = stripParens(rhs)
	if _, _, ok := a.pathKey(rhs); !ok {
		return
	}
	for _, s := range a.r.sources {
		r := s.rest(rhs)
		if r == nil || len(rhs) > 0 && memberOp(a.php, rhs[0]) {
			continue
		}
		if key, _, ok := a.pathKey(append(append([]Token{}, tg...), r...)); ok {
			st[key] = entry{taint: !a.nonced(st), raw: true}
		}
	}
}

// newClass returns the class an expression makes: new Foo(...), Python Foo(...).
func (a *analysis) newClass(t []Token) string {
	switch {
	case len(t) > 1 && !a.py && t[0].word("new") && (t[1].Kind == Ident || t[1].op(`\`)):
		return qualifiedName(t, 1) // new \K keeps its \: written in full, no use clause applies (N-363-r2-2)
	case len(t) > 2 && a.py && t[0].Kind == Ident && t[1].op("(") && closeOf(t, 1) == len(t)-1 && t[0].Text[0] >= 'A' && t[0].Text[0] <= 'Z':
		return t[0].Text
	}
	return ""
}

func (a *analysis) setType(name, cls string) {
	if a.types == nil {
		a.types = map[string]string{}
	}
	a.types[name] = cls
}

// paramTypes records parameters declared with a class type (Foo $x, x: Foo).
func (a *analysis) paramTypes(f *fn) {
	for _, part := range splitTop(f.params, isComma) {
		for k := 0; k+1 < len(part); k++ {
			switch {
			case a.php && part[k].Kind == Ident && part[k+1].Kind == Var && !numericCasts[strings.ToLower(part[k].Text)] &&
				!scalarTypes[strings.ToLower(part[k].Text)]:
				a.setType(part[k+1].Text, part[k].Text)
			case a.py && k == 0 && len(part) > 2 && part[0].Kind == Ident && part[1].op(":") && part[2].Kind == Ident:
				a.setType(part[0].Text, part[2].Text)
			}
		}
	}
}

var scalarTypes = words("string array mixed callable iterable object self static void null")

// targetList splits an assignment target into the paths it writes: a, [a, b],
// {a, b: c}, list($a, $b), "k, v" in Python.
func (a *analysis) targetList(lhs []Token) [][]Token {
	for len(lhs) > 0 && (lhs[0].Kind == Ident && declWords[lhs[0].Text] || lhs[0].op("&") || lhs[0].op("...") || lhs[0].op("*")) {
		lhs = lhs[1:]
	}
	if len(lhs) == 0 {
		return nil
	}
	if parts := splitTop(lhs, isComma); len(parts) > 1 {
		var out [][]Token
		for _, p := range parts {
			out = append(out, a.targetList(p)...)
		}
		return out
	}
	inner := []Token(nil)
	switch {
	case len(lhs) >= 2 && isOpen(lhs[0]) && closeOf(lhs, 0) == len(lhs)-1:
		inner = lhs[1 : len(lhs)-1]
	case a.php && len(lhs) > 2 && (lhs[0].word("list") || lhs[0].word("array")) && lhs[1].op("(") && closeOf(lhs, 1) == len(lhs)-1:
		inner = lhs[2 : len(lhs)-1]
	default:
		return [][]Token{lhs[a.chainStart(lhs, len(lhs)):]}
	}
	var out [][]Token
	for _, e := range splitTop(inner, isComma) {
		if i := indexTop(e, 0, isOp("=>")); i >= 0 {
			e = e[i+1:]
		} else if i := indexTop(e, 0, isOp(":")); i >= 0 && lhs[0].op("{") {
			e = e[i+1:]
		}
		if i := indexTop(e, 0, isOp("=")); i > 0 {
			e = e[:i]
		}
		out = append(out, a.targetList(e)...)
	}
	return out
}

func (a *analysis) setTarget(st state, tg []Token, v val, op string, sep bool) {
	key, container, ok := a.pathKey(tg)
	if !ok {
		return
	}
	delete(st, unsetKey+key) // $p = ...: defined again (unsetStmt marks it after this)
	if container != "" {
		e, _ := st.get(container)
		keys := e.keys // tainted only under literal keys: so far, and still after this write
		if v.taint {
			keys = (!e.taint || e.keys) && !strings.HasSuffix(key, "[*]")
		}
		st[container] = entry{taint: e.taint || v.taint, raw: e.raw || v.raw, emb: e.emb || v.emb, weak: weakOf(e.taint, e.weak, v.taint, v.weak), arr: a.php && weakOf(e.taint, e.arr, v.taint, true), keys: keys, lb: weakOf(e.taint, e.lb, v.taint, v.lb),
			litKeys: e.litKeys && !strings.HasSuffix(key, "[*]")} // $a['k'] = $x keeps the keys literal; $a[$k] = $x, input or not, does not
		if strings.HasSuffix(key, "[*]") && v.taint {
			st.del(container)                                                                                                                          // $a[$i] = input may overwrite any key: forget what was known per key
			st[container] = entry{taint: true, raw: true, emb: v.emb, weak: v.weak, arr: a.php && (!e.taint || e.arr), lb: v.lb && (!e.taint || e.lb)} // written by key: an array, unless it held input of another kind
		}
		if !strings.HasSuffix(key, "[*]") {
			// $args['limit'] = absint(...): the key itself is known; reading another key
			// or the whole array still sees the container.
			if op == "=" {
				st.del(key)
				st[key] = entry{taint: v.taint, san: v.san, sep: sep, pre: v.pre, raw: v.raw, emb: v.emb, weak: v.weak, arr: v.arr, stop: v.stop, lb: v.lb}
			} else {
				ek, _ := st.get(key) // $q['w'] .= $input taints the key it appends to
				st[key] = entry{taint: ek.taint || v.taint, sep: sep, pre: ek.pre, raw: ek.raw || v.raw, emb: ek.emb || v.taint,
					weak: weakOf(ek.taint, ek.weak, v.taint, v.weak)}
			}
		}
		return
	}
	if op == "=" || op == ":=" {
		st.del(key)
		st[key] = entry{taint: v.taint, san: v.san, sep: sep, pre: v.pre, raw: v.raw, emb: v.emb, weak: v.weak, arr: v.arr, litKeys: v.litKeys, stop: v.stop, lb: v.lb}
		return
	}
	e, _ := st.get(key)
	st[key] = entry{taint: e.taint || v.taint, sep: sep, pre: e.pre, raw: e.raw || v.raw, emb: e.emb || v.taint,
		weak: weakOf(e.taint, e.weak, v.taint, v.weak), lb: weakOf(e.taint, e.lb, v.taint, v.lb)} // appending keeps the start; $c .= $clean: still only line-break free input, as concatenation
}

// pathKey returns the key of a plain path ($x, $x->a, x.y, x["k"]). When the path
// ends with an index, container is the key of what is indexed: writing $a[] = $x
// taints $a.
func (a *analysis) pathKey(t []Token) (key, container string, ok bool) {
	if len(t) == 0 || t[0].Kind != Var && t[0].Kind != Ident || a.kw[t[0].Text] {
		return "", "", false
	}
	key = t[0].Text
	for j := 1; j < len(t); {
		switch {
		case memberOp(a.php, t[j]) && j+1 < len(t) && (t[j+1].Kind == Ident || t[j+1].Kind == Var):
			key += sepCh + "." + t[j+1].Text
			container = ""
			j += 2
		case t[j].op("["):
			c := closeOf(t, j)
			container = key
			key += sepCh + "[" + a.idxOf(key, inside(t, j, c)) + "]"
			j = c + 1
		default:
			return "", "", false
		}
	}
	return key, container, true
}

// idxOf is idxKey for an index under key: in JavaScript a header name in a
// request's headers is lower case, as Node stores it (req.headers['Host'] is
// req.headers['host']). Another object's headers keep their case.
func (a *analysis) idxOf(key string, t []Token) string {
	ik := idxKey(t)
	if a.js && (requestHeaders[strings.ReplaceAll(key, sepCh, "")] || slices.ContainsFunc(a.reqCanon(key), func(k string) bool { return requestHeaders[k] })) {
		ik = strings.ToLower(ik) // also a handler's request by another name: r.headers['Host'] (reqalias.go)
	}
	return ik
}

// requestHeaders are the paths of a request's headers in Express, Node, Koa
// and Fastify (sepCh left out).
var requestHeaders = map[string]bool{"req.headers": true, "request.headers": true, "ctx.headers": true, "ctx.header": true,
	"ctx.request.headers": true, "ctx.request.header": true, "ctx.req.headers": true}

func idxKey(t []Token) string {
	if len(t) == 1 && (t[0].Kind == Str || t[0].Kind == Num) && len(t[0].Parts) == 0 {
		return t[0].Text
	}
	return "*"
}

// rootKey is the variable an expression such as zf.namelist() starts from.
func (a *analysis) rootKey(t []Token) string {
	if len(t) > 0 && (t[0].Kind == Var || t[0].Kind == Ident) && !a.kw[t[0].Text] {
		return t[0].Text
	}
	return ""
}

// chainStart walks back from end over a postfix chain (a->b()[c].d) and returns
// where it starts.
func (a *analysis) chainStart(t []Token, end int) int {
	j := end
	for j > 0 {
		p := t[j-1]
		switch {
		case isClose(p):
			j = openOf(t, j-1)
			if j == 0 {
				return 0
			}
			q := t[j-1]
			if !(q.Kind == Ident && !a.kw[q.Text] || q.Kind == Var || isClose(q) || memberOp(a.php, q)) {
				return j
			}
		case memberOp(a.php, p):
			j--
		case p.Kind == Ident && !a.kw[p.Text] || p.Kind == Var || p.Kind == Str || p.Kind == Num:
			j--
			if j == 0 || !memberOp(a.php, t[j-1]) {
				return j
			}
		default:
			return j
		}
	}
	return j
}

// sepEnd reports whether a value ends with a path separator, so a prefix check
// against it cannot be passed by a sibling folder (/var/www/assets-private).
func (a *analysis) sepEnd(st state, rhs []Token) bool {
	join := "+"
	if a.php {
		join = "."
	}
	parts := splitTop(rhs, isOp(join))
	last := parts[len(parts)-1]
	if len(last) == 0 {
		return false
	}
	if len(last) == 1 && last[0].Kind == Str && len(last[0].Parts) == 0 {
		return strings.HasSuffix(last[0].Text, "/") || strings.HasSuffix(last[0].Text, "\\")
	}
	key, _, ok := a.pathKey(last)
	if !ok {
		return false
	}
	switch strings.ReplaceAll(key, sepCh, "") {
	case "DIRECTORY_SEPARATOR", "path.sep", "os.sep", "os.path.sep":
		return true
	}
	e, _ := st.get(key)
	return e.sep
}

// fixedStart reports whether a value begins with a part the client cannot
// control and that names no stream: a non-empty literal without ":", a constant,
// both branches of a ternary that do, a variable assigned one, a property or array
// key the input never reached ($this->dir, $u['basedir']), or a call whose
// arguments are all clean (dirname(__FILE__), get_template_directory()). A call
// on input (basename($_GET['d'])) is no prefix. Input behind a fixed prefix
// cannot choose a wrapper (phar://). A clean call that returns "" (trim(' '))
// is a known miss.
func (a *analysis) fixedStart(st state, t []Token) bool {
	if !a.b.charge(len(t) + 1) {
		return false
	}
	join := "+"
	if a.php {
		join = "."
	}
	parts := splitTop(t, isOp(join))
	// Literals at the start ('tpl' . '/' . $x, "ph$x") read as one text.
	if len(parts) > 0 && len(parts[0]) == 1 && a.configStart(st, parts[0][0]) {
		return true // `${process.env.API}/v1?q=${x}`: a configured base, then a path (context.go)
	}
	lit, k := "", 0
	for ; k < len(parts) && len(parts[k]) == 1 && parts[k][0].Kind == Str; k++ {
		tk := parts[k][0]
		if len(tk.Parts) > 0 {
			lit += tk.Text[:min(tk.Parts[0].Off, len(tk.Text))]
			k++
			break
		}
		lit += tk.Text
	}
	if k > 0 {
		return a.fixedText(lit)
	}
	first := parts[0]
	n := len(first)
	if n > 2 && first[0].op("(") && closeOf(first, 0) == n-1 {
		inner := first[1 : n-1]
		if q := indexTop(inner, 0, isOp("?")); q >= 0 {
			if c := ternaryColon(inner, q); c > q+1 {
				return a.fixedStart(st, inner[q+1:c]) && a.fixedStart(st, inner[c+1:])
			}
			return false
		}
		return a.fixedStart(st, inner)
	}
	switch {
	case a.php && n == 1 && first[0].Kind == Ident && !a.kw[first[0].Text] && !isLiteral(first):
		if netClasses[a.r.rule.Class] {
			// a URL: a constant defined in this file whose text fixes the host, or
			// a framework's directory followed by a path segment
			// (WP_CONTENT_DIR . '/uploads/' . $f)
			if v, ok := a.defs[first[0].Text]; ok {
				return a.fixedText(v)
			}
			if !dirConsts[first[0].Text] || len(parts) < 2 || len(parts[1]) != 1 || parts[1][0].Kind != Str {
				return false
			}
			tk := parts[1][0]
			lit := tk.Text
			if len(tk.Parts) > 0 {
				lit = lit[:min(tk.Parts[0].Off, len(lit))]
			}
			return segmentAfter(lit)
		}
		return true // a constant: WP_PLUGIN_DIR, __DIR__ (in PHP a bare name is no variable)
	case a.php && n == 3 && first[0].Kind == Ident && first[1].op("::") && first[2].Kind == Ident:
		return true // a class constant: self::BASE
	}
	if key, _, ok := a.pathKey(first); ok {
		if e, found := st.get(key); found {
			return e.pre
		}
		// A property or key that was never assigned here; a plain variable may be "".
		// Superglobals and request objects are input whether or not this rule lists them.
		if n == 4 && first[0].Text == "$_SERVER" && first[2].Kind == Str && first[2].Text == "DOCUMENT_ROOT" {
			return true // set by the server, an absolute path
		}
		return n > 1 && !requestRoot(first[0].Text) && !a.rawInput(st, first)
	}
	if n > 2 && first[n-1].op(")") && a.chainStart(first, n) == 0 {
		if a.php && first[0].Kind == Ident && first[1].op("(") {
			args := splitTop(inside(first, 1, n-1), isComma)
			switch first[0].Text {
			case "storage_path", "base_path", "public_path", "resource_path", "app_path", "database_path", "config_path":
				return true // Laravel: the app's own folder, then the argument
			case "admin_url", "network_admin_url", "self_admin_url", "get_admin_url", "rest_url", "plugins_url",
				"get_permalink", "get_edit_post_link", "get_term_link", "wp_login_url", "wp_logout_url":
				return true // WordPress: the site's own address with a path, then the argument
			case "home_url", "site_url", "network_home_url", "network_site_url", "get_home_url", "get_site_url":
				// the site's address, with no "/" after the host unless a path is given
				k := 0
				if strings.HasPrefix(first[0].Text, "get_") {
					k = 1 // get_home_url($blog_id, $path)
				}
				return len(args) > k && len(args[k]) == 1 && args[k][0].Kind == Str && strings.HasPrefix(args[k][0].Text, "/")
			case "add_query_arg", "remove_query_arg":
				// WordPress: the URL is the last argument (after a key and value, or an array of
				// keys); without it, the current request's own path on this site.
				if n := len(args); n == 3 || n == 2 && len(args[0]) > 0 && (args[0][0].op("[") || args[0][0].word("array") || args[0][0].Kind == Var) {
					return !a.rawInput(st, args[n-1]) || a.fixedStart(st, args[n-1])
				}
				return true
			case "untrailingslashit", "rtrim":
				if netClasses[a.r.rule.Class] {
					return false // may cut the "/" after the host: https://site . "@evil.com"
				}
			case "trailingslashit", "user_trailingslashit":
				// the result starts with the first argument (untrailingslashit and rtrim may cut its end)
				return len(args) >= 1 && a.fixedStart(st, args[0])
			case "set_url_scheme":
				// WordPress: the first argument with its scheme changed, its host kept
				return len(args) >= 1 && a.fixedStart(st, args[0])
			case "apply_filters":
				// WordPress returns the filtered value, the second argument
				return len(args) >= 2 && (!a.rawInput(st, args[1]) || a.fixedStart(st, args[1]))
			case "sprintf":
				if len(args) > 0 && len(args[0]) == 1 && args[0][0].Kind == Str && len(args[0][0].Parts) == 0 {
					head, _, _ := strings.Cut(args[0][0].Text, "%")
					return a.fixedText(head)
				}
			}
			if n == closeOf(first, 1)+1 {
				// The arguments, not the result, and before any sanitizer: basename($_GET['d'])
				// is a clean name but may be "phar". Numbers (intval) carry nothing.
				for _, arg := range args {
					if a.rawInput(st, arg) || len(arg) > 0 && requestRoot(arg[0].Text) {
						return false
					}
				}
				return !a.rawInput(st, first) // a call that is a source itself (get_query_var('u')) is input
			}
		}
		return !a.rawInput(st, first) && !requestRoot(first[0].Text)
	}
	return false
}

// rawInput reports whether t holds input, also when a sanitizer wrapped it.
func (a *analysis) rawInput(st state, t []Token) bool {
	if a.raw {
		return a.expr(st, t, false).taint
	}
	a.raw = true
	defer func() { a.raw = false }()
	return a.expr(st, t, false).taint
}

// requestRoot reports whether a path starts at a PHP superglobal or a request object.
func requestRoot(name string) bool {
	return strings.HasPrefix(name, "$_") || name == "$GLOBALS" || name == "$request" || name == "request"
}

// notScheme reports whether text, put before any input, keeps the result from
// being a URL: it holds a character a scheme cannot ("/", "_", " ") before any
// ":". "phar" or "ph" can be completed into "phar://" by the input; "tpl/" cannot.
func notScheme(text string) bool {
	for i := 0; i < len(text); i++ {
		c := text[i]
		if isAlnum(c) || c == '+' || c == '-' || c == '.' {
			continue
		}
		return c != ':'
	}
	return false
}

// ---- expressions ----

// keywords are words that are keywords or operators in each language; they are
// skipped when reading an expression and never start a path. Anything else may be
// a variable name: fn, use, echo or from are ordinary names in Python and JS.
var keywords = map[string]map[string]bool{
	"php": words("return throw yield new clone echo print include include_once require require_once and or xor " +
		"instanceof function fn use global const case if else elseif as insteadof"),
	"python": words("return yield await raise in not and or is lambda if else elif del pass global nonlocal " +
		"from import as async def class with for while try except finally assert"),
	"js": words("return throw yield await new delete void typeof in instanceof function case const let var " +
		"if else do while for switch try catch finally class extends"),
}

func words(list string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(list) {
		m[w] = true
	}
	return m
}

func isWord(w string) func(Token) bool { return func(t Token) bool { return t.word(w) } }
func isOp(o string) func(Token) bool   { return func(t Token) bool { return t.op(o) } }

func (a *analysis) isCompare(t Token) bool {
	switch t.Kind {
	case Op:
		switch t.Text {
		case "==", "===", "!=", "!==", "<", ">", "<=", ">=", "<>", "<=>":
			return true
		}
	case Ident:
		switch t.Text {
		case "instanceof":
			return true
		case "in":
			return !a.php
		case "is", "not":
			return a.py
		}
	}
	return false
}

func stripParens(t []Token) []Token {
	for len(t) >= 2 && t[0].op("(") && closeOf(t, 0) == len(t)-1 {
		t = t[1 : len(t)-1]
	}
	return t
}

// expr evaluates the taint of an expression. whole asks whether the value itself
// is user input, not merely an object or array literal holding some.
func (a *analysis) expr(st state, t []Token, whole bool) val {
	if len(t) == 0 {
		return val{}
	}
	// An expression is scanned about eight times over (conditions, operators,
	// terms), so it is charged that much: a hostile file cannot outrun the clock.
	if !a.b.charge(8*len(t) + 1) {
		return val{}
	}
	if a.depth > 4*maxNest {
		a.b.tooDeep() // too deep to read: assume the worst
		return val{taint: true}
	}
	a.depth++
	defer func() { a.depth-- }()
	if a.js {
		if rel, base, rest, ok := urlPartOf(t); ok {
			v := a.urlPath(st, rel, base) // new URL('/x', base).pathname: a's
			if a.urlSourced(t) {
				v = or(v, val{taint: !a.nonced(st)})
			}
			if len(rest) > 0 {
				v = or(v, a.expr(st, append(append([]Token{}, rel...), rest...), whole))
			}
			return v
		}
	}

	// Conditional expressions: each branch under its condition.
	if a.py {
		if t[0].word("lambda") {
			return val{}
		}
		if f := indexTop(t, 0, isWord("for")); f > 0 {
			return a.comprehension(st, t, f)
		}
		if i := indexTop(t, 1, isWord("if")); i > 0 {
			if e := indexTop(t, i+1, isWord("else")); e > 0 {
				return a.branches(st, t[i+1:e], t[:i], t[e+1:], whole)
			}
		}
	} else if q := indexTop(t, 0, isOp("?")); q >= 0 {
		if q+1 < len(t) && t[q+1].op(":") {
			return or(a.expr(st, t[:q], whole), a.expr(st, t[q+2:], whole))
		}
		if c := ternaryColon(t, q); c > 0 {
			return a.branches(st, t[:q], t[q+1:c], t[c+1:], whole)
		}
	}

	// Logical operators: PHP's give a boolean; JavaScript's and Python's give an operand.
	logic := func(x Token) bool {
		return x.op("&&") || x.op("||") || x.word("and") || x.word("or") || a.php && x.word("xor")
	}
	if indexTop(t, 0, logic) >= 0 {
		if a.php {
			return val{}
		}
		return a.anyOf(st, splitTop(t, logic), whole)
	}
	if indexTop(t, 0, isOp("??")) >= 0 {
		return a.anyOf(st, splitTop(t, isOp("??")), whole)
	}
	if indexTop(t, 0, a.isCompare) >= 0 || t[0].op("!") || a.py && t[0].word("not") {
		return val{}
	}
	if a.php && indexTop(t, 0, isOp("=>")) >= 0 {
		return a.anyOf(st, splitTop(t, isOp("=>")), whole)
	}
	if a.py && indexTop(t, 0, isOp(":")) >= 0 {
		return a.anyOf(st, splitTop(t, isOp(":")), whole)
	}
	if a.numberOnly() && a.arithmetic(t) {
		return val{} // ($page - 1) * $per: a number, which carries no quote or markup
	}

	var v val
	terms := 0
	for i := 0; i < len(t); {
		tk := t[i]
		if tk.Kind == Op && !isOpen(tk) || tk.Kind == Ident && a.kw[tk.Text] || tk.Kind > Op {
			if tk.word("typeof") && a.js {
				_, e := a.term(st, t, i+1, false)
				i, terms = max(e, i+1), terms+1
				continue
			}
			i++
			continue
		}
		tv, e := a.term(st, t, i, whole)
		v.weak = weakOf(v.taint, v.weak, tv.taint, tv.weak)
		v.lb = weakOf(v.taint, v.lb, tv.taint, tv.lb) // "From: " . $clean: still only line-break free input
		v.taint = v.taint || tv.taint
		v.emb = v.emb || tv.emb
		v.san = tv.san
		v.arr = tv.arr
		v.litKeys = tv.litKeys
		v.stop = firstStop(v.stop, tv.stop) // "a" . basename($x): its input made clean there
		terms++
		i = max(e, i+1)
	}
	if terms != 1 {
		v.san = false
		v.arr = false // "a" . $arr, $n + 1: a string or a number (array + array is rare enough to report)
		v.litKeys = false
		v.emb = v.emb || v.taint // "SELECT " . $x, "a" + x, "%s" % x
	}
	return v
}

func or(x, y val) val {
	return val{taint: x.taint || y.taint, emb: x.emb || y.emb, weak: weakOf(x.taint, x.weak, y.taint, y.weak), arr: weakOf(x.taint, x.arr, y.taint, y.arr),
		litKeys: x.litKeys && y.litKeys, stop: firstStop(x.stop, y.stop), lb: weakOf(x.taint, x.lb, y.taint, y.lb)}
}

func (a *analysis) anyOf(st state, parts [][]Token, whole bool) val {
	var v val
	for _, p := range parts {
		v = or(v, a.expr(st, p, whole))
	}
	return v
}

func (a *analysis) branches(st state, cond, yes, no []Token, whole bool) val {
	s1, _ := a.refine(st, cond, true)
	s2, _ := a.refine(st, cond, false)
	return or(a.expr(s1, yes, whole), a.expr(s2, no, whole))
}

// ternaryColon finds the ":" matching the "?" at q.
func ternaryColon(t []Token, q int) int {
	depth, nest := 0, 0
	for j := q + 1; j < len(t); j++ {
		switch {
		case isOpen(t[j]):
			depth++
		case isClose(t[j]):
			depth--
		case depth == 0 && t[j].op("?"):
			nest++
		case depth == 0 && t[j].op(":"):
			if nest == 0 {
				return j
			}
			nest--
		}
	}
	return -1
}

// comprehension evaluates a Python comprehension: for clauses bind their targets,
// if clauses act as checks on them.
func (a *analysis) comprehension(st state, t []Token, f int) val {
	x := st.clone()
	rest := t[f:]
	clause := func(t Token) bool { return t.word("for") || t.word("if") }
	for len(rest) > 0 {
		next := indexTop(rest, 1, clause)
		if next < 0 {
			next = len(rest)
		}
		switch {
		case rest[0].word("for"):
			in := indexTop(rest[:next], 1, isWord("in"))
			if in < 0 {
				return a.expr(x, t[:f], false)
			}
			v := a.expr(x, rest[in+1:next], false)
			for _, tg := range a.targetList(rest[1:in]) {
				a.setTarget(x, tg, v, "=", false)
			}
		case rest[0].word("if"):
			x, _ = a.refine(x, rest[1:next], true)
		default:
			return a.expr(x, t[:f], false)
		}
		rest = rest[next:]
	}
	return a.expr(x, t[:f], false)
}

// term evaluates one operand starting at i and returns where it ends.
func (a *analysis) term(st state, t []Token, i int, whole bool) (val, int) {
	if i >= len(t) {
		return val{}, i
	}
	if end, s, open, ok := a.sanitizerAt(st, t, i); ok {
		return a.postfix(st, t, i, end, val{san: true, stop: a.sanitizerStop(st, t, i, end, s, open)}, whole)
	}
	if end, subject, ok := a.lineBreakStripAt(t, i); ok {
		v := a.expr(st, subject, false)
		v.lb = v.taint // the input, its line breaks removed (linebreak.go)
		v.san = false
		return a.postfix(st, t, i, end, v, whole)
	}
	tk := t[i]
	switch {
	case tk.Kind == Str:
		return a.postfix(st, t, i, i+1, a.strVal(st, tk), whole)
	case tk.op("("):
		c := closeOf(t, i)
		inner := inside(t, i, c)
		if a.php && len(inner) == 1 && inner[0].Kind == Ident && phpCasts[strings.ToLower(inner[0].Text)] {
			if numericCasts[strings.ToLower(inner[0].Text)] {
				_, e := a.term(st, t, c+1, false)
				return val{}, e // (int) $x: a number carries no injection
			}
			v, e := a.term(st, t, c+1, whole) // (string) $x, (array) $x: the value passes through
			v.arr = v.taint && strings.EqualFold(inner[0].Text, "array")
			return v, e
		}
		return a.postfix(st, t, i, c+1, a.expr(st, inner, whole), whole)
	case tk.op("[") || tk.op("{"):
		c := closeOf(t, i)
		lv := a.literal(st, inside(t, i, c), tk.Text, whole)
		lv.arr = a.php && tk.op("[") && lv.taint // [$_POST['a']]: an array
		lv.litKeys = a.php && tk.op("[") && allLitKeys(inside(t, i, c))
		return a.postfix(st, t, i, c+1, lv, whole)
	case a.php && tk.word("match") && i+1 < len(t) && t[i+1].op("(") && closeOf(t, i+1)+1 < len(t) && t[closeOf(t, i+1)+1].op("{") &&
		(i == 0 || !memberOp(true, t[i-1])):
		return a.matchExpr(st, t, i, whole)
	case tk.Kind == Ident && (i == 0 || !memberOp(a.php, t[i-1])) && a.mapSanAt(t, i) >= 0:
		return a.postfix(st, t, i, a.mapSanAt(t, i), val{}, whole) // array_map('absint', $x): each value sanitized (context.go)
	case tk.Kind == Ident && (i == 0 || !memberOp(a.php, t[i-1])) && a.stripAllAt(t, i) >= 0:
		return a.postfix(st, t, i, a.stripAllAt(t, i), val{}, whole) // preg_replace('/[^a-z0-9_]/', '', $x): only safe characters are left (context.go)
	case tk.Kind == Ident && (numericFuncs[a.lang()][tk.Text] || a.php && hexFuncs[tk.Text]) && i+1 < len(t) && t[i+1].op("(") && (i == 0 || !memberOp(a.php, t[i-1])):
		return a.postfix(st, t, i, closeOf(t, i+1)+1, val{}, whole) // intval($x), int(x), Number(x), wp_create_nonce($x)
	case tk.Kind == Var || tk.Kind == Ident:
		return a.postfix(st, t, i, i+1, val{}, whole)
	}
	return val{}, i + 1
}

// matchExpr evaluates PHP 8 match ($x) { 'a' => 'col_a', default => 'id' }:
// its value is one of the arms' results, never the subject, so arms that are
// all fixed give a clean value. An arm that throws gives no value.
func (a *analysis) matchExpr(st state, t []Token, i int, whole bool) (val, int) {
	open := closeOf(t, i+1) + 1
	end := closeOf(t, open)
	var v val
	for _, arm := range splitTop(inside(t, open, end), isComma) {
		k := indexTop(arm, 0, isOp("=>"))
		if k < 0 || k+1 >= len(arm) || arm[k+1].word("throw") {
			continue
		}
		v = or(v, a.expr(st, arm[k+1:], whole))
	}
	return a.postfix(st, t, i, end+1, v, whole)
}

// numericCasts and numericFuncs turn any value into a number (or a boolean), which
// carries no injection in any rule.
var numericCasts = map[string]bool{"int": true, "integer": true, "float": true, "double": true, "bool": true, "boolean": true}

// numericChecks are the PHP checks that hold only for a number or a string of
// one: is_numeric allows a sign, a decimal point, an exponent and surrounding
// white space, none of which ends a quoted context or a path segment.
var numericChecks = words("is_numeric is_int is_integer is_long is_float ctype_digit")

// hexFuncs always return a string of hex digits, whatever they are given, which
// carries no injection in any rule: WordPress wp_create_nonce() and wp_hash().
// md5() and hash() do too, but not with raw output asked for (md5($x, true)).
var hexFuncs = words("wp_create_nonce wp_hash")

var numericFuncs = map[string]map[string]bool{
	"php":    words("intval absint floatval boolval"),
	"python": words("int float bool len"),
	"js":     words("parseInt parseFloat Number Boolean"),
}

func (a *analysis) lang() string {
	switch {
	case a.php:
		return "php"
	case a.py:
		return "python"
	}
	return "js"
}

var phpCasts = map[string]bool{"int": true, "integer": true, "float": true, "double": true, "bool": true, "boolean": true,
	"string": true, "array": true, "object": true, "binary": true}

// postfix evaluates the accesses after a base (t[start:baseEnd]): member names,
// indexes and calls, applying sources, member sanitizers and the state.
func (a *analysis) postfix(st state, t []Token, start, baseEnd int, v val, whole bool) (val, int) {
	key := ""
	if baseEnd == start+1 && (t[start].Kind == Var || t[start].Kind == Ident) && !v.san {
		key = t[start].Text
	}
	srcEnd := -1
	stored := false                // the source at srcEnd is input the project stored (storedAt): read whatever nonce the request had
	byKeys, litIdx := false, false // the value so far is an array tainted only under literal keys; the last access is a literal index
	ext := false                   // the value so far is tainted only by extract(): a string or an array
	source := func(pos int) {
		if a.noSrc {
			return
		}
		for _, s := range a.r.sources {
			if e, ok := a.srcMatch(s, t, pos); ok && (srcEnd < 0 || e < srcEnd) {
				srcEnd, stored = e, false
			}
		}
		if e, ok := a.storedAt(t, pos); ok && (srcEnd < 0 || e < srcEnd) {
			srcEnd, stored = e, true
		}
	}
	apply := func(pos int) {
		if srcEnd >= 0 && pos >= srcEnd {
			v, srcEnd = val{taint: stored || !a.nonced(st)}, -2 // read after a nonce check: the site's own request (context.go)
		}
		if key != "" {
			if e, ok := st[key]; ok {
				v = val{taint: e.taint || a.raw && e.raw, san: e.san, emb: e.emb, weak: e.weak, arr: e.arr && arrPath(key) && !a.arrUnsure(t[start].Text),
					litKeys: e.litKeys && key == t[start].Text && !a.arrUnsure(t[start].Text), stop: e.stop, lb: e.lb && key == t[start].Text && t[start].Kind == Var && t[start].Text != "$this" && !a.arrUnsure(t[start].Text)} // $b = $u after fill($u): $b holds no more than $u; lb: a local variable itself (no property, static or element, which other code may rewrite unseen), and no reference, call, extract() or global may rewrite it
				byKeys = e.keys && e.taint
				ext = e.ext && e.taint
			} else if v.lb {
				v.lb = false // an index the state does not hold, of a value its line breaks were removed from: a nested array str_replace left as it was
				if byKeys && litIdx {
					v, byKeys = val{}, false
				}
			} else if byKeys && litIdx {
				v, byKeys = val{}, false // a literal key an array tainted only under other literal keys does not hold
			} else if x, ok := extractEntry(st, key); ok && a.php && pos == baseEnd {
				v = val{taint: x.taint, raw: x.raw, emb: x.emb, weak: x.weak} // a variable extract() of input may have defined (context.go)
				ext = true
			}
		}
	}
	if !v.san {
		source(start)
	}
	apply(baseEnd)
	j := baseEnd
	for j < len(t) && a.b.step() {
		if end, _, _, ok := a.memberSanitizerAt(t, j); ok {
			v, key, srcEnd = val{san: true}, "", -1
			j = end
			continue
		}
		if end, ok := a.moduleSanitizerAt(t, j); ok {
			v, key, srcEnd = val{san: true}, "", -1 // werkzeug.utils.secure_filename(x): the module's own sanitizer
			j = end
			continue
		}
		source(j)
		tk := t[j]
		if litIdx = false; !tk.op("[") {
			byKeys = false // only a literal index right under such an array reads clean
		}
		switch {
		case memberOp(a.php, tk) && j+1 < len(t) && (t[j+1].Kind == Ident || t[j+1].Kind == Var):
			if ext {
				v, ext = val{}, false // a property or method of a string or an array extract() set: no value from the input
			}
			v.arr, v.litKeys = false, false
			// flask.request.form, self.request.GET: a source can start at a member.
			source(j + 1)
			if key != "" {
				key += sepCh + "." + t[j+1].Text
			}
			j += 2
		case tk.op("?.") && j+1 < len(t) && (t[j+1].op("(") || t[j+1].op("[")):
			j++
			continue
		case tk.op("["):
			c := closeOf(t, j)
			v.arr, v.litKeys = false, false // one value of the array, of any kind; a key the state holds gives its own below
			if key != "" {
				ik := a.idxOf(key, inside(t, j, c))
				key += sepCh + "[" + ik + "]"
				litIdx = ik != "*"
			}
			j = c + 1
		case tk.op("("):
			c := closeOf(t, j)
			fn := ""
			if j == baseEnd && a.php && t[start].Kind == Ident {
				fn = t[start].Text
			}
			var sum *summary
			ck := ""
			if j-1 == start || j-3 == start && j-2 > start && memberOp(a.php, t[j-2]) {
				ck = a.calleeKey(t, j-1)
				sum = a.callSummary(t, j-1, ck)
			}
			if a.r.output {
				// output rules (htmlctx.go): a call returns its input changed only when one
				// argument is the input itself; the arguments are read once per call
				switch {
				case sum != nil && !a.raw:
					v = a.callVal(st, sum, callArgs(t, j)) // a function of this file: its summary knows
				case !a.localFunc(t[j-1].Text) && a.opaqueAt(st, t, j, v.taint):
					v = val{}
				case !a.wholeArg(st, inside(t, j, c), t[j-1].Text):
					if a.php && j >= 2 && memberOp(true, t[j-2]) && j-3 >= 0 && t[j-3].Kind == Var && wpServices[t[j-3].Text] {
						v = val{} // a WordPress service ($wpdb, $walker): what it returns is not its own state
					}
				default:
					name := t[j-1].Text
					v = val{taint: true, emb: t[start].Kind == Str || formatFuncs[name],
						weak: !(t[start].Kind == Str || formatFuncs[name] || a.passesCall(st, t, start, j-1) || ck != "" && !a.returnsUnknown(ck))}
				}
			} else if sum != nil && !a.raw {
				v = a.callVal(st, sum, callArgs(t, j))
			} else if a.argsTaint(st, inside(t, j, c), fn) {
				// "...".format(x), sprintf("... %s", $x), implode(...): the input becomes part of a string
				name := t[j-1].Text
				v = val{taint: true, emb: t[start].Kind == Str || formatFuncs[name] || a.lib && a.argsEmb(st, inside(t, j, c)),
					// A function of this file left without a summary holds no sanitizer: what goes
					// through it is the input, not a guess.
					weak: !(t[start].Kind == Str || formatFuncs[name] || a.passesCall(st, t, start, j-1) || ck != "" && !a.returnsUnknown(ck))}
			}
			if sum != nil && !a.raw && a.js && c+2 < len(t) && memberOp(false, t[c+1]) && t[c+2].Kind == Ident {
				if fs := sum.field(t[c+2].Text); fs != nil {
					v = a.callVal(st, fs, callArgs(t, j)) // f(x).full: only what that key of the returned literal holds (retfields.go)
				}
			}
			if v.stop != 0 && j-1 == start && t[start].Kind == Ident && a.aliasRewritten(t[start].Text) {
				v.stop = 0 // const f = b.f, and the project may write b.f elsewhere: no check of b's to show (checked_by)
			}
			v.arr = v.taint && sum == nil && fn != "" && arrayFuncs[strings.ToLower(fn)] // explode($s): an array whatever it is given
			v.litKeys = a.php && sum == nil && strings.EqualFold(fn, "array") && allLitKeys(inside(t, j, c))
			if key != "" {
				key += sepCh + "()"
			}
			j = c + 1
		default:
			if srcEnd >= 0 {
				v = val{taint: true}
			}
			return v, j
		}
		apply(j)
	}
	if srcEnd >= 0 {
		v = val{taint: true}
	}
	return v, j
}

// srcMatch matches a code source at i and returns where it ends. A source
// that is a function call by name (request(, get_query_var() matches only the
// function, not a method of that name: ->request( is something else. A source
// with source_args is input only when its argument says so (Joomla's
// ->get($k, $d, 'raw')); written another way, or left out, it is not.
func (a *analysis) srcMatch(s *pat, t []Token, i int) (int, bool) {
	if i < len(t) && t[i].Kind == Ident && a.mcp[t[i].Text] && (i == 0 || !memberOp(false, t[i-1]) && !t[i-1].op("?.")) {
		return 0, false // an MCP tool's arguments, named request or req: no request (fnMCP)
	}
	end, ok := a.srcMatchAt(s, t, i)
	if ok || a.reqs == nil || len(s.toks) == 0 || !s.toks[0].word("req") && !s.toks[0].word("ctx") && !s.toks[0].word("headers") {
		return end, ok
	}
	// a source written for req or ctx, at a name holding a handler's request,
	// or for Next's headers(), at a name holding its result (reqalias.go)
	vs, adds := a.reqVariants(t, i)
	for k, v := range vs {
		if end, ok := a.srcMatchAt(s, v, i); ok && end-adds[k] > i {
			return end - adds[k], true
		}
	}
	return 0, false
}

// constArg returns, in lower case, the name of a constant an argument is
// (INPUT_POST, \INPUT_POST), or "".
func constArg(arg []Token) string {
	if len(arg) == 2 && arg[0].op(`\`) {
		arg = arg[1:]
	}
	if len(arg) != 1 || arg[0].Kind != Ident {
		return ""
	}
	return strings.ToLower(arg[0].Text)
}

// filterInputAt reports whether a source is a call of PHP's filter_input or a
// method of that name (filterInput, filter_input, in any case), whose third
// argument is the filter.
func filterInputAt(s *pat) bool {
	k := s.callParen()
	if k < 1 || s.toks[k-1].Kind != Ident {
		return false
	}
	n := strings.ToLower(s.toks[k-1].Text)
	return n == "filter_input" || n == "filterinput"
}

// filterOf returns, in lower case, the filter a filter_input call names: the
// argument named filter:, else the third when it is not named. Flags belong in
// the options argument: or-ed into the filter (FILTER_VALIDATE_INT |
// FILTER_NULL_ON_FAILURE) they make another ID, which PHP 7 runs as
// FILTER_DEFAULT (the raw value) and which may be another filter (with
// FILTER_FLAG_ENCODE_LOW, 257|16 is FILTER_VALIDATE_URL), so it names none.
func filterOf(args [][]Token) string {
	f := stripParens(args[2])
	for _, x := range args {
		if x = stripParens(x); len(x) > 1 && x[0].Kind == Ident && x[1].op(":") && strings.EqualFold(x[0].Text, "filter") {
			f = x
		}
	}
	if len(f) > 1 && f[0].Kind == Ident && f[1].op(":") {
		if !strings.EqualFold(f[0].Text, "filter") {
			return "" // the third argument is named, and not filter:
		}
		f = f[2:]
	}
	return constArg(f)
}

// numericFilters leave only a number or a bool (or false or null when the
// value does not pass), none of which carries an injection in any rule.
var numericFilters = words("filter_validate_int filter_validate_float filter_validate_bool filter_validate_boolean " +
	"filter_sanitize_number_int filter_sanitize_number_float")

// escFilters HTML-encode the value as htmlspecialchars() does.
var escFilters = words("filter_sanitize_special_chars filter_sanitize_full_special_chars")

// cleansWith reports whether the rule has a sanitizer pattern naming fn.
func (a *analysis) cleansWith(fn string) bool {
	return slices.ContainsFunc(a.r.sanitizers, func(p *pat) bool { return strings.TrimSuffix(p.raw, "(") == fn })
}

func (a *analysis) srcMatchAt(s *pat, t []Token, i int) (int, bool) {
	if s.text != nil {
		return 0, false
	}
	if cs := a.r.srcScope[s]; len(cs) > 0 && a.cls != "" && onThis(t, i) && !slices.ContainsFunc(cs, a.extending) {
		return 0, false // a route model's source on $this, for some kinds of class only (a class not read, as "Class X", keeps it)
	}
	if a.r.srcThis[s] && !onThis(t, i) && !onParent(t, i) {
		return 0, false // on another object: a method of the same name on some other class
	}
	strict := len(s.toks) > 1 && s.toks[0].Kind == Ident && s.toks[1].op("(")
	end, ok := s.match(t, i, strict)
	if ok && a.php && len(s.toks) > 1 && s.toks[0].Kind == Ident && s.toks[1].op("::") && a.phpUseOther(s.toks[0].Text) {
		return 0, false // Request::get( where the file's Request is an HTTP client's (use Httpful\Request), not Laravel's facade
	}
	if ok && s.memberWild && a.php && !a.laravelRequest(s.toks[0].Text) {
		return 0, false // $request->sort: Laravel's magic property, not any object's member
	}
	if ok && notMember(s, t, end) {
		return 0, false // req.headers.host where the rule's route_not names headers.host
	}
	if !ok || s.srcArg == 0 {
		return end, ok
	}
	open := i + s.argOpen()
	if open >= len(t) || !t[open].op(s.toks[s.argOpen()].Text) {
		return 0, false // the call's "(", or the index's "["
	}
	args := splitTop(inside(t, open, closeOf(t, open)), isComma)
	if s.srcArg > len(args) {
		return 0, false
	}
	arg := stripParens(args[s.srcArg-1])
	if len(arg) > 1 && arg[0].Kind == Ident && arg[1].op(":") {
		arg = arg[2:] // a named argument: filter: 'raw'
	}
	if a.php && filterInputAt(s) && len(args) > 2 {
		switch f := filterOf(args); {
		case numericFilters[f]:
			return 0, false // filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT): a number, a bool or false/null
		case escFilters[f] && a.cleansWith("htmlspecialchars"):
			// FILTER_SANITIZE_SPECIAL_CHARS is htmlspecialchars(), so it cleans
			// only where the rule lists htmlspecialchars among its sanitizers: an
			// XSS rule naming esc_html alone would keep it as input.
			return 0, false
		}
	}
	if c := constArg(arg); a.php && c != "" && s.srcVals[c] {
		return end, !s.srcVals["!"+c] // a PHP constant named among the values: filter_input(INPUT_POST, ...); in JS, req.get(host) is a variable
	}
	if len(arg) != 1 || arg[0].Kind != Str || len(arg[0].Parts) > 0 {
		return end, len(arg) > 0 && s.srcVals["?"] // a name not written out: "?" takes it
	}
	v := strings.ToLower(arg[0].Text)
	return end, !s.srcVals["!"+v] && (s.srcVals["*"] || s.srcVals[v])
}

// argsTaint reports whether a call's arguments carry taint into its result. Most
// calls pass on any argument's taint. In PHP, array_intersect, array_diff and
// their kin return values and keys of their first argument only;
// WordPress's apply_filters($tag, $value, ...) returns the filtered $value.
func (a *analysis) argsTaint(st state, inner []Token, fn string) bool {
	args := splitTop(inner, isComma)
	switch fn {
	case "array_intersect", "array_intersect_key", "array_intersect_assoc", "array_intersect_ukey", "array_intersect_uassoc",
		"array_uintersect", "array_uintersect_assoc", "array_uintersect_uassoc",
		"array_diff", "array_diff_key", "array_diff_assoc", "array_diff_ukey", "array_diff_uassoc",
		"array_udiff", "array_udiff_assoc", "array_udiff_uassoc":
		args = args[:min(len(args), 1)]
	case "apply_filters":
		args = args[min(len(args), 1):min(len(args), 2)]
	case "sprintf":
		args = a.textArgs(st, fn, args) // sprintf('%d', $n): a number, nothing of the input (fmtnum.go)
	}
	for _, arg := range args {
		if a.argVal(st, arg, false).taint {
			return true
		}
	}
	return false
}

// arrayFuncs are the PHP functions that never return a string, whatever they
// are given: an array (false or null on bad arguments). What one returns is an
// array to maybe_unserialize(), which unserializes strings only; array(...)
// is read as a call to array. Left out:
// those that return one value of an array (array_pop, array_shift, current,
// reset, end) and those that return what was stored or filtered, which may be
// a string (apply_filters, get_option, get_post_meta). rules/README.md gives
// each one's reason.
var arrayFuncs = words("array explode str_split mb_str_split preg_split str_getcsv array_map array_filter array_values array_keys " +
	"array_merge array_slice array_unique array_reverse array_combine array_flip array_chunk array_column array_diff " +
	"array_intersect array_replace array_fill_keys compact wp_parse_args wp_parse_list wp_list_pluck")

// passFuncs return their input reshaped but whole (decoded, trimmed, case or
// slashes changed): input through them is still the input, not a guess, so a
// webshell's system(base64_decode($c)) is followed into other functions. The
// PHP array functions among them return their arguments' own values and keys,
// regrouped (array_flip($u): its values as keys); which arguments count is
// argsTaint's (array_diff, array_intersect: the first only).
var passFuncs = map[string]map[string]bool{
	"php": words("trim ltrim rtrim base64_decode urldecode rawurldecode stripslashes stripcslashes strtolower strtoupper " +
		"ucfirst ucwords lcfirst str_replace str_ireplace substr strrev str_pad hex2bin html_entity_decode " +
		"htmlspecialchars_decode wp_unslash gzinflate gzuncompress gzdecode str_rot13 convert_uudecode strval " +
		"array " + // array(...): the values themselves, as [...] holds them
		"array_flip array_combine array_merge array_slice array_values array_keys array_unique array_reverse " +
		"array_chunk array_column array_replace array_diff array_intersect array_fill_keys"),
	"python": words("unquote unquote_plus b64decode urlsafe_b64decode decode str bytes"),
	"js":     words("decodeURIComponent decodeURI unescape atob String trim from"),
}

// aliasRewritten reports a call of a member alias (const f = b.f) whose
// member the project may write outside its module (aliasMemberWritten): the
// check the module's f makes is then not surely the one that runs, so no Stop
// is kept for it (S-324-2). The value itself is as before: only the
// cross-file check annotation (checked_by) can change.
func (a *analysis) aliasRewritten(name string) bool {
	pr := a.cproj
	if pr == nil {
		pr = a.proj
	}
	return pr != nil && pr.aliasMemberWritten(a.file, name)
}

// passes reports whether the call named at t[n] (the chain starts at start) is
// one of passFuncs: a bare call, or one on a module known to hold them
// (base64.b64decode, urllib.parse.unquote, Buffer.from), not validator.trim().
func (a *analysis) passes(t []Token, start, n int) bool {
	if a.js && schemaParse(t, start, n) {
		return true
	}
	if !passFuncs[a.lang()][t[n].Text] {
		return false
	}
	return n == start || n >= start+2 && memberOp(a.php, t[n-1]) && passModules[t[n-2].Text]
}

var passModules = words("base64 parse binascii codecs html Buffer")

// schemaParse reports a JavaScript schema check called as a method (zod's
// Args.parse(x), Args.safeParse(x), z.object({...}).parseAsync(x)): it
// returns its input checked for type, the strings unchanged, so input through
// it is still the input, followed into project functions (an MCP tool's
// Args.parse(args) handed to a helper running execSync). A well-known parser
// named by its usual receiver (knownParsers: JSON.parse, path.parse,
// semver.parse, acorn.parse...) is not one: what it returns stays a guess, as
// before. The receiver is the chain's first name, so this.schema.parse and
// z.object({...}).parse count.
func schemaParse(t []Token, start, n int) bool {
	return schemaParseNames[t[n].Text] && n >= start+2 && memberOp(false, t[n-1]) && !knownParsers[t[start].Text]
}

var (
	schemaParseNames = words("parse safeParse parseAsync safeParseAsync")
	knownParsers     = words("JSON Date Number BigInt Math path url querystring qs URLSearchParams ipaddr semver uuid bytes acorn esprima espree parse5 chrono")
)

// arrayPassArgs are, for the PHP array functions among passFuncs, how many
// leading arguments give the result its values and keys (0: all of them).
// The others are offsets, lengths, flags, a search value or a column name:
// the result of array_slice($list, $_GET['o']) holds only $list's values.
var arrayPassArgs = map[string]int{
	"array_slice": 1, "array_chunk": 1, "array_unique": 1, "array_reverse": 1, "array_keys": 1, "array_column": 1,
	"array_values": 1, "array_flip": 1, "array_diff": 1, "array_intersect": 1,
	"array_merge": 0, "array_replace": 0, "array_combine": 0, "array_fill_keys": 0,
}

// passesCall is passes for the call named at t[n], its "(" at t[n+1], read
// with its arguments: a PHP array function passes its input only when every
// argument holding input is one its values or keys come from, and no guess
// itself (weak). Input in any other argument, a weak one, or a named or spread
// argument leaves the result a guess, as before these were passFuncs
// (reviews 1 and 2 of #333, N-333-1, N-333-2).
func (a *analysis) passesCall(st state, t []Token, start, n int) bool {
	if !a.passes(t, start, n) {
		return false
	}
	src, ok := arrayPassArgs[t[n].Text]
	if !a.php || !ok || n+1 >= len(t) || !t[n+1].op("(") {
		return true
	}
	for k, arg := range splitTop(inside(t, n+1, closeOf(t, n+1)), isComma) {
		if len(arg) > 0 && arg[0].op("...") || len(arg) > 1 && arg[0].Kind == Ident && arg[1].op(":") {
			return false // which parameter it fills is not read
		}
		if v := a.argVal(st, arg, false); v.taint && (src > 0 && k >= src || v.weak) {
			return false // input in no values or keys, or a guess already: array_values(array_slice($l, $_GET['o']))
		}
	}
	return true
}

// formatFuncs build a string from their arguments.
var formatFuncs = words("sprintf vsprintf implode join str_replace strtr format")

// argsEmb reports whether an argument carries embedded input.
func (a *analysis) argsEmb(st state, inner []Token) bool {
	for _, arg := range splitTop(inner, isComma) {
		if a.argVal(st, arg, false).emb {
			return true
		}
	}
	return false
}

// hits reports whether a value reaching a sink is reported: in library mode
// only input embedded in a larger string is (a parameter passed as is, such as
// a query string given to a query method, is what that API is for).
//
// Inside a summary run a value that went through a call the analysis does not
// know does not count either: the summary would carry the guess into callers.
func (a *analysis) hits(v val) bool {
	return v.taint && !v.lb && (!a.lib || v.emb) && (a.summ == nil || !v.weak) // lb: a crlf rule's input with its line breaks removed
}

// argVal evaluates one call argument, without a keyword (name=, name:) or spread.
func (a *analysis) argVal(st state, arg []Token, whole bool) val {
	if len(arg) > 1 && arg[0].Kind == Ident && (a.py && arg[1].op("=") || a.php && arg[1].op(":")) {
		arg = arg[2:]
	}
	spread := false
	for len(arg) > 0 && (arg[0].op("...") || arg[0].op("*") || arg[0].op("**")) {
		arg, whole, spread = arg[1:], false, true
	}
	v := a.expr(st, arg, whole)
	v.arr = v.arr && !spread // f(...$arr): its values, of any kind, are the arguments
	return v
}

func (a *analysis) strVal(st state, tk Token) val {
	if tk.Flags&FlagRegex != 0 {
		return val{}
	}
	for _, s := range a.r.textSources {
		if !a.noSrc && s.text.MatchString(tk.Text) {
			return val{taint: true}
		}
	}
	var v val
	for _, p := range tk.Parts {
		if pv := a.expr(st, p.Toks, false); pv.taint {
			v.weak = weakOf(v.taint, v.weak, true, pv.weak)
			v.lb = weakOf(v.taint, v.lb, true, pv.lb) // "KEY={$clean}": still only line-break free input, as concatenation
			v.taint, v.emb = true, true               // "WHERE id = $id", f"...{x}", `...${x}`
		}
	}
	return v
}

// literal evaluates an array, object, dict, list or set literal.
func (a *analysis) literal(st state, inner []Token, open string, whole bool) val {
	if a.py && indexTop(inner, 0, isWord("for")) > 0 {
		return a.expr(st, inner, false)
	}
	var v val
	for _, e := range splitTop(inner, isComma) {
		if len(e) == 0 {
			continue
		}
		spread := e[0].op("...") || e[0].op("**") || e[0].op("*")
		if whole && !spread {
			continue
		}
		if spread {
			e = e[1:]
		}
		if a.js && open == "{" && len(e) > 1 {
			if (e[0].Kind == Ident || e[0].Kind == Str || e[0].Kind == Num) && e[1].op(":") {
				e = e[2:]
			} else if e[0].op("[") {
				if c := closeOf(e, 0); c+1 < len(e) && e[c+1].op(":") {
					v = or(v, a.expr(st, e[1:c], false))
					e = e[c+2:]
				}
			}
		}
		v = or(v, a.expr(st, e, false))
	}
	return v
}

// ---- sanitizers and checks ----

// sanitizerAt matches a sanitizer that starts at i (not a method) and returns
// where its effect ends: after its call, or after the operand of a cast or typeof.
func (a *analysis) sanitizerAt(st state, t []Token, i int) (end int, s *pat, open int, ok bool) {
	if a.raw {
		return 0, nil, -1, false
	}
	for _, s := range a.r.sanitizers {
		if s.member || !s.at(t, i, true) || a.sanitizerShadowed(t, i, s) == isShadowed {
			continue // a name the file or the project binds to something else is no sanitizer (stops.go)
		}
		if !a.qualifiedSanitizerImported(t, i, s) {
			continue // html.escape( where html is no import of html (stops.go)
		}
		end, open := a.patEnd(t, i, s)
		if open < 0 && (s.toks[0].op("(") || len(s.toks) == 1 && s.toks[0].word("typeof")) && end < len(t) {
			_, end = a.term(st, t, end, false)
		}
		return end, s, open, true
	}
	return 0, nil, -1, false
}

// memberSanitizerAt matches a method sanitizer (".resolve(", "->prepare(") at i.
func (a *analysis) memberSanitizerAt(t []Token, i int) (end int, s *pat, open int, ok bool) {
	if a.raw {
		return 0, nil, -1, false
	}
	for _, s := range a.r.sanitizers {
		if s.member && s.at(t, i, false) {
			end, open := a.patEnd(t, i, s)
			return end, s, open, true
		}
	}
	return 0, nil, -1, false
}

// patEnd returns where a matched pattern's call ends and the index of its "(".
func (a *analysis) patEnd(t []Token, i int, s *pat) (end, open int) {
	end, open = i+len(s.toks), -1
	if k := s.callParen(); k >= 0 {
		open = i + k
	} else if end < len(t) && t[end].op("(") {
		open = end
	}
	if open >= 0 {
		end = closeOf(t, open) + 1
	}
	return end, open
}

type keyRef struct {
	key string
	src bool
}

// prefixChecks compare string prefixes; they protect a path only against a base
// that ends with a separator.
var prefixChecks = map[string]bool{"str_starts_with": true, "strncmp": true, "strncasecmp": true, "strpos": true,
	"stripos": true, "startsWith": true, "startswith": true}

// symmetricPrefix are the prefix checks that compare the first n bytes of
// their first two arguments alike (strncmp, strncasecmp): which one is the
// base, and so which one is checked, the length n tells (strncmpValue).
var symmetricPrefix = map[string]bool{"strncmp": true, "strncasecmp": true}

// strncmpValue reads strncmp(a, b, n) === 0 as a check that the value starts
// with the base, and returns the value. The base is the argument whose length
// n is: strlen() of it (strlen('/var/logs/'), strlen($base)), or a number equal
// to the length of a literal base. Any other n checks less than the base
// (strncmp($real, '/var/logs/', 3) passes /var/www) or asks whether the value
// is a prefix of the base (n = strlen($real): / and /var pass), and a base
// made of input checks nothing.
func (a *analysis) strncmpValue(st state, args [][]Token) ([]Token, bool) {
	if len(args) != 3 {
		return nil, false
	}
	pair := [2][]Token{stripParens(args[0]), stripParens(args[1])}
	n := stripParens(args[2])
	base := -1
	switch {
	case len(n) > 3 && n[0].Kind == Ident && strings.EqualFold(n[0].Text, "strlen") && n[1].op("(") && closeOf(n, 1) == len(n)-1:
		of := stripParens(n[2 : len(n)-1])
		for i, x := range pair {
			if tokensEqual(of, x) {
				base = i
			}
		}
	case len(n) == 1 && n[0].Kind == Num:
		for i, x := range pair {
			if len(x) == 1 && x[0].Kind == Str && len(x[0].Parts) == 0 && !strings.Contains(x[0].Text, "\\") && strconv.Itoa(len(x[0].Text)) == n[0].Text {
				base = i
			}
		}
	}
	if base < 0 || a.expr(st, pair[base], false).taint {
		return nil, false
	}
	return pair[1-base], true
}

// predicates are the sanitizers that answer yes or no about a value, so using
// them as a condition validates it. A transforming sanitizer (intval, basename,
// Number) cleans only its result: if (intval($x)) says nothing about $x.
var predicates = map[string]bool{"in_array": true, "array_key_exists": true, "is_relative_to": true,
	"ctype_digit": true, "ctype_alnum": true, "is_numeric": true, "is_int": true, "isInteger": true, "isSafeInteger": true,
	"str_starts_with": true, "strncmp": true, "strncasecmp": true, "strpos": true, "stripos": true,
	"startsWith": true, "startswith": true, "validate_file": true,
	// in the rules that list them: URL and redirect checks, upload type checks, string type checks
	"wp_http_validate_url": true, "url_has_allowed_host_and_scheme": true, "is_safe_url": true,
	"allowed_file": true, "is_string": true, "isinstance": true, "wp_check_jsonp_callback": true,
	"isBasePath": true, "isAbsolute": true, // Symfony Path::isBasePath($base, $path), Path::isAbsolute($path)
	"isInternal": true, "is_serialized_string": true} // Joomla Uri::isInternal($url): the URL stays on this site; WordPress: a serialized string unserializes to a string

// zeroIsMatch reports a call of a zeroMeansMatch function that returns an int
// (strncmp, strcmp and their kin), not a position or false (strpos, which
// posOrFalse reads apart): its truthy result means "different".
func zeroIsMatch(t []Token) bool {
	if len(t) < 3 || t[0].Kind != Ident || !t[1].op("(") || closeOf(t, 1) != len(t)-1 {
		return false
	}
	n := strings.ToLower(t[0].Text)
	return zeroMeansMatch[n] && !posOrFalse[n]
}

// zeroMeansMatch are comparisons for which "=== 0" means the check passed.
var zeroMeansMatch = map[string]bool{"strncmp": true, "strncasecmp": true, "strcmp": true, "strcasecmp": true,
	"strpos": true, "stripos": true, "validate_file": true}

// refine returns a copy of st for the path where cond is truth, with the values
// that a check in cond validates made clean, and the keys it cleaned.
func (a *analysis) refine(st state, cond []Token, truth bool) (state, []string) {
	edits, cleaned := a.cleans(st, cond, truth)
	out := st.clone()
	a.applyCleans(out, edits, cond)
	return out, cleaned
}

// refineInPlace is refine made on st itself, for a caller that has no further
// use of st as it was.
func (a *analysis) refineInPlace(st state, cond []Token, truth bool) (state, []string) {
	edits, cleaned := a.cleans(st, cond, truth)
	a.applyCleans(st, edits, cond)
	return st, cleaned
}

// applyCleans makes the values of edits clean in st, keeping what else is
// known of them (a base's separator). One that held input is marked stopped
// by the check (cond): a Stop.
func (a *analysis) applyCleans(st state, edits []keyRef, cond []Token) {
	var stop int32
	for _, k := range edits {
		e := st[k.key]
		if e.taint && stop == 0 && len(cond) > 0 {
			stop = a.checkStop(cond)
		}
		if e.taint {
			e.stop = stop
		}
		e.taint, e.src = false, e.src || k.src
		st[k.key] = e
	}
}

// cleans works out what refine does without making the state: the values a
// check in cond validates where cond is truth, as read from st, and the keys
// it cleaned.
func (a *analysis) cleans(st state, cond []Token, truth bool) ([]keyRef, []string) {
	cond = stripParens(cond)
	split := func(t Token) bool { return t.op("||") || t.word("or") }
	if truth {
		split = func(t Token) bool { return t.op("&&") || t.word("and") }
	}
	var edits []keyRef
	var cleaned []string
	other := func(t Token) bool { return t.op("&&") || t.word("and") }
	if truth {
		other = func(t Token) bool { return t.op("||") || t.word("or") }
	}
	if parts := splitTop(cond, other); len(parts) > 1 && len(splitTop(cond, split)) == 1 {
		// !(A && B) is !A || !B, and A || B holds with A or with B: a value is
		// validated where every part on its own validates it.
		var common map[string]bool
		for _, p := range parts {
			_, ck := a.cleans(st, p, truth)
			set := map[string]bool{}
			for _, k := range ck {
				if common == nil || common[k] {
					set[k] = true
				}
			}
			common = set
		}
		for k := range common {
			edits = append(edits, keyRef{key: k})
			cleaned = append(cleaned, k)
		}
		slices.Sort(cleaned)
		return edits, cleaned
	}
	for _, atom := range splitTop(cond, split) {
		if truth {
			// A || B || C where each validates the same value: where it holds, one did
			if parts := splitTop(stripParens(atom), func(t Token) bool { return t.op("||") || t.word("or") }); len(parts) > 1 {
				for _, k := range a.allValidate(st, parts) {
					edits = append(edits, k)
					cleaned = append(cleaned, k.key)
				}
				continue
			}
		}
		pos, keys := a.guard(st, atom)
		if keys == nil || pos != truth {
			continue
		}
		for _, k := range keys {
			edits = append(edits, k)
			cleaned = append(cleaned, k.key)
		}
	}
	return edits, cleaned
}

// guard reads one condition atom. When it is a check, keys are the values it
// validates and pos tells whether the atom is true when the check passes. An
// allowed host validates, for the SSRF rules, the URL it is the host of
// (urlguard.go).
func (a *analysis) guard(st state, atom []Token) (bool, []keyRef) {
	if pos, keys := a.realFound(st, atom); len(keys) > 0 {
		return pos, a.urlChecked(st, atom, keys)
	}
	pos, keys := a.guardAtom(st, atom)
	if a.callAtom(atom) {
		keys = a.realOrigins(st, keys) // a check of $real (strpos($real, $base) === 0), not its value ($real === false)
	}
	return pos, a.urlChecked(st, atom, keys)
}

func (a *analysis) guardAtom(st state, atom []Token) (pos bool, keys []keyRef) {
	pos = true
	strictZero := false // the atom compared a result with 0 by === or !==
	atom = stripParens(atom)
	for len(atom) > 0 && (atom[0].op("!") || a.py && atom[0].word("not")) {
		pos, atom = !pos, stripParens(atom[1:])
	}
	if len(atom) == 0 {
		return pos, nil
	}
	if keys := a.escapeCheck(st, atom); keys != nil {
		return !pos, keys // the check passes where the path does not escape
	}
	// PHP empty($x) and isset($x): an empty or unset value carries no input.
	if n := len(atom); a.php && n > 3 && (atom[0].word("empty") || atom[0].word("isset")) && atom[1].op("(") && closeOf(atom, 1) == n-1 {
		arg := atom[2 : n-1]
		if _, _, ok := a.pathKey(arg); !ok {
			return pos, nil
		}
		// isset($map[$x]) and !empty($map[$x]) on a map made with no input: where
		// the entry exists, $x is one of the map's keys, as for
		// array_key_exists($x, $map) (!empty($translations[$stylesheet])).
		if m := len(arg); m > 3 && arg[m-1].op("]") {
			if open := openOf(arg, m-1); open > 0 && a.allowlist(st, arg[:open]) {
				if idx := arg[open+1 : m-1]; len(idx) > 0 && !(len(idx) == 1 && (idx[0].Kind == Str || idx[0].Kind == Num)) {
					if _, _, ok := a.pathKey(idx); ok {
						if atom[0].word("isset") {
							return pos, a.keysOf(idx) // the entry exists where isset() is true
						}
						return !pos, a.keysOf(idx) // ... where empty() is false
					}
				}
			}
		}
		if atom[0].word("isset") {
			pos = !pos // the check (the value is unset) holds when isset is false
		}
		return pos, a.keysOf(arg)
	}
	if a.py {
		if i := indexTop(atom, 0, isWord("in")); i > 0 {
			x := atom[:i]
			if atom[i-1].word("not") {
				pos, x = !pos, atom[:i-1]
			}
			if a.allowlist(st, atom[i+1:]) {
				return pos, a.keysOf(x)
			}
			return pos, nil
		}
	}
	if _, _, ok := a.pathKey(atom); ok && len(atom) > 0 && !requestRoot(atom[0].Text) {
		// if ($x): where it is false, $x is empty ("", "0", null, 0), which carries no input
		return !pos, a.keysOf(atom)
	}
	if i := indexTop(atom, 0, a.isCompare); i > 0 {
		lhs, op, rhs := atom[:i], atom[i].Text, atom[i+1:]
		if isLiteral(lhs) {
			lhs, rhs = rhs, lhs
		}
		eq, ne := op == "==" || op == "===", op == "!=" || op == "!==" || op == "<>"
		if k := a.equalsClean(st, lhs, rhs, op); k != nil {
			if ne {
				pos = !pos
			}
			return pos, k
		}
		if !eq && !ne || len(lhs) == 0 || len(rhs) != 1 {
			return pos, nil
		}
		// $order === 'ASC': where it holds, the value is that literal. Loose == is
		// trusted only against a plain string ("abc" == true holds in PHP).
		if _, _, ok := a.pathKey(lhs); ok && isLiteral(rhs) && (rhs[0].Kind == Str && len(rhs[0].Parts) == 0 || a.py || op == "===" || op == "!==") {
			if ne {
				pos = !pos
			}
			return pos, a.keysOf(lhs)
		}
		if a.js && lhs[0].word("typeof") {
			if !a.hasSanitizerWord("typeof") || rhs[0].Kind != Str {
				return pos, nil
			}
			if ne {
				pos = !pos
			}
			return pos, a.keysOf(lhs[1:])
		}
		// strncmp() and its kin return an int that is 0 on a match: truthy means
		// different, so == true and != false say "different", == false says
		// "the same", and === true or === false never holds.
		zeroOK := zeroIsMatch(lhs)
		switch v := strings.ToLower(rhs[0].Text); {
		case (v == "true" || v == "false") && zeroOK && (op == "===" || op == "!=="):
			return pos, nil
		case v == "true":
			if ne != zeroOK {
				pos = !pos
			}
		case v == "0":
			if zeroMeansMatch[lhs[0].Text] == ne {
				pos = !pos
			}
			strictZero = op == "===" || op == "!=="
		case v == "false" || v == "null" || v == "none":
			if eq != zeroOK {
				pos = !pos
			}
		default:
			return pos, nil
		}
		atom = stripParens(lhs)
	} else if len(atom) > 0 && (zeroIsValid[atom[0].Text] || zeroIsMatch(atom)) {
		// if (validate_file($f)) { wp_die(); }: a non-zero result means invalid;
		// if (strncmp($real, $base, n)) { die(); }: a non-zero result means different
		pos = !pos
	}
	if n := len(atom); n > 2 && atom[0].Kind == Ident && posOrFalse[strings.ToLower(atom[0].Text)] && atom[1].op("(") && closeOf(atom, 1) == n-1 && !strictZero {
		return pos, nil // strpos($p, $base) is 0 at the start, false when absent and true elsewhere: only === 0 says "starts with"
	}
	if keys, ok := a.regexPrefix(st, atom); ok {
		return pos, keys // re.match(re.escape(base) + r'/[a-z]', url): the value starts with base/ and a letter
	}
	if keys, onMatch, ok := a.regexCheck(atom); ok {
		if !onMatch {
			pos = !pos // preg_match('/[^a-z0-9_]/', $x): a match means invalid
		}
		return pos, keys
	}
	return pos, a.checkKeys(st, atom)
}

// posOrFalse are the PHP prefix checks that give a position or false: only a
// strict comparison with 0 tells "starts with" from "absent" (false == 0) and
// from "found further on" (a truthy position).
var posOrFalse = map[string]bool{"strpos": true, "stripos": true}

// registryChecks are WordPress checks that a name is one the code registered
// (register_taxonomy, register_post_type): a fixed list, as in_array's.
var registryChecks = map[string]bool{"taxonomy_exists": true, "post_type_exists": true}

// zeroIsValid are checks that return 0 for a valid value and an error code otherwise.
var zeroIsValid = map[string]bool{"validate_file": true}

func isLiteral(t []Token) bool {
	if len(t) != 1 {
		return false
	}
	switch t[0].Kind {
	case Num, Str:
		return true
	case Ident:
		switch strings.ToLower(t[0].Text) {
		case "true", "false", "null", "none", "undefined":
			return true
		}
	}
	return false
}

func (a *analysis) hasSanitizerWord(w string) bool {
	for _, s := range a.r.sanitizers {
		if len(s.toks) == 1 && s.toks[0].word(w) {
			return true
		}
	}
	return false
}

// checkKeys recognises a predicate call: an allowlist lookup, or one of the rule's
// sanitizers used as a check (in_array, str_starts_with, .startsWith, .is_relative_to).
func (a *analysis) checkKeys(st state, atom []Token) []keyRef {
	n := len(atom)
	// is_numeric($x), ctype_digit($x): where it holds, $x is a number, which
	// carries no injection in any rule (numericFuncs), so every rule takes it.
	// Only a plain path: is_numeric(sanitize_text_field($x)) holds for "<b>1".
	if a.php && n > 3 && atom[0].Kind == Ident && numericChecks[strings.ToLower(atom[0].Text)] && atom[1].op("(") && closeOf(atom, 1) == n-1 {
		if args := splitTop(atom[2:n-1], isComma); len(args) == 1 {
			if _, _, ok := a.pathKey(args[0]); ok {
				return a.keysOf(args[0])
			}
		}
		// otherwise as before: a rule listing ctype_digit takes ctype_digit((string) $id)
	}
	if keys := a.validatorKeys(st, atom); keys != nil {
		return keys
	}
	// hash_equals(sign($v), $_POST['h']), hmac.compare_digest(...): an integrity
	// check. What it validates is the value fed into a keyed MAC or signature on
	// one side, never the other side as given (the attacker's), nor a value under
	// an unkeyed hash (md5($v): the attacker computes that too).
	if n > 2 && atom[n-1].op(")") && (a.php && atom[0].word("hash_equals") && atom[1].op("(") ||
		a.py && n > 4 && atom[0].word("hmac") && atom[1].op(".") && atom[2].word("compare_digest") && atom[3].op("(")) {
		open := 1
		if a.py {
			open = 3
		}
		if closeOf(atom, open) == n-1 {
			var keys []keyRef
			for _, arg := range splitTop(inside(atom, open, n-1), isComma) {
				keys = append(keys, a.macKeys(st, arg)...)
			}
			if len(keys) > 0 {
				return keys
			}
			return nil
		}
	}
	// PHP in_array($x, $allowed), array_key_exists($x, $map), and WordPress
	// validate_file($x, $allowed), which ends in the same in_array check.
	// The list decides: a rule listing in_array as a sanitizer gets no other way
	// round a list made of input.
	if a.php && n > 2 && (atom[0].word("in_array") || atom[0].word("array_key_exists") || atom[0].word("validate_file")) &&
		atom[1].op("(") && closeOf(atom, 1) == n-1 {
		args := splitTop(atom[2:n-1], isComma)
		if len(args) >= 2 && a.allowlist(st, args[1]) && !(atom[0].word("in_array") && looseNumbers(args)) && !lossyLookup(args[0]) {
			return a.keysOf(args[0])
		}
		return nil
	}
	// WordPress taxonomy_exists($x) and post_type_exists($x): $x is the name of
	// a taxonomy or post type the code registered, a fixed list as in_array's.
	if a.php && n > 2 && atom[0].Kind == Ident && registryChecks[strings.ToLower(atom[0].Text)] && atom[1].op("(") && closeOf(atom, 1) == n-1 {
		// only the value itself, no call around it: taxonomy_exists(sanitize_key($t))
		// says nothing of $t
		if args := splitTop(atom[2:n-1], isComma); len(args) >= 1 {
			arg := stripParens(args[0])
			if slices.ContainsFunc(arg, func(t Token) bool { return t.op("(") }) {
				return nil
			}
			if key, _, ok := a.pathKey(arg); ok {
				return []keyRef{{key: key}}
			}
		}
		return nil
	}
	// JavaScript ALLOWED.includes(x) and ALLOWED.has(x).
	if a.js && n > 4 && atom[n-1].op(")") {
		open := openOf(atom, n-1)
		if open >= 2 && atom[open-2].op(".") && (atom[open-1].word("includes") || atom[open-1].word("has")) &&
			a.allowlist(st, atom[:open-2]) {
			return a.keysOf(atom[open+1 : n-1])
		}
	}
	if end, s, open, ok := a.sanitizerAt(st, atom, 0); ok && end == n {
		var args [][]Token
		if open >= 0 {
			args = splitTop(inside(atom, open, end-1), isComma)
		}
		if !predicates[s.name] || prefixChecks[s.name] && (!a.anySep(st, args) || !a.netPrefixOK(st, args) || !a.canonPrefix(st, args)) {
			return nil
		}
		if s.name == "validate_file" && (len(args) < 2 || !a.allowlist(st, args[1])) {
			return nil // without a list of allowed files it lets /etc/passwd through
		}
		if symmetricPrefix[s.name] {
			v, ok := a.strncmpValue(st, args)
			switch {
			case !ok:
				return nil
			case netClasses[a.r.rule.Class]:
				return a.plainSubject([][]Token{v})
			}
			return a.keysOf(v)
		}
		if prefixChecks[s.name] && netClasses[a.r.rule.Class] {
			return a.plainSubject(args) // str_starts_with($u, '/x/'): only $u, and only a plain path
		}
		if prefixChecks[s.name] {
			if len(args) == 0 {
				return nil
			}
			// strpos($real, '/var/logs/') === 0 checks $real, the haystack. Turned
			// round, strpos('/var/logs/', $real) === 0 holds for / and /var: a
			// parent of the base, not a path under it.
			return a.keysOf(args[0])
		}
		return a.keysOf(atom)
	}
	depth := 0
	for m := 0; m < n; m++ {
		switch {
		case isOpen(atom[m]):
			depth++
		case isClose(atom[m]):
			depth--
		case depth == 0 && m > 0 && memberOp(a.php, atom[m]):
			end, s, open, ok := a.memberSanitizerAt(atom, m)
			if !ok || end != n {
				continue
			}
			var args [][]Token
			if open >= 0 {
				args = splitTop(inside(atom, open, end-1), isComma)
			}
			if !predicates[s.name] || prefixChecks[s.name] && (!a.anySep(st, args) || !a.netPrefixOK(st, args) || !a.canonPrefix(st, append(args, atom[:m]))) {
				return nil
			}
			if prefixChecks[s.name] && netClasses[a.r.rule.Class] {
				return a.plainSubject([][]Token{atom[:m]}) // u.startswith('/x/'): only u, and only a plain path
			}
			return append(a.keysOf(atom[:m]), a.keysOf(inside(atom, open, end-1))...)
		}
	}
	return nil
}

// looseNumbers reports an in_array without strict comparison against a list
// holding numbers: before PHP 8, "1 OR 1=1" == 1 holds.
func looseNumbers(args [][]Token) bool {
	if len(args) >= 3 && len(args[2]) == 1 && args[2][0].word("true") {
		return false
	}
	for _, tk := range args[1] {
		if tk.Kind == Num {
			return true
		}
	}
	return false
}

// macKeys returns the values a keyed MAC or signature call validates: the
// arguments of hash_hmac(algo, $v, $key) with a key that is not input, of
// Python's hmac.new(key, v), or of a function of the code's own (a method that
// signs with a secret). Anything else validates nothing.
func (a *analysis) macKeys(st state, arg []Token) []keyRef {
	n := len(arg)
	if n < 3 || !arg[n-1].op(")") {
		return nil
	}
	open := openOf(arg, n-1)
	if open < 1 || arg[open-1].Kind != Ident {
		return nil
	}
	name := arg[open-1].Text
	args := splitTop(inside(arg, open, n-1), isComma)
	switch {
	case unkeyedHashes[strings.ToLower(name)]:
		return nil
	case a.php && strings.EqualFold(name, "hash_hmac"):
		if len(args) < 3 || a.fromRequest(st, args[2]) {
			return nil // no key, or a key the attacker chooses
		}
		return a.keysOf(args[1])
	case a.py && name == "new" && open >= 3 && arg[open-3].word("hmac"):
		if len(args) < 2 || a.fromRequest(st, args[0]) {
			return nil
		}
		return a.keysOf(args[1])
	case !a.php && !a.py:
		return nil
	}
	var keys []keyRef
	for _, x := range args {
		keys = append(keys, a.keysOf(x)...)
	}
	return keys
}

// validatorKeys returns what a call to a validator of the code's own checks
// (if (!is_valid_column($t, $c)) return;): the arguments its summary says a
// true result validates.
func (a *analysis) validatorKeys(st state, atom []Token) []keyRef {
	n := len(atom)
	if n < 3 || !atom[n-1].op(")") || a.sc == nil && a.proj == nil {
		return nil
	}
	open := openOf(atom, n-1)
	if open < 1 || open > 4 || !atom[open].op("(") {
		return nil
	}
	s := a.callSummary(atom, open-1, a.calleeKey(atom, open-1))
	if s == nil || s.checks|s.condChecks == 0 {
		return nil
	}
	args := callArgs(atom, open)
	idx := a.argIndex(s, args)
	var keys []keyRef
	for k, p := range idx {
		if p < 0 {
			continue
		}
		ok := s.checks&(1<<p) != 0
		if !ok && s.condChecks&(1<<p) != 0 {
			// ok($c, explode(',', $_GET['l'])): the list it checks against is input
			ok = true
			for j, arg := range args {
				if j != k && a.argVal(st, arg, false).taint {
					ok = false
				}
			}
		}
		if ok {
			keys = append(keys, a.keysOf(args[k])...)
		}
	}
	return keys
}

// fromRequest reports whether t carries input, or names request data at all
// (also while the rule's sources are off, in a summary run).
func (a *analysis) fromRequest(st state, t []Token) bool {
	if a.expr(st, t, false).taint {
		return true
	}
	for _, tk := range t {
		if (tk.Kind == Var || tk.Kind == Ident) && requestRoot(tk.Text) {
			return true
		}
	}
	return false
}

var unkeyedHashes = words("md5 sha1 crc32 hash md5_file sha1_file base64_encode hashlib sha256 sha512 md5sum strrev str_rot13 hexdigest digest")

func (a *analysis) anySep(st state, args [][]Token) bool {
	for _, arg := range args {
		if a.sepEnd(st, arg) {
			return true
		}
	}
	return false
}

// allowlist reports whether t can be a fixed set to look a value up in: not a
// string (that would be a substring test) and not user input.
func (a *analysis) allowlist(st state, t []Token) bool {
	t = stripParens(t)
	if len(t) == 0 || len(t) == 1 && t[0].Kind == Str {
		return false
	}
	if len(t) == 2 && t[0].op("[") && t[1].op("]") || len(t) == 3 && t[0].word("array") && t[1].op("(") && t[2].op(")") {
		return false // an empty list allows nothing, and validate_file_to_edit($f, []) checks nothing
	}
	// Only a list made with no input at all: a list an unknown function made
	// from input (array_map('trim', $_GET['l'])) may hold anything.
	return !a.expr(st, t, false).taint
}

// keysOf lists the plain paths in t (not function names, not method calls).
func (a *analysis) keysOf(t []Token) []keyRef {
	var out []keyRef
	for i := 0; i < len(t); {
		tk := t[i]
		if tk.Kind != Var && tk.Kind != Ident || a.kw[tk.Text] || i > 0 && memberOp(a.php, t[i-1]) {
			i++
			continue
		}
		j := i + 1
		for j < len(t) {
			if memberOp(a.php, t[j]) && j+1 < len(t) && (t[j+1].Kind == Ident || t[j+1].Kind == Var) && !(j+2 < len(t) && t[j+2].op("(")) {
				j += 2
			} else if t[j].op("[") {
				j = closeOf(t, j) + 1
			} else {
				break
			}
		}
		if j < len(t) && t[j].op("(") && j == i+1 {
			i = j // a function name
			continue
		}
		if key, _, ok := a.pathKey(t[i:j]); ok {
			src := false
			for k := i; k < j; k++ {
				for _, s := range a.r.sources {
					if _, ok := a.srcMatch(s, t[:j], k); ok {
						src = true
					}
				}
			}
			out = append(out, keyRef{key: key, src: src})
		}
		i = j
	}
	return out
}

// ---- sinks ----

func (a *analysis) sinks(st state, t []Token) {
	if !a.b.charge(len(t) * (len(a.r.sinks) + len(a.r.textSinks))) {
		return
	}
	for i := range t {
		for _, s := range a.r.sinks {
			if s.text == nil && s.at(t, i, true) {
				a.sink(st, t, i, s)
			}
		}
		if t[i].Kind == Str {
			for _, s := range a.r.textSinks {
				if loc := textMatch(s, t[i]); loc != nil {
					a.textSink(st, t, i, loc[0], loc[1], a.r.args[s])
				}
			}
		}
	}
	a.callSinks(st, t)
}

func (a *analysis) sink(st state, t []Token, i int, s *pat) {
	if more := a.r.argsMore[s]; len(more) > 0 {
		// several [[args]] blocks for one sink: a finding when any one holds
		for _, cond := range append([]*argCond{a.r.args[s]}, more...) {
			if a.sinkWith(st, t, i, s, cond) {
				return
			}
		}
		return
	}
	a.sinkWith(st, t, i, s, a.r.args[s])
}

// sinkWith is sink under one [[args]] block (cond, nil for none), reporting
// whether it reported the call.
func (a *analysis) sinkWith(st state, t []Token, i int, s *pat, cond *argCond) bool {
	end, open := a.patEnd(t, i, s)
	var region []Token
	switch {
	case open >= 0:
		region = t[open+1 : max(open+1, end-1)]
	case s.toks[len(s.toks)-1].Flags&FlagShell != 0:
		region = t[i:end]
	default:
		region = t[end:]
	}
	if lr := a.expandLits(st, region); cond != nil && (len(cond.when) > 0 && !a.whenIn(cond, lr) || a.unlessIn(st, cond, lr)) {
		return false
	}
	if cond != nil && len(cond.unlessAfter) > 0 && a.onlyAfter(st, cond.unlessAfter, region) {
		return false // "... ORDER BY $col": another rule's, at that text (unless_after)
	}
	if cond != nil && len(cond.unlessCT) > 0 && contentTypeSet(st, cond.unlessCT) {
		return false // a Server-Sent Events stream: EventSource reads it as text
	}
	if cond != nil && cond.literal && !a.literalArg(st, cond, region, open) {
		return false
	}
	if cond != nil && cond.fixedExt && open >= 0 {
		if arg, ok := a.condArg(splitTop(region, isComma), cond); ok && a.fixedExtEnd(st, arg) {
			return false // $basename . '-image' . $ext, $ext only ever '.jpg' or '.png': the stored type is fixed
		}
	}
	if cond != nil && cond.notLiteral && a.literalArg(st, cond, region, open) {
		return false // os.system("make clean"): a command written out in full
	}
	if !s.member && a.ownBareCall(t, i) {
		return false // def text(m): ... then text(x): the file's own, followed by its summary
	}
	if a.noSources() {
		if s.member && len(a.r.sanitizers) > 0 && a.expr(st, t[a.chainStart(t, i):i], false).san {
			return false // SandboxedEnvironment().from_string(x): an object a sanitizer made
		}
		if s.member && cond != nil && len(cond.recvFrom) > 0 && !a.recvMadeBy(cond.recvFrom, cond.recvNames, t[a.chainStart(t, i):i]) {
			return false // Engine().from_string(x): a Django template, not Jinja
		}
		if !s.member && cond != nil && len(cond.recvFrom) > 0 && !a.recvMadeBy(cond.recvFrom, nil, t[i:open]) {
			return false // md5(x) of a function the file does not import from hashlib
		}
		a.span = spanText(t, i, end, open)
		a.report(t[i].Line)
		return true
	}
	if a.nonced(st) {
		return false // the request carried a valid CSRF nonce, so a third party cannot have made it (context.go)
	}
	var recv []Token
	if s.member {
		if a.ownMethod(t, i+1) {
			return false // $term_query->query($args): a method of the code's own, followed by its summary
		}
		if i+1 < len(t) && a.proj.ownMethodOnly(a.r, t[i+1].Text) {
			// $Db->find(...) in a project that never names MongoDB and declares a find(): its own (receivers).
			// Only where calls are followed in the project (proj): a file scanned on its own knows no project.
			return false
		}
		recv = t[a.chainStart(t, i):i]
		if a.expr(st, recv, false).san {
			return false // a method of an object a sanitizer made (SandboxedEnvironment().from_string)
		}
		if cond != nil && len(cond.receiver) > 0 && !a.recvIs(cond.receiver, recv) {
			return false // finders.find(path) is not a MongoDB collection
		}
		if cond != nil && len(cond.recvFrom) > 0 && !a.recvMadeBy(cond.recvFrom, cond.recvNames, recv) {
			return false // Engine().from_string(x): a Django template, not Jinja
		}
		if cond != nil && len(cond.notReceiver) > 0 && a.recvSurely(cond.notReceiver, recv) {
			return false // (new WP_Query)->query($args): a query built from an arguments array, not SQL
		}
		if cond != nil && len(cond.unlessImports) > 0 && a.importsLeaveOut(cond, recv) {
			return false // a TypeORM repository on an SQL database: where becomes bound parameters
		}
	}
	if !s.member && cond != nil && len(cond.recvFrom) > 0 && !a.recvMadeBy(cond.recvFrom, nil, t[i:open]) {
		return false // md5(x) of a function the file does not import from hashlib
	}
	if !s.member && cond != nil && cond.handle > 0 {
		args := splitTop(region, isComma)
		if open < 0 || cond.handle > len(args) || !a.handleIs(st, cond, args[cond.handle-1]) {
			return false // fwrite($fp, ...) on a file fopen() opened, or a handle the file does not show the origin of
		}
	}
	whole := cond != nil && cond.whole
	emb := false
	var stop int32 // a value that held input made clean (stops.go)
	hit := func(v val) bool {
		ok := a.hits(v)
		emb = emb || ok && v.emb
		if !v.taint {
			stop = firstStop(stop, v.stop)
		}
		return ok
	}
	reaches := func(arg []Token) bool {
		if cond != nil && len(cond.unlessSub) > 0 && subscriptOf(stripParens(arg), cond.unlessSub) {
			return false // zipfile.ZipFile(request.files["f"]): the upload's stream, not a path
		}
		if cond != nil && cond.key != "" {
			if arg = keyValue(arg, cond.key); arg == nil {
				return false // { status: 302 } without the key: not this sink
			}
		}
		if cond != nil && len(cond.hostKeys) > 0 {
			if vals, ok := hostKeyValues(arg, cond.hostKeys); ok {
				for _, v := range vals {
					if hit(a.argVal(st, v, whole)) {
						return true
					}
				}
				return false // ['action' => 'edit', $id]: a URL on this site
			}
		}
		if cond != nil && cond.keys {
			if keys, ok := literalKeys(arg, a.php); ok {
				for _, k := range keys {
					if !(a.js && len(k) == 1 && k[0].Kind == Ident) && hit(a.expr(st, k, false)) {
						return true // { name: 1 } in JavaScript: the name is written, not a variable
					}
				}
				return false
			}
		}
		if cond != nil && len(cond.context) > 0 {
			return a.contextTaint(st, t[i], arg, cond.context, cond.markup)
		}
		v := a.argVal(st, arg, whole)
		value := arg
		if _, ok := a.argName(arg); ok {
			value = arg[2:] // redirect(to='/a?' + q), redirect(to: '/a?' . $q): the value after the name
		}
		return hit(v) && !(cond != nil && cond.leading && a.fixedStart(st, value)) && !(cond != nil && cond.notArray && v.arr)
	}
	tainted := false
	switch {
	case cond != nil && cond.arg != nil && *cond.arg == 0:
		tainted = hit(a.expr(st, recv, false))
	case open >= 0:
		args := splitTop(region, isComma)
		if cond != nil && cond.identPh {
			for _, k := range a.identArgs(st, args) {
				if reaches(args[k]) {
					tainted = true
					break
				}
			}
			break
		}
		if cond != nil && (cond.arg != nil || cond.name != "") {
			if arg, ok := a.condArg(args, cond); ok {
				tainted = reaches(arg)
			} else if spread := a.spreadArg(args); spread != nil {
				tainted = reaches(spread) // ...$args may hold it
			} else if cond.namedAll && a.namedArgs(args) {
				for _, arg := range args {
					if reaches(arg) {
						tainted = true // named_all: redirect(status: 302, to: $u), the argument may be any of those passed by name
						break
					}
				}
			}
			break
		}
		if a.php && !s.member {
			args = a.textArgs(st, t[i].Text, args) // printf('%d', $n): a number, nothing of the input (fmtnum.go)
		}
		for _, arg := range args {
			if reaches(arg) {
				tainted = true
				break
			}
		}
	case cond != nil && len(cond.context) > 0:
		tainted = a.contextTaint(st, t[i], region, cond.context, cond.markup)
	default:
		tainted = hit(a.expr(st, region, whole))
	}
	if tainted {
		a.span = spanText(t, i, end, open)
		if s.member && i+1 < len(t) {
			a.meth = t[i+1].Text // the method sink the project's pass would weigh against the receivers
		}
		a.reportSink(loc{a.file, t[i].Line}, emb)
	} else if a.summ == nil {
		a.evidence(loc{a.file, t[i].Line}, stop)
	}
	return tainted
}

// ownMethod reports whether the method called at t[j] resolves to a function of
// the code's own. A sink named by its method alone (->query) is then that
// function, not a database driver's method: whatever reaches a real sink inside
// it is found through its summary. (Where following calls is cut short, the
// file's result keeps what was found without them.)
//
// An interface or abstract method has no body: the object is some other class,
// maybe the driver's, so the sink still applies.
func (a *analysis) ownMethod(t []Token, j int) bool {
	if j >= len(t) || t[j].Kind != Ident || a.b.hit {
		return false
	}
	if k := a.calleeKey(t, j); k != "" {
		return hasBody(a.sc.funcs[k])
	}
	if a.proj == nil {
		return false
	}
	c, ok := a.callee(t, j)
	if !ok {
		return false
	}
	f, k := a.proj.resolve(a, c)
	if f == "" {
		return false
	}
	x := a.proj.analysisFor(a, f)
	return x != nil && x.sc != nil && hasBody(x.sc.funcs[k])
}

// ownBareCall reports whether a sink written as a bare name, called at t[i],
// reaches a function the file defines itself under that name (in any scope:
// def text() inside the handler or at the top): that function, not the
// library's, which the call follows through its summary. Not when the file
// also imports the name (which one a call reaches depends on scopes the
// file does not show here), and not in PHP, where a global function cannot
// be declared again (a polyfill under function_exists defers to the
// built-in).
func (a *analysis) ownBareCall(t []Token, i int) bool {
	if !a.py && !a.js || t[i].Kind != Ident || i > 0 && memberOp(false, t[i-1]) || a.b.hit {
		return false
	}
	if _, ok := a.localIndex().Imports[t[i].Text]; ok || a.boundOtherwise(t[i].Text, t[i].Line) {
		return false
	}
	ff := a.flags().funcs // the first pass, before calls are followed, has no summaries
	if a.sc != nil {
		ff = a.sc.ff
	}
	if ff == nil {
		return false
	}
	k := ff.key(t, i, a.cls, a.parent, a.fname)
	return k != "" && hasBody(ff.byKey[k])
}

// boundOtherwise reports whether name may be bound, where the call of it at
// line reads it, to something other than a function the file defines: an
// assignment whose value is not a function literal (text = sqlalchemy.text,
// const exec = util.promisify(cp.exec), text = lambda m: m), a parameter, a
// loop, with or except target, or (Python) a star import, which may bring
// the name in from the module. Then a bare call of name may reach that
// value, and ownBareCall leaves the sink to match, as before (N-415-1). A
// binding counts where its scope holds the call (S-415-2): one inside
// another function (text = resp.text in a helper) does not reach a handler.
// Where the extent is unsure it counts wider (fileScopes; a JavaScript name
// assigned with no declaration counts for the whole file), and so does
// every binding when the call is not found on its line as written. A
// keyword argument (f(text=x)) binds nothing.
func (a *analysis) boundOtherwise(name string, line int) bool {
	fl := a.flags()
	bs, ok := fl.otherBind[name]
	if !ok {
		bs = a.otherBindings(name)
		if fl.otherBind == nil {
			fl.otherBind = map[string][]int{}
		}
		fl.otherBind[name] = bs
	}
	if len(bs) == 0 {
		return false
	}
	t, fs := a.ftoks, a.scopes()
	var at []int // the scopes of the calls of name on the line
	for j := sort.Search(len(t), func(j int) bool { return t[j].Line >= line }); j < len(t) && t[j].Line == line; j++ {
		if t[j].Kind == Ident && t[j].Text == name && j+1 < len(t) && t[j+1].op("(") && (j == 0 || !memberOp(false, t[j-1]) && !t[j-1].op("?.")) {
			at = append(at, fs.at(j))
		}
	}
	if len(at) == 0 {
		return true
	}
	for _, b := range bs {
		for _, s := range at {
			if fs.within(s, b) {
				return true
			}
		}
	}
	return false
}

// otherBindings returns the scopes (-1: the file) where the file binds name
// to something other than a function it defines (boundOtherwise).
func (a *analysis) otherBindings(name string) []int {
	t, fs := a.ftoks, a.scopes()
	var bs, open []int // open: the brackets open at t[j]
	bind := func(j int, declared bool) {
		if a.js && !declared {
			bs = append(bs, -1) // exec = ...: whichever exec is in reach, up to the file's
			return
		}
		bs = append(bs, fs.bindAt(j, name))
	}
	for j := 0; j < len(t); j++ {
		switch {
		case isOpen(t[j]):
			open = append(open, j)
		case isClose(t[j]):
			if len(open) > 0 {
				open = open[:len(open)-1]
			}
		case a.py && t[j].word("import") && j+1 < len(t) && t[j+1].op("*"):
			bs = append(bs, -1) // from sqlalchemy import *
		case t[j].Kind != Ident || t[j].Text != name || j > 0 && (memberOp(false, t[j-1]) || t[j-1].op("?.")):
		case a.param(j, open):
			bind(j, true)
		case j > 0 && (t[j-1].word("as") || t[j-1].word("for")) || loopTarget(t, j, a.py):
			bind(j, true) // with open(p) as text, except E as text, for text in ..., for k, text in ...
		case a.py && j+1 < len(t) && t[j+1].op(":="):
			bind(j, true) // (text := sa.text)
		case j+1 < len(t) && isAssignOp(t[j+1]) && !(a.py && len(open) > 0):
			if !fnValue(t[j+2:], a.js) {
				bind(j, jsDeclared(t, j)) // text = sqlalchemy.text; not f(text=x)
			}
		case j+1 < len(t) && (t[j+1].op(",") || t[j+1].op("]") || t[j+1].op(")") || t[j+1].op("}")) && !a.subscript(t, open):
			// text, y = sa.text, 1; [x, exec] = f(); (text, y) = ...: one of the targets
			if k := laterAssign(t, fs.cl, j, len(open), a.py); k >= 0 && !fnValue(t[min(k+1, len(t)):], a.js) {
				bind(j, jsDeclared(t, j))
			}
		case j+1 < len(t) && t[j+1].op(":") && (a.py && len(open) == 0 && (j == 0 || t[j-1].Kind == Newline || t[j-1].Kind == Indent || t[j-1].Kind == Dedent) ||
			a.js && j > 0 && (t[j-1].word("const") || t[j-1].word("let") || t[j-1].word("var"))):
			// text: object = sa.text (Python), const exec: Fn = ... (TypeScript)
			if k := laterAssign(t, fs.cl, j+1, len(open), a.py); k >= 0 && !fnValue(t[min(k+1, len(t)):], a.js) {
				bind(j, true)
			}
		}
	}
	return bs
}

// param reports whether t[j] is a parameter: of a def, lambda, function,
// method or arrow function, or a JavaScript catch clause, open the brackets
// open at it, its own (destructured) pattern included.
func (a *analysis) param(j int, open []int) bool {
	t := a.ftoks
	if j == 0 || j+1 < len(t) && (t[j+1].op("(") || t[j+1].op(".") || t[j+1].op("?.")) {
		return false
	}
	if a.js && j+1 < len(t) && t[j+1].op("=>") {
		return true // exec => ...
	}
	if p := t[j-1]; !(p.op("(") || p.op(",") || p.op("*") || p.op("**") || p.op("...") || p.op("[") || p.op("{")) && !(a.py && p.word("lambda")) {
		return false
	}
	if a.py {
		for k := j - 1; k >= max(0, j-backCap) && (t[k].Kind == Ident || t[k].op(",") || t[k].op("*") || t[k].op("**")); k-- {
			if t[k].word("lambda") {
				return true // lambda m, text: ...
			}
		}
	}
	o := len(open) - 1
	for a.js && o > 0 && (t[open[o]].op("[") || t[open[o]].op("{")) {
		o-- // ({ exec }) => ...
	}
	if o < 0 || !t[open[o]].op("(") {
		return false
	}
	p := open[o]
	if a.py {
		return p >= 2 && t[p-2].word("def")
	}
	c := a.scopes().cl[p]
	if c+1 >= len(t) || !t[c+1].op("=>") && !t[c+1].op("{") {
		return false
	}
	return t[c+1].op("=>") || p > 0 && (t[p-1].word("function") || t[p-1].word("catch") || t[p-1].Kind == Ident && !jsHeadWords[t[p-1].Text])
}

// loopTarget reports whether t[j], followed by a comma, a bracket, in or of,
// is one of the names a for loop binds: for k, text in ..., for (k, text)
// in ..., for (const [k, exec] of ...), with a as (x, text).
func loopTarget(t []Token, j int, py bool) bool {
	if j+1 >= len(t) || !(t[j+1].op(",") || t[j+1].op(")") || t[j+1].op("]") || t[j+1].op("}") || t[j+1].word("in") || t[j+1].word("of")) {
		return false
	}
	for k := j - 1; k >= max(0, j-backCap); k-- {
		switch tk := t[k]; {
		case tk.word("for") || py && tk.word("as"):
			return true
		case tk.op("(") && k > 0 && (t[k-1].word("for") || t[k-1].word("await") && k > 1 && t[k-2].word("for")):
			return true
		case tk.word("in") || tk.word("of"):
			return false // for x in f(a, text): an argument of the loop's value
		case tk.Kind == Ident || tk.op(",") || isOpen(tk) || isClose(tk) || tk.op("*") || tk.op("...") || tk.op(":"):
		default:
			return false
		}
	}
	return false
}

// backCap bounds how far param, loopTarget and jsDeclared look back from a
// name, so a long run of names on hostile input costs no more than this
// each. A target list longer than that is not one code has.
const backCap = 64

// subscript reports whether the bracket open innermost is a subscript
// (cache[text] = 1, a[k, text] = 1): the name is read there, not bound.
func (a *analysis) subscript(t []Token, open []int) bool {
	if len(open) == 0 {
		return false
	}
	o := open[len(open)-1]
	if !t[o].op("[") || o == 0 {
		return false
	}
	p := t[o-1]
	return p.Kind == Ident && !a.kw[p.Text] || p.Kind == Str || p.op(")") || p.op("]")
}

// jsDeclared reports whether t[j] is declared where it is bound: const exec
// = ..., let [k, exec] = ..., var { a: exec } = .... Python has no
// declarations: every binding is the scope's own (fileScopes.bindAt).
func jsDeclared(t []Token, j int) bool {
	for k := j - 1; k >= max(0, j-backCap); k-- {
		switch tk := t[k]; {
		case tk.word("const") || tk.word("let") || tk.word("var"):
			return true
		case tk.op(",") || tk.op("[") || tk.op("{") || tk.op("...") || tk.op(":") || tk.op("]") || tk.op("}"):
		case tk.Kind == Ident && (t[k+1].op(",") || t[k+1].op(":")) && t[k+1].Line == tk.Line:
		default:
			return false
		}
	}
	return false
}

// laterAssign returns the assignment operator the statement of t[j] (at
// bracket depth depth) has after it, outside any bracket opened after t[j]
// and at most one bracket out ((text, y) = ...), or -1: the statement ends
// first. Its end: in Python a ":" (def f(text): x = 1, if f(a, text): y = 1)
// or an "=" inside brackets (a keyword argument); in JavaScript a line break
// between two values, where a statement with no semicolon ends
// (console.log(exec) then const y = 2); and "=>" or the { of a body after
// ")" (function f(exec) {...}, if (exec) {...}) (S-415-3). Brackets opened
// after t[j] are stepped over whole (cl, closers), and past laterCap
// tokens it returns len(t), unsure, which the caller takes for a binding.
func laterAssign(t []Token, cl []int, j, depth int, py bool) int {
	rel := 0
	for k, n := j+1, 0; k < len(t); k, n = k+1, n+1 {
		switch tk := t[k]; {
		case n > laterCap:
			return len(t)
		case tk.op("{") && rel <= 0 && t[k-1].op(")"):
			return -1
		case isOpen(tk):
			if cl[k] >= len(t) {
				return -1
			}
			k = cl[k]
		case isClose(tk):
			if rel--; rel < -1 {
				return -1
			}
		case tk.Kind == Newline || tk.Kind == Indent || tk.Kind == Dedent || tk.op(";") || tk.op("=>") || py && tk.op(":"):
			return -1
		case !py && tk.Line > t[k-1].Line && tk.Kind != Op && (t[k-1].Kind != Op || isClose(t[k-1])):
			return -1
		case isAssignOp(tk):
			if py && depth+rel != 0 {
				return -1
			}
			return k
		}
	}
	return -1
}

// laterCap bounds the tokens laterAssign steps over from one name, so a
// long run of names on hostile input costs no more than this each.
const laterCap = 256

// fnValue reports whether the value v starts a JavaScript function literal:
// function (...) {...}, async ..., (c) => ..., c => ...
func fnValue(v []Token, js bool) bool {
	if !js || len(v) == 0 {
		return false
	}
	if v[0].word("function") || v[0].word("async") || len(v) > 1 && v[0].Kind == Ident && v[1].op("=>") {
		return true
	}
	if v[0].op("(") {
		if c := closers(v)[0]; c > 0 && c+1 < len(v) && v[c+1].op("=>") {
			return true
		}
	}
	return false
}

// hasBody reports whether every definition found has code in it.
func hasBody(infos []*fnInfo) bool {
	for _, fi := range infos {
		if len(fi.f.body) == 0 {
			return false
		}
	}
	return len(infos) > 0
}

// condArg finds the argument an [[args]] condition names: by its name when it
// is passed by name (preg_replace_callback(callback: $f, ...)), otherwise by
// position among the arguments before the first named one.
func (a *analysis) condArg(args [][]Token, cond *argCond) ([]Token, bool) {
	positional := len(args)
	for i, arg := range args {
		if name, ok := a.argName(arg); ok {
			positional = min(positional, i)
			if cond.name != "" && name == cond.name {
				return arg, true
			}
		}
	}
	if cond.arg != nil && *cond.arg >= 1 && *cond.arg <= positional {
		return args[*cond.arg-1], true
	}
	return nil, false
}

// namedArgs reports whether some argument of a call is passed by name.
func (a *analysis) namedArgs(args [][]Token) bool {
	for _, arg := range args {
		if _, ok := a.argName(arg); ok {
			return true
		}
	}
	return false
}

// argName returns the name of an argument passed by name (PHP name: $x, Python name=x).
func (a *analysis) argName(arg []Token) (string, bool) {
	if len(arg) > 1 && arg[0].Kind == Ident && (a.php && arg[1].op(":") || a.py && arg[1].op("=")) {
		return arg[0].Text, true
	}
	return "", false
}

// spreadArg returns an argument that spreads a list into the call (...$a, *a, **kw).
func (a *analysis) spreadArg(args [][]Token) []Token {
	for _, arg := range args {
		if len(arg) > 0 && (arg[0].op("...") || arg[0].op("*") || arg[0].op("**")) {
			return arg
		}
	}
	return nil
}

// when reports whether one of the fragments is among a call's arguments. A
// fragment ending in ":" or "=" names an option (shell:, shell=): it counts with
// any value except a literal false, 0, null or None. A flag taken out with "~"
// ($flags & ~LIBXML_DTDLOAD, & ~(A | B)) is not set.
func (a *analysis) when(ps []*pat, region []Token) bool {
	for _, p := range ps {
		for i := range region {
			if !p.at(region, i, false) || negated(region, i) {
				continue
			}
			if v := optionValue(p, region, i); v == nil || !falsy(v) {
				return true
			}
		}
	}
	return false
}

// whenIn is when, looking only where cond.whenAt says: "top", as an argument
// itself (Python's verify=False, a PHP named argument) or as an element or key
// of a literal argument ({ rejectUnauthorized: false }), not inside what
// either holds (json=dict(verify=False), headers=g(a, verify=False)).
func (a *analysis) whenIn(cond *argCond, region []Token) bool {
	if cond.whenAt == "" {
		return a.when(cond.when, region)
	}
	args := splitTop(region, isComma)
	if cond.arg != nil && *cond.arg > 0 {
		k := *cond.arg - 1
		if k >= len(args) {
			return false
		}
		args = args[k : k+1]
	}
	at := func(el []Token) bool {
		for _, p := range cond.when {
			if p.at(el, 0, false) {
				if v := optionValue(p, el, 0); v == nil || !falsy(v) {
					return true
				}
			}
		}
		return false
	}
	for _, arg := range args {
		if at(arg) {
			return true
		}
		arg = stripParens(arg)
		if len(arg) < 2 || !isOpen(arg[0]) || closeOf(arg, 0) != len(arg)-1 {
			continue // not a literal object or list: nothing at its top
		}
		for _, el := range splitTop(arg[1:len(arg)-1], isComma) {
			if at(el) {
				return true
			}
		}
	}
	return false
}

// negated reports whether the operand at i is under a bitwise "~": right after
// it, or inside a group of flags joined by "|" that follows it: ~(A | B). In
// ~A | B, "~" binds tighter, so B is set.
func negated(t []Token, i int) bool {
	if i > 0 && t[i-1].op("~") {
		return true
	}
	for j := i - 1; j >= 0; j-- {
		switch {
		case t[j].op("("):
			return j > 0 && t[j-1].op("~")
		case t[j].op("|") || t[j].Kind == Ident:
			continue // another flag of the same group
		default:
			return false
		}
	}
	return false
}

// unless reports whether one of the fragments makes the call safe. An option
// fragment (root:) counts only when its value is not user input. A fragment that
// is a single string ("--") ends the options of a command, so it counts only
// when no user input comes before it in its list.
// unlessIn is unless, looking only where cond.unlessAt says: at the start of
// the argument ("start": the line a Server-Sent Events stream writes begins
// with "data: ", not a ternary one branch of which does), or among the
// argument's own elements and keys ("top": TypeORM's relations option, not a
// field of that name in a projection nested inside it).
func (a *analysis) unlessIn(st state, cond *argCond, region []Token) bool {
	if cond.unlessAt == "" {
		return a.unless(st, cond.unless, region)
	}
	args := splitTop(region, isComma)
	k := 0
	if cond.arg != nil && *cond.arg > 0 {
		k = *cond.arg - 1
	}
	if k >= len(args) {
		return false
	}
	if cond.unlessAt == "start" {
		arg := stripParens(args[k])
		for _, p := range cond.unless {
			if p.at(arg, 0, false) {
				return true
			}
		}
		return false
	}
	pick := args
	if cond.arg != nil && *cond.arg > 0 {
		pick = args[k : k+1]
	}
	for _, arg := range pick {
		arg = stripParens(arg)
		if len(arg) < 2 || !isOpen(arg[0]) || closeOf(arg, 0) != len(arg)-1 {
			continue // not a literal object or list: nothing at its top
		}
		inner := arg[1 : len(arg)-1]
		for _, el := range splitTop(inner, isComma) {
			for _, p := range cond.unless {
				if p.at(el, 0, false) {
					return true
				}
			}
		}
	}
	return false
}

func (a *analysis) unless(st state, ps []*pat, region []Token) bool {
	for _, p := range ps {
		for i := range region {
			if !p.at(region, i, false) {
				continue
			}
			if k := optionWithValue(p); k >= 0 {
				if tokensEqual(valueAt(region, i+k+1), p.toks[k+1:]) {
					return true
				}
				continue
			}
			if v := optionValue(p, region, i); v != nil {
				if !a.expr(st, v, false).taint {
					return true
				}
				continue
			}
			if len(p.toks) == 1 && p.toks[0].Kind == Str {
				start := listStart(region, i)
				if a.argsTaint(st, region[start:i], "") {
					continue
				}
				return true
			}
		}
		// Any other fragment (yaml.SafeLoader) must be a whole argument, or a
		// flag among flags joined by "|" (LIBXML_DTDLOAD | LIBXML_NOENT); one
		// under "~" is cleared, not set.
		for _, arg := range splitTop(region, isComma) {
			if tokensEqual(arg, p.toks) {
				return true
			}
			if flags := splitTop(arg, isOp("|")); len(flags) > 1 && len(p.toks) == 1 && p.toks[0].Kind == Ident {
				for _, f := range flags {
					if tokensEqual(stripParens(f), p.toks) {
						return true
					}
				}
			}
		}
	}
	return false
}

// optionWithValue returns the index of the ":", "=" or "=>" in a fragment that
// names an option and its value (Loader=yaml.SafeLoader), or -1.
func optionWithValue(p *pat) int {
	for k, t := range p.toks {
		if k > 0 && k < len(p.toks)-1 && t.Kind == Op && (t.Text == "=" || t.Text == ":" || t.Text == "=>") {
			return k
		}
	}
	return -1
}

// valueAt returns an option's value starting at start: up to the next "," or
// closing bracket at the same depth.
func valueAt(t []Token, start int) []Token {
	end := len(t)
	for j, depth := start, 0; j < len(t); j++ {
		if isOpen(t[j]) {
			depth++
		} else if isClose(t[j]) {
			if depth == 0 {
				end = j
				break
			}
			depth--
		} else if depth == 0 && t[j].op(",") {
			end = j
			break
		}
	}
	return t[min(start, end):end]
}

func tokensEqual(a, b []Token) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !tokEq(b[i], a[i]) {
			return false
		}
	}
	return true
}

// optionValue returns the value after an option fragment matched at i, or nil
// when p is not an option fragment.
func optionValue(p *pat, t []Token, i int) []Token {
	last := p.toks[len(p.toks)-1]
	if last.Kind != Op || last.Text != ":" && last.Text != "=" {
		return nil
	}
	return valueAt(t, i+len(p.toks))
}

func falsy(v []Token) bool {
	if len(v) != 1 {
		return false
	}
	switch strings.ToLower(v[0].Text) {
	case "false", "0", "null", "none", "undefined":
		return v[0].Kind != Str
	}
	return false
}

// listStart returns the index after the bracket that encloses position i (or 0).
func listStart(t []Token, i int) int {
	depth := 0
	for j := i - 1; j >= 0; j-- {
		if isClose(t[j]) {
			depth++
		} else if isOpen(t[j]) {
			if depth == 0 {
				return j + 1
			}
			depth--
		}
	}
	return 0
}

// textSink handles a sink that is text in a string ("ORDER BY"): what follows the
// text, in the string's interpolations or in the operands joined after it, must
// not be user input.
func (a *analysis) textSink(st state, t []Token, k, off, textEnd int, cond *argCond) {
	tk := t[k]
	tainted := false
	for _, p := range tk.Parts {
		if p.Off >= off && a.expr(st, p.Toks, false).taint {
			tainted = true
		}
	}
	if !tainted {
		end, depth := len(t), 0
		for j := k + 1; j < len(t) && end == len(t); j++ {
			switch {
			case isOpen(t[j]):
				depth++
			case isClose(t[j]):
				if depth == 0 {
					end = j
				}
				depth--
			case depth == 0 && (t[j].op(",") || t[j].op(";")):
				end = j
			}
		}
		tainted = a.expr(st, t[k+1:end], false).taint
	}
	if tainted && cond != nil && cond.leading && a.textLeading(st, t, k, textEnd) {
		tainted = false
	}
	if tainted {
		a.report(tk.Line + strings.Count(tk.Text[:off], "\n"))
	}
}

// urlPathParts are the members of a URL that come from its first argument
// when that is a path (new URL(a, base)): the base gives only the origin.
var urlPathParts = []string{"pathname", "search", "searchParams", "hash"}

// urlRelative returns a and base of new URL(a, base) (both arguments given,
// a not spread); false for anything else.
func urlRelative(t []Token) ([]Token, []Token, bool) {
	t = stripParens(t)
	if len(t) < 5 || !t[0].word("new") || !t[1].word("URL") || !t[2].op("(") || closeOf(t, 2) != len(t)-1 {
		return nil, nil, false
	}
	args := splitTop(inside(t, 2, len(t)-1), isComma)
	if len(args) != 2 || len(args[0]) == 0 || args[0][0].op("...") {
		return nil, nil, false
	}
	return args[0], args[1], true
}

// urlPath is the value of the path and query of new URL(a, base): a's when a
// is written starting with "/" or with a scheme (its path replaces the
// base's); otherwise a relative a ("x", "", a variable) keeps part of the
// base's path, and the base's value counts too.
func (a *analysis) urlPath(st state, rel, base []Token) val {
	v := a.expr(st, rel, false)
	if t := stripParens(rel); len(t) > 0 && t[0].Kind == Str {
		lit := t[0].Text
		if len(t[0].Parts) > 0 {
			lit = lit[:min(t[0].Parts[0].Off, len(lit))]
		}
		if strings.HasPrefix(lit, "/") || hasScheme(lit) {
			return v
		}
	}
	return or(v, a.expr(st, base, false))
}

// urlSourced reports whether new URL(...) at the start of t is a source of the
// rule as written (URL(req.url): a plain Node request's own URL), every part
// of it then being input whatever the base.
func (a *analysis) urlSourced(t []Token) bool {
	if a.noSrc {
		return false
	}
	for _, s := range a.r.sources {
		for pos := 0; pos < 2 && pos < len(t); pos++ {
			if _, ok := a.srcMatch(s, t, pos); ok {
				return true
			}
		}
	}
	return false
}

// hasScheme reports whether s starts with a URL scheme (http:, mailto:).
func hasScheme(s string) bool {
	for i, c := range s {
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '.' || c == '-'):
		case i > 0 && c == ':':
			return true
		default:
			return false
		}
	}
	return false
}

// urlPartOf reads new URL(a, base).pathname (or search, searchParams, hash)
// at the start of t: a, and what follows the member.
func urlPartOf(t []Token) ([]Token, []Token, []Token, bool) {
	if len(t) < 7 || !t[0].word("new") || !t[1].word("URL") || !t[2].op("(") {
		return nil, nil, nil, false
	}
	c := closeOf(t, 2)
	if c+2 >= len(t) || !t[c+1].op(".") || !slices.Contains(urlPathParts, t[c+2].Text) {
		return nil, nil, nil, false
	}
	rel, base, ok := urlRelative(t[:c+1])
	if !ok {
		return nil, nil, nil, false
	}
	return rel, base, t[c+3:], true
}

// subscriptOf reports whether t is, as a whole, one item of what one of the
// patterns names: the pattern, then one [...] (request.files["archive"]).
func subscriptOf(t []Token, ps []*pat) bool {
	for _, p := range ps {
		end, ok := p.match(t, 0, false)
		if ok && end < len(t) && t[end].op("[") && closeOf(t, end) == len(t)-1 {
			return true
		}
	}
	return false
}
