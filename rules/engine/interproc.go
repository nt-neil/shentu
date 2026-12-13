package engine

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
)

// Calls inside one file are followed through function summaries. A summary
// tells, for one rule, what a named function does with its parameters: which
// of them reach a sink (and at which lines), which of them the return value
// carries, and whether the return value carries input of its own. A call to a
// function of the same file then uses the summary instead of the default (the
// result carries any argument's input, and no sink is reached).
//
// A call resolves to a summary when it names a function or a variable a
// closure was assigned to ($cb = function ...; $cb($x)), or a method: through
// $this->, self::, static::, this. or Python's self./cls. in the class the call
// is in (then up its parents in the file), parent:: from the parent, ClassName::
// of a class of the file. Arguments map to parameters by position, and by name
// for PHP named and Python keyword arguments.
//
// Summaries are computed when a call first needs them: once with the rule's
// sources (does the function return input of its own?), and with the sources
// off and the parameters tainted, all at once and, when that reaches anything,
// one at a time. Recursion is resolved by recomputing the summary at the head of
// the cycle until it no longer changes; the summaries of the other members are
// thrown away and recomputed each round, so none is kept from a stale round.
// Depth, the number of runs per rule and file, the rounds and the parameters
// are capped; a file that hits a cap is reported with ErrLimit, as for any other
// limit, and an argument past the parameter cap counts as passed on.

const (
	maxSumParams = 64   // parameters a summary tracks
	maxSumDepth  = 32   // summaries being computed inside one another
	maxSumHeight = 128  // the longest chain of summaries under one: past it the summary counts as cut short
	maxSumRuns   = 4000 // analyses of function bodies per rule and file
	maxSumRounds = 16   // recomputations at the head of a recursive cycle: only against one that never settles, as each summary's work is capped anyway
)

// fnInfo is a named function of the file.
type fnInfo struct {
	f       *fn
	params  []string // parameter names in order ("" where there is no plain name)
	numeric []bool   // declared int, float or bool
	self    bool     // a Python method whose first parameter (self, cls) is the receiver
	rest    bool     // takes any further arguments (...$a, *args, **kwargs)
	// local: a PHP closure assigned to a $variable inside a function's body, a
	// variable of that function: no other file can reach it (project index)
	local bool
}

type summary struct {
	params  []string // the parameters' names, for named arguments
	rest    bool     // the function takes further arguments
	sink    [][]loc  // per parameter: the sink lines it reaches, in this or another file (up to the last that reaches one)
	sinkEmb uint64   // parameters embedded in a larger string on the way to a sink
	// sinkPre: parameters whose sinks all need input at the start (a rule's
	// leading condition: header("Location: $u")), so an argument that starts
	// with a fixed text (admin_url('x') . '?a=' . $v) reaches none of them
	sinkPre    uint64
	sinkArr    uint64 // parameters whose sinks all take a value that is no array (not_array): an array argument reaches none
	ret        uint64 // parameters whose input the return value carries
	retWeak    uint64 // ... only through calls the analysis does not know
	retEmb     uint64 // ... embedded in a larger string
	retFlat    uint64 // library mode: ... only looked up with (libFlat)
	checks     uint64 // parameters the function validates when it returns true (a validator)
	condChecks uint64 // ... only where the call's other arguments carry no input (the list may be one)
	retSrc     bool   // the return value carries input of its own
	// retStop: per parameter, the Stop its input was made clean at on the way
	// to every return that carries it (stops.go); 0 for none.
	retStop []int32
	// pcall: the function calls its parameter N ($callback(...)), and argument
	// k of that call carries the input of the parameters in pcall[N][k]
	// (tap($value, $callback): pcall[1][0] = 1<<0); pcallSrc[N][k]: ... input
	// of its own. The caller follows the callable it passes (pcallSeeds).
	pcall    map[int][]uint64
	pcallSrc map[int][]bool
	// fields: JavaScript, what each key of the object literal every return
	// carrying input gives holds (retfields.go); fieldsBad: some such return
	// is no literal of plain keys, so no key is known.
	fields    map[string]*fieldRet
	fieldsBad bool
	capped    bool   // a cap of its own work cut it short: what it says may be too little
	capCut    Cut    // why capped (cut.go: CutSum*, and the causes of summaries it used)
	height    int    // the longest chain of summaries under it, itself included
	cost      int    // its own work, not its callees': what an asker pays for using it
	id        string // file and key (a cycle's first function, for all its members): the same work done again (after a cache let it go) is paid for once
}

func (s *summary) equal(o *summary) bool {
	if s.ret != o.ret || s.retSrc != o.retSrc || s.retEmb != o.retEmb || s.retFlat != o.retFlat || s.retWeak != o.retWeak || s.sinkEmb != o.sinkEmb || s.sinkPre != o.sinkPre || s.sinkArr != o.sinkArr || s.checks != o.checks || s.condChecks != o.condChecks {
		return false
	}
	if !maps.EqualFunc(s.pcall, o.pcall, slices.Equal[[]uint64]) || !maps.EqualFunc(s.pcallSrc, o.pcallSrc, slices.Equal[[]bool]) {
		return false
	}
	if s.fieldsBad != o.fieldsBad || !maps.EqualFunc(s.fields, o.fields, (*fieldRet).equal) {
		return false
	}
	for i := range max(len(s.sink), len(o.sink)) {
		if !slices.Equal(s.sinkOf(i), o.sinkOf(i)) {
			return false
		}
	}
	return true
}

// sinkOf is the sink lines parameter i reaches. A summary holds as many lists
// as it needs, not one per parameter it could track: there are a summary per
// rule and function, most reaching no sink at all.
func (s *summary) sinkOf(i int) []loc {
	if i < len(s.sink) {
		return s.sink[i]
	}
	return nil
}

func (s *summary) reachesSink() bool {
	for _, l := range s.sink {
		if len(l) > 0 {
			return true
		}
	}
	return false
}

// summaries holds one rule's summaries for one file.
type summaries struct {
	ff     *fileFuncs
	funcs  map[string][]*fnInfo // ff.byKey
	done   map[string]*summary
	busy   map[string]bool
	rel    map[string]uint8     // relevance to the rule, once known: 1 yes, 2 no (relevance.go)
	direct map[string]bool      // what in the function itself matters to the rule, calls aside; nil until worked out
	srcMay map[string]bool      // ... what may bring input in by itself (mayBringInput)
	srcRel map[string]uint8     // whether that is reached from the function, once known: 1 yes, 2 no (reachSource)
	cross  map[string][]relNode // the functions of other files the function calls
	retUnk map[string]uint8     // 1: the function returns the result of a call the analysis does not know; 2: it does not
	keyed  map[string]*summary  // sinks a parameter reaches when only some keys of its argument carry input (keyedSinks)
	lib    bool                 // a library mode scan (relevance.go: a helper that returns from a parameter matters)
	capped bool                 // a summary hit a cap (depth, runs, rounds, parameters) and may say too little
	runs   int
	depth  int
}

func newSummaries(ff *fileFuncs) *summaries {
	if ff == nil || len(ff.byKey) == 0 {
		return nil
	}
	return &summaries{ff: ff, funcs: ff.byKey, done: map[string]*summary{}, busy: map[string]bool{},
		rel: map[string]uint8{}, srcRel: map[string]uint8{}, retUnk: map[string]uint8{}, keyed: map[string]*summary{}}
}

// fileFuncs are the named functions of a file and how they call one another,
// shared by every rule's summaries.
type fileFuncs struct {
	php      bool
	byKey    map[string][]*fnInfo // by name for functions, by "Class::name" for methods (PHP: lower case)
	parents  map[string]string    // class → parent
	traits   map[string][]string  // class → PHP traits it uses
	comp     map[string]int       // key → its strongly connected component of the call graph
	comps    [][]string
	edges    map[string][]string          // key → the keys it calls
	callers  map[string][]string          // key → the keys that call it
	unions   map[string][]string          // a $this union key → the keys it merges
	classSet map[string]bool              // classes of the file, worked out once
	methods  map[string]string            // memo of method(): class + "\x00" + name → key
	desc     map[string][]string          // class → the classes of the file under it, worked out once
	callsUp  map[string]bool              // memo of callsParent(): key + "\x00" + name
	vcls     map[string]string            // names given one class's new object (varClasses)
	top      []string                     // methods the top-level code calls on such a name (topCalls)
	props    map[string]map[string]string // PHP: each class's properties' classes (propClasses), for $this->p->m()
	tails    map[string]bool              // every part of a key after a "::" (hasTail)
}

func newFileFuncs(funcs map[string][]*fnInfo, lang string) *fileFuncs {
	ff := &fileFuncs{php: lang == "php", byKey: funcs, parents: map[string]string{}, traits: map[string][]string{}, tails: map[string]bool{}}
	// in key order: two classes of the file whose names are the same without
	// their namespace share parents and traits, the last one read setting them
	for _, k := range slices.Sorted(maps.Keys(funcs)) {
		ff.addTails(k)
		for _, fi := range funcs[k] {
			if c := fi.f.class; c != "" {
				c = ff.norm(c)
				if fi.f.parent != "" {
					ff.parents[c] = ff.norm(fi.f.parent)
				}
				for _, t := range fi.f.traits {
					if t = ff.norm(t); !slices.Contains(ff.traits[c], t) {
						ff.traits[c] = append(ff.traits[c], t)
					}
				}
			}
		}
	}
	return ff
}

// addTails records the parts of key k after each "::" it has.
func (ff *fileFuncs) addTails(k string) {
	for i := 0; i+2 <= len(k); i++ {
		if k[i:i+2] == "::" {
			ff.tails[k[i+2:]] = true
		}
	}
}

// hasTail reports whether a key ends in "::" + n.
func (ff *fileFuncs) hasTail(n string) bool { return ff.tails[n] }

// norm is a class name as keys use it: without namespace, PHP in lower case.
func (ff *fileFuncs) norm(c string) string {
	c = c[strings.LastIndexAny(c, `\.`)+1:]
	if ff.php {
		c = strings.ToLower(c)
	}
	return c
}

// summRun collects what one analysis of a function body found.
type summRun struct {
	lines  map[loc]bool
	emb    map[loc]bool      // lines reached by input embedded in a larger string
	checks []map[string]bool // per return that can be true: the paths it validates
	ret    val
	pcall  map[[2]int]bool // the body calls parameter N with input in argument k: {N, k}
	// fields: JavaScript, every return that carries input is an object literal
	// of plain keys ({ full, n: x }): the value of each key over those returns
	// (retFields); fieldsBad: some return carrying input is not one.
	fields    map[string]val
	fieldsBad bool
}

// funcKey is the key of a function in fileFuncs.byKey. PHP function, method
// and class names do not depend on case; a closure's $variable does.
func funcKey(f *fn, name, lang string) string {
	low := func(x string) string {
		if lang == "php" && !strings.HasPrefix(x, "$") {
			return strings.ToLower(x)
		}
		return x
	}
	if f.method && f.class != "" {
		c := f.class[strings.LastIndexAny(f.class, `\.`)+1:]
		return low(c) + "::" + low(name)
	}
	return low(name)
}

// collectFuncs finds the named functions of a file, and closures assigned to a
// plain name.
func collectFuncs(ss []*stmt, lang string) map[string][]*fnInfo {
	out := map[string][]*fnInfo{}
	// fnVars is nil at a file's top level; in a function's body it holds the
	// names that may leave it (sharedOf), whose closures stay candidates
	var walk func(ss []*stmt, depth int, fnVars map[string]bool)
	add := func(name string, f *fn, fnVars map[string]bool) {
		if name != "" && f != nil {
			k := funcKey(f, name, lang)
			fi := paramInfo(f, lang)
			fi.local = fnVars != nil && strings.HasPrefix(name, "$") && !fnVars[name] && !fnVars["*"]
			out[k] = append(out[k], fi)
		}
	}
	walk = func(ss []*stmt, depth int, fnVars map[string]bool) {
		if depth > maxNest {
			return
		}
		for _, s := range ss {
			if s.fn != nil {
				add(s.fn.name, s.fn, fnVars)
				walk(s.fn.body, depth+1, sharedOfFn(s.fn))
			}
			if s.kind == sSimple && len(s.funcs) > 0 {
				t := s.toks
				for len(t) > 0 && t[0].Kind == Ident && declWords[t[0].Text] {
					t = t[1:]
				}
				if len(t) == 3 && (t[0].Kind == Ident || t[0].Kind == Var) && t[1].op("=") && t[2].Kind == Func && t[2].Fn < len(s.funcs) {
					add(t[0].Text, s.funcs[t[2].Fn], fnVars)
				} else if n := len(t); n >= 5 && t[n-1].Kind == Func && t[n-1].Fn < len(s.funcs) && t[n-2].op("=") && t[n-3].Kind == Ident && dotted(t[:n-2]) {
					add(t[n-3].Text, s.funcs[t[n-1].Fn], fnVars) // exports.f = function, module.exports.f = (x) => ...
				}
			}
			for _, f := range s.funcs {
				walk(f.body, depth+1, sharedOfFn(f))
			}
			walk(s.body, depth+1, fnVars)
			walk(s.els, depth+1, fnVars)
			walk(s.orelse, depth+1, fnVars)
			for _, h := range s.handlers {
				walk(h, depth+1, fnVars)
			}
			for _, c := range s.cases {
				walk(c, depth+1, fnVars)
			}
		}
	}
	walk(ss, 0, nil)
	return out
}

// sharedOf returns the $names a PHP function's body may let out of it, so that
// a closure assigned to one stays a candidate of the project index: declared
// global; or used other than called ($name(...)) or assigned at a statement's
// start ($name = ...): returned, static, passed on, stored, captured by an inner
// closure's use (...); or named in compact('name'). get_defined_vars() lets
// all of them out: "*". Never nil, so a body with none is still a function's.
// Conservative: any doubt keeps the candidate.
// sharedOfFn is sharedOf for a function: a closure's use (...) variables are
// its enclosing function's too (use (&$runner) assigns the outer $runner).
func sharedOfFn(f *fn) map[string]bool {
	out := sharedOf(f.body)
	for _, t := range f.uses {
		if t.Kind == Var {
			out[t.Text] = true
		}
	}
	return out
}

func sharedOf(body []*stmt) map[string]bool {
	out := map[string]bool{}
	scan := func(t []Token, stmtStart bool) {
		compact := false
		for i, tk := range t {
			switch {
			case tk.Kind == Ident && strings.EqualFold(tk.Text, "compact"):
				compact = true
			case tk.Kind == Ident && strings.EqualFold(tk.Text, "get_defined_vars"):
				out["*"] = true
			case tk.Kind == Str && compact && len(tk.Parts) == 0:
				out["$"+tk.Text] = true
			case tk.Kind == Var:
				called := i+1 < len(t) && t[i+1].op("(")
				assigned := stmtStart && i == 0 && i+1 < len(t) && t[i+1].op("=")
				if !called && !assigned {
					out[tk.Text] = true
				}
			}
		}
	}
	var walk func(ss []*stmt)
	walk = func(ss []*stmt) {
		for _, s := range ss {
			scan(s.toks, s.kind == sSimple)
			for _, f := range s.funcs {
				scan(f.uses, false)
				walk(f.body)
			}
			if s.fn != nil {
				scan(s.fn.uses, false)
			}
			walk(s.body)
			walk(s.els)
			walk(s.orelse)
			for _, h := range s.handlers {
				walk(h)
			}
			for _, c := range s.cases {
				walk(c)
			}
		}
	}
	walk(body)
	return out
}

// dotted reports whether t is a plain dotted name (a.b.c).
func dotted(t []Token) bool {
	for i, tk := range t {
		if i%2 == 0 && tk.Kind != Ident || i%2 == 1 && !tk.op(".") {
			return false
		}
	}
	return len(t)%2 == 1
}

// paramInfo reads parameter names and numeric type declarations.
func paramInfo(f *fn, lang string) *fnInfo {
	fi := &fnInfo{f: f}
	for _, part := range splitTop(f.params, isComma) {
		name, numeric := "", false
		switch lang {
		case "php":
			for _, tk := range part {
				if tk.op("...") {
					fi.rest = true
				}
				if tk.Kind == Var {
					name = tk.Text
					break
				}
				if tk.Kind == Ident && numericCasts[strings.ToLower(tk.Text)] {
					numeric = true
				}
			}
		case "python":
			p := part
			for len(p) > 0 && (p[0].op("*") || p[0].op("**")) {
				p, fi.rest = p[1:], true
			}
			if len(p) > 0 && p[0].Kind == Ident {
				name = p[0].Text
			}
			if c := indexTop(p, 0, isOp(":")); c > 0 && c+1 < len(p) && p[c+1].Kind == Ident {
				numeric = numericCasts[p[c+1].Text] || p[c+1].Text == "int" || p[c+1].Text == "float"
			}
		case "js":
			if len(part) > 0 && part[0].op("...") {
				fi.rest = true
			}
			if len(part) > 0 && part[0].Kind == Ident {
				name = part[0].Text
			}
		}
		fi.params = append(fi.params, name)
		fi.numeric = append(fi.numeric, numeric)
	}
	if lang == "python" && f.method && len(fi.params) > 0 && (fi.params[0] == "self" || fi.params[0] == "cls") {
		fi.params, fi.numeric, fi.self = fi.params[1:], fi.numeric[1:], true
	}
	return fi
}

// calleeKey returns the summaries key a call reaches, when t[i] is the name of
// a call (t[i+1] is "(") to a function or method of this file, else "".
func (a *analysis) calleeKey(t []Token, i int) string {
	if a.sc == nil {
		return ""
	}
	if k := a.sc.ff.key(t, i, a.cls, a.parent, a.fname); k != "" {
		return k
	}
	if cls := a.instanceClass(t, i); cls != "" && a.sc.ff.hasClass(a.sc.ff.norm(cls)) {
		name := t[i].Text
		if a.php {
			name = strings.ToLower(name)
		}
		return a.sc.ff.method(a.sc.ff.norm(cls), name, 0) // repo.by_label() after repo = Repo(), Repo().by_label()
	}
	return ""
}

// instanceClass returns the class of the object a method call at t[i] is made
// on, when the code says it: a name assigned an object of it (repo = Repo(),
// $r = new Repo()), or the object made in place (Repo().m(), (new Repo())->m(),
// new Repo().m()). "" otherwise.
func (a *analysis) instanceClass(t []Token, i int) string {
	if i < 2 || !memberOp(a.php, t[i-1]) || t[i].Kind != Ident {
		return ""
	}
	r := t[i-2]
	if (r.Kind == Ident || r.Kind == Var) && (i < 3 || !memberOp(a.php, t[i-3])) {
		return a.types[r.Text]
	}
	if a.php && r.Kind == Ident && i >= 4 && t[i-3].op("->") && t[i-4].Kind == Var && t[i-4].Text == "$this" && (i < 5 || !memberOp(true, t[i-5])) && a.cls != "" {
		return a.props[strings.ToLower(a.cls[strings.LastIndex(a.cls, `\`)+1:])]["$"+r.Text] // $this->p->m() (rettypes.go)
	}
	if !r.op(")") {
		return ""
	}
	open := -1
	for j, depth := i-2, 0; j >= 0; j-- {
		if isClose(t[j]) {
			depth++
		} else if isOpen(t[j]) {
			if depth--; depth == 0 {
				open = j
				break
			}
		}
	}
	if open < 0 {
		return ""
	}
	if cls := a.newClass(stripParens(t[open : i-1])); cls != "" {
		return cls // (new Repo())->m()
	}
	if open < 1 {
		return ""
	}
	if a.php && t[open-1].Kind == Ident {
		// get_c()->m(), C::instance()->m(): the class the call returns (rettypes.go)
		s := open - 1
		if s >= 2 && t[s-1].op("::") && t[s-2].Kind == Ident {
			s -= 2
		}
		if s == 0 || !memberOp(true, t[s-1]) && !t[s-1].op(`\`) && !t[s-1].word("new") && !t[s-1].word("function") {
			if cls := a.callClass(t[s : i-1]); cls != "" {
				return cls
			}
		}
	}
	if t[open-1].Kind != Ident || open >= 2 && memberOp(a.php, t[open-2]) {
		return ""
	}
	if open >= 2 && t[open-2].word("new") {
		if open >= 3 && memberOp(a.php, t[open-3]) {
			return ""
		}
		return t[open-1].Text // new Repo().m(), JavaScript
	}
	if a.py {
		return a.newClass(t[open-1 : i-1]) // Repo().m(): a class is named with a capital
	}
	return ""
}

// key resolves the call named at t[i] from method caller of class cls (with parent).
func (ff *fileFuncs) key(t []Token, i int, cls, parent, caller string) string {
	if i+1 >= len(t) || !t[i+1].op("(") || t[i].Kind != Ident && !(ff.php && t[i].Kind == Var) {
		return ""
	}
	name := t[i].Text
	if ff.php && t[i].Kind == Ident {
		name = strings.ToLower(name)
	}
	if i > 0 && memberOp(ff.php, t[i-1]) {
		if t[i].Kind != Ident || i < 2 {
			return ""
		}
		// super().q(), Python; super.q(), JavaScript.
		if i >= 4 && t[i-2].op(")") && t[i-3].op("(") && t[i-4].word("super") || t[i-2].word("super") {
			return ff.method(ff.norm(parent), name, 0)
		}
		if ff.php && i >= 4 && t[i-3].op("->") && t[i-4].Kind == Var && t[i-4].Text == "$this" && (i < 5 || !memberOp(true, t[i-5])) && cls != "" {
			// $this->p->m(): p's class, when a class of this file, as instanceClass
			// reads it, so a method no code calls still has its edge
			if pc := ff.props[strings.ToLower(cls[strings.LastIndex(cls, `\`)+1:])]["$"+t[i-2].Text]; pc != "" && ff.hasClass(ff.norm(pc)) {
				return ff.method(ff.norm(pc), name, 0)
			}
			return ""
		}
		if i > 2 && (memberOp(ff.php, t[i-3]) || t[i-3].op(`\`)) {
			return ""
		}
		switch r := t[i-2].Text; {
		case ff.php && strings.EqualFold(r, "self"):
			return ff.method(ff.norm(cls), name, 0) // self:: is the class the code is in
		case receivers[r] || ff.php && strings.EqualFold(r, "static"):
			return ff.this(ff.norm(cls), name, caller) // $this, static::, this, self, cls: the object's class may be a subclass
		case ff.php && strings.EqualFold(r, "parent"):
			return ff.method(ff.norm(parent), name, 0)
		case t[i-2].Kind == Ident && ff.hasClass(ff.norm(r)):
			return ff.method(ff.norm(r), name, 0) // ClassName::m() of a class of this file
		}
		if cls := ff.instanceOf(t, i); cls != "" && ff.hasClass(ff.norm(cls)) {
			return ff.method(ff.norm(cls), name, 0) // Repo().m(), repo.m() after repo = Repo()
		}
		return ""
	}
	if i > 0 && (t[i-1].word("function") || t[i-1].word("def") || t[i-1].word("new") || t[i-1].word("fn") || ff.php && t[i-1].op(`\`)) {
		return ""
	}
	if len(ff.byKey[name]) == 0 {
		return ""
	}
	return name
}

// callableKey resolves, at a call of a PHP builtin that calls a callable it is
// given (call_user_func, call_user_func_array, array_map, ...), that callable
// when it is written as a value: 'f', 'C::m', [$this, 'm'], array('C', 'm'),
// f(...) (callableCall). Otherwise "".
func (ff *fileFuncs) callableKey(t []Token, i int, cls, parent, caller string) string {
	if !ff.php || t[i].Kind != Ident || i+1 >= len(t) || !t[i+1].op("(") || i > 0 && (memberOp(true, t[i-1]) || t[i-1].op("::")) {
		return ""
	}
	cb, ok := callableBuiltins[strings.ToLower(t[i].Text)]
	if !ok {
		return ""
	}
	args := callArgs(t, i+1)
	if cb.pos >= len(args) {
		return ""
	}
	call := callableCall(args[cb.pos])
	if call == nil {
		return ""
	}
	return ff.key(call, len(call)-3, cls, parent, caller)
}

// instanceOf is the class of the object a method call at t[i] is made on, as
// far as the file says without following values: made in place (Repo().m(),
// new Repo().m(), (new Repo())->m()), or a name the file assigns an object of
// one class (repo = Repo(), $r = new Repo). For the call graph; the analysis
// resolves the call with the types it tracks (instanceClass).
func (ff *fileFuncs) instanceOf(t []Token, i int) string {
	r := t[i-2]
	if r.Kind == Ident || r.Kind == Var {
		if i >= 3 && memberOp(ff.php, t[i-3]) {
			return ""
		}
		return ff.varClasses()[r.Text]
	}
	if !r.op(")") {
		return ""
	}
	open := -1
	for j, depth := i-2, 0; j >= 0; j-- {
		if isClose(t[j]) {
			depth++
		} else if isOpen(t[j]) {
			if depth--; depth == 0 {
				open = j
				break
			}
		}
	}
	switch {
	case open < 0:
	case t[open+1].word("new") && open+2 < len(t) && t[open+2].Kind == Ident:
		return t[open+2].Text // (new Repo())->m()
	case open < 1:
	case t[open-1].Kind != Ident || open >= 2 && memberOp(ff.php, t[open-2]):
	case open >= 2 && t[open-2].word("new"):
		return t[open-1].Text // new Repo().m()
	case !ff.php && t[open-1].Text[0] >= 'A' && t[open-1].Text[0] <= 'Z':
		return t[open-1].Text // Repo().m(): a class is named with a capital
	}
	return ""
}

// varClasses maps the names the file's functions assign one class's new
// object to (repo = Repo(), $r = new Repo(), const r = new Repo()), worked
// out once; a name given objects of two classes is left out.
func (ff *fileFuncs) varClasses() map[string]string {
	if ff.vcls != nil {
		return ff.vcls
	}
	ff.vcls = map[string]string{}
	two := map[string]bool{}
	for _, infos := range ff.byKey {
		for _, fi := range infos {
			walkToks(fi.f.body, 0, func(t []Token) { ff.assignedClasses(t, ff.vcls, two) })
		}
	}
	for n := range two {
		delete(ff.vcls, n)
	}
	return ff.vcls
}

// assignedClasses adds to m the names t assigns one class's new object to
// (repo = Repo(), $r = new Repo()), and to two those given objects of two.
func (ff *fileFuncs) assignedClasses(t []Token, m map[string]string, two map[string]bool) {
	for k := 0; k+3 < len(t); k++ {
		if (t[k].Kind != Ident && t[k].Kind != Var) || !t[k+1].op("=") || k > 0 && memberOp(ff.php, t[k-1]) {
			continue
		}
		cls := ""
		switch {
		case t[k+2].word("new") && t[k+3].Kind == Ident:
			cls = t[k+3].Text
		case !ff.php && t[k+2].Kind == Ident && t[k+3].op("(") && t[k+2].Text[0] >= 'A' && t[k+2].Text[0] <= 'Z':
			cls = t[k+2].Text
		}
		if cls == "" {
			continue
		}
		if old, ok := m[t[k].Text]; ok && old != cls {
			two[t[k].Text] = true
		}
		m[t[k].Text] = cls
	}
}

// topCalls are the methods the file's top-level code calls on a name it gives
// one class's new object ($c = new C(); $c->m(), r = R(); r.m()), a class of
// the file, in the order they are written; worked out once for the file.
func (ff *fileFuncs) topCalls(tree []*stmt) []string {
	if ff.top != nil {
		return ff.top
	}
	ff.top = []string{}
	cls, two := map[string]string{}, map[string]bool{}
	walkToks(tree, 0, func(t []Token) { ff.assignedClasses(t, cls, two) })
	seen := map[string]bool{}
	walkToks(tree, 0, func(t []Token) {
		for i := 2; i+1 < len(t); i++ {
			if !t[i+1].op("(") || t[i].Kind != Ident || !memberOp(ff.php, t[i-1]) || i >= 3 && memberOp(ff.php, t[i-3]) {
				continue
			}
			c := cls[t[i-2].Text]
			if c == "" || two[t[i-2].Text] || !ff.hasClass(ff.norm(c)) {
				continue
			}
			name := t[i].Text
			if ff.php {
				name = strings.ToLower(name)
			}
			if k := ff.method(ff.norm(c), name, 0); k != "" && !seen[k] {
				seen[k] = true
				ff.top = append(ff.top, k)
			}
		}
	})
	return ff.top
}

// callee is the function a call names, for resolving it in another file: name,
// and how it is reached. recv is "" for a plain call, "this" for the object's
// own class, "parent" for parent::/super, and otherwise the receiver as
// written (Foo::, $mailer->, module.).
type callee struct{ name, recv string }

func (a *analysis) callee(t []Token, i int) (callee, bool) {
	if i+1 >= len(t) || !t[i+1].op("(") || t[i].Kind != Ident && !(a.php && t[i].Kind == Var) {
		return callee{}, false
	}
	if i > 0 && memberOp(a.php, t[i-1]) {
		if t[i].Kind != Ident || i < 2 {
			return callee{}, false
		}
		if i >= 4 && t[i-2].op(")") && t[i-3].op("(") && t[i-4].word("super") || t[i-2].word("super") {
			return callee{t[i].Text, "parent"}, true
		}
		if a.php && i > 2 && t[i-1].op("::") && t[i-2].Kind == Ident && t[i-3].op(`\`) { // \App\Users::find()
			j := i - 2 // back over Name\Name\..., names and backslashes in turn: return App\Run:: is App\Run
			for j >= 2 && t[j-1].op(`\`) && t[j-2].Kind == Ident {
				j -= 2
			}
			if j >= 1 && t[j-1].op(`\`) {
				j-- // \App\Run, fully qualified
			}
			if j > 0 && memberOp(true, t[j-1]) {
				return callee{}, false
			}
			var q strings.Builder
			for _, tk := range t[j : i-1] {
				q.WriteString(tk.Text)
			}
			return callee{t[i].Text, q.String()}, true
		}
		if t[i-2].op(")") {
			if cls := a.instanceClass(t, i); cls != "" {
				return callee{t[i].Text, cls}, true // Repo().m(): a method of Repo, in the file that declares it
			}
		}
		if a.php && i > 3 && t[i-3].op("->") && t[i-2].Kind == Ident {
			if cls := a.instanceClass(t, i); cls != "" {
				return callee{t[i].Text, cls}, true // $this->p->m(): p's class (rettypes.go)
			}
		}
		if i > 2 && (memberOp(a.php, t[i-3]) || t[i-3].op("\\")) || t[i-2].Kind != Ident && t[i-2].Kind != Var {
			return callee{}, false
		}
		r := t[i-2].Text
		switch {
		case a.php && strings.EqualFold(r, "parent"):
			r = "parent"
		case receivers[r] || a.php && (strings.EqualFold(r, "self") || strings.EqualFold(r, "static")):
			r = "this"
		}
		return callee{t[i].Text, r}, true
	}
	if i > 0 && (t[i-1].word("function") || t[i-1].word("def") || t[i-1].word("new") || t[i-1].word("fn")) {
		return callee{}, false
	}
	return callee{t[i].Text, ""}, true
}

// callSummary returns the summary of the function the call at t[i] reaches: the
// one of this file at key, or, when there is none, one of another file of the
// project.
func (a *analysis) callSummary(t []Token, i int, key string) *summary {
	if t[i].Kind == Var && (i == 0 || !memberOp(a.php, t[i-1])) && a.isParamName(t[i].Text) {
		return nil // $callback(...) of a parameter: what the caller passes (summary.pcall), no other file's
	}
	if key != "" {
		return a.summaryOf(key)
	}
	if a.proj == nil {
		return nil
	}
	if c, ok := a.callee(t, i); ok {
		return a.proj.summary(a, c)
	}
	return nil
}

// receivers are the objects through which a call reaches a method of the
// object's own class (PHP's static:: and self:: are handled apart).
var receivers = map[string]bool{"$this": true, "this": true, "self": true, "cls": true}

// method finds method name in class, its traits, or, going up, its parents.
// Each class is visited once per lookup, and lookups are remembered.
func (ff *fileFuncs) method(class, name string, _ int) string {
	if class == "" {
		return ""
	}
	mk := class + "\x00" + name
	if k, ok := ff.methods[mk]; ok {
		return k
	}
	seen := map[string]bool{}
	var find func(c string) string
	find = func(c string) string {
		if c == "" || seen[c] || len(seen) > 64 {
			return ""
		}
		seen[c] = true
		if k := c + "::" + name; len(ff.byKey[k]) > 0 {
			return k
		}
		for _, tr := range ff.traits[c] {
			if k := find(tr); k != "" {
				return k
			}
		}
		return find(ff.parents[c])
	}
	k := find(class)
	if ff.methods == nil {
		ff.methods = map[string]string{}
	}
	ff.methods[mk] = k
	return k
}

// this resolves $this->name() in method caller of class: the method the class
// has, merged with the overrides of its subclasses in the file, since $this may
// be one of them; not those that override caller too (for them this code does
// not run).
func (ff *fileFuncs) this(class, name, caller string) string {
	base := ff.method(class, name, 0)
	if ff.php {
		caller = strings.ToLower(caller)
	}
	var subs []string
	for _, c := range ff.descendants()[class] {
		if caller != "" && len(ff.byKey[c+"::"+caller]) > 0 && !ff.callsParent(c+"::"+caller, caller) {
			continue // c overrides the calling method and never runs it
		}
		if k := c + "::" + name; len(ff.byKey[k]) > 0 && k != base {
			subs = append(subs, k)
		}
	}
	if len(subs) == 0 {
		return base
	}
	slices.Sort(subs)
	vk := "$this " + class + "::" + name + " " + strings.Join(subs, ",") // a key of its own for the union
	if _, ok := ff.byKey[vk]; !ok {
		var infos []*fnInfo
		if base != "" {
			infos = append(infos, ff.byKey[base]...)
		}
		for _, k := range subs {
			infos = append(infos, ff.byKey[k]...)
		}
		ff.byKey[vk] = infos
		ff.addTails(vk)
		if ff.unions == nil {
			ff.unions = map[string][]string{}
		}
		if base != "" {
			ff.unions[vk] = append(ff.unions[vk], base)
		}
		ff.unions[vk] = append(ff.unions[vk], subs...)
	}
	return vk
}

// descendants maps each class to the classes of the file that inherit it
// (up to 64 parents up), so that $this->name() is resolved without
// going over every class of the file each time.
func (ff *fileFuncs) descendants() map[string][]string {
	if ff.desc != nil {
		return ff.desc
	}
	ff.desc = map[string][]string{}
	for c := range ff.classes() {
		a := c
		for depth := 0; a != "" && depth < 64; depth++ {
			if a = ff.parents[a]; a != "" && a != c && (len(ff.desc[a]) == 0 || ff.desc[a][len(ff.desc[a])-1] != c) {
				ff.desc[a] = append(ff.desc[a], c) // once, also when the parents go round in a cycle
			}
		}
	}
	return ff.desc
}

// callsParent reports whether the method at key calls its parent's version
// (parent::name(), super().name(), super.name()), so the parent's code still runs.
// It is worked out once per method: $this->name() asks it for every call.
func (ff *fileFuncs) callsParent(key, name string) bool {
	mk := key + "\x00" + name
	if v, ok := ff.callsUp[mk]; ok {
		return v
	}
	if ff.callsUp == nil {
		ff.callsUp = map[string]bool{}
	}
	found := false
	for _, fi := range ff.byKey[key] {
		walkToks(fi.f.body, 0, func(t []Token) {
			for i := 2; i+1 < len(t) && !found; i++ {
				if !t[i+1].op("(") || !memberOp(ff.php, t[i-1]) || !strings.EqualFold(t[i].Text, name) {
					continue
				}
				found = t[i-2].word("super") || ff.php && strings.EqualFold(t[i-2].Text, "parent") ||
					i >= 4 && t[i-2].op(")") && t[i-3].op("(") && t[i-4].word("super")
			}
		})
	}
	ff.callsUp[mk] = found
	return found
}

func (ff *fileFuncs) classes() map[string]bool {
	if ff.classSet != nil {
		return ff.classSet
	}
	out := map[string]bool{}
	for k := range ff.byKey {
		if i := strings.Index(k, "::"); i > 0 && !strings.HasPrefix(k, "$this ") {
			out[k[:i]] = true
		}
	}
	for c := range ff.parents {
		out[c] = true
	}
	ff.classSet = out
	return out
}

func (ff *fileFuncs) hasClass(c string) bool { return ff.classes()[c] }

// components computes the strongly connected components of the call graph
// (Tarjan), so that mutually recursive functions are summarised together. The
// tokens it reads are charged to b.
func (ff *fileFuncs) components(b *budget) {
	if ff.comp != nil {
		return
	}
	ff.comp = map[string]int{}
	edges := map[string][]string{}
	ff.edges, ff.callers = edges, map[string][]string{}
	keys := make([]string, 0, len(ff.byKey))
	for k := range ff.byKey {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		seen, byCallable := map[string]bool{}, map[string]bool{}
		for _, fi := range ff.byKey[k] {
			walkToks(fi.f.body, 0, func(t []Token) {
				if !b.charge(len(t)) {
					return
				}
				for i := range t {
					if c := ff.key(t, i, fi.f.class, fi.f.parent, fi.f.name); c != "" && !seen[c] {
						seen[c] = true
						edges[k] = append(edges[k], c)
						if !byCallable[c] {
							ff.callers[c] = append(ff.callers[c], k)
						}
					} else if c := ff.callableKey(t, i, fi.f.class, fi.f.parent, fi.f.name); c != "" && !seen[c] && !byCallable[c] {
						// call_user_func([$this, 'm'], $x): m has a caller, for
						// crossNeeded only (callers); the graph's edges, which
						// order the summaries, stay those of calls written out,
						// a later one included
						byCallable[c] = true
						ff.callers[c] = append(ff.callers[c], k)
					}
				}
			})
		}
	}
	if b.hit { // the clock ran out: no partial graph is kept
		ff.comp, ff.edges, ff.callers = nil, nil, nil
		return
	}
	index, low, onStack := map[string]int{}, map[string]int{}, map[string]bool{}
	var stack []string
	n := 0
	var strong func(v string)
	strong = func(v string) {
		index[v], low[v] = n, n
		n++
		stack = append(stack, v)
		onStack[v] = true
		for _, w := range edges[v] {
			if _, ok := index[w]; !ok {
				strong(w)
				low[v] = min(low[v], low[w])
			} else if onStack[w] {
				low[v] = min(low[v], index[w])
			}
		}
		if low[v] == index[v] {
			var c []string
			for {
				w := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				onStack[w] = false
				ff.comp[w] = len(ff.comps)
				c = append(c, w)
				if w == v {
					break
				}
			}
			if len(c) == 1 && !slices.Contains(edges[v], v) {
				ff.comp[v] = -1 // not recursive
			} else {
				ff.comps = append(ff.comps, c)
			}
		}
	}
	for _, k := range keys {
		if _, ok := index[k]; !ok {
			strong(k)
		}
	}
}

// walkToks calls f with the tokens of every statement under ss.
func walkToks(ss []*stmt, depth int, f func([]Token)) {
	if depth > maxNest {
		return
	}
	for _, s := range ss {
		f(s.toks)
		for _, fn := range s.funcs {
			walkToks(fn.body, depth+1, f)
		}
		if s.fn != nil && s.fn.name == "" {
			walkToks(s.fn.body, depth+1, f)
		}
		walkToks(s.body, depth+1, f)
		walkToks(s.els, depth+1, f)
		walkToks(s.orelse, depth+1, f)
		for _, h := range s.handlers {
			walkToks(h, depth+1, f)
		}
		for _, c := range s.cases {
			walkToks(c, depth+1, f)
		}
	}
}

// summaryOf returns the summary of a function of this file, computing it first
// if needed; nil when the key names none or the function does not matter to the
// rule. A recursive function is summarised with the rest of its strongly
// connected component: all start from an empty summary and are recomputed in
// turn until none changes (a worklist fixpoint, at most maxSumRounds rounds).
func (a *analysis) summaryOf(key string) *summary {
	sc := a.sc
	if sc == nil || key == "" {
		return nil
	}
	if s, ok := sc.done[key]; ok {
		return a.used(s)
	}
	if s := a.proj.provisional(sc, key); s != nil {
		return a.used(s) // a member of a cycle across files still being settled
	}
	if len(sc.funcs[key]) == 0 || !a.relevant(key) || sc.busy[key] {
		return nil
	}
	if a.b.hit {
		a.b.tooDeep()
		return nil
	}
	if !a.graph() {
		return nil
	}
	c, ok := sc.ff.comp[key]
	if !ok || c < 0 {
		sc.busy[key] = true
		idx := a.proj.push(a, []string{key})
		var s *summary
		capped, keep, height, cost := a.own(func(x *analysis) { s = x.summarizeKey(key) })
		delete(sc.busy, key)
		fr := a.proj.pop()
		if s == nil { // nested too deep: not worked out
			return nil
		}
		if keep && a.proj != nil {
			cost = a.proj.firstCost(a.r.rule.ID, a.file+"\x00"+key, sc.lib, cost)
		}
		s.capped, s.capCut, s.height, s.cost, s.id = capped, a.sumCut, height, cost, a.file+"\x00"+key
		switch {
		case !keep:
			a.proj.drop(fr)
		case fr != nil && fr.root < idx: // part of a cycle across files whose first member is below
			a.proj.hold(fr, map[string]*summary{key: s})
		case fr != nil && len(fr.members) > 0: // the first member of a cycle across files: settle it
			return a.used(a.proj.settle(fr, key))
		default:
			sc.done[key] = s
		}
		return a.used(s)
	}
	var members []string
	for _, m := range sc.ff.comps[c] {
		if _, ok := sc.done[m]; !ok && a.relevant(m) {
			members = append(members, m)
			sc.done[m] = &summary{} // the fixpoint starts from "does nothing"
			sc.busy[m] = true       // another file asking for one meets a cycle
		}
	}
	idx := a.proj.push(a, members)
	capped, keep, height, cost := a.own(func(x *analysis) {
		for round := 0; ; round++ {
			changed := false
			for _, m := range members {
				if n := x.summarizeKey(m); !n.equal(sc.done[m]) {
					sc.done[m], changed = n, true
				}
			}
			if !changed || x.b.hit {
				break
			}
			if round+1 >= maxSumRounds {
				x.b.tooDeepFor(CutCycle) // a recursive cycle that does not settle
				break
			}
		}
	})
	fr := a.proj.pop()
	got := map[string]*summary{}
	// The members were worked out together, at one cost: an asker using several
	// of them pays it once (one id for the cycle, by its first function).
	id := a.file + "\x00" + sc.ff.comps[c][0]
	if keep && a.proj != nil {
		cost = a.proj.firstCost(a.r.rule.ID, id, sc.lib, cost)
	}
	for _, m := range members {
		delete(sc.busy, m)
		sc.done[m].capped, sc.done[m].capCut, sc.done[m].height, sc.done[m].cost, sc.done[m].id = capped, a.sumCut, height, cost, id
		got[m] = sc.done[m]
	}
	s := sc.done[key]
	switch {
	case !keep:
		for _, m := range members {
			delete(sc.done, m)
		}
		a.proj.drop(fr)
	case fr != nil && fr.root < idx:
		for _, m := range members {
			delete(sc.done, m)
		}
		a.proj.hold(fr, got)
	case fr != nil && len(fr.members) > 0:
		s = a.proj.settle(fr, key)
	}
	return a.used(s)
}

// used returns a summary to the analysis that asked for it: one a cap cut
// short may say too little, so the asker's result says calls were not
// followed to the end, whether the summary was worked out now or before.
func (a *analysis) used(s *summary) *summary {
	if s != nil && s.capped {
		a.b.tooDeepFor(CutSummary | s.capCut)
	}
	// The asker pays what working it out cost, once, whether it was ready or
	// not: so its own caps fall at the same place either way, and a rule's
	// work in a file, summaries included, stays within its cap.
	if s != nil && s.cost > 0 && !a.b.charged[s.id] {
		if a.b.charged == nil {
			a.b.charged = map[string]bool{}
		}
		a.b.charged[s.id] = true
		a.b.paid += s.cost
		a.b.charge(s.cost)
	}
	if s != nil && a.heights != nil && s.height > *a.heights {
		*a.heights = s.height
	}
	return s
}

// maxOwnNest bounds summaries worked out inside one another (a chain of calls
// none of which has its summary yet); past it a summary is not worked out.
// It is twice maxSumHeight: a chain that deep is cut by its height whichever
// summaries were ready.
const maxOwnNest = 2 * maxSumHeight

// own works out a summary in a budget and a nesting of its own, not the
// asker's: the same summary comes out whoever asks for it and whatever was
// worked out before, so a summary kept and used later is the one any later
// asker would have worked out, and what the asker's caps cut does not depend
// on which summaries it found ready. capped tells whether the summary's own
// caps cut it short (said by the summary itself, see used); keep is false
// when it cannot be kept: cut by the clock, or nested too deep.
func (a *analysis) own(work func(x *analysis)) (capped, keep bool, height, cost int) {
	sc := a.sc
	if a.nest >= maxOwnNest {
		a.b.tooDeepFor(CutCallDepth)
		return true, false, 0, 0
	}
	nb := &budget{maxTok: a.b.maxTok, deadline: a.b.deadline, maxWork: a.b.sumWork, sumWork: a.b.sumWork}
	under := 0 // the highest summary this one uses
	depth, runs, was := sc.depth, sc.runs, sc.capped
	sc.depth, sc.runs, sc.capped = 0, 0, false
	pdepth := 0
	if a.proj != nil {
		pdepth, a.proj.depth = a.proj.depth, 0
	}
	x := *a
	x.b, x.nest, x.heights = nb, a.nest+1, &under
	work(&x)
	height, cost = under+1, nb.work-nb.paid // its own work: what it paid for its callees is theirs
	// A chain of summaries longer than maxSumHeight is cut: by the chain's own
	// length under this summary, which no asker changes. (The real chains are
	// much shorter: 45 at most in WordPress. A cap near them would make the
	// result depend on the scan order, as a chain through a cycle across files
	// is a step or two longer or shorter depending on where it was entered.)
	capped = sc.capped || nb.limited || nb.hit && !nb.timeHit || height > maxSumHeight
	a.sumCut = 0
	if sc.capped {
		a.sumCut |= CutSumParams
	}
	if nb.limited {
		a.sumCut |= nb.deep | CutSumInner
	}
	if nb.hit && !nb.timeHit {
		a.sumCut |= CutSumWork
	}
	if height > maxSumHeight {
		a.sumCut |= CutSumHeight
	}
	sc.depth, sc.runs, sc.capped = depth, runs, was
	if a.proj != nil {
		a.proj.depth = pdepth
	}
	if nb.timeHit {
		// The clock: nothing to keep, and the asker is cut by it as well.
		if a.proj != nil {
			a.proj.stop("following calls across files ran out of time", CutClock)
			a.proj.byMachine = true
		}
		a.b.hit, a.b.timeHit = true, true
		return capped, false, height, cost
	}
	return capped, true, height, cost
}

// graph builds the file's call graph, work kept for the whole file: charged to
// nobody, so that no asker pays for it more than another, but within the
// asker's clock. False when the clock ran out: the asker is cut by it as well,
// and the next asker builds the graph again.
func (a *analysis) graph() bool {
	b := &budget{maxTok: 1 << 40, deadline: a.b.deadline}
	a.sc.ff.components(b)
	if b.hit {
		a.b.hit, a.b.timeHit = true, true
		return false
	}
	return true
}

func (a *analysis) summarizeKey(key string) *summary {
	s := &summary{}
	for _, fi := range a.sc.funcs[key] {
		a.summarize(key, fi, s)
	}
	return s
}

// crossNeeded reports whether following calls can change the rule's result in
// this file: some function that matters to the rule is called (by another
// function, or by the file's top-level code). Otherwise the analysis inside
// each function is the whole answer.
func (a *analysis) crossNeeded(tree []*stmt) bool {
	sc := a.sc
	if sc == nil {
		return false
	}
	if !a.graph() {
		return false
	}
	keys := make([]string, 0, len(sc.funcs))
	for k := range sc.funcs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if len(sc.ff.callers[k]) > 0 && a.relevant(k) {
			return true
		}
	}
	found := false
	look := func(t []Token) {
		for i := 0; i < len(t) && !found; i++ {
			if k := sc.ff.key(t, i, "", "", ""); k != "" && a.relevant(k) {
				found = true
			} else if k := sc.ff.callableKey(t, i, "", "", ""); k != "" && a.relevant(k) {
				found = true // call_user_func('f', $x), call_user_func(array('C', 'm'), $x)
			} else if a.php && a.hookAt(t, i) {
				found = true // apply_filters / do_action of a hook some callback is registered for (hooks.go)
			} else if k == "" && a.proj != nil && i+1 < len(t) && t[i+1].op("(") && t[i].Kind == Ident &&
				(a.proj.declaredElsewhere(a.lang(), t[i].Text, a.file) || a.proj.importedRelative(a.file, t, i)) {
				found = true // may call into another file of the project (types are known only later)
			}
		}
	}
	walkToks(tree, 0, look)
	if !found {
		// $c = new C(); $c->m($x) in the file's top-level code (varClasses reads
		// the functions only)
		for _, k := range sc.ff.topCalls(tree) {
			if a.relevant(k) {
				found = true
				break
			}
		}
	}
	if a.proj != nil {
		// and inside the file's functions, for calls into other files, in a fixed
		// order: what relevant() reads first stays the same. No test pins this
		// yet (TestProjectEvictionOrderFixed pins the walk change in relevance.go);
		// one comparing the cut list can come once cut causes are recorded.
		for _, k := range keys {
			for _, fi := range sc.funcs[k] {
				if !found {
					walkToks(fi.f.body, 0, look)
				}
			}
		}
	} else if a.php && len(a.hooks) > 0 {
		// a file on its own: apply_filters / do_action inside its functions
		// call the callbacks the file registers (hooks.go)
		for _, k := range keys {
			for _, fi := range sc.funcs[k] {
				walkToks(fi.f.body, 0, func(t []Token) {
					for i := 0; i < len(t) && !found; i++ {
						found = a.hookAt(t, i)
					}
				})
			}
		}
	}
	return found
}

// returnsUnknown reports whether input a function passes on comes back only
// through calls the analysis does not know ($p = get_post($id); return $p):
// it is a guess, as with the call written out. It follows the data: the body is
// read once with the parameters tainted and the rule's sources off, and the
// return value is a guess unless it carries a parameter as is.
func (a *analysis) returnsUnknown(key string) bool {
	sc := a.sc
	switch sc.retUnk[key] {
	case 1:
		return true
	case 2:
		return false
	}
	sc.retUnk[key] = 1
	for _, fi := range sc.funcs[key] {
		x := &analysis{r: a.r, php: a.php, py: a.py, js: a.js, b: a.b, kw: a.kw, seen: map[loc]bool{}, sc: sc,
			summ: &summRun{lines: map[loc]bool{}, emb: map[loc]bool{}}, noSrc: true, cls: fi.f.class, parent: fi.f.parent, fname: fi.f.name,
			file: a.file, proj: a.proj, ftoks: a.ftoks, fflags: a.fflags, rdefs: a.rdefs, hprops: a.hprops, rcls: a.rcls, ifacts: a.ifacts}
		st := state{}
		for _, p := range fi.params {
			if p != "" {
				st[p] = entry{taint: true}
			}
		}
		x.block(fi.f.body, st)
		if x.summ.ret.taint && !x.summ.ret.weak {
			sc.retUnk[key] = 2
		}
	}
	if a.b.hit {
		// The asker's budget ran out reading the body: what it found is not
		// all there is, and another asker, with budget left, would read it all.
		// Not kept, so that one does.
		delete(sc.retUnk, key)
		return true
	}
	return sc.retUnk[key] == 1
}

// relevant reports whether a function can matter to the rule: its body holds
// one of the rule's sources, sinks or sanitizers (or a number conversion, or a
// return of a string constant: safe_next() returning '/'), or
// it calls, directly or not, a function of the file that does. The others keep
// the default (the result carries any argument's input), which spares
// analysing every function of a large file for every rule. It is worked out for
// all functions at once: each body is read once, and relevance goes back along
// the call graph to the callers.
// relevant reports whether the function key of a's file matters to the rule
// (relevance.go).
func (a *analysis) relevant(key string) bool {
	if key == "" {
		return false
	}
	return a.reach(relNode{a.file, key})
}

func (a *analysis) toksRelevant(t []Token) bool {
	if !a.b.charge(len(t)) {
		return true
	}
	if len(t) > 1 && t[0].word("return") { // a validator: return in_array($c, $cols, true);
		for _, tk := range t[1:] {
			if tk.Kind == Ident && checkWords[tk.Text] {
				return true
			}
		}
	}
	if len(t) > 1 && t[0].word("return") {
		r := t[1:]
		if r[len(r)-1].op(";") {
			r = r[:len(r)-1]
		}
		if r = stripParens(r); len(r) == 1 && r[0].Kind == Str && len(r[0].Parts) == 0 {
			return true // return '/': a helper that may give back a constant instead of its argument
		}
	}
	for i := range t {
		if t[i].Kind == Ident && i+1 < len(t) && t[i+1].op("(") && numericFuncs[a.lang()][t[i].Text] ||
			a.php && t[i].op("(") && i+2 < len(t) && t[i+2].op(")") && numericCasts[strings.ToLower(t[i+1].Text)] {
			return true // a helper that returns a number: its summary makes the result clean
		}
		for _, ps := range [][]*pat{a.r.sinks, a.r.sources, a.r.sanitizers} {
			for _, p := range ps {
				if p.text == nil && p.at(t, i, false) {
					return true
				}
			}
		}
		if t[i].Kind == Str {
			for _, ps := range [][]*pat{a.r.textSinks, a.r.textSources} {
				for _, p := range ps {
					if p.text.MatchString(t[i].Text) {
						return true
					}
				}
			}
		}
	}
	return false
}

// checkWords are calls a validator's return is commonly made of.
var checkWords = words("in_array array_key_exists preg_match ctype_digit ctype_alnum ctype_alpha is_numeric filter_var " +
	"fullmatch match includes has test startsWith")

// summarize adds what fi does to s.
func (a *analysis) summarize(key string, fi *fnInfo, s *summary) {
	if s.params == nil {
		s.params = fi.params
	}
	s.rest = s.rest || fi.rest
	n := min(len(fi.params), maxSumParams)
	if len(fi.params) > maxSumParams {
		a.b.tooDeepFor(CutParams) // more parameters than a summary tracks: the rest count as passed on (callVal)
		a.sc.capped = true
	}
	run := func(mask uint64, sources bool) *summRun {
		st := state{}
		for i := 0; i < n; i++ {
			if p := fi.params[i]; p != "" && mask&(1<<i) != 0 {
				st[p] = entry{taint: true}
			}
		}
		return a.runBody(fi, st, sources)
	}
	// With the rule's sources and no parameter: input of its own. Only input
	// returned as is counts (sanitize_locale_name($_GET['l']) is left out, as it
	// was before calls were followed).
	// Worked out only where it may be true: the function returns a value, and
	// a source of the rule, or a call the graph does not resolve, is reached
	// from it. With checkSkips the skipped run is made anyway and must agree.
	addCalls := func(r *summRun, bit uint64) {
		for nk := range r.pcall {
			n, k := nk[0], nk[1]
			if bit == 0 {
				if s.pcallSrc == nil {
					s.pcallSrc = map[int][]bool{}
				}
				for len(s.pcallSrc[n]) <= k {
					s.pcallSrc[n] = append(s.pcallSrc[n], false)
				}
				s.pcallSrc[n][k] = true
				continue
			}
			if s.pcall == nil {
				s.pcall = map[int][]uint64{}
			}
			for len(s.pcall[n]) <= k {
				s.pcall[n] = append(s.pcall[n], 0)
			}
			s.pcall[n][k] |= bit
		}
	}
	// A function calling its parameter makes the sources run too, returning a
	// value or not: input of its own it gives the callable (pcallSrc) is what
	// the caller's closure gets.
	if returns, calls := a.mayReturnInput(key, fi), callsParam(fi); returns || calls {
		base := run(0, true)
		if returns && base.ret.taint && !base.ret.weak {
			s.retSrc = true
		}
		if returns {
			s.addFields(base, 0, -1)
		}
		addCalls(base, 0)
	} else if checkSkips {
		if base := run(0, true); base.ret.taint && !base.ret.weak || len(base.pcall) > 0 {
			panic(fmt.Sprintf("engine: skipped the sources run of %s (%s, rule %s), which returns input or gives it to a callable", key, a.file, a.r.rule.ID))
		}
	}
	if n == 0 || a.b.hit {
		return
	}
	// A validator: every return that can be true checks the value the
	// parameter was given (return in_array($column, $columns, true);), so a
	// true result means the argument passed it. With every parameter tainted,
	// a check against a list another parameter brings does not count: such a
	// function validates only where the call passes clean other arguments
	// (condChecks).
	validates := func(r *summRun, i int) bool {
		ok := fi.params[i] != "" && len(r.checks) > 0
		for _, c := range r.checks {
			ok = ok && c[fi.params[i]]
		}
		return ok
	}
	// With the sources off, whatever reaches a sink or the return came from a parameter.
	all := run(1<<n-1, false)
	for i := 0; i < n; i++ {
		if validates(all, i) {
			s.checks |= 1 << i
		}
	}
	lib := a.sc != nil && a.sc.lib
	var composed, flat map[string]bool
	if lib {
		var nested, moved, copied map[string]bool
		composed, flat, nested, moved, copied = a.libComposed(fi)
		for i, p := range fi.params {
			if i < maxSumParams && copied[p] && !moved[p] {
				// Copied key by key into the object it returns (libCopied): the
				// result carries its input, as it is.
				s.ret |= 1 << i
			}
			if i < maxSumParams && moved[p] {
				// Assigned to or iterated over: what it holds at the return is
				// not followed, so the result may build it into a string.
				s.ret |= 1 << i
				s.retEmb |= 1 << i
			}
			if i < maxSumParams && nested[p] {
				// A function declared in it names the parameter: the runs do not
				// follow it there, so its result is what the default for a function
				// without a summary makes it (the argument, weak).
				s.ret |= 1 << i
				s.retWeak |= 1 << i
			}
		}
	}
	if len(all.lines) == 0 && !all.ret.taint && len(all.checks) == 0 && len(all.pcall) == 0 {
		return
	}
	read := paramsRead(fi)
	var none *summRun // the run with no parameter given input
	for i := 0; i < n && !a.b.hit; i++ {
		if fi.params[i] == "" {
			continue
		}
		var r *summRun
		if read != nil && !read[fi.params[i]] {
			// A parameter the body never reads changes nothing: its run is the
			// run with no parameter given input, made once for all of them. That
			// run need not be empty: a call that returns input of its own
			// (callVal) carries it with the sources off too.
			if none == nil {
				none = run(0, false)
			}
			r = none
			if checkSkips {
				if o := run(1<<i, false); !sameRun(o, none) || validates(o, i) != validates(none, i) {
					panic(fmt.Sprintf("engine: the run of unread parameter %s of %s (%s, rule %s) differs from the run with no parameter", fi.params[i], key, a.file, a.r.rule.ID))
				}
			}
		} else {
			r = run(1<<i, false)
			addCalls(r, 1<<i)
		}
		if s.checks&(1<<i) == 0 && validates(r, i) {
			s.condChecks |= 1 << i
		}
		if a.r.leading && len(r.lines) > 0 {
			st := state{fi.params[i]: entry{taint: true, pre: true}}
			if pr := a.runBody(fi, st, false); len(pr.lines) == 0 {
				s.sinkPre |= 1 << i
			}
		}
		if a.r.notArray && len(r.lines) > 0 {
			st := state{fi.params[i]: entry{taint: true, arr: true}}
			if pr := a.runBody(fi, st, false); len(pr.lines) == 0 {
				s.sinkArr |= 1 << i // as at the sink: maybe_unserialize() of an array
			}
		}
		for l := range r.lines {
			for len(s.sink) <= i {
				s.sink = append(s.sink, nil)
			}
			if !slices.Contains(s.sink[i], l) {
				s.sink[i] = append(s.sink[i], l)
			}
			if r.emb[l] {
				s.sinkEmb |= 1 << i
			}
		}
		slices.SortFunc(s.sinkOf(i), func(x, y loc) int {
			if x.path != y.path {
				return strings.Compare(x.path, y.path)
			}
			return x.line - y.line
		})
		if !r.ret.taint && r.ret.stop != 0 {
			for len(s.retStop) <= i {
				s.retStop = append(s.retStop, 0)
			}
			s.retStop[i] = r.ret.stop
		}
		s.addFields(r, 1<<i, i)
		if r.ret.taint {
			s.ret |= 1 << i
			if r.ret.weak {
				s.retWeak |= 1 << i
			}
			if lib && !composed[fi.params[i]] && flat[fi.params[i]] {
				s.retFlat |= 1 << i // only looked up with (libFlat): see callVal
			}
			if r.ret.emb && (!lib || composed[fi.params[i]]) {
				s.retEmb |= 1 << i // library mode: only a return that builds it into a string (libemb.go)
			}
		}
	}
}

// sameRun reports whether two summary runs found the same.
func sameRun(x, y *summRun) bool {
	return maps.Equal(x.lines, y.lines) && maps.Equal(x.emb, y.emb) && x.ret.taint == y.ret.taint &&
		x.ret.weak == y.ret.weak && x.ret.emb == y.ret.emb &&
		slices.EqualFunc(x.checks, y.checks, func(p, q map[string]bool) bool { return maps.Equal(p, q) })
}

// runBody analyses the body of fi from st, with the rule's sources on or off.
func (a *analysis) runBody(fi *fnInfo, st state, sources bool) *summRun {
	x := &analysis{r: a.r, php: a.php, py: a.py, js: a.js, b: a.b, kw: a.kw, seen: map[loc]bool{}, sc: a.sc, defs: a.defs,
		summ: &summRun{lines: map[loc]bool{}, emb: map[loc]bool{}}, noSrc: !sources, cls: fi.f.class, parent: fi.f.parent, fname: fi.f.name,
		file: a.file, proj: a.proj, ftoks: a.ftoks, fflags: a.fflags, rdefs: a.rdefs, hprops: a.hprops, rcls: a.rcls, ifacts: a.ifacts, nest: a.nest, heights: a.heights}
	x.paramTypes(fi.f)
	x.curParams = fi.params
	x.curMoved = paramsMoved(fi.f.body, fi.params)
	x.curUnset = unsetParams(fi.f.body, fi.params)
	for _, p := range fi.params {
		if e, ok := st[p]; ok && e.taint {
			if x.curGiven == nil {
				x.curGiven = map[string]bool{}
			}
			x.curGiven[p] = true
		}
	}
	x.summ.pcall = map[[2]int]bool{}
	a.sc.runs++
	x.block(fi.f.body, st)
	return x.summ
}

// partialArg reads an argument that is a plain variable of which only some
// literal keys carry input ($q['category'] = $request['category']; f($q)): the
// entries under the variable, keyed by their path below it ("" for the
// variable itself). nil for anything else, the summary then standing for the
// whole parameter.
func partialArg(st state, arg []Token) map[string]entry {
	if len(arg) != 1 || arg[0].Kind != Var && arg[0].Kind != Ident {
		return nil
	}
	v := arg[0].Text
	if e, ok := st[v]; ok && e.taint && !e.keys {
		return nil
	}
	sub, tainted := map[string]entry{}, false
	under := v + sepCh
	for k, e := range st {
		if !strings.HasPrefix(k, under) {
			continue
		}
		first, _, _ := strings.Cut(k[len(under):], sepCh)
		if !strings.HasPrefix(first, "[") || first == "[*]" {
			if e.taint {
				return nil // input under a member or an unknown index: the whole parameter
			}
			continue
		}
		sub[k[len(v):]] = e
		tainted = tainted || e.taint
	}
	if !tainted {
		return nil
	}
	if e, ok := st[v]; ok {
		sub[""] = e
	}
	return sub
}

// litKeysArg reads an argument that is a plain variable holding an array
// every key of which is a literal (litKeys): its entry, as the parameter's
// value in keyedSinks, so a foreach over the parameter reads its keys as no
// input there either ($this->each($u) after $u = ['db.host' => $_POST['h']]).
// As at a foreach of the caller, the mark holds only where the analysis sees
// every write of the variable (litKeysSure: no fill(&$u), extract(), $$k...).
// nil for anything else: the summary for the whole parameter then stands.
func (a *analysis) litKeysArg(st state, arg []Token) map[string]entry {
	if len(arg) != 1 || arg[0].Kind != Var || !a.litKeysSure(arg) {
		return nil
	}
	if e, ok := st[arg[0].Text]; ok && e.taint && e.litKeys {
		return map[string]entry{"": e}
	}
	return nil
}

// keyedSinks returns the sinks parameter p of the function called at t[i]
// reaches when its argument carries input only under the keys of sub: so
// wp_get_abilities($args) given $args['category'] from the request does not
// reach call_user_func($args['item_include_callback']). ok is false when it
// was not worked out (another file's function in a cycle being settled, the
// clock): the whole-parameter summary then stands.
func (a *analysis) keyedSinks(t []Token, i int, key string, p int, sub map[string]entry) (lines []loc, ok bool) {
	x, name := a, key
	if key == "" {
		if a.proj == nil {
			return nil, false
		}
		c, ok := a.callee(t, i)
		if !ok {
			return nil, false
		}
		f, n := a.proj.resolve(a, c)
		if f == "" {
			return nil, false
		}
		if x, name = a.proj.analysisFor(a, f), n; x == nil {
			return nil, false
		}
	}
	sc := x.sc
	if sc == nil || len(sc.funcs[name]) == 0 || sc.busy[name] {
		return nil, false
	}
	parts := make([]string, 0, len(sub))
	for k, e := range sub {
		parts = append(parts, fmt.Sprintf("%s=%v", k, e))
	}
	slices.Sort(parts)
	ck := name + "\x00" + strconv.Itoa(p) + "\x00" + strings.Join(parts, "\x00")
	s, done := sc.keyed[ck]
	if !done {
		for _, fi := range sc.funcs[name] {
			if p >= len(fi.params) || p >= maxSumParams || fi.params[p] == "" {
				return nil, false
			}
		}
		sc.busy[name] = true
		got := map[loc]bool{}
		capped, keep, height, cost := x.own(func(y *analysis) {
			for _, fi := range sc.funcs[name] {
				st := state{}
				for k, e := range sub {
					st[fi.params[p]+k] = e
				}
				for l := range y.runBody(fi, st, false).lines {
					got[l] = true
				}
			}
		})
		delete(sc.busy, name)
		if !keep {
			return nil, false
		}
		id := x.file + "\x00keyed\x00" + ck
		if x.proj != nil {
			cost = x.proj.firstCost(x.r.rule.ID, id, sc.lib, cost)
		}
		s = &summary{capped: capped, capCut: x.sumCut, height: height, cost: cost, id: id}
		for l := range got {
			s.sink = append(s.sink, []loc{l})
		}
		slices.SortFunc(s.sink, func(u, w []loc) int {
			if u[0].path != w[0].path {
				return strings.Compare(u[0].path, w[0].path)
			}
			return u[0].line - w[0].line
		})
		sc.keyed[ck] = s
	}
	a.used(s)
	for _, l := range s.sink {
		lines = append(lines, l[0])
	}
	return lines, true
}

// checkSkips (SHENTU_CHECK_SKIPS=1) makes every summary run the analysis
// skips as unneeded anyway and panics where it would have found something:
// for tests and CI, never for a scan.
var checkSkips = os.Getenv("SHENTU_CHECK_SKIPS") != ""

// mayReturnInput reports whether the function key may return input of its
// own: it returns a value (return with one, yield, an arrow's expression) and
// what may bring input in is reached from it (reachSource).
func (a *analysis) mayReturnInput(key string, fi *fnInfo) bool {
	if !returnsValue(fi.f.body, 0) {
		return false
	}
	return a.reachSource(relNode{a.file, key})
}

// paramsRead returns the names the body of fi reads, its function literals
// and string interpolations included, or nil where every parameter must count
// as read: code nested too deep to read, or a way of reading parameters
// without naming them (func_get_args, compact, get_defined_vars, extract,
// $$name, arguments, locals, vars, eval).
func paramsRead(fi *fnInfo) map[string]bool {
	set := map[string]bool{}
	if !walkAll(fi.f.body, 0, func(t []Token) {
		nameSet(t, set)
		for i, tk := range t {
			if tk.Kind == Var && (tk.Text == "$" || strings.HasPrefix(tk.Text, "$$")) || tk.op("$") && i+1 < len(t) {
				set["$$"] = true
			}
		}
	}) {
		return nil
	}
	for _, w := range []string{"$$", "func_get_args", "func_get_arg", "compact", "get_defined_vars", "extract", "arguments", "locals", "vars", "eval"} {
		if set[w] {
			return nil
		}
	}
	return set
}

// returnsValue reports whether a body returns or yields a value, its function
// literals included (counted, as they may be called inline).
func returnsValue(ss []*stmt, depth int) bool {
	if depth > maxNest {
		return len(ss) > 0
	}
	for _, s := range ss {
		for i, tk := range s.toks {
			if tk.Kind == Ident && (tk.Text == "yield" || tk.Text == "return" && i+1 < len(s.toks) && !s.toks[i+1].op(";")) {
				return true
			}
		}
		for _, fn := range s.funcs {
			if returnsValue(fn.body, depth+1) {
				return true
			}
		}
		if s.fn != nil && s.fn.name == "" && returnsValue(s.fn.body, depth+1) {
			return true
		}
		for _, b := range [][]*stmt{s.body, s.els, s.orelse} {
			if returnsValue(b, depth+1) {
				return true
			}
		}
		for _, h := range s.handlers {
			if returnsValue(h, depth+1) {
				return true
			}
		}
		for _, c := range s.cases {
			if returnsValue(c, depth+1) {
				return true
			}
		}
	}
	return false
}

// callArgs returns the arguments of the call whose "(" is at open.
func callArgs(t []Token, open int) [][]Token {
	c := closeOf(t, open)
	if c <= open {
		return nil
	}
	return splitTop(inside(t, open, c), isComma)
}

// argIndex maps a call's arguments to the callee's parameters: by position, or
// by name for PHP named (q: $x) and Python keyword (q=x) arguments. anyParam
// marks an argument that may land in any parameter (a spread, *args, and every
// argument after one); noParam one that reaches none (a name the callee does
// not declare, a position past its parameters).
func (a *analysis) argIndex(s *summary, args [][]Token) []int {
	out := make([]int, len(args))
	pos, spread := 0, false
	for k, arg := range args {
		out[k] = noParam
		switch {
		case len(arg) > 0 && (arg[0].op("...") || arg[0].op("*")):
			spread = true
			out[k] = anyParam
		case len(arg) > 0 && arg[0].op("**"):
			out[k] = anyParam
		case len(arg) > 1 && arg[0].Kind == Ident && (a.php && arg[1].op(":") || a.py && arg[1].op("=")):
			name := arg[0].Text
			if a.php {
				name = "$" + name
			}
			if i := slices.Index(s.params, name); i >= 0 && i < maxSumParams {
				out[k] = i
			} else if s.rest {
				out[k] = anyParam
			}
		case spread:
			out[k] = anyParam
		default:
			switch {
			case pos < len(s.params) && pos < maxSumParams:
				out[k] = pos
			case s.rest || pos >= maxSumParams:
				out[k] = anyParam
			}
			pos++
		}
	}
	return out
}

const (
	noParam  = -1
	anyParam = -2
)

// callVal is the value of a call to a summarised function. An argument that
// may land in any parameter counts as passed on, as for an unknown function.
func (a *analysis) callVal(st state, s *summary, args [][]Token) val {
	v := val{taint: s.retSrc}
	for k, i := range a.argIndex(s, args) {
		if i >= 0 && s.ret&(1<<i) == 0 && i < len(s.retStop) && s.retStop[i] != 0 && v.stop == 0 {
			if av, ok := a.peek(st, args[k]); ok && av.taint {
				v.stop = s.retStop[i] // the input given was made clean inside
			}
		}
		if i >= 0 && s.ret&(1<<i) == 0 || i == noParam {
			continue
		}
		av := a.argVal(st, args[k], false)
		if !av.taint {
			continue
		}
		weak, emb := av.weak, av.emb
		if i >= 0 {
			weak = weak || s.retWeak&(1<<i) != 0
			emb = emb || s.retEmb&(1<<i) != 0
			if s.retFlat&(1<<i) != 0 {
				// Library mode: the helper only looks something up with the argument
				// (libFlat). What it returns is not the argument's text, so
				// a string the caller built the argument from does not make it embedded;
				// and in a parameter run it holds the input as the default for a function
				// without a summary does. A sources run keeps it: a request accessor's
				// input (retSrc) goes through such helpers as before.
				emb = s.retEmb&(1<<i) != 0
				weak = weak || a.summ != nil && a.noSrc
			}
		}
		v.weak = weakOf(v.taint, v.weak, true, weak)
		v.taint, v.emb = true, v.emb || emb
	}
	return v
}

// callSinks reports the sinks a call reaches through the callee's parameters.
// jsonResponders send their argument as JSON and end the request.
var jsonResponders = map[string]bool{"wp_send_json": true, "wp_send_json_error": true, "wp_send_json_success": true}

func (a *analysis) callSinks(st state, t []Token) {
	if a.sc == nil && a.proj == nil {
		return
	}
	for i := 0; i+1 < len(t); i++ {
		s := a.callSummary(t, i, a.calleeKey(t, i))
		if s == nil || !s.reachesSink() {
			continue
		}
		if a.directSinkReported(t, i) {
			continue // wp_redirect($_GET['ref']) reported as the rule's sink: the header() inside wp_redirect is the same flow again
		}
		// A JSON responder the rule lists as a sanitizer does not take its
		// arguments into its body's sinks: wp_send_json echoes, but as JSON, then
		// ends the request. Other sanitizer names (e, count) still do, so a helper
		// of the code base that only shares the name is followed as before.
		if jsonResponders[t[i].Text] {
			if _, _, _, ok := a.sanitizerAt(st, t, i); ok {
				continue
			}
		}
		if a.nonced(st) {
			continue // as at a sink: after a nonce check the request is the site's own (context.go)
		}
		key := a.calleeKey(t, i)
		args := callArgs(t, i+1)
		for k, p := range a.argIndex(s, args) {
			if p == noParam {
				continue
			}
			// Only input that did not come through an unknown call crosses into
			// another function's sinks: get_post($_GET['id']) is not the input.
			// In library mode the parameter may be embedded inside the callee.
			v := a.argVal(st, args[k], false)
			if !v.taint && v.stop != 0 && a.summ == nil {
				for q := range s.sink {
					if p < 0 || q == p {
						for _, l := range s.sink[q] {
							a.evidence(l, v.stop) // the input reaches these sinks only as made clean
						}
					}
				}
			}
			if !v.taint || v.weak {
				continue
			}
			for q := range s.sink {
				if p >= 0 && q != p || len(s.sink[q]) == 0 {
					continue
				}
				if s.sinkPre&(1<<q) != 0 && a.fixedStart(st, args[k]) {
					continue // as at the sink: a fixed start, then the input
				}
				if s.sinkArr&(1<<q) != 0 && v.arr {
					continue // the callee's sinks take no array, and this is one
				}
				lines := s.sink[q]
				sub := partialArg(st, args[k])
				if sub == nil && a.php {
					sub = a.litKeysArg(st, args[k])
				}
				if p >= 0 && sub != nil {
					if kl, ok := a.keyedSinks(t, i, key, p, sub); ok {
						lines = kl
					}
				}
				if emb := v.emb || s.sinkEmb&(1<<q) != 0; !a.lib || emb {
					a.viaAt = loc{a.file, t[i].Line}
					for _, l := range lines {
						a.reportSink(l, emb)
					}
					a.viaAt = loc{}
				}
			}
		}
	}
}

// directSinkReported reports whether the call at t[i] is itself a sink of the
// rule, by name (not a member sink, which yields to the project's own method in
// sinkWith), and was reported at its line in this pass: the callee's sinks of
// the same rule then hold the same input again. A callee sink of another rule
// is another rule's summary and still reports.
func (a *analysis) directSinkReported(t []Token, i int) bool {
	for _, s := range a.r.sinks {
		if s.text == nil && !s.member && s.at(t, i, true) {
			l := loc{a.file, t[i].Line}
			if a.summ != nil {
				return a.summ.lines[l]
			}
			return a.seen[l]
		}
	}
	return false
}

// libParams taints the parameters of a public function in library mode.
func (a *analysis) libParams(f *fn, x state) {
	if !a.lib || !f.public || f.name == "" {
		return
	}
	fi := paramInfo(f, a.lang())
	for i, p := range fi.params {
		if p != "" && !fi.numeric[i] {
			x[p] = entry{taint: true}
		}
	}
}
