package engine

import (
	"sort"
	"strconv"
	"strings"
)

// WordPress hooks: apply_filters('h', $v, ...) and do_action('h', ...) call
// every callback add_filter('h', cb) or add_action('h', cb) registered, with
// the arguments after the hook name (as many as the registration's
// accepted_args, 1 by default). A callback named by a function or method
// ('cb', 'C::m', [C::class, 'm'], ['C', 'm'], [$this, 'm'] inside class C) is
// followed as call_user_func would be, in this file or another of the project.
// A hook name that is not a literal, a closure given in place, and a callback
// held in a variable are not followed.

// hookRef is one registration: the hook, the callback (Class "" for a
// function) and how many arguments it takes (0: not a literal, so all).
type hookRef struct {
	Hook  string `json:"h"`
	Class string `json:"c,omitempty"`
	Func  string `json:"f"`
	Args  int    `json:"a"`
}

var hookRegister = map[string]bool{"add_filter": true, "add_action": true}
var hookCall = map[string]bool{"apply_filters": true, "do_action": true}

// hookRefs lists the registrations of a PHP file whose hook is a literal and
// whose callback is named.
func hookRefs(tree []*stmt) []hookRef {
	var out []hookRef
	var walk func(ss []*stmt, cls string, depth int)
	walk = func(ss []*stmt, cls string, depth int) {
		if depth > maxNest {
			return
		}
		for _, s := range ss {
			out = append(out, hookRegs(s.toks, cls)...)
			for _, f := range s.funcs {
				walk(f.body, cls, depth+1) // a closure sees the class it is written in ($this)
			}
			if s.fn != nil {
				c := cls
				if s.fn.name != "" {
					c = s.fn.class
				}
				walk(s.fn.body, c, depth+1)
			}
			walk(s.body, cls, depth+1)
			walk(s.els, cls, depth+1)
			walk(s.orelse, cls, depth+1)
			for _, h := range s.handlers {
				walk(h, cls, depth+1)
			}
			for _, c := range s.cases {
				walk(c, cls, depth+1)
			}
		}
	}
	walk(tree, "", 0)
	return out
}

// hookRegs reads the registrations in one statement's tokens; cls is the class
// the statement is written in, for [$this, 'm'].
func hookRegs(t []Token, cls string) []hookRef {
	var out []hookRef
	for i := 0; i+1 < len(t); i++ {
		if t[i].Kind != Ident || !t[i+1].op("(") || !hookRegister[strings.ToLower(t[i].Text)] || i > 0 && (memberOp(true, t[i-1]) || t[i-1].op("::")) {
			continue
		}
		args := callArgs(t, i+1)
		hook, ok := hookName(args)
		if !ok || len(args) < 2 {
			continue
		}
		c, f, ok := hookCallback(args[1], cls)
		if !ok {
			continue
		}
		n := 1
		if len(args) > 3 {
			n = 0
			if len(args[3]) == 1 && args[3][0].Kind == Num {
				if v, err := strconv.Atoi(args[3][0].Text); err == nil && v >= 0 {
					n = v
				}
			}
		}
		out = append(out, hookRef{Hook: hook, Class: c, Func: f, Args: n})
	}
	return out
}

// hookName is the literal hook name a registration or a call starts with.
func hookName(args [][]Token) (string, bool) {
	if len(args) == 0 || len(args[0]) != 1 || args[0][0].Kind != Str || len(args[0][0].Parts) != 0 || args[0][0].Text == "" {
		return "", false
	}
	return args[0][0].Text, true
}

// hookCallback reads a named callback: the class ("" for a function) and the
// function or method name.
func hookCallback(arg []Token, cls string) (string, string, bool) {
	call := callableCall(arg)
	if call == nil {
		return "", "", false
	}
	switch {
	case len(call) == 3 && call[0].Kind == Ident:
		return "", call[0].Text, true
	case len(call) == 5 && call[0].Kind == Var && call[0].Text == "$this" && cls != "":
		return cls, call[2].Text, true
	case len(call) == 5 && call[0].Kind == Ident && call[1].op("::"):
		return strings.TrimPrefix(call[0].Text, `\`), call[2].Text, true
	}
	return "", "", false
}

// callable is the registration's callback as a callable value for
// passCallable: 'f' or ['C', 'm'].
func (h hookRef) callable() []Token {
	str := func(s string) Token { return Token{Kind: Str, Text: s} }
	if h.Class == "" {
		return []Token{str(h.Func)}
	}
	return []Token{{Kind: Op, Text: "["}, str(h.Class), {Kind: Op, Text: ","}, str(h.Func), {Kind: Op, Text: "]"}}
}

// hooksFor returns the registrations of hook in this file and, in a project,
// in its other PHP files: this file's first, then the others by path.
func (a *analysis) hooksFor(hook string) []hookRef {
	var out []hookRef
	for _, h := range a.hooks {
		if h.Hook == hook {
			out = append(out, h)
		}
	}
	if a.proj == nil {
		return out
	}
	var paths []string
	for p, fi := range a.proj.files {
		if p != a.file && fi.Lang == "php" && len(fi.Hooks) > 0 {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		for _, h := range a.proj.files[p].Hooks {
			if h.Hook == hook {
				out = append(out, h)
			}
		}
	}
	return out
}

// hookCalls follows apply_filters / do_action at t[i] into the callbacks
// registered for its hook (passCallable), the input of its arguments given in
// their places.
func (a *analysis) hookCalls(st state, t []Token, i int, funcs []*fn, out map[*fn][]*paramSeed) map[*fn][]*paramSeed {
	args := callArgs(t, i+1)
	hook, ok := hookName(args)
	if !ok || len(args) < 2 {
		return out
	}
	seed := func(k int) val {
		if k+1 < len(args) {
			return a.expr(st, args[k+1], false)
		}
		return val{}
	}
	for _, h := range a.hooksFor(hook) {
		width := len(args) - 1
		if h.Args > 0 && h.Args < width {
			width = h.Args
		}
		cb := h.callable()
		if h.Class != "" && strings.EqualFold(h.Class, a.cls) {
			// the class the apply site's method belongs to: [$this, 'm'], so the
			// method is found as this object's (an instance method by its class
			// name is not)
			cb = []Token{{Kind: Op, Text: "["}, {Kind: Var, Text: "$this"}, {Kind: Op, Text: ","}, {Kind: Str, Text: h.Func}, {Kind: Op, Text: "]"}}
		}
		out = a.passCallable(st, cb, funcs, seed, width, false, out)
	}
	return out
}

// hookAt reports whether t[i] calls apply_filters or do_action with a literal
// hook name some registration names.
func (a *analysis) hookAt(t []Token, i int) bool {
	if i+1 >= len(t) || t[i].Kind != Ident || !t[i+1].op("(") || !hookCall[strings.ToLower(t[i].Text)] || i > 0 && (memberOp(true, t[i-1]) || t[i-1].op("::")) {
		return false
	}
	hook, ok := hookName(callArgs(t, i+1))
	return ok && len(a.hooksFor(hook)) > 0
}
