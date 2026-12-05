package engine

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/nt-neil/shentu/rules"
)

// Route models (rules/routes, rules.Route) make the application's own
// functions that a framework calls with request data entry points: their
// parameters are input for every rule of the language, the way $_GET is,
// without each rule listing them. A file is checked for them once, before
// the rules run; a handler found is analyzed with those parameters tainted.

type croute struct {
	r        rules.Route
	applies  map[string]bool
	register []callName
	deco     []callName
	requires map[string]bool
	exclude  map[string]bool
	params   map[int]bool
}

// callName is a registering call or a decorator as a route model writes it:
// add_shortcode (a plain call), Route::get (that receiver), *.get (any).
type callName struct{ recv, name string }

func parseCallName(s string) callName {
	for _, sep := range []string{"::", "."} {
		if i := strings.LastIndex(s, sep); i > 0 {
			return callName{s[:i], s[i+len(sep):]}
		}
	}
	return callName{"", s}
}

// seed is what makes a function a handler: which of its parameters carry input.
type seed struct {
	params  map[int]bool    // by position from 1; nil: all
	names   map[string]bool // only these names (the path template); nil: any
	members []string        // only these members of each parameter
	exclude map[string]bool // a parameter declared with one of these words is no input
	bound   bool            // a parameter declared with a class type is no input (route model binding)
	route   *croute
}

// compileRoutes adds the route models to the engine: their handlers by
// language, and their sources to every rule of the language.
func (e *Engine) compileRoutes(rs []rules.Route) error {
	for _, r := range rs {
		c := &croute{r: r, requires: map[string]bool{}, exclude: map[string]bool{}, applies: map[string]bool{}}
		for _, s := range r.Applies {
			c.applies[s] = true
		}
		for _, n := range r.Register {
			c.register = append(c.register, parseCallName(n))
		}
		for _, n := range r.Decorator {
			c.deco = append(c.deco, parseCallName(n))
		}
		for _, w := range r.Requires {
			c.requires[w] = true
		}
		for _, w := range r.Exclude {
			c.exclude[w] = true
		}
		if len(r.Params) > 0 {
			c.params = map[int]bool{}
			for _, p := range r.Params {
				c.params[p] = true
			}
		}
		for _, raw := range r.Clears {
			p, err := compilePattern(r.Lang, raw, false)
			if err != nil {
				return err
			}
			for _, cr := range e.byLang[r.Lang] {
				if slices.Contains(r.ClearsFor, cr.rule.Class) {
					cr.sanitizers = append(cr.sanitizers, p)
				}
			}
		}
		for _, raw := range r.Sources {
			p, err := compilePattern(r.Lang, raw, false)
			if err != nil {
				return err
			}
			for _, cr := range e.byLang[r.Lang] {
				if c.takes(cr) { // not a rule without sources (a weak cipher reports its sink alone), nor one for a password field
					cr.sources = append(cr.sources, p)
					if len(r.InClasses) > 0 {
						if cr.srcScope == nil {
							cr.srcScope = map[*pat][]string{}
						}
						cr.srcScope[p] = r.InClasses // Elementor's $this->get_settings(): in a widget or a dynamic tag only
					}
					if r.ThisOnly {
						if cr.srcThis == nil {
							cr.srcThis = map[*pat]bool{}
						}
						cr.srcThis[p] = true
					}
				}
			}
		}
		if len(c.register) > 0 || len(c.deco) > 0 || r.Extends != "" || r.Declares() {
			e.routes[r.Lang] = append(e.routes[r.Lang], c)
			e.routeByID[r.ID] = c
		}
	}
	return nil
}

// takes reports whether a rule is one the model is for: a rule with sources,
// not all of them one field under a request root (Applies: req.body.password,
// $_POST['password']). A rule for one field of the request does not take every
// handler parameter; any other rule with sources does.
func (c *croute) takes(r *crule) bool {
	if slices.Contains(r.rule.RoutesNot, c.r.ID) {
		return false // this model's input is another rule's (routes_not)
	}
	if len(c.r.Classes) > 0 && !slices.Contains(c.r.Classes, r.rule.Class) {
		return false // the model is for rules of these classes only (an MCP tool's arguments: cmdi, sqli, code-eval)
	}
	if len(r.rule.RouteOnly) > 0 {
		return true // only the values route_only names (routeParams)
	}
	if r.rule.RouteInput != nil && !*r.rule.RouteInput {
		return false // the rule says so: only its own sources (route_input = false)
	}
	for _, s := range r.rule.Sources {
		if !c.field(s) {
			return true
		}
	}
	return false
}

// field reports whether a source is one field under a request root:
// root[...] ($_POST['pass), root.name or root->name (req.body.password,
// $request->password), or a method of the root given a field's name
// ($request->input('pass, request.form.get('password). A method taking
// no literal name ($request->input(, request.GET.get() is the input in general.
func (c *croute) field(s string) bool {
	for root := range c.applies {
		rest, ok := strings.CutPrefix(s, root)
		if !ok {
			continue
		}
		if strings.HasPrefix(rest, "[") {
			return true
		}
		for _, op := range []string{"->", "."} {
			if m, ok := strings.CutPrefix(rest, op); ok {
				name := strings.TrimLeftFunc(m, func(r rune) bool {
					return r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
				})
				if len(name) < len(m) && (name == "" || strings.HasPrefix(name, "('") || strings.HasPrefix(name, "(\"")) {
					return true
				}
			}
		}
	}
	return false
}

// handlers finds the functions of a file that the route models make entry points.
func (e *Engine) handlers(lang string, toks []Token, tree []*stmt, ff *fileFuncs, proj *Project) map[*fn]*seed {
	var rs, decl []*croute
	for _, c := range e.routes[lang] {
		if len(c.requires) == 0 || namesAny(toks, c.requires) || c.r.Declares() && proj != nil && proj.declUsed(c.r.ID) {
			rs = append(rs, c)
			if c.r.Declares() {
				decl = append(decl, c)
			}
		}
	}
	if len(rs) == 0 {
		return nil
	}
	out := map[*fn]*seed{}
	mark := func(c *croute, f *fn, template []Token) {
		if f == nil || out[f] != nil {
			return
		}
		sd := &seed{params: c.params, members: c.r.Members, exclude: c.exclude, bound: c.r.Bound, route: c}
		if c.r.Template {
			sd.names = templateNames(template)
		}
		out[f] = sd
	}
	php := lang == "php"
	var walk func(ss []*stmt, depth int)
	walk = func(ss []*stmt, depth int) {
		if depth > maxNest {
			return
		}
		var decos [][]Token
		for _, s := range ss {
			if s.kind == sSimple && len(s.toks) > 1 && s.toks[0].op("@") {
				decos = append(decos, s.toks[1:])
				continue
			}
			if s.fn != nil {
				for _, d := range decos {
					for _, c := range rs {
						if t, ok := matchDecorator(d, c.deco); ok {
							mark(c, s.fn, t)
						}
					}
				}
				for _, c := range rs {
					if c.r.Extends != "" && strings.EqualFold(s.fn.name, c.r.Method) && s.fn.class != "" &&
						strings.EqualFold(shortClass(s.fn.parent), shortClass(c.r.Extends)) {
						mark(c, s.fn, nil)
					}
				}
			}
			decos = nil
			e.registrations(php, s, rs, ff, mark)
			if len(decl) > 0 {
				declarations(s, decl, ff, mark)
			}
			for _, f := range s.funcs {
				walk(f.body, depth+1)
			}
			if s.fn != nil {
				walk(s.fn.body, depth+1)
			}
			walk(s.body, depth+1)
			walk(s.els, depth+1)
			walk(s.orelse, depth+1)
			for _, h := range s.handlers {
				walk(h, depth+1)
			}
			for _, c := range s.cases {
				walk(c, depth+1)
			}
		}
	}
	walk(tree, 0)
	if len(out) == 0 {
		return nil
	}
	return out
}

// registrations finds the calls in s that register a handler.
func (e *Engine) registrations(php bool, s *stmt, rs []*croute, ff *fileFuncs, mark func(*croute, *fn, []Token)) {
	t := s.toks
	for i := 0; i+1 < len(t); i++ {
		if t[i].Kind != Ident || !t[i+1].op("(") {
			continue
		}
		for _, c := range rs {
			if !callMatches(php, t, i, c.register) {
				continue
			}
			args := splitTop(inside(t, i+1, closeOf(t, i+1)), isComma)
			if c.r.Path && (len(args) == 0 || !pathLiteral(args[0])) {
				continue
			}
			if len(c.r.Hooks) > 0 && (len(args) == 0 || !hookLiteral(args[0], c.r.Hooks)) {
				continue
			}
			if len(c.r.FirstNames) > 0 && (len(args) == 0 || !firstName(args[0], c.r.FirstNames)) {
				continue
			}
			k := c.r.Handler - 1
			if c.r.Handler < 0 {
				k = len(args) - 1
			}
			if k < 0 || k >= len(args) {
				continue
			}
			hs := [][]Token{args[k]}
			if c.r.Key != "" {
				hs = routeKeyValues(args[k], c.r.Key)
			}
			var template []Token
			if len(args) > 0 {
				template = args[0]
			}
			for _, h := range hs {
				for _, f := range handlerFuncs(php, s, h, ff) {
					mark(c, f, template)
				}
			}
		}
	}
}

// declarations finds the handlers the declaration models (object_keys,
// class_members) see in s: an object literal in its tokens holding a key of
// each object_keys entry, the function under its object_handlers key; a class
// body (s's statements its methods) setting every class_members name, its
// class_methods.
func declarations(s *stmt, rs []*croute, ff *fileFuncs, mark func(*croute, *fn, []Token)) {
	t := s.toks
	for i := range t {
		if !t[i].op("{") {
			continue
		}
		end := closeOf(t, i)
		if end <= i {
			continue
		}
		keys := map[string][]Token{} // key → its value; a method shorthand's value is its Func token
		for _, el := range splitTop(t[i+1:end], isComma) {
			switch {
			case len(el) >= 3 && (el[0].Kind == Ident || el[0].Kind == Str) && el[1].op(":"):
				keys[el[0].Text] = el[2:]
			case len(el) == 1 && el[0].Kind == Func && el[0].Fn < len(s.funcs) && s.funcs[el[0].Fn].prop != "":
				keys[s.funcs[el[0].Fn].prop] = el
			case len(el) == 1 && el[0].Kind == Ident: // { name, handler }: the value is the variable of that name
				keys[el[0].Text] = el
			}
		}
		for _, c := range rs {
			if len(c.r.ObjectKeys) == 0 || !hasKeys(keys, c.r.ObjectKeys) {
				continue
			}
			for _, h := range c.r.ObjectHandlers {
				if v, ok := keys[h]; ok {
					for _, f := range handlerFuncs(false, s, v, ff) {
						mark(c, f, nil)
					}
				}
			}
		}
	}
	if s.kind != sBlock || !s.class {
		return
	}
	var methods []*fn
	arrows := map[string]*fn{} // run = async (p) => {...}: a field holding a function
	for _, b := range s.body {
		if b.kind == sFunc && b.fn != nil && b.fn.method && b.fn.class != "" {
			methods = append(methods, b.fn)
		}
		if t := fieldToks(b); len(t) == 3 && t[0].Kind == Ident && t[1].op("=") && t[2].Kind == Func && t[2].Fn < len(b.funcs) {
			arrows[t[0].Text] = b.funcs[t[2].Fn]
		}
	}
	for _, c := range rs {
		if len(c.r.ClassMembers) == 0 || !classSets(s.body, methods, c.r.ClassMembers) {
			continue
		}
		for _, f := range methods {
			if slices.Contains(c.r.ClassMethods, f.name) {
				mark(c, f, nil)
			}
		}
		for _, m := range c.r.ClassMethods {
			if f := arrows[m]; f != nil {
				mark(c, f, nil)
			}
		}
	}
}

// fieldToks is a class body statement's tokens without the modifiers before a
// field's name (static, and in a .js file TypeScript's, which a .ts file's
// lexing drops already).
func fieldToks(b *stmt) []Token {
	if b.kind != sSimple {
		return nil
	}
	t := b.toks
	for len(t) > 1 && t[0].Kind == Ident && fieldModifiers[t[0].Text] && t[1].Kind == Ident {
		t = t[1:]
	}
	return t
}

var fieldModifiers = words("static public private protected readonly declare override accessor")

// hasKeys reports whether keys holds a key of each entry of want ("a|b": a or b).
func hasKeys(keys map[string][]Token, want []string) bool {
	for _, w := range want {
		if !slices.ContainsFunc(strings.Split(w, "|"), func(k string) bool { _, ok := keys[k]; return ok }) {
			return false
		}
	}
	return true
}

// classSets reports whether a JavaScript class body sets every one of names
// ("a|b": a or b): a field (inputSchema = ...), a method or accessor of that
// name, or this.name = ... in a statement of its constructor's body.
func classSets(body []*stmt, methods []*fn, names []string) bool {
	set := map[string]bool{}
	for _, b := range body {
		if t := fieldToks(b); len(t) >= 2 && t[0].Kind == Ident && t[1].op("=") {
			set[t[0].Text] = true
		}
	}
	for _, f := range methods {
		set[f.name] = true
		if f.name != "constructor" {
			continue
		}
		for _, st := range f.body {
			t := st.toks
			for i := 0; i+3 < len(t); i++ {
				if t[i].word("this") && t[i+1].op(".") && t[i+2].Kind == Ident && t[i+3].op("=") {
					set[t[i+2].Text] = true
				}
			}
		}
	}
	for _, n := range names {
		if !slices.ContainsFunc(strings.Split(n, "|"), func(k string) bool { return set[k] }) {
			return false
		}
	}
	return true
}

// callMatches reports whether the call named at t[i] is one of names.
func callMatches(php bool, t []Token, i int, names []callName) bool {
	for _, n := range names {
		if t[i].Text != n.name && !(php && strings.EqualFold(t[i].Text, n.name)) { // PHP names ignore case
			continue
		}
		member := i > 0 && memberOp(php, t[i-1])
		switch {
		case n.recv == "":
			if !member {
				return true
			}
		case n.recv == "*":
			if member {
				return true
			}
		default:
			if member && i >= 2 && (strings.EqualFold(shortClass(t[i-2].Text), n.recv) || t[i-2].Text == n.recv) {
				return true
			}
		}
	}
	return false
}

// matchDecorator reports whether a decorator (the tokens after @) is one of
// names, and returns its first argument (the route's path).
func matchDecorator(d []Token, names []callName) ([]Token, bool) {
	j := 0
	for j+1 < len(d) && d[j].Kind == Ident && d[j+1].op(".") {
		j += 2
	}
	if j >= len(d) || d[j].Kind != Ident {
		return nil, false
	}
	recv := ""
	if j >= 2 {
		recv = d[j-2].Text
	}
	ok := false
	for _, n := range names {
		if d[j].Text == n.name && (n.recv == "*" && j >= 2 || n.recv == recv) {
			ok = true
		}
	}
	if !ok {
		return nil, false
	}
	if j+1 < len(d) && d[j+1].op("(") {
		if args := splitTop(inside(d, j+1, closeOf(d, j+1)), isComma); len(args) > 0 {
			return args[0], true
		}
	}
	return nil, true
}

// handlerFuncs resolves a handler argument to the file's functions: a
// function literal, a function's name ('cb', cb), 'Class::m', or a method
// as [$this, 'm'], array($obj, 'm'), [Foo::class, 'm'].
func handlerFuncs(php bool, s *stmt, h []Token, ff *fileFuncs) []*fn {
	if len(h) == 0 || ff == nil {
		return nil
	}
	if len(h) == 1 && h[0].Kind == Func && h[0].Fn < len(s.funcs) {
		return []*fn{s.funcs[h[0].Fn]}
	}
	byKey := func(k string) []*fn {
		if php {
			k = strings.ToLower(k)
		}
		var out []*fn
		for _, fi := range ff.byKey[k] {
			out = append(out, fi.f)
		}
		return out
	}
	method := func(name string) []*fn { // the method of that name, in whichever class of the file declares it
		if php {
			name = strings.ToLower(name)
		}
		var out []*fn
		for _, k := range slices.Sorted(maps.Keys(ff.byKey)) { // in key order: routeSites keeps the first ones when there are too many
			if strings.HasSuffix(k, "::"+name) {
				for _, fi := range ff.byKey[k] {
					out = append(out, fi.f)
				}
			}
		}
		return out
	}
	switch {
	case len(h) == 1 && h[0].Kind == Str && len(h[0].Parts) == 0:
		if c, m, ok := strings.Cut(h[0].Text, "::"); ok && c != "" {
			return byKey(shortClass(c) + "::" + m)
		}
		return byKey(h[0].Text)
	case len(h) == 1 && h[0].Kind == Ident:
		return byKey(h[0].Text)
	case h[0].op("[") || len(h) > 1 && h[0].word("array") && h[1].op("("):
		open := 0
		if !h[0].op("[") {
			open = 1
		}
		parts := splitTop(inside(h, open, closeOf(h, open)), isComma)
		if len(parts) == 2 && len(parts[1]) == 1 && parts[1][0].Kind == Str {
			return method(parts[1][0].Text)
		}
	}
	return nil
}

// routeKeyValues returns the values of key in an array or object literal
// (array('callback' => f), ['callback' => f], {callback: f}), and in the
// literals that are its elements, one level down: register_rest_route's
// array(array('methods' => 'GET', 'callback' => f), array(..., 'callback' => g)),
// one handler for each method.
func routeKeyValues(t []Token, key string) [][]Token {
	var out [][]Token
	parts, ok := literalParts(t)
	if !ok {
		return nil
	}
	for _, part := range parts {
		if len(part) > 2 && (part[0].Kind == Str || part[0].Kind == Ident) && part[0].Text == key && (part[1].op("=>") || part[1].op(":")) {
			out = append(out, part[2:])
		} else if inner, ok := literalParts(part); ok {
			for _, p := range inner {
				if len(p) > 2 && (p[0].Kind == Str || p[0].Kind == Ident) && p[0].Text == key && (p[1].op("=>") || p[1].op(":")) {
					out = append(out, p[2:])
				}
			}
		}
	}
	return out
}

// literalParts returns the elements of the array or object literal t starts
// with ([...], {...}, array(...)); false for anything else.
func literalParts(t []Token) ([][]Token, bool) {
	if len(t) == 0 {
		return nil, false
	}
	open := 0
	if !t[0].op("[") && !t[0].op("{") {
		if len(t) < 2 || !t[0].word("array") || !t[1].op("(") {
			return nil, false
		}
		open = 1
	}
	return splitTop(inside(t, open, closeOf(t, open)), isComma), true
}

// pathLiteral reports whether t is a string literal starting with "/".
func pathLiteral(t []Token) bool {
	return len(t) == 1 && t[0].Kind == Str && strings.HasPrefix(t[0].Text, "/")
}

// hookLiteral: t is one string literal spelling one of hooks exactly. A
// variable, a constant, a concatenation or an interpolated string is none
// (the hook it names is not known, so its callback is not taken as a handler).
func hookLiteral(t []Token, hooks []string) bool {
	return len(t) == 1 && t[0].Kind == Str && !strings.ContainsAny(t[0].Text, "$") && slices.Contains(hooks, t[0].Text)
}

// firstName: t is one of names written as a name, alone or as the last member
// of a dotted one (CallToolRequestSchema, types.CallToolRequestSchema). A
// string literal spelling it is none: that is what hooks match.
func firstName(t []Token, names []string) bool {
	n := len(t)
	if n == 0 || t[n-1].Kind != Ident || !slices.Contains(names, t[n-1].Text) {
		return false
	}
	for k := n - 2; k >= 0; k -= 2 {
		if !t[k].op(".") || k == 0 || t[k-1].Kind != Ident {
			return false
		}
	}
	return true
}

var templateParam = regexp.MustCompile(`<(?:([A-Za-z_]+):)?([A-Za-z_][A-Za-z0-9_]*)>|\{([A-Za-z_][A-Za-z0-9_]*)\??(?::[^}]*)?\}`)

// numericConverters cannot carry an attack (Flask <int:id>).
var numericConverters = map[string]bool{"int": true, "float": true, "uuid": true}

// templateNames lists the parameters a path template names: <name>,
// <conv:name> (Flask) and {name}, {name?}, {name:path} (FastAPI, Laravel).
func templateNames(t []Token) map[string]bool {
	out := map[string]bool{}
	if len(t) != 1 || t[0].Kind != Str {
		return out
	}
	for _, m := range templateParam.FindAllStringSubmatch(t[0].Text, -1) {
		switch {
		case m[2] != "" && !numericConverters[m[1]]:
			out[m[2]] = true
		case m[3] != "":
			out[m[3]] = true
		}
	}
	return out
}

func namesAny(t []Token, words map[string]bool) bool {
	for _, tk := range t {
		if tk.Kind == Ident && words[tk.Text] {
			return true
		}
	}
	return false
}

// shortClass is a class name without its namespace (\Elementor\Widget_Base: Widget_Base).
func shortClass(c string) string {
	c = strings.TrimPrefix(c, `\`)
	if i := strings.LastIndex(c, `\`); i >= 0 {
		return c[i+1:]
	}
	return c
}

// classTyped reports whether a PHP parameter is declared with a class type (Foo $x, ?Foo $x).
func classTyped(part []Token) bool {
	for k := 0; k+1 < len(part); k++ {
		if part[k].Kind == Ident && part[k+1].Kind == Var {
			return !scalarTypes[strings.ToLower(part[k].Text)] && !numericCasts[strings.ToLower(part[k].Text)]
		}
	}
	return false
}

// routeParams taints the parameters a route model makes input.
func (a *analysis) routeParams(f *fn, x state) {
	sd := a.routes[f]
	if sd == nil || !sd.route.takes(a.r) {
		return
	}
	fi := paramInfo(f, a.lang())
	parts := splitTop(f.params, isComma)
	for i, p := range fi.params {
		if p == "" && len(sd.members) == 0 && a.js && i < len(parts) && (sd.params == nil || sd.params[i+1]) && sd.names == nil {
			for _, n := range patternNames(parts[i]) {
				x[n] = entry{taint: true} // async ({ dir }) => ...: each name the pattern binds is a value of the input
			}
			continue
		}
		if p == "" && len(sd.members) > 0 && len(sd.route.r.Applies) == 0 && a.js && i < len(parts) && (sd.params == nil || sd.params[i+1]) && len(a.r.rule.RouteOnly) == 0 {
			// async ({ params: { arguments: a } }) => ..., a model naming members and
			// no request roots (an MCP CallTool handler; Express's are reqalias.go's):
			// a name bound at a member, or under it, holds input; one bound above it
			// ({ params }) holds it under the rest of the member's path
			for _, b := range patternPaths(parts[i], "") {
				for _, m := range sd.members {
					if rm := a.r.rule.RouteMembers; rm != nil && !slices.Contains(rm, m[strings.LastIndex(m, ".")+1:]) {
						continue
					}
					switch {
					case b.path == m || strings.HasPrefix(b.path, m+"."):
						x[b.name] = entry{taint: true}
					case strings.HasPrefix(m, b.path+"."):
						x[b.name+sepCh+"."+strings.ReplaceAll(strings.TrimPrefix(m, b.path+"."), ".", sepCh+".")] = entry{taint: true}
					}
				}
			}
			continue
		}
		if p == "" || fi.numeric[i] || sd.params != nil && !sd.params[i+1] || sd.names != nil && !sd.names[strings.TrimPrefix(p, "$")] {
			continue
		}
		if i < len(parts) && namesAny(parts[i], sd.exclude) {
			continue // FastAPI's Depends(...), a Request: not a value from the request
		}
		if sd.bound && i < len(parts) && classTyped(parts[i]) {
			continue // Laravel's Invoice $invoice: the model the framework looked up
		}
		if a.py && sd.route.r.ChecksTypes && i < len(parts) && a.enumTyped(parts[i]) {
			continue // color: Color, class Color(Enum), under FastAPI or FastMCP: one of the values the file lists
		}
		members := sd.members
		if m, ok := sd.route.r.NamedMembers[p]; ok {
			members = m
		}
		if len(members) == 0 {
			if len(a.r.rule.RouteOnly) > 0 {
				continue // no members to name a value of
			}
			x[p] = entry{taint: true}
			continue
		}
		for _, m := range members {
			// route_members names the last member: Koa's ctx.request.body is the body
			last := m[strings.LastIndex(m, ".")+1:]
			k := p + sepCh + "." + strings.ReplaceAll(m, ".", sepCh+".")
			if len(a.r.rule.RouteOnly) > 0 {
				for _, n := range a.r.rule.RouteOnly { // headers.host: only r.headers.host and r.headers['host']
					if mem, name, _ := strings.Cut(n, "."); mem == last {
						x[k+sepCh+"."+name], x[k+sepCh+"["+name+"]"] = entry{taint: true}, entry{taint: true}
					}
				}
				continue
			}
			if rm := a.r.rule.RouteMembers; rm == nil || slices.Contains(rm, last) {
				x[k] = entry{taint: true}
				for _, n := range a.r.rule.RouteNot { // headers.host: req.headers.host and req.headers['host'] are not input
					if mem, name, _ := strings.Cut(n, "."); mem == last {
						x[k+sepCh+"."+name], x[k+sepCh+"["+name+"]"] = entry{}, entry{}
					}
				}
			}
		}
	}
}

// enumTyped reports whether a Python parameter is annotated with a class the
// file declares as an enum (class Color(Enum), (str, Enum), (enum.IntEnum)):
// the framework takes only one of its values.
func (a *analysis) enumTyped(part []Token) bool {
	c := indexTop(part, 0, isOp(":"))
	if c < 0 {
		return false
	}
	if a.enums == nil {
		a.enums = enumClasses(a.ftoks)
	}
	ann := part[c+1:]
	if d := indexTop(ann, 0, isOp("=")); d >= 0 {
		ann = ann[:d]
	}
	return len(ann) == 1 && ann[0].Kind == Ident && a.enums[ann[0].Text]
}

// enumClasses lists the classes a Python file declares with an enum base:
// Enum, IntEnum, StrEnum, Flag or IntFlag, also as enum.Enum.
//
// A name the file also declares as a class of another kind, or imports, is
// left out: which one an annotation means is not known from the tokens (an
// enum nested in a class, Outer.Level, and a top-level Level model).
func enumClasses(t []Token) map[string]bool {
	out, other := map[string]bool{}, map[string]bool{}
	for i := 0; i+1 < len(t); i++ {
		if t[i].word("import") {
			end, line := len(t), t[i].Line
			if i+1 < len(t) && t[i+1].op("(") {
				end = closeOf(t, i+1) + 1
			}
			for k := i + 1; k < end && k < len(t) && (t[k].Line == line || end < len(t)); k++ {
				if t[k].Kind == Ident {
					other[t[k].Text] = true
				}
			}
			continue
		}
		if !t[i].word("class") || t[i+1].Kind != Ident {
			continue
		}
		enum := false
		if i+2 < len(t) && t[i+2].op("(") {
			end := closeOf(t, i+2)
			for k := i + 3; k < end; k++ {
				if t[k].Kind == Ident && enumBases[t[k].Text] && (k == i+3 || t[k-1].op(",") || t[k-1].op(".") && t[k-2].Text == "enum") {
					enum = true
				}
			}
		}
		if enum {
			out[t[i+1].Text] = true
		} else {
			other[t[i+1].Text] = true
		}
	}
	for n := range other {
		delete(out, n)
	}
	return out
}

var enumBases = map[string]bool{"Enum": true, "IntEnum": true, "StrEnum": true, "Flag": true, "IntFlag": true}

// patternNames lists the names a JavaScript destructuring parameter binds:
// { a, b: c, d = 1, ...e } binds a, c, d and e; [f, { g }] binds f and g. A
// type annotation after the pattern ({ a }: Args) and a default value of the
// whole parameter ({ a } = {}) are not part of it. Anything else binds nothing.
func patternNames(part []Token) []string {
	if len(part) == 0 || !part[0].op("{") && !part[0].op("[") {
		return nil
	}
	end := closeOf(part, 0)
	if end < 0 {
		return nil
	}
	obj := part[0].op("{")
	var out []string
	for _, el := range splitTop(part[1:end], isComma) {
		if len(el) > 0 && el[0].op("...") {
			el = el[1:]
		}
		if d := indexTop(el, 0, isOp("=")); d >= 0 {
			el = el[:d] // d = 1: a default
		}
		if obj {
			if c := indexTop(el, 0, isOp(":")); c >= 0 {
				el = el[c+1:] // b: c binds c
			}
		}
		switch {
		case len(el) == 1 && el[0].Kind == Ident:
			out = append(out, el[0].Text)
		case len(el) > 0 && (el[0].op("{") || el[0].op("[")):
			out = append(out, patternNames(el)...)
		}
	}
	return out
}

// patternBinding is a name a destructuring pattern binds and the member path
// it is taken from: { params: { arguments: a } } binds a at params.arguments.
type patternBinding struct{ name, path string }

// patternPaths lists the names a JavaScript object pattern binds with their
// member paths under prefix. Only plain keys are followed: a computed or
// string key, an array pattern or ...rest binds nothing here.
func patternPaths(part []Token, prefix string) []patternBinding {
	if len(part) == 0 || !part[0].op("{") {
		return nil
	}
	end := closeOf(part, 0)
	if end < 0 {
		return nil
	}
	var out []patternBinding
	for _, el := range splitTop(part[1:end], isComma) {
		if len(el) == 0 || el[0].Kind != Ident {
			continue
		}
		path := el[0].Text
		if prefix != "" {
			path = prefix + "." + path
		}
		tg := el
		if c := indexTop(el, 0, isOp(":")); c >= 0 {
			tg = el[c+1:]
		}
		if d := indexTop(tg, 0, isOp("=")); d >= 0 {
			tg = tg[:d]
		}
		switch {
		case len(tg) == 1 && tg[0].Kind == Ident:
			out = append(out, patternBinding{tg[0].Text, path})
		case len(tg) > 0 && tg[0].op("{"):
			out = append(out, patternPaths(tg, path)...)
		}
	}
	return out
}

// routeRef is a registration naming a handler that may be in another file
// (urls.py's path('u/<name>/', views.profile), routes/web.php's
// Route::get('/u/{id}', [UserController::class, 'show'])): kept in the
// project's index (fileIndex.Routes) and resolved once all files are indexed.
type routeRef struct {
	Route string   `json:"r"`
	Class string   `json:"c,omitempty"` // PHP: the controller class as written
	Recv  string   `json:"v,omitempty"` // Python: the module the view is named through (views)
	Func  string   `json:"f"`
	Names []string `json:"n,omitempty"` // the path template's parameters
}

// routeRefs lists a file's registrations whose handler is named rather than
// written in place: a method of a class, a function of a module, a name.
func (e *Engine) routeRefs(lang string, tree []*stmt) []routeRef {
	idents := map[string]bool{}
	walkToks(tree, 0, func(t []Token) {
		for _, tk := range t {
			if tk.Kind == Ident {
				idents[tk.Text] = true
			}
		}
	})
	var rs []*croute
	for _, c := range e.routes[lang] {
		if len(c.register) == 0 {
			continue
		}
		ok := len(c.requires) == 0
		for w := range c.requires {
			ok = ok || idents[w]
		}
		if ok {
			rs = append(rs, c)
		}
	}
	if len(rs) == 0 {
		return nil
	}
	php := lang == "php"
	var out []routeRef
	walkToks(tree, 0, func(t []Token) {
		for i := 0; i+1 < len(t); i++ {
			if t[i].Kind != Ident || !t[i+1].op("(") {
				continue
			}
			for _, c := range rs {
				if !callMatches(php, t, i, c.register) {
					continue
				}
				args := splitTop(inside(t, i+1, closeOf(t, i+1)), isComma)
				if c.r.Path && (len(args) == 0 || !pathLiteral(args[0])) {
					continue
				}
				if len(c.r.Hooks) > 0 && (len(args) == 0 || !hookLiteral(args[0], c.r.Hooks)) {
					continue
				}
				if len(c.r.FirstNames) > 0 && (len(args) == 0 || !firstName(args[0], c.r.FirstNames)) {
					continue
				}
				k := c.r.Handler - 1
				if c.r.Handler < 0 {
					k = len(args) - 1
				}
				if k < 0 || k >= len(args) {
					continue
				}
				hs := [][]Token{args[k]}
				if c.r.Key != "" {
					hs = routeKeyValues(args[k], c.r.Key)
				}
				for _, h := range hs {
					ref, ok := namedHandler(php, h)
					if !ok {
						continue
					}
					ref.Route = c.r.ID
					if c.r.Template && len(args) > 0 {
						for n := range templateNames(args[0]) {
							ref.Names = append(ref.Names, n)
						}
						slices.Sort(ref.Names)
					}
					out = append(out, ref)
				}
			}
		}
	})
	return out
}

// namedHandler reads a handler named rather than written in place:
// [Foo::class, 'm'], 'Foo@m', 'Foo::m' (PHP); views.profile, profile (Python).
func namedHandler(php bool, h []Token) (routeRef, bool) {
	switch {
	case php && len(h) > 0 && h[0].op("["):
		parts := splitTop(inside(h, 0, closeOf(h, 0)), isComma)
		if len(parts) == 2 && len(parts[1]) == 1 && parts[1][0].Kind == Str {
			c := parts[0]
			if n := len(c); n >= 3 && c[n-1].word("class") && c[n-2].op("::") {
				var q strings.Builder
				for _, tk := range c[:n-2] {
					q.WriteString(tk.Text)
				}
				return routeRef{Class: q.String(), Func: parts[1][0].Text}, true
			}
		}
	case php && len(h) == 1 && h[0].Kind == Str && len(h[0].Parts) == 0:
		for _, sep := range []string{"@", "::"} {
			if c, m, ok := strings.Cut(h[0].Text, sep); ok && c != "" && m != "" {
				return routeRef{Class: c, Func: m}, true
			}
		}
	case !php && len(h) == 3 && h[0].Kind == Ident && h[1].op(".") && h[2].Kind == Ident:
		return routeRef{Recv: h[0].Text, Func: h[2].Text}, true
	case !php && len(h) == 1 && h[0].Kind == Ident:
		return routeRef{Func: h[0].Text}, true
	}
	return routeRef{}, false
}

// routeTarget is a handler of a file, found through another file's registration.
type routeTarget struct {
	key   string // the function's key in its file (Class::m in lower case for PHP)
	route string
	names []string
}

// resolveRoutes finds, for every file's registrations, the file and function
// they name (once, after indexing).
func (p *Project) resolveRoutes() {
	p.routeTo = map[string][]routeTarget{}
	var paths []string
	for f, fi := range p.files {
		if len(fi.Routes) > 0 {
			paths = append(paths, f)
		}
	}
	slices.Sort(paths)
	for _, f := range paths {
		fi := p.files[f]
		for _, ref := range fi.Routes {
			file, key := "", ""
			switch {
			case ref.Class != "":
				cf, ci := p.class(f, fi, ref.Class)
				if cf != "" {
					file, key = cf, strings.ToLower(shortClass(ci.Name))+"::"+strings.ToLower(ref.Func)
				}
			case ref.Recv != "":
				if m, ok := fi.Imports[ref.Recv]; ok {
					mod := m.Module
					if m.Name != "" { // from . import views: the module .views
						if !strings.HasSuffix(mod, ".") {
							mod += "."
						}
						mod += m.Name
					}
					file, key = p.module(f, fi.Lang, mod, ""), ref.Func
				}
			default:
				if m, ok := fi.Imports[ref.Func]; ok && m.Name != "" { // from .views import profile
					file, key = p.module(f, fi.Lang, m.Module, m.Name), m.Name
				}
			}
			p.unsure, p.ambig = false, ""
			if file != "" {
				p.routeTo[file] = append(p.routeTo[file], routeTarget{key: key, route: ref.Route, names: ref.Names})
			}
		}
	}
}

// projectHandlers adds to a file's handlers those other files' registrations name.
func (e *Engine) projectHandlers(proj *Project, path string, ff *fileFuncs, out map[*fn]*seed) map[*fn]*seed {
	if proj == nil || len(proj.routeTo[path]) == 0 {
		return out
	}
	for _, t := range proj.routeTo[path] {
		c := e.routeByID[t.route]
		if c == nil {
			continue
		}
		for _, fi := range ff.byKey[t.key] {
			if out == nil {
				out = map[*fn]*seed{}
			}
			if out[fi.f] != nil {
				continue
			}
			sd := &seed{params: c.params, members: c.r.Members, exclude: c.exclude, bound: c.r.Bound, route: c}
			if c.r.Template {
				sd.names = map[string]bool{}
				for _, n := range t.names {
					sd.names[n] = true
				}
			}
			out[fi.f] = sd
		}
	}
	return out
}

// extending reports whether the class of the method being analysed extends
// class (its short name, any case), through its parents in the file and,
// in a project, in the files declaring them (up to 8 steps).
func (a *analysis) extending(class string) bool {
	want := shortClass(class)
	c, file := a.parent, a.file
	for depth := 0; c != "" && depth < 8; depth++ {
		if strings.EqualFold(shortClass(c), want) {
			return true
		}
		next := ""
		if file == a.file {
			if a.cparents == nil {
				a.cparents = classParents(a.ftoks)
			}
			next = a.cparents[strings.ToLower(shortClass(c))]
		}
		p := a.proj
		if p == nil {
			p = a.cproj
		}
		if next == "" && p != nil && p.files[file] != nil {
			if f, ci := p.class(file, p.files[file], c); f != "" {
				next, file = ci.Parent, f
			}
		}
		c = next
	}
	return false
}

// onThis reports whether the call at t[i] (->name) is made on $this itself,
// not on another object ($this->parent->, $widget->).
func onThis(t []Token, i int) bool {
	return i > 0 && t[i].op("->") && t[i-1].Text == "$this" && (i < 2 || !t[i-2].op("->") && !t[i-2].op("::") && !t[i-2].op("?->"))
}

// onParent reports whether the call at t[i] is made on $this->parent (an
// Elementor skin's widget).
func onParent(t []Token, i int) bool {
	return i > 2 && t[i].op("->") && t[i-1].Text == "parent" && t[i-2].op("->") && onThis(t, i-2)
}

// classParents maps each class a PHP file declares (short name, lower case)
// to the parent it extends, as written.
func classParents(t []Token) map[string]string {
	out := map[string]string{}
	for i := 0; i+3 < len(t); i++ {
		if t[i].word("class") && t[i+1].Kind == Ident && t[i+2].word("extends") {
			out[strings.ToLower(t[i+1].Text)] = qualifiedName(t, i+3)
		}
	}
	return out
}
