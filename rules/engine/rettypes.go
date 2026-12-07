package engine

import (
	"maps"
	"slices"
	"strings"
)

// PHP receivers whose class the code gives without a type written on the
// variable (t17). Where the class is not certain the receiver stays untyped:
// a call is better not followed than followed into the wrong class.
//   - $c = f() and f()->m(), where every return of the function f is an
//     object of one class: return new C(...), return new self (the method's
//     class), or return self::$p when $p is a private static property every
//     write of which in the class is new of one class (new self or new C);
//   - $c = C::m() and C::m()->m2(), the same for a method; a method whose
//     every return is new static makes the class the call names (K::m(),
//     m declared in K or a parent of K), and nothing when the call names no
//     class (self::m(), static::m(), parent::m());
//   - $this->p->m() in a method of the class that declares p: a property
//     declared with a class type (private C $p, or promoted in the
//     constructor: __construct(private C $p)), or a private property whose
//     every mention in the file is $this->p = new C(...) of one class or
//     $this->p->... (propClasses).
// A function with yield returns a Generator and gives no class. global $c,
// an untyped parameter, and the rest are not typed (known issues).

// phpScalar are the declared types that are no class.
var phpScalar = map[string]bool{"int": true, "integer": true, "float": true, "double": true, "string": true, "bool": true, "boolean": true,
	"array": true, "mixed": true, "iterable": true, "callable": true, "object": true, "null": true, "void": true, "false": true,
	"true": true, "never": true, "resource": true}

// retStatic is the class of new static: the class the call names, known only
// at the call (late static binding).
const retStatic = "static"

// phpNewOf returns the class new makes in t (new C(...), new \N\C, new self
// naming cls), retStatic for new static; "" when t is anything else.
func phpNewOf(t []Token, cls string) string {
	if len(t) < 2 || !t[0].word("new") || t[1].Kind != Ident && !t[1].op(`\`) {
		return ""
	}
	j := 1
	for j < len(t) && (t[j].Kind == Ident || t[j].op(`\`)) {
		j++
	}
	if j < len(t) && (!t[j].op("(") || closeOf(t, j) != len(t)-1) {
		return ""
	}
	var q strings.Builder
	for _, tk := range t[1:j] {
		q.WriteString(tk.Text)
	}
	n := q.String()
	switch {
	case strings.EqualFold(n, "self"):
		return cls
	case strings.EqualFold(n, "static"):
		return retStatic
	case strings.EqualFold(n, "class") || strings.EqualFold(n, "parent"):
		return "" // new class {...}; new parent: not followed
	}
	return n
}

// fnReturns lists the return statements of a function's own body (not of the
// closures in it), as the tokens after return; ok is false when there are
// none, or when yield appears anywhere in the body (a generator returns a
// Generator, whatever its return statements say; a yield in a closure in it
// counts too, the safe side).
func fnReturns(body []*stmt) ([][]Token, bool) {
	gen := false
	walkToks(body, 0, func(t []Token) {
		for _, tk := range t {
			gen = gen || tk.word("yield")
		}
	})
	if gen {
		return nil, false
	}
	var out [][]Token
	var walk func(ss []*stmt, depth int)
	walk = func(ss []*stmt, depth int) {
		if depth > maxNest {
			return
		}
		for _, s := range ss {
			if len(s.toks) > 0 && s.toks[0].word("return") {
				r := s.toks[1:]
				if n := len(r); n > 0 && r[n-1].op(";") {
					r = r[:n-1]
				}
				out = append(out, r)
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
	walk(body, 0)
	return out, len(out) > 0
}

// phpClass is a class declared in a file: its body's tokens, whether it is
// opaque (uses a trait, has __get / __set, or iterates foreach ($this ...):
// any property may then hold anything), and its properties.
type phpClass struct {
	name      string
	open, end int // the body's { and }
	opaque    bool
	props     []phpProp
}

type phpProp struct {
	name           string // with $
	ty             string // declared class type, "" for none or a scalar
	priv, isStatic bool
}

// phpClasses lists the classes of a file (not anonymous classes).
func phpClasses(toks []Token) []phpClass {
	var out []phpClass
	for i := 0; i+2 < len(toks); i++ {
		if !toks[i].word("class") || toks[i+1].Kind != Ident || i > 0 && (toks[i-1].op("::") || toks[i-1].word("new")) {
			continue
		}
		c := phpClass{name: toks[i+1].Text, open: -1}
		for j := i + 2; j < len(toks); j++ {
			if toks[j].op("{") {
				c.open = j
				break
			}
			if toks[j].op(";") {
				break
			}
		}
		if c.open < 0 {
			continue
		}
		c.end = closeOf(toks, c.open)
		for j := c.open + 1; j+2 < c.end; j++ {
			if wordFold(toks[j], "foreach") && toks[j+1].op("(") && toks[j+2].Kind == Var && toks[j+2].Text == "$this" && j+3 < c.end && wordFold(toks[j+3], "as") { // not foreach ($this->items as (N-363-3)
				c.opaque = true // foreach ($this as $k => &$v): every property, by reference
			}
		}
		for j, depth := c.open+1, 0; j < c.end; j++ {
			switch {
			case isOpen(toks[j]):
				depth++
			case isClose(toks[j]):
				depth--
			}
			if depth != 0 {
				continue
			}
			if wordFold(toks[j], "use") || wordFold(toks[j], "function") && j+1 < c.end && (strings.EqualFold(toks[j+1].Text, "__get") || strings.EqualFold(toks[j+1].Text, "__set")) {
				c.opaque = true
			}
			if wordFold(toks[j], "function") && j+2 < c.end && strings.EqualFold(toks[j+1].Text, "__construct") && toks[j+2].op("(") {
				// promoted parameters: __construct(private C $c, ...)
				cl := closeOf(toks, j+2)
				for k, pd := j+3, 0; k < cl; k++ {
					switch {
					case isOpen(toks[k]):
						pd++
					case isClose(toks[k]):
						pd--
					}
					if pd == 0 && (k == j+3 || toks[k-1].op(",")) {
						if pp, _, ok := phpPropAt(toks, k, cl, c.name); ok {
							c.props = append(c.props, pp)
						}
					}
				}
				continue
			}
			if !(toks[j].word("public") || toks[j].word("protected") || toks[j].word("private") || toks[j].word("var")) || j > c.open+1 && !(toks[j-1].op(";") || toks[j-1].op("{") || toks[j-1].op("}")) {
				continue
			}
			if pp, _, ok := phpPropAt(toks, j, c.end, c.name); ok {
				c.props = append(c.props, pp)
			}
		}
		out = append(out, c)
	}
	return out
}

// phpPropAt reads modifiers, then a type or none, then $p at toks[j:]; ok is
// false when there are no modifiers or no $p.
func phpPropAt(toks []Token, j, end int, cls string) (phpProp, int, bool) {
	var pp phpProp
	k, mods := j, false
	for k < end && (toks[k].word("public") || toks[k].word("protected") || toks[k].word("private") || toks[k].word("var") || toks[k].word("static") || toks[k].word("readonly")) {
		pp.priv = pp.priv || toks[k].word("private")
		pp.isStatic = pp.isStatic || toks[k].word("static")
		mods = true
		k++
	}
	if k < end && toks[k].op("?") {
		k++
	}
	var ty strings.Builder
	for k < end && (toks[k].Kind == Ident || toks[k].op(`\`)) {
		ty.WriteString(toks[k].Text)
		k++
	}
	if !mods || k >= end || toks[k].Kind != Var {
		return pp, k, false
	}
	pp.name = toks[k].Text
	if t := ty.String(); t != "" && !phpScalar[strings.ToLower(t)] {
		if strings.EqualFold(t, "self") || strings.EqualFold(t, "static") {
			t = cls
		}
		pp.ty = t
	}
	return pp, k, true
}

// classAt is the innermost class of the file whose body holds toks[i], nil
// for none.
func classAt(cs []phpClass, i int) *phpClass {
	var in *phpClass
	for k := range cs {
		if c := &cs[k]; c.open < i && i < c.end && (in == nil || c.open > in.open) {
			in = c
		}
	}
	return in
}

// stmtEnd is the index of the first ; at or after i, len(t) for none.
func stmtEnd(t []Token, i int) int {
	for j := i; j < len(t); j++ {
		if t[j].op(";") {
			return j
		}
	}
	return len(t)
}

// staticNews maps each class (lower case, short name) to the class every
// write of each of its private static properties makes, "" when some write
// is not new self or new C of one class, or some mention of the property is
// neither such a write nor a plain read (staticRead). A public or protected
// static property can be written outside the class or in a subclass; new
// static, shared by the subclasses, makes whichever class came first; a
// class with a trait or __get / __set is not read.
func staticNews(toks []Token, cs []phpClass) map[string]map[string]string {
	out := map[string]map[string]string{}
	for ci := range cs {
		c := &cs[ci]
		if c.opaque {
			continue
		}
		for _, pp := range c.props {
			if !pp.priv || !pp.isStatic {
				continue
			}
			cls, ok := "", true
			for i := c.open + 1; ok && i+1 < c.end; i++ {
				if toks[i].Kind != Var || toks[i].Text != pp.name || !toks[i-1].op("::") {
					continue
				}
				q := toks[i-2]
				if !(q.word("self") || q.word("static") || strings.EqualFold(q.Text, c.name)) || i >= 3 && memberOp(true, toks[i-3]) {
					ok = false
					break
				}
				n := toks[i+1]
				switch {
				case n.Kind == Op && (n.Text == "=" || n.Text == "??="):
					v := phpNewOf(toks[i+2:stmtEnd(toks[:c.end], i+2)], c.name)
					if v == "" || v == retStatic || cls != "" && !strings.EqualFold(cls, v) {
						ok = false
					}
					cls = v
				case staticRead(toks, i-2, i):
				default:
					ok = false
				}
			}
			if ok && cls != "" {
				lc := strings.ToLower(c.name)
				if out[lc] == nil {
					out[lc] = map[string]string{}
				}
				out[lc][pp.name] = cls
			}
		}
	}
	return out
}

// staticRead: the mention toks[s:e+1] of a static property is a read that
// cannot write it: return X::$p;, X::$p->..., compared (=== null, !X::$p),
// or isset / empty / is_null of it alone.
func staticRead(toks []Token, s, e int) bool {
	if s == 0 || e+1 >= len(toks) {
		return false
	}
	prev, next := toks[s-1], toks[e+1]
	switch {
	case memberOp(true, next) && next.Text != "::" || wordFold(next, "instanceof") && !prev.op("&"):
		return true
	case next.op(";") && prev.word("return"):
		return true
	case prev.op("&"):
		return false
	case cmpOp(next) && next.Text != "&&" && next.Text != "||" && next.Text != "??":
		return true
	case cmpOp(prev) && prev.Text != "&&" && prev.Text != "||" && prev.Text != "??" && (next.op(")") || next.op(";") || next.op("&&") || next.op("||")):
		return true
	case prev.op("!") && (next.op(")") || next.op("&&") || next.op("||")):
		return true
	case prev.op("(") && next.op(")") && s >= 2 && (toks[s-2].word("isset") || toks[s-2].word("empty") || toks[s-2].word("is_null") || toks[s-2].word("if")):
		return true
	}
	return false
}

// retClasses maps the summaries key of each PHP function and method declared
// once in the file to the class every return of it makes, as written
// (retStatic for new static).
func retClasses(toks []Token, funcs map[string][]*fnInfo) map[string]string {
	statics := staticNews(toks, phpClasses(toks))
	var out map[string]string
	for _, key := range slices.Sorted(maps.Keys(funcs)) {
		infos := funcs[key]
		if len(infos) != 1 || infos[0].f.name == "" || strings.HasPrefix(infos[0].f.name, "$") {
			continue
		}
		f := infos[0].f
		rets, ok := fnReturns(f.body)
		if !ok {
			continue
		}
		cls := ""
		for _, r := range rets {
			c := phpNewOf(r, f.class)
			if c == "" && f.class != "" && len(r) == 3 && (r[0].word("self") || r[0].word("static") || strings.EqualFold(r[0].Text, f.class)) && r[1].op("::") && r[2].Kind == Var {
				c = statics[strings.ToLower(f.class)][r[2].Text]
			}
			if c == "" || c == retStatic && f.class == "" || cls != "" && !strings.EqualFold(cls, c) {
				cls = ""
				break
			}
			cls = c
		}
		if cls == "" {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[key] = cls
	}
	return out
}

// propClasses maps each class of the file (lower case, short name) to the
// class of each of its properties (name with $) that has one: declared with a
// class type (or promoted in the constructor with one), or private, untyped,
// and passing propNew. Left out (review 1 of #375): a property an anonymous
// class inside the class names as $this->p, whose $this is the anonymous
// object (N-375-1); and in a file of several namespaces, a class not written
// in full or whose short name the file declares twice (N-375-2).
func propClasses(toks []Token) map[string]map[string]string {
	cs := phpClasses(toks)
	anon := anonThisProps(toks, cs)
	multi, decls := phpNamespaceFacts(toks)
	var out map[string]map[string]string
	set := func(cls, p, c string) {
		if anon[strings.ToLower(cls)][p] {
			return
		}
		if multi && (!strings.HasPrefix(c, `\`) || decls[strings.ToLower(c[strings.LastIndex(c, `\`)+1:])] > 1) {
			return
		}
		if out == nil {
			out = map[string]map[string]string{}
		}
		k := strings.ToLower(cls)
		if out[k] == nil {
			out[k] = map[string]string{}
		}
		out[k][p] = c
	}
	for ci := range cs {
		c := &cs[ci]
		for _, pp := range c.props {
			switch {
			case pp.isStatic:
			case pp.ty != "":
				set(c.name, pp.name, pp.ty)
			case pp.priv && !c.opaque:
				if v := propNew(toks, cs, c, pp.name[1:]); v != "" {
					set(c.name, pp.name, v)
				}
			}
		}
	}
	return out
}

// anonThisProps maps a class of the file (lower case) to the properties
// ($p) that an anonymous class written inside it names as $this->p (not a
// method call $this->p()). Its modifier is skipped (new readonly class); the
// lexer drops an attribute (new #[A] class) already.
func anonThisProps(toks []Token, cs []phpClass) map[string]map[string]bool {
	var out map[string]map[string]bool
	for i := 0; i+1 < len(toks); i++ {
		if !wordFold(toks[i], "new") {
			continue
		}
		j := i + 1
		for j < len(toks) && wordFold(toks[j], "readonly") {
			j++
		}
		if j >= len(toks) || !wordFold(toks[j], "class") {
			continue
		}
		owner := classAt(cs, i)
		if owner == nil {
			continue
		}
		open, depth := -1, 0
		for k := j + 1; k < len(toks) && open < 0; k++ {
			switch {
			case toks[k].op("(") || toks[k].op("["):
				depth++
			case toks[k].op(")") || toks[k].op("]"):
				depth--
			case depth == 0 && toks[k].op("{"):
				open = k
			case depth == 0 && toks[k].op(";"):
				k = len(toks)
			}
		}
		if open < 0 {
			continue
		}
		end := closeOf(toks, open)
		for k := open + 1; k+2 < end; k++ {
			if toks[k].Kind == Var && toks[k].Text == "$this" && memberOp(true, toks[k+1]) && toks[k+2].Kind == Ident && !(k+3 < len(toks) && toks[k+3].op("(")) {
				if out == nil {
					out = map[string]map[string]bool{}
				}
				c := strings.ToLower(owner.name)
				if out[c] == nil {
					out[c] = map[string]bool{}
				}
				out[c]["$"+toks[k+2].Text] = true
			}
		}
	}
	return out
}

// phpNamespaceFacts reports whether a PHP file declares more than one
// namespace, and how many times it declares each class-like name (class,
// interface, trait, enum; lower case, short), as the project index counts
// them (fileIndex.MultiNS).
func phpNamespaceFacts(toks []Token) (bool, map[string]int) {
	ns := 0
	decls := map[string]int{}
	for i, t := range toks {
		if t.Kind != Ident || i > 0 && memberOp(true, toks[i-1]) {
			continue
		}
		switch {
		case wordFold(t, "namespace") && !(i+1 < len(toks) && toks[i+1].op(`\`)):
			ns++
		case (wordFold(t, "class") || wordFold(t, "interface") || wordFold(t, "trait") || wordFold(t, "enum")) && i+1 < len(toks) && toks[i+1].Kind == Ident && !(i > 0 && wordFold(toks[i-1], "new")):
			decls[strings.ToLower(toks[i+1].Text)]++
		}
	}
	return ns > 1, decls
}

// propNew is the class an untyped private property p of class c holds when
// every mention of ->p in the file, whatever the object, is $this->p in c's
// body, and either $this->p = new X(...) (new self or new C, all of one
// class, at least one) or $this->p->... / $this->p?->...; "" otherwise. Any
// other mention (an argument, in list / foreach / [...] =, after &, unset,
// another object: $o->p, $that->p), and ->{...} or ->$name anywhere in the
// file, give "".
func propNew(toks []Token, cs []phpClass, c *phpClass, p string) string {
	cls := ""
	for i := 1; i+1 < len(toks); i++ {
		if !toks[i].op("->") && !toks[i].op("?->") {
			continue
		}
		n := toks[i+1]
		if n.op("{") || n.Kind == Var {
			return "" // dynamic property name
		}
		if n.Kind != Ident || n.Text != p || i+2 < len(toks) && toks[i+2].op("(") {
			continue
		}
		if !toks[i].op("->") || toks[i-1].Kind != Var || toks[i-1].Text != "$this" || i >= 2 && (toks[i-2].op("&") || memberOp(true, toks[i-2])) || classAt(cs, i) != c || i+2 >= len(toks) {
			return ""
		}
		switch nx := toks[i+2]; {
		case memberOp(true, nx) && nx.Text != "::" || wordFold(nx, "instanceof"):
		case nx.Kind == Op && nx.Text == "=":
			v := phpNewOf(toks[i+3:stmtEnd(toks[:c.end], i+3)], c.name)
			if v == "" || v == retStatic || cls != "" && !strings.EqualFold(cls, v) {
				return ""
			}
			cls = v
		default:
			return ""
		}
	}
	return cls
}

func cmpOp(t Token) bool {
	return t.Kind == Op && (t.Text == "===" || t.Text == "!==" || t.Text == "==" || t.Text == "!=" || t.Text == "&&" || t.Text == "||" || t.Text == "??")
}

// callClass returns the class of the object the call t (f(...) or C::m(...),
// the whole of t) returns, when every return of the function or method makes
// one class; "" otherwise.
func (a *analysis) callClass(t []Token) string {
	if !a.php || len(t) < 3 {
		return ""
	}
	var cls, name string
	named := false // the call names its class (K::m()): new static makes K
	switch {
	case t[0].Kind == Ident && t[1].op("(") && closeOf(t, 1) == len(t)-1:
		name = t[0].Text
	case len(t) >= 5 && t[0].Kind == Ident && t[1].op("::") && t[2].Kind == Ident && t[3].op("(") && closeOf(t, 3) == len(t)-1:
		cls, name = t[0].Text, t[2].Text
		named = true
		if strings.EqualFold(cls, "self") || strings.EqualFold(cls, "static") {
			cls, named = a.cls, false
		}
		if cls == "" || strings.EqualFold(cls, "parent") {
			return ""
		}
	default:
		return ""
	}
	key := strings.ToLower(name)
	if cls != "" {
		key = strings.ToLower(cls[strings.LastIndex(cls, `\`)+1:]) + "::" + key
	}
	static := func(c string) string {
		if c != retStatic {
			return c
		}
		if named {
			return cls
		}
		return ""
	}
	if c := a.retCls[key]; c != "" {
		return static(c)
	}
	p := a.proj
	if p == nil {
		return ""
	}
	from := p.files[a.file]
	if from == nil || !p.ok() {
		return ""
	}
	if cls == "" {
		if f := p.function(a.file, from, strings.ToLower(name)); f != "" && p.files[f] != nil {
			return p.files[f].RetClass[strings.ToLower(name)]
		}
		return ""
	}
	if f, k := p.method(a.file, from, cls, strings.ToLower(name), 0); f != "" && p.files[f] != nil {
		return static(p.files[f].RetClass[k])
	}
	return ""
}

// qualifyRet writes each class of a file's RetClass as named from anywhere:
// \N\C through the file's namespace and use clauses.
func qualifyRet(rc map[string]string, fi *fileIndex) map[string]string {
	for _, k := range slices.Sorted(maps.Keys(rc)) {
		c := rc[k]
		if strings.HasPrefix(c, `\`) || c == retStatic {
			continue
		}
		if fi.MultiNS {
			delete(rc, k) // which namespace it is named in is not known
			continue
		}
		short, rest, _ := strings.Cut(c, `\`)
		switch u := fi.Uses[strings.ToLower(short)]; {
		case u != "":
			if rest != "" {
				u += `\` + rest
			}
			rc[k] = `\` + strings.TrimPrefix(u, `\`)
		case fi.Namespace != "":
			rc[k] = `\` + fi.Namespace + `\` + c
		}
	}
	return rc
}
