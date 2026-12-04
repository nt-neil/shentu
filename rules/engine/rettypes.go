package engine

import (
	"maps"
	"slices"
	"strings"
)

// PHP receivers whose class the code gives without a type written on the
// variable (t17):
//   - $c = f() and f()->m(), where every return of the function f is an
//     object of one class: return new C(...), return new self / new static
//     (the method's class), or return self::$p / static::$p when every write
//     of that static property in the class is such a new;
//   - $c = C::m() and C::m()->m2(), the same for a method;
//   - $this->p->m() in a method of the class that declares p: a property
//     declared with a class type (private C $p), or a private property every
//     write of which in the class ($this->p = ...) is new of one class.
// global $c, an untyped parameter, and a property written anywhere else are
// not typed (known issues).

// phpScalar are the declared types that are no class.
var phpScalar = map[string]bool{"int": true, "integer": true, "float": true, "double": true, "string": true, "bool": true, "boolean": true,
	"array": true, "mixed": true, "iterable": true, "callable": true, "object": true, "null": true, "void": true, "false": true,
	"true": true, "never": true, "resource": true}

// phpNewOf returns the class new makes in t (new C(...), new \N\C, new self,
// new static), self naming cls; "" when t is anything else.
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
	if strings.EqualFold(n, "self") || strings.EqualFold(n, "static") {
		return cls
	}
	if strings.EqualFold(n, "class") || strings.EqualFold(n, "parent") {
		return "" // new class {...}; new parent: not followed
	}
	return n
}

// fnReturns lists the return statements of a function's own body (not of the
// closures in it), as the tokens after return; ok is false when there are
// none.
func fnReturns(body []*stmt) ([][]Token, bool) {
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

// staticNews maps each class (as declared) to the class every write of each
// of its static properties (self::$p = ..., static::$p = ...) makes, "" when
// some write is not new of that class.
func staticNews(funcs map[string][]*fnInfo) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, key := range slices.Sorted(maps.Keys(funcs)) {
		for _, x := range funcs[key] {
			f := x.f
			if f.class == "" {
				continue
			}
			walkToks(f.body, 0, func(t []Token) {
				for i := 0; i+3 < len(t); i++ {
					if !(t[i].word("self") || t[i].word("static")) || !t[i+1].op("::") || t[i+2].Kind != Var || i > 0 && memberOp(true, t[i-1]) {
						continue
					}
					if !isAssignOp(t[i+3]) {
						continue
					}
					end := len(t)
					for j := i + 4; j < len(t); j++ {
						if t[j].op(";") {
							end = j
							break
						}
					}
					c := ""
					if t[i+3].Text == "=" || t[i+3].Text == "??=" {
						c = phpNewOf(t[i+4:end], f.class)
					}
					if out[f.class] == nil {
						out[f.class] = map[string]string{}
					}
					p := t[i+2].Text
					if prev, had := out[f.class][p]; had && !strings.EqualFold(prev, c) {
						c = ""
					}
					out[f.class][p] = c
				}
			})
		}
	}
	return out
}

// retClasses maps the summaries key of each PHP function and method declared
// once in the file to the class every return of it makes, as written.
func retClasses(funcs map[string][]*fnInfo) map[string]string {
	statics := staticNews(funcs)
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
			if c == "" && f.class != "" && len(r) == 3 && (r[0].word("self") || r[0].word("static")) && r[1].op("::") && r[2].Kind == Var {
				c = statics[f.class][r[2].Text]
			}
			if c == "" || cls != "" && !strings.EqualFold(cls, c) {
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
// class type, or private and only ever written new of one class in the class.
func propClasses(toks []Token, funcs map[string][]*fnInfo) map[string]map[string]string {
	var out map[string]map[string]string
	set := func(cls, p, c string) {
		if out == nil {
			out = map[string]map[string]string{}
		}
		k := strings.ToLower(cls)
		if out[k] == nil {
			out[k] = map[string]string{}
		}
		out[k][p] = c
	}
	private := map[string]bool{} // "class\x00$p": declared private without a type
	for i := 0; i+2 < len(toks); i++ {
		if !toks[i].word("class") || toks[i+1].Kind != Ident || i > 0 && (toks[i-1].op("::") || toks[i-1].word("new")) {
			continue
		}
		cls := toks[i+1].Text
		open := -1
		for j := i + 2; j < len(toks); j++ {
			if toks[j].op("{") {
				open = j
				break
			}
			if toks[j].op(";") {
				break
			}
		}
		if open < 0 {
			continue
		}
		end := closeOf(toks, open)
		for j, depth := open+1, 0; j < end; j++ {
			switch {
			case isOpen(toks[j]):
				depth++
			case isClose(toks[j]):
				depth--
			}
			if depth != 0 || !(toks[j].word("public") || toks[j].word("protected") || toks[j].word("private") || toks[j].word("var")) || j > open+1 && !(toks[j-1].op(";") || toks[j-1].op("{") || toks[j-1].op("}")) {
				continue
			}
			// modifiers, then a type or none, then $p
			k, priv, static := j, false, false
			for k < end && (toks[k].word("public") || toks[k].word("protected") || toks[k].word("private") || toks[k].word("var") || toks[k].word("static") || toks[k].word("readonly")) {
				priv = priv || toks[k].word("private")
				static = static || toks[k].word("static")
				k++
			}
			if static {
				continue
			}
			nullable := k < end && toks[k].op("?")
			if nullable {
				k++
			}
			var ty strings.Builder
			for k < end && (toks[k].Kind == Ident || toks[k].op(`\`)) {
				ty.WriteString(toks[k].Text)
				k++
			}
			if k >= end || toks[k].Kind != Var {
				continue
			}
			switch t := ty.String(); {
			case t != "" && !phpScalar[strings.ToLower(t)]:
				if strings.EqualFold(t, "self") || strings.EqualFold(t, "static") {
					t = cls
				}
				set(cls, toks[k].Text, t)
			case t == "" && priv:
				private[strings.ToLower(cls)+"\x00"+toks[k].Text] = true
			}
		}
	}
	if len(private) == 0 {
		return out
	}
	// a private property without a type: every $this->p write in the class's
	// methods (and the closures in them) must be new of one class
	writes := map[string]string{} // "class\x00$p" → class, "" when some write is not
	for _, key := range slices.Sorted(maps.Keys(funcs)) {
		for _, x := range funcs[key] {
			f := x.f
			if f.class == "" {
				continue
			}
			lc := strings.ToLower(f.class)
			walkToks(f.body, 0, func(t []Token) {
				for i := 0; i+3 < len(t); i++ {
					if t[i].Kind != Var || t[i].Text != "$this" || !t[i+1].op("->") || t[i+2].Kind != Ident {
						continue
					}
					k := lc + "\x00$" + t[i+2].Text
					if !private[k] {
						continue
					}
					next := t[i+3]
					switch {
					case next.op("->") || next.op("(") || next.op(")") || next.op(",") || next.op(";") || next.op("]") || next.op("?") || next.op(":") || next.op(".") || cmpOp(next):
						continue // a read
					case next.Text == "=" && next.Kind == Op:
						end := len(t)
						for j := i + 4; j < len(t); j++ {
							if t[j].op(";") {
								end = j
								break
							}
						}
						c := phpNewOf(t[i+4:end], f.class)
						if prev, had := writes[k]; had && !strings.EqualFold(prev, c) {
							c = ""
						}
						writes[k] = c
					default:
						writes[k] = "" // $this->p[...] = , $this->p .= , &$this->p, anything else
					}
					if i > 0 && t[i-1].op("&") {
						writes[k] = ""
					}
				}
			})
		}
	}
	for _, k := range slices.Sorted(maps.Keys(private)) {
		if c := writes[k]; c != "" {
			cls, p, _ := strings.Cut(k, "\x00")
			set(cls, p, c)
		}
	}
	return out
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
	switch {
	case t[0].Kind == Ident && t[1].op("(") && closeOf(t, 1) == len(t)-1:
		name = t[0].Text
	case len(t) >= 5 && t[0].Kind == Ident && t[1].op("::") && t[2].Kind == Ident && t[3].op("(") && closeOf(t, 3) == len(t)-1:
		cls, name = t[0].Text, t[2].Text
		if strings.EqualFold(cls, "self") || strings.EqualFold(cls, "static") {
			cls = a.cls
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
	if c := a.retCls[key]; c != "" {
		return c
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
		return p.files[f].RetClass[k]
	}
	return ""
}

// qualifyRet writes each class of a file's RetClass as named from anywhere:
// \N\C through the file's namespace and use clauses.
func qualifyRet(rc map[string]string, fi *fileIndex) map[string]string {
	for _, k := range slices.Sorted(maps.Keys(rc)) {
		c := rc[k]
		if strings.HasPrefix(c, `\`) {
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
