package engine

import "strings"

// boundOnce reports whether name has one binding in file f, the function the
// project resolved a call to: declared once (function name, def name, const
// name = ...), never assigned again (name = ..., x.name = other, self.name =
// ...), not decorated (Python @deco above def name), and not a key or an alias
// another value takes ({ name: other }, export { other as name }, import other
// as name). Otherwise the call may reach another function than the one the
// summary is of, which is no proof the flow was checked (ClearByCalls:
// CallsPart.Complete). PHP functions are bound once by the language, and PHP
// methods are not reassigned: they count as bound once.
func (p *Project) boundOnce(f, name string) bool {
	if i := strings.LastIndex(name, "::"); i >= 0 {
		name = name[i+2:]
	}
	fi := p.files[f]
	if fi == nil {
		return false
	}
	if fi.Lang == "php" {
		return true
	}
	k := f + "\x00" + name
	if b, ok := p.bound[k]; ok {
		return b
	}
	b := false
	if src, err := p.read(f); err == nil {
		b = bindingsOnce(lex(fi.Lang, string(src), newBudget(p.e.Limits)), name, fi.Lang == "python")
	}
	if p.bound == nil {
		p.bound = map[string]bool{}
	}
	p.bound[k] = b
	return b
}

// bindingsOnce is boundOnce on the tokens of one file.
func bindingsOnce(t []Token, name string, py bool) bool {
	decl := 0
	same := func(j int) bool { return j < len(t) && t[j].Kind == Ident && t[j].Text == name }
	for i := range t {
		if t[i].Kind != Ident || t[i].Text != name {
			continue
		}
		prev := func(n int) Token {
			if i-n >= 0 {
				return t[i-n]
			}
			return Token{}
		}
		next := func(n int) Token {
			if i+n < len(t) {
				return t[i+n]
			}
			return Token{}
		}
		switch {
		case prev(1).word("function") || prev(1).word("def") || prev(1).word("class"):
			decl++
			if py && prev(1).word("def") && decorated(t, i-1) {
				return false
			}
		case prev(1).word("const") || prev(1).word("let") || prev(1).word("var"):
			decl++
		case next(1).op("=") && prev(1).op(".") && !same(i+2):
			return false // exports.name = other, self.name = ..., obj.name = ...
		case next(1).op("=") && !prev(1).op("."):
			return false // name = ... after its declaration
		case next(1).op(":") && (prev(1).op("{") || prev(1).op(",")) && !(same(i+2) && (next(3).op(",") || next(3).op("}"))):
			return false // { name: other }
		case prev(1).word("as") && !(i >= 2 && same(i-2)):
			return false // export { other as name }, import other as name
		}
	}
	return decl == 1
}

// decorated reports whether the Python def at t[d] has a decorator: a line
// starting with @ right above it (the lexer's line-end and indent tokens,
// which have no text, aside).
func decorated(t []Token, d int) bool {
	if d > 0 && t[d-1].word("async") {
		d--
	}
	j := d - 1
	for j >= 0 && t[j].Text == "" {
		j--
	}
	if j < 0 || t[j].Line >= t[d].Line {
		return false
	}
	line, first := t[j].Line, j
	for k := j; k >= 0 && t[k].Line == line; k-- {
		if t[k].Text != "" {
			first = k
		}
	}
	return t[first].op("@")
}
