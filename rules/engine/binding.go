package engine

import (
	"maps"
	"slices"
	"strings"
)

// The names a call or a sanitizer of the project's calls pass may rely on,
// read as a list of what each occurrence of the name may be (an allowlist):
// anything else, a file that binds names in ways the tokens do not show, or a
// name some file writes as a member, makes the name unsure. Shared by
// boundOnce (N-SD-1: the callee a call reached) and nameShadowed (N-SD-4: the
// sanitizer or check a flow was stopped at).

// memberWrites lists the names t writes as a member of something
// (fileIndex.Members): x.name = (not ==), x["name"] =, setattr(x, "name", ...),
// Object.defineProperty(x, "name", ...). exports.name = name and
// module.exports.name = name export the function of that name, and are not
// listed.
func memberWrites(t []Token) []string {
	seen := map[string]bool{}
	add := func(n string) {
		if n != "" && !seen[n] {
			seen[n] = true
		}
	}
	for i := 1; i+1 < len(t); i++ {
		switch {
		case t[i].Kind == Ident && t[i-1].op(".") && t[i+1].op("="):
			if i >= 2 && t[i-2].word("exports") && i+2 < len(t) && t[i+2].Kind == Ident && t[i+2].Text == t[i].Text &&
				(i+3 >= len(t) || t[i+3].op(";") || t[i+3].Line > t[i+2].Line) {
				continue // exports.clean = clean
			}
			add(t[i].Text)
		case t[i].Kind == Str && t[i-1].op("[") && t[i+1].op("]") && i+2 < len(t) && t[i+2].op("="):
			add(t[i].Text)
		case t[i].Kind == Ident && (t[i].Text == "setattr" || t[i].Text == "defineProperty" || t[i].Text == "defineProperties") && t[i+1].op("("):
			c := closeOf(t, i+1)
			for j := i + 2; j < c && j < len(t); j++ {
				if t[j].Kind == Str {
					add(t[j].Text)
				}
			}
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

// memberWritten reports whether a JavaScript or Python file of the project
// writes name as a member (fileIndex.Members).
func (p *Project) memberWritten(name string) bool {
	if p.members == nil {
		p.members = map[string]bool{}
		for _, fi := range p.files {
			for _, n := range fi.Members {
				p.members[n] = true
			}
		}
	}
	return p.members[name]
}

// dynamicBinds reports whether the file binds names in ways its tokens do not
// show: Python's import *, globals(), locals(), vars(), setattr(), exec(),
// __dict__; JavaScript's Object.assign(), Object.defineProperty(ies)(),
// Reflect.set(), export * from.
func dynamicBinds(t []Token, lang string) bool {
	for i := 0; i+1 < len(t); i++ {
		tk := t[i]
		switch lang {
		case "python":
			if tk.word("import") && t[i+1].op("*") || tk.Kind == Ident && tk.Text == "__dict__" {
				return true
			}
			if tk.Kind == Ident && t[i+1].op("(") && (i == 0 || !t[i-1].op(".")) {
				switch tk.Text {
				case "globals", "locals", "vars", "setattr", "exec":
					return true
				}
			}
		case "js":
			if tk.word("export") && t[i+1].op("*") {
				return true
			}
			if tk.Kind == Ident && t[i+1].op("(") && i >= 2 && t[i-1].op(".") {
				switch t[i-2].Text + "." + tk.Text {
				case "Object.assign", "Object.defineProperty", "Object.defineProperties", "Reflect.set":
					return true
				}
			}
		}
	}
	return false
}

// boundOnce reports whether name has one binding in file f, the function the
// project resolved a call to. Every occurrence of the name must be one of: its
// one declaration (function name, def name not decorated, const name =), a
// call of it (name(...), x.name(...)), or a plain export of it ({ name },
// { name: name }, exports.name = name, export { name }). The file must not
// bind names dynamically (dynamicBinds), and no file of the project may write
// the name as a member (memberWritten). Otherwise the call may reach another
// function than the one the summary is of, which is no proof the flow was
// checked (CallsPart.Complete). PHP functions are bound once by the language,
// and PHP methods are not reassigned: they count as bound once.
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
	if t := p.tokensOf(f, fi.Lang); t != nil && !p.memberWritten(name) && !dynamicBinds(t, fi.Lang) {
		b = bindingsOnce(t, name, fi.Lang == "python")
	}
	if p.bound == nil {
		p.bound = map[string]bool{}
	}
	p.bound[k] = b
	return b
}

// tokensOf lexes f again (the last one is kept: the questions about a file
// come together).
func (p *Project) tokensOf(f, lang string) []Token {
	if p.lexFile == f {
		return p.lexToks
	}
	src, err := p.read(f)
	if err != nil {
		return nil
	}
	p.lexFile, p.lexToks = f, lex(lang, string(src), newBudget(p.e.Limits))
	return p.lexToks
}

// bindingsOnce is boundOnce's allowlist on the tokens of one file.
func bindingsOnce(t []Token, name string, py bool) bool {
	decl := 0
	for i := range t {
		if t[i].Kind == Str && t[i].Text == name {
			return false // ["clean"]: pass, module.exports["clean"], defineProperty(x, "clean")
		}
		if t[i].Kind != Ident || t[i].Text != name {
			continue
		}
		switch {
		case at(t, i-1).word("function") || at(t, i-1).word("def"):
			decl++
			if py && decorated(t, i-1) {
				return false
			}
		case !py && at(t, i-1).word("const") && at(t, i+1).op("="):
			decl++
		case called(t, i):
		case exported(t, i, name):
		default:
			return false
		}
	}
	return decl == 1
}

// at is t[i], or no token outside t.
func at(t []Token, i int) Token {
	if i >= 0 && i < len(t) {
		return t[i]
	}
	return Token{}
}

// called reports a call of the name at t[i]: name(...) or x.name(...), not a
// declaration.
func called(t []Token, i int) bool {
	p := at(t, i-1)
	return at(t, i+1).op("(") && !p.word("function") && !p.word("def") && !p.word("class")
}

// exported reports a plain JavaScript export of the name at t[i]: { name } or
// { name: name } in an object literal that is not assigned to (a destructuring
// pattern), exports.name = name, or the name on the right of it.
func exported(t []Token, i int, name string) bool {
	same := func(j int) bool { return at(t, j).Kind == Ident && at(t, j).Text == name }
	switch {
	case at(t, i-1).op(".") && at(t, i-2).word("exports") && at(t, i+1).op("=") && same(i+2):
		return true // exports.name = name, module.exports.name = name
	case at(t, i-1).op("=") && at(t, i-2).Kind == Ident && same(i-2) && at(t, i-3).op(".") && at(t, i-4).word("exports"):
		return true // ... = name
	case (at(t, i-1).op("{") || at(t, i-1).op(",")) && (at(t, i+1).op("}") || at(t, i+1).op(",")),
		(at(t, i-1).op("{") || at(t, i-1).op(",")) && at(t, i+1).op(":") && same(i+2) && (at(t, i+3).op("}") || at(t, i+3).op(",")),
		at(t, i-1).op(":") && same(i-2) && (at(t, i-3).op("{") || at(t, i-3).op(",")):
		c := i
		for depth := 0; c < len(t); c++ {
			if t[c].op("{") || t[c].op("[") || t[c].op("(") {
				depth++
			} else if t[c].op("}") || t[c].op("]") || t[c].op(")") {
				if depth == 0 {
					break
				}
				depth--
			}
		}
		return at(t, c).op("}") && !at(t, c+1).op("=") // not { name } = other
	}
	return false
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
