package engine

import (
	"maps"
	"slices"
)

// What nameShadowed (stops.go) reads of a file to tell whether a sanitizer's
// or a check's name may be bound by the project to something else.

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

// declUsed reports whether a file of the project names the requires of the
// declaration route model id (fileIndex.Declared): an MCP server's tools may
// be declared in files that do not name the SDK.
func (p *Project) declUsed(id string) bool {
	if p.declModels == nil {
		p.declModels = map[string]bool{}
		for _, fi := range p.files {
			for _, n := range fi.Declared {
				p.declModels[n] = true
			}
		}
	}
	return p.declModels[id]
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
	if baseLang(lang) == "php" {
		p.lexToks = globalWpdb(p.lexToks, p.wpdbNames())
	}
	return p.lexToks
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
