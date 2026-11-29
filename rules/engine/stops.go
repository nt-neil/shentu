package engine

import (
	"strconv"
	"strings"
)

// Stop is where a flow of input was stopped on its way to a sink, as the
// project's calls pass saw it: a sanitizer the value went through, or a check
// it passed. ClearByCalls clears a finding of a file on its own only with one
// of these for its rule, path and line: the proof that the calls across files
// show the input checked, not merely that they do not report it.
type Stop struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Rule string `json:"rule"`
	Kind string `json:"kind"` // "sanitizer" or "check"
	What string `json:"what"` // the rule's sanitizer pattern, or the check's text
}

// Evidence is a sink line of the file the calls pass reached only with values
// a Stop made clean.
type Evidence struct {
	Rule string `json:"rule"`
	Path string `json:"path"`
	Line int    `json:"line"`
	By   Stop   `json:"by"`
}

// stopAt records a stop at line of the analysed file and returns its number
// (0: none recorded, outside a project). A sanitizer whose name the project
// may bind to something else (sanitizerShadowed) is no stop.
func (a *analysis) stopAt(line int, kind, what string) int32 {
	if a.proj == nil {
		return 0
	}
	p := a.proj
	s := Stop{Path: a.file, Line: line, Rule: a.r.rule.ID, Kind: kind, What: what}
	if n, ok := p.stopIdx[s]; ok {
		return n
	}
	if p.stopIdx == nil {
		p.stopIdx = map[Stop]int32{}
	}
	p.stops = append(p.stops, s)
	n := int32(len(p.stops))
	p.stopIdx[s] = n
	return n
}

// evidence records that the sink at l was reached only by values stop made
// clean (the first stop seen holds).
func (a *analysis) evidence(l loc, stop int32) {
	if a.proj == nil || stop == 0 || a.proj.evid == nil {
		return
	}
	k := a.r.rule.ID + "\x00" + l.path + "\x00" + strconv.Itoa(l.line)
	if _, ok := a.proj.evid[k]; !ok {
		a.proj.evid[k] = stop
	}
}

// evidenceOf lists the evidence the last calls pass recorded at the sinks of
// path.
func (p *Project) evidenceOf(path string) []Evidence {
	var out []Evidence
	for k, n := range p.evid {
		rule, rest, _ := strings.Cut(k, "\x00")
		i := strings.LastIndexByte(rest, 0)
		if i < 0 || rest[:i] != path || n <= 0 || int(n) > len(p.stops) {
			continue
		}
		line, _ := strconv.Atoi(rest[i+1:])
		out = append(out, Evidence{Rule: rule, Path: path, Line: line, By: p.stops[n-1]})
	}
	return out
}

// firstStop is the stop of a value made of two: the first one known.
func firstStop(x, y int32) int32 {
	if x != 0 {
		return x
	}
	return y
}

// sanitizerStop is the Stop of a sanitizer call at t[i:end] (pattern s, its
// "(" at open, -1 for a cast): one, when what it is given holds input and its
// name surely is the sanitizer's; the operand's own stop when it holds none.
func (a *analysis) sanitizerStop(st state, t []Token, i, end int, s *pat, open int) int32 {
	if a.proj == nil {
		return 0
	}
	var ov val
	if open >= 0 {
		if c := closeOf(t, open); c > open {
			ov = a.anyOf(st, splitTop(t[open+1:c], isComma), false)
		}
	} else if i+len(s.toks) < end {
		ov = a.expr(st, t[i+len(s.toks):end], false)
	}
	if !ov.taint {
		return ov.stop
	}
	if a.sanitizerShadowed(t, i, s) {
		return 0
	}
	return a.stopAt(t[i].Line, "sanitizer", s.raw)
}

// checkStop is the Stop of a check (cond) that made input clean: none when a
// built-in predicate it calls (startsWith, strpos, in_array: predicates) may
// be bound to something else in the project. A validator of the project's own
// is read from its code (its summary), and boundOnce guards one in another
// file.
func (a *analysis) checkStop(cond []Token) int32 {
	if a.proj == nil {
		return 0
	}
	for j := 0; j+1 < len(cond); j++ {
		if cond[j].Kind == Ident && cond[j+1].op("(") && predicates[cond[j].Text] && a.nameShadowed(cond, j, cond[j].Text, "") {
			return 0
		}
	}
	var b strings.Builder
	for j, tk := range cond {
		if j > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(tk.Text)
		if b.Len() > 80 {
			break
		}
	}
	what := b.String()
	if len(what) > 80 {
		what = what[:80] + "..."
	}
	return a.stopAt(cond[0].Line, "check", what)
}

// sanitizerShadowed reports whether the sanitizer matched at t[i] may not be
// the one the rule means (N-SD-4): its name, or the object it is called on,
// is bound by the project itself.
func (a *analysis) sanitizerShadowed(t []Token, i int, s *pat) bool {
	name, recv := "", ""
	for k := len(s.toks) - 1; k >= 0; k-- {
		if s.toks[k].Kind == Ident || s.toks[k].Kind == Var {
			name = s.toks[k].Text
			if k >= 2 && (s.toks[k-1].op(".") || s.toks[k-1].op("->") || s.toks[k-1].op("::")) && s.toks[k-2].Kind == Ident {
				recv = s.toks[k-2].Text
			}
			break
		}
	}
	if name == "" {
		return false // a cast or an operator: (int), typeof
	}
	return a.nameShadowed(t, i, name, recv)
}

// nameShadowed reports whether a call of name (on recv, "" for none) at t[i]
// of the analysed file may reach something the project binds: the file
// defines, assigns, renames by an import or uses as an object key that name;
// recv is not a module the file imports from outside the project (a JavaScript
// core module, an import of a package); name is imported from the project or
// under another name; or, in PHP, a file of the project declares a function of
// that name (in any namespace).
func (a *analysis) nameShadowed(t []Token, i int, name, recv string) bool {
	p := a.proj
	fi := p.files[a.file]
	if fi == nil {
		return true
	}
	lb := p.localBinds(a.file, fi.Lang)
	if lb == nil || lb.names[name] {
		return true
	}
	lname := strings.ToLower(name)
	if fi.Lang == "php" {
		if len(p.funcs["php"][lname]) > 0 {
			return true
		}
		for k := range p.funcs["php"] {
			if strings.HasSuffix(k, `\`+lname) {
				return true
			}
		}
	}
	project := func(m imp) bool { return p.module(a.file, fi.Lang, m.Module, "") != "" }
	if recv != "" {
		if lb.names[recv] {
			return true
		}
		if i < len(t) && t[i].Flags&FlagModule != 0 {
			return false // a Node core module (normalizeModules)
		}
		m, ok := fi.Imports[recv]
		return !ok || m.Name != "" || project(m)
	}
	if m, ok := fi.Imports[name]; ok {
		return m.Name != name || project(m)
	}
	return false
}

// binds are the names a file binds itself (nameShadowed).
type binds struct{ names map[string]bool }

// localBinds reads, once per file, the names it defines (function, def,
// class, const, let, var), assigns (name =, x.name =), renames by an import
// (as name, PHP use function ... name) or uses as an object key (name:).
func (p *Project) localBinds(f, lang string) *binds {
	if b, ok := p.binds[f]; ok {
		return b
	}
	src, err := p.read(f)
	if err != nil {
		return nil
	}
	t := lex(lang, string(src), newBudget(p.e.Limits))
	b := &binds{names: map[string]bool{}}
	for i, tk := range t {
		if tk.Kind != Ident && tk.Kind != Var {
			continue
		}
		prev, next := Token{}, Token{}
		if i > 0 {
			prev = t[i-1]
		}
		if i+1 < len(t) {
			next = t[i+1]
		}
		required := next.op("=") && i+2 < len(t) && t[i+2].word("require") // const path = require('path'): an import
		switch {
		case required:
		case prev.word("function") || prev.word("def") || prev.word("class") || prev.word("const") || prev.word("let") || prev.word("var"):
			b.names[tk.Text] = true
		case next.op("=") || prev.word("as"):
			b.names[tk.Text] = true
		case next.op(":") && (prev.op("{") || prev.op(",")):
			b.names[tk.Text] = true
		case lang == "php" && (next.op(";") || next.op(",")) && i >= 2 && prev.op(`\`) && usesFunction(t, i):
			b.names[tk.Text] = true
		}
	}
	if p.binds == nil {
		p.binds = map[string]*binds{}
	}
	p.binds[f] = b
	return b
}

// usesFunction reports whether t[i] ends a PHP "use function A\b" clause.
func usesFunction(t []Token, i int) bool {
	for j := i - 1; j > 0 && t[j].Line == t[i].Line; j-- {
		if t[j].word("function") && t[j-1].word("use") {
			return true
		}
		if t[j].op(";") {
			return false
		}
	}
	return false
}
