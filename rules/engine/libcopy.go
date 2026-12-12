package engine

import "strings"

// libCopied returns the parameters a JS function only copies key by key into
// another object it then returns, as a bundler's spread helper does:
//
//	var __spreadValues = (a, b) => {
//	  for (var prop in b || (b = {}))
//	    if (__hasOwnProp.call(b, prop))
//	      __defNormalProp(a, prop, b[prop]);
//	  if (__getOwnPropSymbols)
//	    for (var prop of __getOwnPropSymbols(b)) {
//	      if (__propIsEnum.call(b, prop))
//	        __defNormalProp(a, prop, b[prop]);
//	    }
//	  return a;
//	};
//
// Such a parameter is not built into a string (libMoved), but the result is
// a copy of it: it carries the parameter's input (interproc.go sets s.ret).
// The whole body must have this shape, every name it relies on resolved in
// the file by what it holds, not by its name (fileConst, defProp); anything
// else and nothing is returned (fail closed: libMoved counts the loops).
func (a *analysis) libCopied(fi *fnInfo, of map[string]string) (copied map[string]bool, into string) {
	if a.php || a.py || a.sc == nil {
		return nil, ""
	}
	out, target := map[string]bool{}, ""
	// keep reports whether s is a loop that copies a parameter into target
	keep := func(s *stmt) bool {
		p, o := a.keyCopy(s, of)
		if p == "" || target != "" && o != target {
			return false
		}
		target = o
		out[p] = true
		return true
	}
	local := map[string]bool{} // var o = {}
	var rets int
	for _, s := range fi.f.body {
		t := trimSemi(s.toks)
		switch {
		case len(s.funcs) > 0:
			return nil, ""
		case s.kind == sLoop && keep(s):
		case s.kind == sIf && len(s.els) == 0 && len(t) == 1 && t[0].Kind == Ident && of[t[0].Text] == "" && len(s.body) > 0:
			// if (__getOwnPropSymbols) for (...): a guard on a name of the file
			for _, b := range s.body {
				if b.kind != sLoop || len(b.funcs) > 0 || !keep(b) {
					return nil, ""
				}
			}
		case s.kind == sSimple && len(t) == 5 && (t[0].word("var") || t[0].word("let") || t[0].word("const")) &&
			t[1].Kind == Ident && of[t[1].Text] == "" && t[2].op("=") && t[3].op("{") && t[4].op("}"):
			local[t[1].Text] = true
		case s.kind == sSimple && len(t) == 2 && t[0].word("return") && t[1].Kind == Ident:
			rets++
			if target == "" || t[1].Text != target {
				return nil, ""
			}
		default:
			return nil, ""
		}
	}
	if rets != 1 || len(out) == 0 || of[target] == "" && !local[target] || out[of[target]] {
		return nil, ""
	}
	return out, target
}

// keyCopy reports the parameter p that loop s goes over and the name o it
// copies it into, key by key: a header for (var k in p), for (var k in p ||
// (p = {})) or for (var k of G(p)) with G Object.keys,
// Object.getOwnPropertyNames or Object.getOwnPropertySymbols (as itself or a
// file constant); a body of guards H.call(p, k) (H Object.prototype's
// hasOwnProperty or propertyIsEnumerable, as a file constant) or
// p.hasOwnProperty(k), and stores o[k] = p[k] or F(o, k, p[k]) with F a
// function of the file that only defines the property (defProp).
func (a *analysis) keyCopy(s *stmt, of map[string]string) (p, o string) {
	if s.loop != "in" || len(s.funcs) > 0 {
		return "", ""
	}
	h := trimSemi(s.toks)
	if len(h) > 0 && (h[0].word("var") || h[0].word("let") || h[0].word("const")) {
		h = h[1:]
	}
	if len(h) < 3 || h[0].Kind != Ident || of[h[0].Text] != "" {
		return "", ""
	}
	k, r := h[0].Text, h[2:]
	param := func(t Token) bool { return t.Kind == Ident && of[t.Text] == t.Text }
	switch {
	case h[1].word("in") && len(r) == 1 && param(r[0]):
		p = r[0].Text
	case h[1].word("in") && len(r) == 8 && param(r[0]) && r[1].op("||") && r[2].op("(") && r[3].Text == r[0].Text &&
		r[3].Kind == Ident && r[4].op("=") && r[5].op("{") && r[6].op("}") && r[7].op(")"):
		p = r[0].Text // b || (b = {})
	case h[1].word("of") && len(r) == 4 && r[0].Kind == Ident && r[1].op("(") && param(r[2]) && r[3].op(")") && keysOf[a.fileConst(r[0].Text)]:
		p = r[2].Text
	case h[1].word("of") && len(r) == 6 && r[0].word("Object") && r[1].op(".") && keysOf["Object."+r[2].Text] && r[3].op("(") && param(r[4]) && r[5].op(")"):
		p = r[4].Text
	}
	if p == "" {
		return "", ""
	}
	var stores func(ss []*stmt, depth int) bool
	stores = func(ss []*stmt, depth int) bool {
		if depth > 4 || len(ss) == 0 {
			return false
		}
		for _, x := range ss {
			t := trimSemi(x.toks)
			if len(x.funcs) > 0 || len(x.els) > 0 {
				return false
			}
			switch {
			case x.kind == sBlock && len(t) == 0:
				if !stores(x.body, depth+1) {
					return false
				}
			case x.kind == sIf:
				// H.call(p, k), p.hasOwnProperty(k)
				guard := len(t) == 8 && t[0].Kind == Ident && t[1].op(".") && t[2].word("call") && t[3].op("(") && t[4].word(p) &&
					t[5].op(",") && t[6].word(k) && t[7].op(")") && ownCheck[a.fileConst(t[0].Text)] ||
					len(t) == 6 && t[0].word(p) && t[1].op(".") && t[2].word("hasOwnProperty") && t[3].op("(") && t[4].word(k) && t[5].op(")")
				if !guard || !stores(x.body, depth+1) {
					return false
				}
			case x.kind == sSimple && len(t) == 9 && t[0].Kind == Ident && t[1].op("[") && t[2].word(k) && t[3].op("]") && t[4].op("=") &&
				t[5].word(p) && t[6].op("[") && t[7].word(k) && t[8].op("]"):
				if !a.copyInto(t[0].Text, p, k, &o) {
					return false
				}
			case x.kind == sSimple && len(t) == 11 && t[0].Kind == Ident && t[1].op("(") && t[2].Kind == Ident && t[3].op(",") &&
				t[4].word(k) && t[5].op(",") && t[6].word(p) && t[7].op("[") && t[8].word(k) && t[9].op("]") && t[10].op(")"):
				if !a.defProp(t[0].Text) || !a.copyInto(t[2].Text, p, k, &o) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	if !stores(s.body, 0) || o == "" {
		return "", ""
	}
	return p, o
}

// copyInto checks that name, the object a loop stores into, is neither the
// parameter it goes over nor its key, and is the same in every store.
func (a *analysis) copyInto(name, p, k string, o *string) bool {
	if name == p || name == k || *o != "" && *o != name {
		return false
	}
	*o = name
	return true
}

// copyCall reports whether f is the one function of the file of that name, and
// f(o, p) copies p key by key into o and returns o (libCopied): f({}, p) is a
// copy of p.
func (a *analysis) copyCall(f string) bool {
	if a.sc == nil {
		return false
	}
	infos := a.sc.funcs[f]
	if len(infos) != 1 || len(infos[0].params) != 2 || infos[0].params[0] == "" || infos[0].params[1] == "" {
		return false
	}
	fi := infos[0]
	of := map[string]string{fi.params[0]: fi.params[0], fi.params[1]: fi.params[1]}
	copied, into := a.libCopied(fi, of)
	return copied[fi.params[1]] && into == fi.params[0] && len(copied) == 1
}

// keysOf lists the calls whose result lists an object's own keys.
var keysOf = map[string]bool{"Object.keys": true, "Object.getOwnPropertyNames": true, "Object.getOwnPropertySymbols": true}

// ownCheck lists the methods a key-copy loop may guard with (H.call(p, k)).
var ownCheck = map[string]bool{"Object.prototype.hasOwnProperty": true, "Object.prototype.propertyIsEnumerable": true}

// defProp reports whether name is the one function of the file of that name
// and only defines a property: (obj, key, value) => obj[key] = value, or
// key in obj ? D(obj, key, { enumerable: true, ..., value }) : obj[key] = value
// with D Object.defineProperty (a file constant).
func (a *analysis) defProp(name string) bool {
	infos := a.sc.funcs[name]
	if len(infos) != 1 || len(infos[0].params) != 3 || len(infos[0].f.body) != 1 {
		return false
	}
	obj, key, val := infos[0].params[0], infos[0].params[1], infos[0].params[2]
	if obj == "" || key == "" || val == "" || obj == key || key == val || obj == val {
		return false
	}
	b := infos[0].f.body[0]
	t := trimSemi(b.toks)
	if b.kind != sSimple || len(b.funcs) > 0 {
		return false
	}
	if len(t) > 0 && t[0].word("return") {
		t = t[1:]
	}
	set := func(t []Token) bool { // obj[key] = value
		return len(t) == 6 && t[0].word(obj) && t[1].op("[") && t[2].word(key) && t[3].op("]") && t[4].op("=") && t[5].word(val)
	}
	if set(t) {
		return true
	}
	if len(t) < 17 || !t[0].word(key) || !t[1].word("in") || !t[2].word(obj) || !t[3].op("?") || t[4].Kind != Ident ||
		a.fileConst(t[4].Text) != "Object.defineProperty" || !t[5].op("(") || !t[6].word(obj) || !t[7].op(",") ||
		!t[8].word(key) || !t[9].op(",") || !t[10].op("{") {
		return false
	}
	j, seen := 11, false
	for j < len(t) && !t[j].op("}") {
		switch {
		case t[j].word(val): // { value } shorthand
			seen = true
			j++
		case j+2 < len(t) && t[j].Kind == Ident && t[j+1].op(":") && t[j+2].word(val) && t[j].Text == "value":
			seen = true
			j += 3
		case j+2 < len(t) && t[j].Kind == Ident && t[j].Text != "value" && t[j+1].op(":") && (t[j+2].word("true") || t[j+2].word("false")):
			j += 3
		default:
			return false
		}
		if j < len(t) && t[j].op(",") {
			j++
		}
	}
	return seen && j+3 < len(t) && t[j].op("}") && t[j+1].op(")") && t[j+2].op(":") && set(t[j+3:])
}

// fileConst returns what name holds when the file sets it once, to a dotted
// path, in a var, let or const declaration ("Object.prototype.hasOwnProperty");
// "" otherwise.
func (a *analysis) fileConst(name string) string {
	t := a.ftoks
	got := ""
	for i := 0; i+1 < len(t); i++ {
		if t[i].Kind != Ident || t[i].Text != name || !t[i+1].op("=") || i > 0 && t[i-1].op(".") {
			continue
		}
		if got != "" || i == 0 || !(t[i-1].word("var") || t[i-1].word("let") || t[i-1].word("const")) {
			return "" // set more than once, or not declared there
		}
		var path []string
		j := i + 2
		for ; j < len(t) && t[j].Kind == Ident; j += 2 {
			path = append(path, t[j].Text)
			if j+1 >= len(t) || !t[j+1].op(".") {
				j++
				break
			}
		}
		if len(path) < 2 || j < len(t) && !t[j].op(";") && t[j].Line == t[j-1].Line {
			return ""
		}
		got = strings.Join(path, ".")
	}
	return got
}
