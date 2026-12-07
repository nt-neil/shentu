package engine

import "slices"

// Python runs a function later, on another thread or greenlet, through calls
// that take the function and its arguments apart:
//
//	gevent.spawn(f, a)                     threading.Thread(target=f, args=(a,), kwargs={'k': b})
//	asyncio.to_thread(f, a)                threading.Thread(None, f, None, (a,))
//	executor.submit(f, a)                  loop.run_in_executor(None, f, a)
//
// pyDeferred rewrites each into the call it makes, f(a) (f(a, k=b)), in the
// tokens of the file, so every pass follows it as it follows f(a): the
// function's summary, in the file or in another, its sinks and Via. f and its
// "(" take the line the call starts on, as a direct call written there; the
// arguments and ")" keep theirs. What follows the call stays (.start(), await).
// A Thread is no value its function returns: one assigned in a statement of
// its own (t = Thread(target=f, args=(a,))) becomes t = Thread(); f(a); one
// at the start of a statement (Thread(...).start()) is rewritten in place;
// any other is left.
//
// The first three are known by the module they come from (import gevent,
// from threading import Thread as T). submit and run_in_executor are methods
// of an object of any class, so they count only when the function passed is
// one the file names surely: a def of the file, a name it imports, self.m or
// cls.m, or a module it imports .f; and not when the file defines a function
// of that name itself (class Form: def submit). A module's function whose
// name the file defines again (from gevent import spawn, then def spawn) is
// the file's. Left as they are: a function passed some other way (a lambda,
// a call's result, a parameter, (f)), args or kwargs that are not one
// bracket written out (args=a, kwargs=d, args=(a,) if x else ()), a call's
// method (ThreadPoolExecutor().submit), and functools.partial.
func pyDeferred(toks []Token) []Token {
	if !slices.ContainsFunc(toks, func(t Token) bool {
		return t.Kind == Ident && (t.Text == "spawn" || t.Text == "Thread" || t.Text == "to_thread" || t.Text == "submit" || t.Text == "run_in_executor")
	}) {
		return toks
	}
	fi := &fileIndex{Lang: "python"}
	indexPython(toks, fi)
	defs := map[string]bool{} // names the file defines: def, class
	for i := 1; i < len(toks); i++ {
		if (toks[i-1].word("def") || toks[i-1].word("class")) && toks[i].Kind == Ident {
			defs[toks[i].Text] = true
		}
	}
	// qualified gives the module.name a call's callee at toks[h:i] is
	// (h the head, i the name before "("), through the file's imports.
	qualified := func(h, i int) string {
		if defs[toks[h].Text] {
			return "" // the name, or the module's, defined again in the file
		}
		if h == i {
			if m, ok := fi.Imports[toks[i].Text]; ok && m.Name != "" && m.Module != "" {
				return m.Module + "." + m.Name // from threading import Thread [as T]
			}
			return ""
		}
		if i == h+2 && toks[h+1].op(".") {
			if m, ok := fi.Imports[toks[h].Text]; ok && m.Name == "" && m.Module != "" {
				return m.Module + "." + toks[i].Text // import gevent [as g]: g.spawn
			}
		}
		return ""
	}
	// sure reports whether the callable is a function the file names surely.
	sure := func(c []Token) bool {
		switch {
		case len(c) == 1 && c[0].Kind == Ident:
			_, imported := fi.Imports[c[0].Text]
			return defs[c[0].Text] || imported
		case len(c) == 3 && c[0].Kind == Ident && c[1].op(".") && c[2].Kind == Ident:
			if c[0].Text == "self" || c[0].Text == "cls" {
				return true
			}
			m, ok := fi.Imports[c[0].Text]
			return ok && m.Name == "" && m.Module != ""
		}
		return false
	}
	cl := closers(toks)
	var out []Token
	last := 0
	for i := 0; i+1 < len(toks); i++ {
		if toks[i].Kind != Ident || !toks[i+1].op("(") || cl[i+1] >= len(toks) {
			continue
		}
		h := i
		for h >= 2 && toks[h-1].op(".") && toks[h-2].Kind == Ident {
			h -= 2
		}
		if h > 0 && (toks[h-1].op(".") || toks[h-1].word("def")) {
			continue // a value's member (x().spawn(...)), or a def
		}
		args := splitTop(toks[i+2:cl[i+1]], isComma)
		if n := len(args); n > 0 && len(args[n-1]) == 0 {
			args = args[:n-1] // f(a, b,)
		}
		var fn []Token
		var call [][]Token
		start := h == 0 || toks[h-1].Kind == Newline || toks[h-1].Kind == Indent || toks[h-1].Kind == Dedent || toks[h-1].op(";")
		split := false // t = Thread(...): t = Thread(); f(a)
		switch q := qualified(h, i); {
		case q == "gevent.spawn" || q == "asyncio.to_thread":
			if len(args) > 0 && !keyword(args[0]) {
				fn, call = args[0], args[1:]
			}
		case q == "threading.Thread":
			split = h > 1 && toks[h-1].op("=") && (cl[i+1]+1 == len(toks) || toks[cl[i+1]+1].Kind == Newline)
			if start || split {
				fn, call = threadCall(args)
			}
		case defs[toks[i].Text]:
			// the file's own submit or run_in_executor (class Form: def submit)
		case h < i && toks[i].Text == "submit":
			if len(args) > 0 && !keyword(args[0]) && sure(args[0]) {
				fn, call = args[0], args[1:]
			}
		case h < i && toks[i].Text == "run_in_executor":
			if len(args) > 1 && !keyword(args[0]) && !keyword(args[1]) && sure(args[1]) {
				fn, call = args[1], args[2:]
			}
		}
		if !callable(fn) || slices.ContainsFunc(call, func(a []Token) bool { return len(a) == 0 || a[0].op("*") || a[0].op("**") }) {
			continue
		}
		line := toks[h].Line
		at := func(t Token) Token { t.Line = line; return t }
		if split {
			out = append(out, toks[last:i+2]...) // t = threading.Thread(
			out = append(out, at(toks[cl[i+1]]), Token{Kind: Op, Line: line, Text: ";"})
		} else {
			out = append(out, toks[last:h]...)
		}
		for _, t := range fn {
			out = append(out, at(t))
		}
		out = append(out, at(toks[i+1]))
		for k, a := range call {
			if k > 0 {
				out = append(out, Token{Kind: Op, Line: a[0].Line, Text: ","})
			}
			out = append(out, a...)
		}
		out = append(out, toks[cl[i+1]])
		last = cl[i+1] + 1
		i = cl[i+1]
	}
	if out == nil {
		return toks
	}
	return append(out, toks[last:]...)
}

// keyword reports whether a call's argument is name=value.
func keyword(a []Token) bool {
	return len(a) > 1 && a[0].Kind == Ident && a[1].op("=")
}

// callable reports whether f is a function's name, written out: f, self.m,
// mod.f (no call, lambda or subscript).
func callable(f []Token) bool {
	if len(f) == 0 || len(f)%2 == 0 {
		return false
	}
	for k, t := range f {
		if k%2 == 0 && (t.Kind != Ident || t.Text == "lambda" || t.Text == "None") || k%2 == 1 && !t.op(".") {
			return false
		}
	}
	return true
}

// threadCall reads threading.Thread(group, target, name, args, kwargs), by
// place or by keyword, into the function and the arguments it is called
// with; nil when there is no target, or args or kwargs are not written out.
func threadCall(args [][]Token) ([]Token, [][]Token) {
	var target, targs, tkw []Token
	for k, a := range args {
		v, name := a, ""
		if keyword(a) {
			v, name = a[2:], a[0].Text
		} else {
			name = [...]string{"group", "target", "name", "args", "kwargs", ""}[min(k, 5)]
		}
		switch name {
		case "target":
			target = v
		case "args":
			targs = v
		case "kwargs":
			tkw = v
		}
	}
	if target == nil {
		return nil, nil
	}
	var call [][]Token
	if targs != nil {
		if len(targs) == 0 || !(targs[0].op("(") || targs[0].op("[")) || closers(targs)[0] != len(targs)-1 {
			return nil, nil // args=a, args=(a,) if x else (): not one bracket written out
		}
		in := targs[1 : len(targs)-1]
		items := splitTop(in, isComma)
		if targs[0].op("(") && len(items) == 1 && len(in) > 0 {
			return nil, nil // (a): no tuple
		}
		for _, it := range items {
			if len(it) > 0 {
				call = append(call, it)
			}
		}
	}
	if tkw != nil {
		if len(tkw) == 0 || !tkw[0].op("{") || closers(tkw)[0] != len(tkw)-1 {
			return nil, nil // kwargs=d, {...} | d: not one bracket written out
		}
		for _, it := range splitTop(tkw[1:len(tkw)-1], isComma) {
			if len(it) == 0 {
				continue
			}
			if len(it) < 3 || it[0].Kind != Str || len(it[0].Parts) > 0 || !it[1].op(":") {
				return nil, nil // a key that is not a string written out, or **d
			}
			key := it[0]
			call = append(call, append([]Token{{Kind: Ident, Line: key.Line, Text: key.Text}, {Kind: Op, Line: key.Line, Text: "="}}, it[2:]...))
		}
	}
	return target, call
}
