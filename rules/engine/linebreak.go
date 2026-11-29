package engine

import (
	"strconv"
	"strings"
)

// The crlf rules read a call that removes both line-break characters as
// making its result clean for them, and for no other class (rules/README,
// "line breaks"). Only the plainest forms count, each fully written out:
//   - str_replace, str_ireplace: a search list of string literals holding "\r"
//     and "\n" as elements of their own, and a replacement that is one string
//     literal, or a list of them, with neither character in any of them;
//   - strtr: an array of string literals whose keys hold "\r" and "\n" and
//     whose values hold neither; or from and to literals, with "\r" and "\n"
//     in from, at places to reaches, and neither in to;
//   - preg_replace: one literal pattern that matches every "\r" and every "\n"
//     (a class holding both, \R, \s or \v, or an alternation of \r, \n and
//     \r\n), no e modifier, one literal replacement holding neither character
//     nor a back reference, and no limit but -1.
// A value that is not a literal, an interpolated string, a list with a
// key or a spread: not read, the call is no sanitizer.

var lineBreakPats = func() []*pat {
	var out []*pat
	for _, f := range []string{"str_replace(", "str_ireplace(", "strtr(", "preg_replace("} {
		p, err := compilePattern("php", f, false)
		if err != nil {
			panic(err)
		}
		out = append(out, p)
	}
	return out
}()

// lineBreakStripAt matches such a call at t[i], for a crlf rule: where it
// ends, and the argument it strips (the subject). Its value is the subject's,
// marked lb (term): the input with its line breaks removed, which a crlf sink
// does not count. Only assignment, concatenation, interpolation, an array
// element and implode() or join() with a literal glue keep the mark: through
// any other function (a decoder: urldecode, base64_decode, stripcslashes...)
// the value is the input again. In a file that declares a namespace only
// \str_replace( and the like are read (an unqualified name may be the
// namespace's own function), and in one with a use function of the name none.
func (a *analysis) lineBreakStripAt(t []Token, i int) (end int, subject []Token, ok bool) {
	if !a.php || a.r.rule.Class != "crlf" || len(a.ftoks) == 0 {
		return 0, nil, false
	}
	fl := a.flags()
	if fl.lbNS == nil {
		ns, uses := false, map[string]bool{}
		for k, tk := range a.ftoks {
			if tk.word("namespace") && k+1 < len(a.ftoks) && (a.ftoks[k+1].Kind == Ident || a.ftoks[k+1].op("{")) {
				ns = true
			}
			if tk.word("use") && k+1 < len(a.ftoks) && a.ftoks[k+1].word("function") {
				for q := k + 2; q < len(a.ftoks) && !a.ftoks[q].op(";"); q++ {
					if a.ftoks[q].Kind == Ident {
						uses[strings.ToLower(a.ftoks[q].Text)] = true
					}
				}
			}
		}
		fl.lbNS, fl.lbUses = &ns, uses
	}
	if fl.lbUses[strings.ToLower(t[i].Text)] {
		return 0, nil, false
	}
	if *fl.lbNS && !(i > 0 && t[i-1].op(`\`) && !(i > 1 && t[i-2].Kind == Ident)) {
		return 0, nil, false // an unqualified name in a namespace: maybe its own function
	}
	if i > 0 && (memberOp(true, t[i-1]) || t[i-1].op(`\`) && i > 1 && t[i-2].Kind == Ident) {
		return 0, nil, false // $o->str_replace(, Str::str_replace(, \Lib\str_replace(
	}
	for _, p := range lineBreakPats {
		if !p.at(t, i, true) {
			continue
		}
		end, open := a.patEnd(t, i, p)
		if open < 0 {
			return 0, nil, false
		}
		c := closeOf(t, open)
		if c < 0 {
			return 0, nil, false
		}
		args := splitTop(t[open+1:c], isComma)
		name := strings.ToLower(t[i].Text)
		if !stripsLineBreaks(name, args) {
			return 0, nil, false
		}
		k := 2
		if name == "strtr" {
			k = 0
		}
		return end, args[k], true
	}
	return 0, nil, false
}

func stripsLineBreaks(name string, args [][]Token) bool {
	switch name {
	case "str_replace", "str_ireplace":
		if len(args) < 3 || len(args) > 4 {
			return false
		}
		search, ok := literalList(args[0])
		if !ok || !hasBoth(search) {
			return false
		}
		if r, ok := phpLiteral(args[1]); ok {
			return !hasBreak(r)
		}
		repl, ok := literalList(args[1])
		if !ok {
			return false
		}
		for _, r := range repl {
			if hasBreak(r) {
				return false
			}
		}
		return true
	case "strtr":
		switch len(args) {
		case 2:
			keys, vals, ok := literalPairs(args[1])
			if !ok || !hasBoth(keys) {
				return false
			}
			for _, v := range vals {
				if hasBreak(v) {
					return false
				}
			}
			return true
		case 3:
			from, ok1 := phpLiteral(args[1])
			to, ok2 := phpLiteral(args[2])
			if !ok1 || !ok2 || hasBreak(to) {
				return false
			}
			n := min(len(from), len(to))
			return strings.Contains(from[:n], "\r") && strings.Contains(from[:n], "\n")
		}
		return false
	case "preg_replace":
		if len(args) < 3 || len(args) > 4 {
			return false
		}
		if len(args) == 4 && !(len(args[3]) == 2 && args[3][0].op("-") && args[3][1].Kind == Num && args[3][1].Text == "1") {
			return false // a limit: not every line break
		}
		pattern, ok := phpLiteral(args[0])
		if !ok || !matchesEveryBreak(pattern) {
			return false
		}
		r, ok := phpLiteral(args[1])
		return ok && !hasBreak(r) && !backRef(r)
	}
	return false
}

func hasBreak(s string) bool { return strings.ContainsAny(s, "\r\n") }

// hasBoth reports whether a list holds "\r" and "\n" as elements of their own.
func hasBoth(list []string) bool {
	cr, lf := false, false
	for _, s := range list {
		cr = cr || s == "\r"
		lf = lf || s == "\n"
	}
	return cr && lf
}

// backRef reports a back reference in a preg replacement: $1, ${1}, \1.
func backRef(r string) bool {
	for i := 0; i+1 < len(r); i++ {
		if (r[i] == '$' || r[i] == '\\') && (r[i+1] >= '0' && r[i+1] <= '9' || r[i+1] == '{') {
			return true
		}
	}
	return false
}

// literalList reads array(...) or [...] of string literals with no keys.
func literalList(t []Token) ([]string, bool) {
	inner, ok := arrayInner(t)
	if !ok {
		return nil, false
	}
	var out []string
	for k, el := range splitTop(inner, isComma) {
		if len(el) == 0 && k == len(splitTop(inner, isComma))-1 {
			continue // a trailing comma
		}
		s, ok := phpLiteral(el)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, len(out) > 0
}

// literalPairs reads array(...) or [...] of "key" => "value" string literals.
func literalPairs(t []Token) (keys, vals []string, ok bool) {
	inner, ok := arrayInner(t)
	if !ok {
		return nil, nil, false
	}
	els := splitTop(inner, isComma)
	for k, el := range els {
		if len(el) == 0 && k == len(els)-1 {
			continue
		}
		parts := splitTop(el, isOp("=>"))
		if len(parts) != 2 {
			return nil, nil, false
		}
		key, ok1 := phpLiteral(parts[0])
		val, ok2 := phpLiteral(parts[1])
		if !ok1 || !ok2 {
			return nil, nil, false
		}
		keys, vals = append(keys, key), append(vals, val)
	}
	return keys, vals, len(keys) > 0
}

// arrayInner is the inside of array(...) or [...] written whole as t.
func arrayInner(t []Token) ([]Token, bool) {
	switch {
	case len(t) >= 2 && t[0].op("[") && closeOf(t, 0) == len(t)-1:
		return t[1 : len(t)-1], true
	case len(t) >= 3 && t[0].word("array") && t[1].op("(") && closeOf(t, 1) == len(t)-1:
		return t[2 : len(t)-1], true
	}
	return nil, false
}

// phpLiteral is the value of a PHP string literal written alone as t:
// '...' with its \\ and \' escapes, "..." with its escapes and nothing
// interpolated. Anything else, a heredoc or nowdoc too: false.
func phpLiteral(t []Token) (string, bool) {
	if len(t) != 1 || t[0].Kind != Str || t[0].Flags&(FlagOpen|FlagShell|flagPHPHeredoc|flagPHPNowdoc) != 0 || len(t[0].Parts) > 0 {
		return "", false
	}
	s := t[0].Text
	if t[0].Flags&flagPHPSingle != 0 {
		return strings.NewReplacer(`\\`, `\`, `\'`, `'`).Replace(s), true
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch c := s[i]; c {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case 'e':
			b.WriteByte(0x1b)
		case 'f':
			b.WriteByte('\f')
		case '\\', '$', '"':
			b.WriteByte(c)
		case 'x':
			j := i + 1
			for j < len(s) && j < i+3 && strings.IndexByte("0123456789abcdefABCDEF", s[j]) >= 0 {
				j++
			}
			if j == i+1 {
				b.WriteString(`\x`)
				continue
			}
			n, _ := strconv.ParseUint(s[i+1:j], 16, 8)
			b.WriteByte(byte(n))
			i = j - 1
		case 'u':
			return "", false // \u{...}: not read
		default:
			if c >= '0' && c <= '7' {
				j := i
				for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
					j++
				}
				n, _ := strconv.ParseUint(s[i:j], 8, 16)
				b.WriteByte(byte(n))
				i = j - 1
				continue
			}
			b.WriteByte('\\')
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

// classHasBoth reads a character class's inside one element at a time (an
// escape is a backslash and the character after it, so \\r is a backslash
// and an r): it holds \r and \n, a raw CR and LF, or \s or \v. A negated
// class, a range, a nested class or an escape other than a plain character's
// is not read.
func classHasBoth(inner string) bool {
	if inner == "" || inner[0] == '^' {
		return false
	}
	cr, lf := false, false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		switch {
		case c == '\\':
			if i+1 >= len(inner) {
				return false
			}
			i++
			switch inner[i] {
			case 'r':
				cr = true
			case 'n':
				lf = true
			case 's', 'v':
				cr, lf = true, true
			case '\\', '/', '-', '.', '"', '\'', ' ', '\t', '<', '>', '#', '@', '!':
			default:
				return false // \d, \x0a, \p{...}...: not read
			}
		case c == '\r':
			cr = true
		case c == '\n':
			lf = true
		case c == '-' || c == '[' || c == ']':
			return false // a range or a nested class: not read
		}
	}
	return cr && lf
}

// matchesEveryBreak reports whether a PCRE pattern (delimiters and
// modifiers included) is one of the plain forms that match every \r and
// every \n.
func matchesEveryBreak(p string) bool {
	if len(p) < 3 {
		return false
	}
	open := p[0]
	if open == '\\' || open == ' ' || open >= 'a' && open <= 'z' || open >= 'A' && open <= 'Z' || open >= '0' && open <= '9' {
		return false
	}
	closeCh := open
	switch open {
	case '(':
		closeCh = ')'
	case '{':
		closeCh = '}'
	case '[':
		closeCh = ']'
	case '<':
		closeCh = '>'
	}
	end := strings.LastIndexByte(p, closeCh)
	if end <= 0 {
		return false
	}
	body, mods := p[1:end], p[end+1:]
	if strings.Trim(mods, "imsuUDSJ") != "" {
		return false // e evaluates the replacement, x reads whitespace (a raw line break) as nothing, A anchors: only modifiers that change no match
	}
	if strings.HasSuffix(body, "+") || strings.HasSuffix(body, "*") {
		body = body[:len(body)-1]
	}
	switch body {
	case `\R`, `\s`, `\v`:
		return true
	}
	if len(body) >= 2 && body[0] == '[' && body[len(body)-1] == ']' {
		return classHasBoth(body[1 : len(body)-1])
	}
	hasCR, hasLF := false, false
	for _, br := range strings.Split(body, "|") {
		switch br {
		case `\r`, "\r":
			hasCR = true
		case `\n`, "\n":
			hasLF = true
		case `\r\n`, "\r\n":
		default:
			return false
		}
	}
	return hasCR && hasLF
}

// joinsLineBreakFree reports whether implode()'s or join()'s arguments are a
// literal glue and a variable whose every tainted part had its line breaks
// removed (lb): the joined string keeps the mark, as a concatenation does.
func (a *analysis) joinsLineBreakFree(st state, args []Token) bool {
	parts := splitTop(args, isComma)
	if len(parts) != 2 {
		return false
	}
	glue, arr := parts[0], parts[1]
	if _, ok := phpLiteral(glue); !ok {
		glue, arr = parts[1], parts[0] // the old argument order
		if _, ok := phpLiteral(glue); !ok {
			return false
		}
	}
	if len(arr) != 1 || arr[0].Kind != Var {
		return false // read from the state, not worked out again
	}
	e, ok := st[arr[0].Text]
	return ok && e.taint && e.lb
}
