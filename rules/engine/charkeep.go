package engine

import (
	"maps"
	"slices"
	"strings"
)

// A stored value may pass a character whitelist on the way in:
// update_option('color', preg_replace('/[^#0-9A-Z]/', '', $_POST['color']))
// keeps only #, digits and capitals, whatever the request held. Such a write
// stores no input for a rule when none of the characters kept is one its sink
// needs (keepSafe). Only a whitelist the engine can read fully counts: a
// literal pattern that is one negated character class, replaced by nothing,
// with no limit; any other call after it on the way to the store, but a few
// that add no character (keepCalls), undoes it. A pattern it cannot read
// counts as no whitelist. It is read for stored values only, and not in a
// file that calls a decoder able to make other characters of those kept
// (hex2bin of 0-9a-f, html_entity_decode of & and ;: decodable); a decoder in
// another file the value is passed to is not looked at.

// keepCalls are calls a whitelisted value may pass after it and still hold
// only the characters kept.
var keepCalls = words("trim ltrim rtrim strtolower strtoupper wp_unslash stripslashes sanitize_text_field")

// keepThrough returns what passes the call n, around e[pos] (its "(" at
// e[open]), given what passed before (keep, "" all).
func keepThrough(e []Token, open, pos int, n, keep string) string {
	switch {
	case n == "preg_replace":
		args := callArgs(e, open)
		if len(args) != 3 || argIndex(e, open, pos) != 2 {
			return ""
		}
		k, ok := charWhitelist(args[0], args[1])
		if !ok {
			return ""
		}
		if keep == "" {
			return k
		}
		var b strings.Builder
		for i := range len(k) {
			if strings.IndexByte(keep, k[i]) >= 0 {
				b.WriteByte(k[i])
			}
		}
		if b.Len() == 0 {
			return k // nothing passes both: what the last one keeps holds anyway
		}
		return b.String()
	case keepCalls[n]:
		return keep
	}
	return ""
}

// argIndex returns the index of the argument holding e[pos] in the call whose
// "(" is e[open].
func argIndex(e []Token, open, pos int) int {
	n, depth := 0, 0
	for k := open + 1; k < pos && k < len(e); k++ {
		switch {
		case isOpen(e[k]):
			depth++
		case isClose(e[k]):
			depth--
		case depth == 0 && e[k].op(","):
			n++
		}
	}
	return n
}

// charWhitelist reads preg_replace's pattern and replacement: the bytes kept,
// sorted, when the pattern is a literal /[^...]/ (or /[^...]+/) and the
// replacement the empty string.
func charWhitelist(pat, rep []Token) (string, bool) {
	pat, rep = stripParens(pat), stripParens(rep)
	if len(rep) != 1 || !plainStr(rep[0]) || rep[0].Text != "" || len(pat) != 1 || !plainStr(pat[0]) {
		return "", false
	}
	re := pat[0].Text
	if pat[0].Flags&flagPHPSingle != 0 {
		var b strings.Builder
		for i := 0; i < len(re); i++ {
			if re[i] == '\\' && i+1 < len(re) && (re[i+1] == '\\' || re[i+1] == '\'') {
				i++
			}
			b.WriteByte(re[i])
		}
		re = b.String()
	} else if strings.ContainsAny(re, "\\$") {
		return "", false // a double-quoted escape: not read
	}
	return classKeep(re)
}

// plainStr reports whether t is a quoted string with nothing interpolated.
func plainStr(t Token) bool {
	return t.Kind == Str && len(t.Parts) == 0 && t.Flags&(FlagOpen|FlagShell|FlagRegex|flagPHPHeredoc|flagPHPNowdoc) == 0
}

// classKeep reads a PCRE pattern that is one negated character class: the
// bytes it keeps, sorted.
func classKeep(re string) (string, bool) {
	if len(re) < 2 {
		return "", false
	}
	d := re[0]
	if d <= ' ' || d == '\\' || isAlnumByte(d) || strings.IndexByte("({[<", d) >= 0 || d >= 0x80 {
		return "", false
	}
	end := -1
	for i := 1; i < len(re); i++ {
		if re[i] == '\\' {
			i++
			continue
		}
		if re[i] == d {
			end = i
			break
		}
	}
	if end < 0 {
		return "", false
	}
	fold := false
	for _, f := range []byte(re[end+1:]) {
		switch f {
		case 'i':
			fold = true
		case 'u', 'D', 's', 'm':
		default:
			return "", false // e, x and the rest: not read
		}
	}
	body := strings.TrimSuffix(re[1:end], "+")
	if !strings.HasPrefix(body, "[^") || !strings.HasSuffix(body, "]") || len(body) < 4 {
		return "", false
	}
	cls := body[2 : len(body)-1]
	var set [128]bool
	add := func(from, to byte) {
		for c := int(from); c <= int(to); c++ {
			set[c] = true
		}
	}
	prev := -1 // the last single character, which a - may start a range from
	for i := 0; i < len(cls); i++ {
		c := cls[i]
		switch {
		case c == '[' || c == ']' || c >= 0x80:
			return "", false
		case c == '\\':
			if i+1 >= len(cls) {
				return "", false
			}
			i++
			switch x := cls[i]; x {
			case 'd':
				add('0', '9')
				prev = -1
				continue
			case 'w':
				add('0', '9')
				add('A', 'Z')
				add('a', 'z')
				set['_'] = true
				prev = -1
				continue
			case 's':
				add('\t', '\r')
				set[' '] = true
				prev = -1
				continue
			case 'n':
				c = '\n'
			case 't':
				c = '\t'
			case 'r':
				c = '\r'
			case 'f':
				c = '\f'
			default:
				if isAlnumByte(x) || x >= 0x80 {
					return "", false
				}
				c = x
			}
		case c == '-' && prev >= 0 && i+1 < len(cls):
			i++
			to := cls[i]
			if to == '\\' {
				if i+1 >= len(cls) || isAlnumByte(cls[i+1]) {
					return "", false
				}
				i++
				to = cls[i]
			}
			if to == '[' || to == ']' || to >= 0x80 || int(to) < prev {
				return "", false
			}
			add(byte(prev), to)
			prev = -1
			continue
		}
		set[c] = true
		prev = int(c)
	}
	var b strings.Builder
	for c := range 128 {
		if set[c] || fold && (c >= 'a' && c <= 'z' && set[c-32] || c >= 'A' && c <= 'Z' && set[c+32]) {
			b.WriteByte(byte(c))
		}
	}
	return b.String(), true
}

func isAlnumByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// keepSafe reports whether a value holding only the bytes of keep cannot carry
// what rule id's sink needs. A rule outside the families below never counts a
// whitelist.
func keepSafe(id, keep string) bool {
	if keep == "" {
		return false
	}
	var bad func(c byte) bool
	switch {
	case strings.HasPrefix(id, "php-xss-") && (strings.Contains(id, "script") || strings.Contains(id, "url")):
		// code or a URL, maybe unquoted: letters, digits, # and _ only
		bad = func(c byte) bool { return !isAlnumByte(c) && c != '#' && c != '_' }
	case strings.HasPrefix(id, "php-xss-") && strings.Contains(id, "attribute"):
		// & too: an attribute's value is entity-decoded (srcdoc, event handlers)
		bad = func(c byte) bool { return strings.IndexByte("<>\"'`=& \t\n\v\f\r", c) >= 0 }
	case strings.HasPrefix(id, "php-xss-"):
		bad = func(c byte) bool { return strings.IndexByte("<>\"'`", c) >= 0 }
	case strings.HasPrefix(id, "php-path-traversal-") || strings.HasPrefix(id, "php-deserialization-phar"):
		bad = func(c byte) bool { return strings.IndexByte("./\\:\x00", c) >= 0 }
	case strings.HasPrefix(id, "php-sqli-"):
		// quoted or not: digits only (a name unquoted is a column: id = id)
		bad = func(c byte) bool { return c < '0' || c > '9' }
	default:
		return false
	}
	for i := range len(keep) {
		if bad(keep[i]) {
			return false
		}
	}
	return true
}

// decoderNeeds are the decoders that make other characters of a value, each
// with the characters its input needs ("" any).
var decoderNeeds = map[string]string{
	"hex2bin": "0123456789", "pack": "0123456789", "chr": "0123456789", "mb_chr": "0123456789",
	"base64_decode": "", "convert_uudecode": "", "gzinflate": "", "gzuncompress": "", "gzdecode": "",
	"urldecode": "%+", "rawurldecode": "%",
	"html_entity_decode": "&", "htmlspecialchars_decode": "&", "wp_specialchars_decode": "&", "wp_kses_decode_entities": "&",
	"json_decode": "\\", "stripcslashes": "\\",
	"quoted_printable_decode": "=", "iconv": "+", "mb_convert_encoding": "+",
	"unserialize": ":", "maybe_unserialize": ":",
	"sodium_hex2bin": "0123456789", "sodium_base642bin": "", "imap_base64": "", "zlib_decode": "", "bzdecompress": "",
	"imap_qprint": "=", "mb_decode_mimeheader": "=", "mb_decode_numericentity": "&", "imap_utf7_decode": "&", "imap_mutf7_to_utf8": "&",
}

// decodable reports whether a decoder of decs can make other characters of a
// value holding only keep.
func decodable(keep string, decs map[string]bool) bool {
	for _, d := range slices.Sorted(maps.Keys(decs)) {
		need := decoderNeeds[d]
		if need == "" || strings.ContainsAny(keep, need) {
			return true
		}
	}
	return false
}

// decoders returns the decoders the file calls; not knowing the file's
// tokens, every one.
func (a *analysis) decoders() map[string]bool {
	if a.decs == nil {
		if len(a.ftoks) == 0 {
			a.decs = map[string]bool{"*": true} // not in decoderNeeds: needs nothing
		} else {
			a.decs = fileDecoders(a.ftoks)
		}
	}
	return a.decs
}

// fileDecoders lists the decoders a file calls, or names as a callback
// ('hex2bin'), any case.
func fileDecoders(t []Token) map[string]bool {
	out := map[string]bool{}
	for i := range t {
		var n string
		switch {
		case t[i].Kind == Ident && i+1 < len(t) && t[i+1].op("(") && !(i > 0 && (memberOp(true, t[i-1]) || t[i-1].word("function"))):
			n = t[i].Text
		case t[i].Kind == Str && len(t[i].Parts) == 0:
			n = t[i].Text
		default:
			continue
		}
		if n = strings.ToLower(n); hasKey(decoderNeeds, n) {
			out[n] = true
		}
	}
	return out
}

func hasKey(m map[string]string, k string) bool {
	_, ok := m[k]
	return ok
}
