package engine

import (
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// maxLitDepth bounds how many names, constants and calls literalArg follows
// to reach the string, so A = B; B = A cannot loop and a long chain costs little.
const maxLitDepth = 4

// litFuncs turn a string written in the code into another one that is just as
// fixed: $k = hash('sha256', 'secret') is a key written in the code.
var litFuncs = words("hash hash_hmac md5 sha1 crc32 base64_decode base64_encode hex2bin bin2hex trim substr strtolower strtoupper strrev str_rot13 pack")

// literalArg reports whether the argument a literal condition names is a
// non-empty string written in the code: the arg-th argument, or the value of a
// when option (password=, secret:). The string may sit in a variable, a
// constant, a class constant (self::KEY) or property ($this->key, self::$key)
// declared in this file, or be made from such strings by a litFuncs call or a
// concatenation. One of the strings it is made from must also be min_len long
// and match no exclude pattern ('wp-sha384' is a label, not a key).
func (a *analysis) literalArg(st state, cond *argCond, region []Token, open int) bool {
	passes := func(s string) bool {
		if len(s) < cond.minLen {
			return false
		}
		for _, re := range cond.exclude {
			if re.MatchString(s) {
				return false
			}
		}
		return true
	}
	join := "+"
	if a.php {
		join = "."
	}
	// lit: v is written in the code; ok: one of its strings passes
	var walk func(v []Token, depth int) (lit, ok bool)
	walk = func(v []Token, depth int) (bool, bool) {
		v = stripParens(v)
		if len(v) == 1 && v[0].Kind == Str && len(v[0].Parts) == 0 && v[0].Flags&(FlagShell|FlagRegex) == 0 && v[0].Text != "" {
			return true, passes(v[0].Text)
		}
		if s, ok := a.adjacentStrs(v); ok {
			return true, passes(s) // Python's 'abc' 'def' is the one string 'abcdef'
		}
		if depth >= maxLitDepth || len(v) == 0 {
			return false, false
		}
		if len(v) == 1 && (v[0].Kind == Num || v[0].word("true") || v[0].word("false")) {
			return true, false // hash_hmac(..., true), substr($k, 0, 16)
		}
		if parts := splitTop(v, isOp(join)); len(parts) > 1 {
			lit, ok := true, false
			for _, p := range parts {
				l, o := walk(p, depth+1)
				lit, ok = lit && l, ok || o
			}
			return lit, lit && ok
		}
		if a.php && len(v) > 2 && v[0].Kind == Ident && litFuncs[strings.ToLower(v[0].Text)] && v[1].op("(") && closeOf(v, 1) == len(v)-1 {
			lit, ok := true, false
			for _, arg := range splitTop(inside(v, 1, len(v)-1), isComma) {
				l, o := walk(arg, depth+1)
				lit, ok = lit && l, ok || o
			}
			return lit, lit && ok
		}
		if key := memberLitKey(v); key != "" {
			d, found := a.defs[key]
			return found && d != "", found && d != "" && passes(d)
		}
		// a name holding such a string: assigned in this function, a module-level
		// constant (SECRET_KEY = "..."), or a PHP constant defined in this file
		if len(v) != 1 || v[0].Kind != Ident && v[0].Kind != Var {
			return false, false
		}
		name := v[0].Text
		if lv := a.litOf(st, name); lv != nil {
			return walk(lv, depth+1)
		}
		if constName(name) {
			if lv := a.lits[name]; len(lv) == 1 {
				return walk(lv, depth+1)
			}
			if d, ok := a.defs[name]; ok {
				return d != "", d != "" && passes(d)
			}
		}
		return false, false
	}
	isLit := func(v []Token, depth int) bool {
		lit, ok := walk(v, depth)
		return lit && ok
	}
	if cond.arg != nil {
		if open < 0 {
			return false
		}
		args := splitTop(region, isComma)
		n := *cond.arg
		return n >= 1 && n <= len(args) && isLit(stripParens(args[n-1]), 0)
	}
	for _, p := range cond.when {
		for i := range region {
			if p.at(region, i, false) {
				if v := optionValue(p, region, i); v != nil && isLit(v, 0) {
					return true
				}
			}
		}
	}
	return false
}

// adjacentStrs joins Python strings written one after another ('abc' 'def',
// also over lines inside brackets), which Python reads as one string; ok is
// false unless v is two or more plain strings making a non-empty one.
func (a *analysis) adjacentStrs(v []Token) (string, bool) {
	if !a.py || len(v) < 2 {
		return "", false
	}
	var b strings.Builder
	for _, t := range v {
		if t.Kind != Str || len(t.Parts) != 0 || t.Flags&(FlagShell|FlagRegex) != 0 {
			return "", false
		}
		b.WriteString(t.Text)
	}
	return b.String(), b.Len() > 0
}

// noSources: a rule without sources is about how a call is made, so every sink
// call whose argument conditions hold is reported.
func (a *analysis) noSources() bool { return len(a.r.sources) == 0 && len(a.r.textSources) == 0 }

// netClasses are the classes whose leading condition is about a URL's host:
// there a prefix is fixed only when it keeps the request on a known host.
var netClasses = map[string]bool{"ssrf": true, "open-redirect": true, "xss": true}

// fixedText reports whether literal text, put before any input, is a fixed
// prefix for the rule. For a path or a stream (include, phar) it must name no
// scheme (notScheme). For a URL it must also fix the host: a scheme and host
// followed by "/", "?" or "#" (https://api.example.com/), a path from the root
// whose next character is neither "/" nor "\" ("/account", not "/" that the
// input turns into //evil.com), or a relative path ("users.php?id=", "?page=").
func (a *analysis) fixedText(text string) bool {
	if !netClasses[a.r.rule.Class] {
		return notScheme(text)
	}
	switch {
	case fixedHost(text):
		return true
	case strings.HasPrefix(text, "/"):
		return len(text) >= 2 && text[1] != '/' && text[1] != '\\'
	case strings.HasPrefix(text, "\\"):
		return false
	case driveStart(text):
		return true
	}
	return notScheme(text)
}

// driveStart reports a Windows drive at the start of text (C:\, C:/): a local
// path, though "C:" alone reads as a scheme to notScheme. No network scheme is
// one letter long.
func driveStart(text string) bool {
	return len(text) >= 3 && (text[0]|0x20 >= 'a' && text[0]|0x20 <= 'z') && text[1] == ':' && (text[2] == '\\' || text[2] == '/')
}

// segmentAfter reports whether literal text written after a directory constant
// (dirConsts) fixes the host for a URL: a character that is no separator, then "/",
// "?" or "#" (WP_CONTENT_DIR . '/uploads/'), and no ":". Whatever the constant
// holds, a host it starts ends in the text, and the input comes after it. A
// bare "/" or "/a" does not: K = 'http:/' gives "http://" or "http://a", and
// the input picks or extends the host; "p://" would finish K = 'htt'.
// The text is read as written: an escape ("\x3a//" is "://") or a blank (a
// URL parser drops tabs and line breaks: 'http:/' . "\t/" is http://) leaves
// it unknown.
func segmentAfter(lit string) bool {
	seg := false
	for i := 0; i < len(lit); i++ {
		switch c := lit[i]; {
		case c == ':' || c == '\\' || c <= ' ' || c >= 0x7f:
			return false
		case c == '/' || c == '?' || c == '#':
			if seg {
				return true
			}
		default:
			seg = true
		}
	}
	return false
}

// dirConsts are the directories PHP and the frameworks define themselves, an
// absolute local path whatever the site: no request sets them. A plugin's own
// constants are left out (one defined from input elsewhere would be missed),
// and so are the *_URL ones, which a site may build from the Host header.
var dirConsts = words("__DIR__ DIRECTORY_SEPARATOR ABSPATH WPINC WP_CONTENT_DIR WP_PLUGIN_DIR WPMU_PLUGIN_DIR " +
	"WP_LANG_DIR TEMPLATEPATH STYLESHEETPATH DRUPAL_ROOT JPATH_ROOT JPATH_BASE JPATH_SITE JPATH_ADMINISTRATOR " +
	"JPATH_LIBRARIES JPATH_PLUGINS JPATH_CACHE")

// fixedHost reports whether text starts with a scheme and a host that the input
// after it cannot change ("https://api.example.com/v1?q="): the host ends with
// "/", "?" or "#" already, so the input picks only the path or the query.
func fixedHost(text string) bool {
	i := strings.Index(text, "://")
	if i <= 0 {
		return false
	}
	for k := 0; k < i; k++ {
		if c := text[k]; !isAlnum(c) && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	rest := text[i+3:]
	end := strings.IndexAny(rest, "/?#")
	return end > 0 && !strings.ContainsAny(rest[:end], "@\\")
}

// textLeading reports, for a text sink with a leading condition, whether a fixed
// part follows the matched text before any input: "Location: /account?r=" . $x
// can only stay on the site, "Location: " . $x cannot.
func (a *analysis) textLeading(st state, t []Token, k, end int) bool {
	tk := t[k]
	stop := len(tk.Text)
	var next []Token
	for _, p := range tk.Parts {
		if p.Off >= end {
			stop, next = p.Off, p.Toks
			break
		}
	}
	if lit := strings.TrimLeft(tk.Text[min(end, stop):stop], " \t"); lit != "" {
		return a.fixedText(lit)
	}
	if next != nil {
		return a.fixedStart(st, next)
	}
	if stop < len(tk.Text) || k+1 >= len(t) {
		return false
	}
	rest := t[k+1:]
	if rest[0].op(".") || rest[0].op("+") {
		rest = rest[1:]
	}
	for j, depth := 0, 0; j < len(rest); j++ {
		if isOpen(rest[j]) {
			depth++
		} else if isClose(rest[j]) {
			if depth == 0 {
				rest = rest[:j]
				break
			}
			depth--
		} else if depth == 0 && (rest[j].op(",") || rest[j].op(";")) {
			rest = rest[:j]
			break
		}
	}
	return len(rest) > 0 && a.fixedStart(st, rest)
}

// Keys that mark, in a state, the guards that ran on every path to here (san:
// merge keeps a key only when both paths have it).
const (
	nonceKey      = "\x00nonce"       // any WordPress nonce check
	adminNonceKey = "\x00admin-nonce" // check_admin_referer: admin screens only
	capKey        = "\x00cap"         // current_user_can: a logged-in user with a capability
)

// nonceFuncs check a WordPress CSRF nonce; current_user_can checks the user.
var nonceFuncs = map[string]bool{"check_admin_referer": true, "check_ajax_referer": true, "wp_verify_nonce": true}

// nonced reports whether the request here is the site's own: a nonce check ran
// on every path to here, so a third party's link or form cannot have made it,
// and request values read here and sinks reached here are not theirs to choose.
// A rule that also lists current_user_can trusts a nonce from check_ajax_referer
// or wp_verify_nonce only together with a capability check, since a logged-out
// visitor can get a valid nonce for public AJAX handlers.
func (a *analysis) nonced(st state) bool {
	has := func(k string) bool { e, ok := st[k]; return ok && e.san }
	switch {
	case has(adminNonceKey):
		return true
	case !has(nonceKey):
		return false
	}
	return !a.hasSanitizerWord("current_user_can") || has(capKey)
}

func (a *analysis) markGuard(st state, name string) {
	switch {
	case !a.hasSanitizerWord(name):
	case name == "current_user_can":
		st[capKey] = entry{san: true}
	default:
		st[nonceKey] = entry{san: true}
		if name == "check_admin_referer" {
			st[adminNonceKey] = entry{san: true}
		}
	}
}

// nonceStmt records a nonce check that is a statement of its own:
// check_admin_referer('action') and check_ajax_referer('action') stop a request
// without a valid nonce: check_ajax_referer only when its third argument is true
// or left out, check_admin_referer only with an action (without one, or with -1,
// it checks only the referer). Only in the rules that list the check.
func (a *analysis) nonceStmt(st state, t []Token) {
	if !a.php || len(t) < 3 || t[0].Kind != Ident || !t[1].op("(") || closeOf(t, 1) != len(t)-1 && !(closeOf(t, 1) == len(t)-2 && t[len(t)-1].op(";")) {
		return
	}
	args := splitTop(inside(t, 1, closeOf(t, 1)), isComma)
	for _, x := range args {
		if len(x) > 1 && x[0].Kind == Ident && x[1].op(":") {
			return // a named argument (die: false): do not guess whether it stops
		}
	}
	switch name := t[0].Text; name {
	case "check_ajax_referer":
		if len(args) >= 3 && !(len(args[2]) == 1 && args[2][0].word("true")) {
			return // stops only when the third argument is true or left out
		}
		fallthrough
	case "check_admin_referer":
		if len(args) == 0 || len(args[0]) == 0 || len(args[0]) <= 2 && args[0][len(args[0])-1].Text == "1" {
			return // no action (-1) checks only the referer
		}
		a.markGuard(st, name)
	}
}

// nonceCond records, on the branch of an if where it holds, that a nonce or
// capability check in the condition passed: if (wp_verify_nonce(...)) { here }
// and if (!current_user_can('x')) { wp_die(); } here.
func (a *analysis) nonceCond(st state, cond []Token, truth bool) {
	if !a.php {
		return
	}
	split := func(t Token) bool { return t.op("||") || t.word("or") }
	if truth {
		split = func(t Token) bool { return t.op("&&") || t.word("and") }
	}
	for _, atom := range splitTop(stripParens(cond), split) {
		pos := true
		atom = stripParens(atom)
		for len(atom) > 0 && atom[0].op("!") {
			pos, atom = !pos, stripParens(atom[1:])
		}
		if pos == truth && len(atom) > 2 && atom[0].Kind == Ident && (nonceFuncs[atom[0].Text] || atom[0].Text == "current_user_can") &&
			atom[1].op("(") && closeOf(atom, 1) == len(atom)-1 {
			a.markGuard(st, atom[0].Text)
		}
	}
}

// stripAllAt reports whether t[i:] starts with a call that deletes every
// character outside letters, digits, "_" and "-" from its subject:
// preg_replace('/[^a-z0-9_-]/i', ”, $x) in PHP, re.sub(r'[^\w-]', ”, x) in
// Python, with exactly those three arguments (a limit or count would leave
// characters in place). It returns where the call ends, or -1.
func (a *analysis) stripAllAt(t []Token, i int) int {
	open := -1
	switch {
	case a.php && t[i].Text == "preg_replace" && i+1 < len(t) && t[i+1].op("("):
		open = i + 1
	case a.py && t[i].Text == "re" && i+3 < len(t) && t[i+1].op(".") && t[i+2].word("sub") && t[i+3].op("("):
		open = i + 3
	default:
		return -1
	}
	c := closeOf(t, open)
	args := splitTop(inside(t, open, c), isComma)
	if len(args) != 3 || len(args[0]) != 1 || args[0][0].Kind != Str || len(args[0][0].Parts) > 0 ||
		len(args[1]) != 1 || args[1][0].Kind != Str || args[1][0].Text != "" {
		return -1
	}
	re := args[0][0].Text
	if a.php {
		body, flags, ok := phpDelimited(re)
		if !ok || strings.Trim(flags, "iu") != "" {
			return -1
		}
		re = body
	}
	if items, ok := regexItems(re); !ok || len(items) != 1 || !items[0] {
		return -1
	}
	return c + 1
}

// keysKey marks a variable assigned the result of a stripping preg_replace on
// input: its values are clean, but on an array the keys are kept as they were.
const keysKey = "\x00keys:"

// stripKeys records, for $x = preg_replace(...) that strips input, that the keys
// of $x are still input; any other assignment to $x forgets it.
func (a *analysis) stripKeys(st state, t []Token) {
	if !a.php || len(t) < 3 || t[0].Kind != Var || !t[1].op("=") {
		return
	}
	delete(st, keysKey+t[0].Text)
	if end := a.stripAllAt(t, 2); end >= 0 && (end == len(t) || end == len(t)-1 && t[end].op(";")) {
		if args := splitTop(inside(t, 3, end-1), isComma); len(args) == 3 && a.hits(a.expr(st, args[2], false)) {
			st[keysKey+t[0].Text] = entry{taint: true}
		}
	}
	if end := a.mapSanAt(t, 2); end >= 0 && (end == len(t) || end == len(t)-1 && t[end].op(";")) {
		if args := splitTop(inside(t, 3, end-1), isComma); len(args) == 2 && a.hits(a.expr(st, args[1], false)) {
			st[keysKey+t[0].Text] = entry{taint: true} // array_map keeps the keys of a single array
		}
	}
}

// keysTainted reports whether the keys of the array iter are input though its
// values were stripped clean.
func (a *analysis) keysTainted(st state, iter []Token) bool {
	iter = stripParens(iter)
	if !a.php || len(iter) == 0 {
		return false
	}
	if len(iter) == 1 && iter[0].Kind == Var {
		e, ok := st[keysKey+iter[0].Text]
		return ok && e.taint
	}
	if end := a.stripAllAt(iter, 0); end == len(iter) {
		args := splitTop(inside(iter, 1, end-1), isComma)
		return len(args) == 3 && a.hits(a.expr(st, args[2], false))
	}
	return false
}

// allValidate returns the values that every one of the alternatives validates
// where it holds (empty($x) || 'a' === $x || admin_url() === $x: $x).
func (a *analysis) allValidate(st state, parts [][]Token) []keyRef {
	var common map[string]keyRef
	for _, p := range parts {
		pos, keys := a.guard(st, p)
		if keys == nil || !pos {
			return nil
		}
		next := map[string]keyRef{}
		for _, k := range keys {
			if common == nil || common[k.key] != (keyRef{}) {
				next[k.key] = k
			}
		}
		common = next
		if len(common) == 0 {
			return nil
		}
	}
	var out []keyRef
	for _, k := range common {
		out = append(out, k)
	}
	return out
}

// equalsClean reads $x === expr, where expr holds no input and is not a literal
// (literals are read by guard itself): where it holds, $x is that clean value.
// Only strict comparison: loose == can hold between different strings in PHP.
func (a *analysis) equalsClean(st state, lhs, rhs []Token, op string) []keyRef {
	if !(op == "===" || op == "!==" || a.py && (op == "==" || op == "!=")) {
		return nil
	}
	for _, pr := range [2][2][]Token{{lhs, rhs}, {rhs, lhs}} {
		x, y := stripParens(pr[0]), stripParens(pr[1])
		if _, _, ok := a.pathKey(x); !ok || len(y) == 0 || isLiteral(y) {
			continue
		}
		if !a.rawInput(st, y) {
			return a.keysOf(x)
		}
	}
	return nil
}

// Markers for output rules, kept in the state next to the variables.
const (
	ctrKey = "\x00ctr:" // the variable holds an array or object literal, or a whole request array
	resKey = "\x00res:" // the variable holds what an unknown call returned (a structure it built)
)

// splitters return the input's own parts, and merges the elements of the arrays
// they are given: their fields are still the input.
var splitters = words("json_decode unserialize maybe_unserialize explode str_getcsv preg_split parse_url pathinfo " +
	"shortcode_atts wp_array_slice_assoc array_merge array_replace array_merge_recursive array_replace_recursive " +
	"wp_parse_args wp_parse_str parse_str wp_unslash stripslashes_deep compact func_get_args getallheaders " +
	"filter_input_array str_split mb_str_split loads parse_qs urlparse split")

// markAssign records, in output rules, what kind of value $x = ... gives $x.
func (a *analysis) markAssign(st state, t []Token) {
	if !a.r.output || len(t) < 3 || !(t[0].Kind == Var || t[0].Kind == Ident && !a.kw[t[0].Text]) {
		return
	}
	if t[1].op("[") || memberOp(a.php, t[1]) {
		delete(st, resKey+t[0].Text) // $r['x'] = ...: a field written here may be the input
		return
	}
	if !t[1].op("=") {
		return
	}
	name := t[0].Text
	delete(st, ctrKey+name)
	delete(st, resKey+name)
	rhs := stripParens(t[2:])
	if n := len(rhs); n > 0 && rhs[n-1].op(";") {
		rhs = rhs[:n-1]
	}
	if len(rhs) == 0 {
		return
	}
	if a.fieldOfResult(st, rhs) {
		e := st[name] // $m = $r['message']: the same as reading $r['message'] in place
		e.taint, e.raw = false, false
		st[name] = e
		return
	}
	switch {
	case rhs[0].op("[") || rhs[0].op("{") || a.php && (rhs[0].word("array") || rhs[0].word("compact")):
		st[ctrKey+name] = entry{taint: true}
	case len(rhs) == 1 && (rhs[0].Text == "$_GET" || rhs[0].Text == "$_POST" || rhs[0].Text == "$_REQUEST" || rhs[0].Text == "$_COOKIE"):
		st[ctrKey+name] = entry{taint: true}
	case rhs[len(rhs)-1].op(")") && a.chainStart(rhs, len(rhs)) == 0 && !a.wholeSource(rhs):
		open := openOf(rhs, len(rhs)-1)
		if open >= 1 && rhs[open-1].Kind == Ident && !splitters[rhs[open-1].Text] && !formatFuncs[rhs[open-1].Text] {
			if _, esc := escapers[rhs[open-1].Text]; !esc {
				st[resKey+name] = entry{taint: true}
			}
		}
	}
}

// wholeSource reports whether t, as a whole, is a source of the rule: a call
// that returns the request's data (NestJS's @Headers() h, written h =
// @Headers(); @Body() b), whose fields are that data, not what some call built.
func (a *analysis) wholeSource(t []Token) bool {
	for _, s := range a.r.sources {
		if end, ok := a.srcMatch(s, t, 0); ok && (end == len(t) || end > 0 && t[end-1].op("(") && closeOf(t, end-1) == len(t)-1) {
			return true // the source's call written out to its ")": @Headers()
		}
	}
	return false
}

func marked(st state, key string) bool {
	e, ok := st[key]
	return ok && e.taint
}

// container reports whether arg is an array or object: a literal, a whole
// request array, or a variable assigned one.
func (a *analysis) container(st state, arg []Token) bool {
	if len(arg) == 0 {
		return false
	}
	switch {
	case arg[0].op("[") || arg[0].op("{") || a.php && (arg[0].word("array") || arg[0].word("compact")):
		return true
	case len(arg) == 1 && (arg[0].Kind == Var || arg[0].Kind == Ident):
		return marked(st, ctrKey+arg[0].Text) || arg[0].Text == "$_GET" || arg[0].Text == "$_POST" || arg[0].Text == "$_REQUEST"
	}
	return false
}

// fieldOfResult reports whether op reads a named field of what an unknown call
// returned ($result['password_message'], $api->name): a structure that call
// built, not the input it was given.
func (a *analysis) fieldOfResult(st state, op []Token) bool {
	if len(op) < 3 || op[0].Kind != Var && op[0].Kind != Ident || !marked(st, resKey+op[0].Text) {
		return false
	}
	switch { // exactly one field read, nothing joined to it or called on it
	case len(op) == 4 && op[1].op("[") && op[2].Kind == Str && len(op[2].Parts) == 0 && op[3].op("]"):
		return true
	case len(op) == 3 && memberOp(a.php, op[1]) && op[2].Kind == Ident:
		return true
	}
	return false
}

// mapSanAt reports whether t[i:] starts with array_map('cb', $x) where cb is a
// sanitizer of the rule or a number cast (absint, intval, sanitize_key): every
// value of the result went through it. It returns where the call ends, or -1.
// The keys of $x are kept (see stripKeys).
func (a *analysis) mapSanAt(t []Token, i int) int {
	if !a.php || a.raw || t[i].Text != "array_map" || i+1 >= len(t) || !t[i+1].op("(") {
		return -1
	}
	c := closeOf(t, i+1)
	args := splitTop(inside(t, i+1, c), isComma)
	if len(args) == 2 && len(args[0]) == 1 && args[0][0].Kind == Func && args[0][0].Fn < len(a.sfuncs) && constReturn(a.sfuncs[args[0][0].Fn]) {
		return c + 1 // array_map(fn($v) => '%d', $ids): each value the same constant
	}
	if len(args) != 2 || len(args[0]) != 1 || args[0][0].Kind != Str || len(args[0][0].Parts) > 0 {
		return -1
	}
	cb := args[0][0].Text
	if !a.hasSanitizerWord(cb) && !numericFuncs["php"][cb] {
		return -1
	}
	return c + 1
}

// constReturn reports whether a function literal returns one string constant
// and does nothing else: fn($v) => '%d', function ($v) { return '%d'; }.
func constReturn(f *fn) bool {
	if f == nil || len(f.body) != 1 {
		return false
	}
	t := f.body[0].toks
	if len(t) > 0 && t[len(t)-1].op(";") {
		t = t[:len(t)-1]
	}
	if len(t) > 0 && t[0].word("return") {
		t = t[1:]
	}
	t = stripParens(t)
	return len(t) == 1 && t[0].Kind == Str && len(t[0].Parts) == 0
}

// unsetStmt: PHP unset($x, $a['k'], $this->p) leaves no value at those paths,
// so they carry no input, as after an assignment of null. An index that is not
// a literal ($a[$k]) may name any key and changes nothing.
func (a *analysis) unsetStmt(st state, t []Token) {
	if !a.php || len(t) < 4 || !wordFold(t[0], "unset") || !t[1].op("(") {
		return
	}
	c := closeOf(t, 1)
	if c < 0 || c != len(t)-1 && !(c == len(t)-2 && t[c+1].op(";")) {
		return
	}
	for _, arg := range splitTop(inside(t, 1, c), isComma) {
		if key, _, ok := a.pathKey(arg); ok && !strings.HasSuffix(key, "[*]") {
			a.setTarget(st, arg, val{}, "=", false)
			if extractable(key) && !strings.Contains(key, sepCh) {
				st[unsetKey+key] = entry{} // $p no longer exists: extract(..., EXTR_SKIP) sets it (extractAny)
			}
		}
	}
}

// unsetKey marks a plain variable unset($p) left undefined on some path, until
// it is assigned again. The variable still reads as null (no input); only
// extract() with EXTR_SKIP or EXTR_PREFIX_SAME reads the mark, as a name it may
// define (S-325-1).
// Joined across paths like any key, so an unset on one branch counts.
const unsetKey = "\x00unset:"

// readsUnset reports the extract() flags that set a variable of the key's own
// name only where none is defined: EXTR_SKIP, and EXTR_PREFIX_SAME (no
// collision with a name unset() removed). EXTR_IF_EXISTS and
// EXTR_PREFIX_IF_EXISTS would leave such a name unset; they read as before
// (more reports, a v0.6 todo).
func (m extractMode) readsUnset() bool {
	return !m.overwrite && m.create && !m.prefixAll && !m.prefixIfExists
}

// parseStrScope reports whether t[i] starts parse_str($q) or mb_parse_str($q)
// with one argument: no result array, so the keys become variables of the
// scope (PHP before 8).
func parseStrScope(t []Token, i int) bool {
	return i+1 < len(t) && (wordFold(t[i], "parse_str") || wordFold(t[i], "mb_parse_str")) && t[i+1].op("(") &&
		(i == 0 || !memberOp(true, t[i-1]) && !t[i-1].op("::")) &&
		len(splitTop(inside(t, i+1, closeOf(t, i+1)), isComma)) == 1
}

// callStmt returns the call a statement makes, past what comes before its
// name and changes nothing: $r = (one assignment to a plain variable), @ and a
// leading \ (the global namespace).
func callStmt(t []Token) []Token {
	if len(t) > 2 && t[0].Kind == Var && t[1].op("=") {
		t = t[2:]
	}
	for len(t) > 0 && (t[0].op("@") || t[0].op(`\`)) {
		t = t[1:]
	}
	return t
}

// wordFold reports whether tk is the name w in any case: PHP function names
// are case-insensitive.
func wordFold(tk Token, w string) bool { return tk.Kind == Ident && strings.EqualFold(tk.Text, w) }

// extractStmt follows extract(shortcode_atts(array('id' => 0, ...), $atts)) and
// extract(array(...)): each literal key becomes a variable holding what the
// array holds.
func (a *analysis) extractStmt(st state, t []Token) {
	if !a.php {
		return
	}
	t = callStmt(t)
	if parseStrScope(t, 0) {
		// parse_str($q) with no result array (before PHP 8) sets a variable of
		// the scope for each key of the query: extract() with no flags
		a.extractAny(st, extractMode{overwrite: true, create: true}, a.expr(st, inside(t, 1, closeOf(t, 1)), false), "")
		return
	}
	if len(t) < 4 || !wordFold(t[0], "extract") || !t[1].op("(") {
		return
	}
	c := closeOf(t, 1)
	args := splitTop(inside(t, 1, c), isComma)
	if len(args) == 0 {
		return
	}
	inner := stripParens(args[0])
	lit := inner
	ats := false // shortcode_atts: the keys of its defaults only
	if len(inner) > 2 && inner[0].word("shortcode_atts") && inner[1].op("(") {
		if xs := splitTop(inside(inner, 1, closeOf(inner, 1)), isComma); len(xs) > 0 {
			lit, ats = a.litArray(st, stripParens(xs[0])), true
		}
	} else if len(inner) == 1 && inner[0].Kind == Var {
		if _, ok := st[atsKey+inner[0].Text]; ok && a.atsDefs[inner[0].Text] != nil {
			lit, ats = a.litArray(st, a.atsDefs[inner[0].Text]), true // $r = shortcode_atts($defaults, $atts); extract($r)
		}
	}
	m := extractFlags(args)
	var body []Token
	switch {
	case len(lit) > 1 && lit[0].op("["):
		body = inside(lit, 0, closeOf(lit, 0))
	case len(lit) > 2 && lit[0].word("array") && lit[1].op("("):
		body = inside(lit, 1, closeOf(lit, 1))
	default:
		keep := ""
		if ats && len(lit) == 1 && lit[0].Kind == Var {
			keep = lit[0].Text // its keys are not known here, but none of them is the defaults variable itself
		}
		a.extractAny(st, m, a.expr(st, inner, false), keep)
		return
	}
	v := a.expr(st, inner, false)
	for _, item := range splitTop(body, isComma) {
		if len(item) > 2 && item[0].Kind == Str && len(item[0].Parts) == 0 && item[1].op("=>") && isIdentName(item[0].Text) {
			defined := a.defined(st, "$"+item[0].Text)
			if _, unset := st[unsetKey+"$"+item[0].Text]; unset && m.readsUnset() {
				defined = false // unset($p) on some path: EXTR_SKIP, EXTR_PREFIX_SAME may set it
			}
			if name := m.target(item[0].Text, defined); name != "" {
				a.setTarget(st, []Token{{Kind: Var, Text: "$" + name, Line: t[0].Line}}, v, "=", false)
			}
		}
	}
	if (m.prefixAll || m.prefixSame || m.prefixIfExists) && m.prefix == "" {
		a.extractAny(st, extractMode{prefixAll: true}, v, "") // prefix_key with a prefix not written out
	}
}

// extractMode is what extract()'s flags make it do with a key: overwrite a
// variable already defined, create one not defined, or set prefix_key instead.
type extractMode struct {
	overwrite, create bool   // the key's own name, when defined / when not
	prefix            string // the prefix (third argument) when written out
	prefixAll         bool   // EXTR_PREFIX_ALL: every key as prefix_key
	prefixSame        bool   // EXTR_PREFIX_SAME: a defined name as prefix_key
	prefixIfExists    bool   // EXTR_PREFIX_IF_EXISTS: a defined name as prefix_key, nothing else
}

// extractFlags reads extract()'s second and third arguments. A flag not
// written as one of PHP's constants counts as the default, EXTR_OVERWRITE.
func extractFlags(args [][]Token) extractMode {
	m := extractMode{overwrite: true, create: true}
	if len(args) > 1 {
		for _, tk := range args[1] {
			switch tk.Text {
			case "EXTR_SKIP":
				m.overwrite = false
			case "EXTR_PREFIX_SAME":
				m.overwrite, m.prefixSame = false, true
			case "EXTR_PREFIX_ALL":
				m.overwrite, m.create, m.prefixAll = false, false, true
			case "EXTR_IF_EXISTS":
				m.create = false
			case "EXTR_PREFIX_IF_EXISTS":
				m.overwrite, m.create, m.prefixIfExists = false, false, true
			}
		}
	}
	if len(args) > 2 && len(args[2]) == 1 && args[2][0].Kind == Str && len(args[2][0].Parts) == 0 && isIdentName(args[2][0].Text) {
		m.prefix = args[2][0].Text
	}
	return m
}

// target is the variable a key sets, without its "$" ("" for none), given
// whether a variable of the key's name is defined.
func (m extractMode) target(key string, defined bool) string {
	switch {
	case m.prefixAll || m.prefixIfExists && defined || m.prefixSame && defined:
		if m.prefix == "" {
			return ""
		}
		return m.prefix + "_" + key
	case defined && m.overwrite || !defined && m.create:
		return key
	}
	return ""
}

// defined reports whether a variable is defined here: in the state, or a
// parameter of the function being analysed.
func (a *analysis) defined(st state, name string) bool {
	if _, ok := st[name]; ok {
		return true
	}
	return slices.Contains(a.curParams, name)
}

// atsKey marks a variable assigned shortcode_atts($defaults, ...): it holds the
// keys of $defaults only; the defaults expression is kept in a.atsDefs.
const atsKey = "\x00ats:"

// litArray returns t, or the array a variable holds when recordLit knows it
// ($defaults = array(...); shortcode_atts($defaults, $atts)), from the function
// being analysed only (a.arrs), so another function's $defaults in the file
// does not make its keys unknown.
func (a *analysis) litArray(st state, t []Token) []Token {
	if len(t) == 1 && t[0].Kind == Var {
		if _, ok := st[litKey+t[0].Text]; ok && a.arrs[t[0].Text] != nil {
			if d := stripParens(a.arrs[t[0].Text]); len(d) > 1 && d[0].op("[") || len(d) > 2 && d[0].word("array") && d[1].op("(") {
				return d // only an array written out; a call's value ($defaults = apply_filters(...)) is no known keys
			}
		}
	}
	return t
}

// atsAssign records $r = shortcode_atts(<array written out, or a variable>, ...)
// for extract($r); any other assignment to $r forgets it.
func (a *analysis) atsAssign(st state, t []Token) {
	if !a.php || len(t) < 4 || t[0].Kind != Var || !t[1].op("=") {
		return
	}
	delete(st, atsKey+t[0].Text)
	rhs := t[2:]
	if n := len(rhs); n > 0 && rhs[n-1].op(";") {
		rhs = rhs[:n-1]
	}
	if len(rhs) < 3 || !rhs[0].word("shortcode_atts") || !rhs[1].op("(") || closeOf(rhs, 1) != len(rhs)-1 {
		return
	}
	xs := splitTop(inside(rhs, 1, len(rhs)-1), isComma)
	if len(xs) == 0 {
		return
	}
	d := stripParens(xs[0])
	if !(len(d) == 1 && d[0].Kind == Var || len(d) > 1 && d[0].op("[") || len(d) > 2 && d[0].word("array") && d[1].op("(")) {
		return // the defaults are an array written out or a variable (its array looked up at extract())
	}
	if a.atsDefs == nil {
		a.atsDefs = map[string][]Token{}
	}
	if old, seen := a.atsDefs[t[0].Text]; seen && (old == nil || !tokensEqual(old, d)) {
		a.atsDefs[t[0].Text] = nil // two different arrays: not known
		return
	}
	a.atsDefs[t[0].Text] = d
	st[atsKey+t[0].Text] = entry{}
}

// extractKey marks, in a state, that extract() of input defined variables whose
// names are not known here: a plain variable the state does not hold reads as
// that input (postfix). Joined across paths like any key.
const extractKey = "\x00extract"

// extractAny follows extract($arr) of an array not written out: it may define a
// variable for any key ($team_id, never assigned here, after extract($opts)) and,
// as its flags say, overwrite the ones already defined ($template_name after
// extract($args) in a template loader): EXTR_SKIP and the EXTR_PREFIX_* flags
// overwrite none, EXTR_IF_EXISTS and EXTR_PREFIX_ALL create no variable of a
// key's own name, and a prefix creates only prefix_ names.
// wp_parse_args($in, $defaults) keeps the keys of $in, so it lands here too.
// Superglobals and $this are not variables extract() can set.
func (a *analysis) extractAny(st state, m extractMode, v val, keep string) {
	if !v.taint {
		return
	}
	// A parameter is defined, input or not: EXTR_SKIP keeps it, EXTR_IF_EXISTS
	// and the overwriting flags replace it.
	for _, p := range a.curParams {
		if _, unset := st[unsetKey+p]; unset {
			continue // unset($p): no longer defined
		}
		if _, ok := st[p]; !ok && extractable(p) && p != keep {
			st[p] = entry{}
		}
	}
	add := entry{taint: true, raw: v.raw, emb: v.emb, weak: v.weak, ext: true}
	join := func(e entry) entry {
		return entry{taint: true, raw: e.raw || add.raw, emb: e.emb || add.emb, weak: weakOf(e.taint, e.weak, true, add.weak), ext: !e.taint || e.ext}
	}
	mark := func(k string) {
		if e, ok := st[k]; ok {
			st[k] = join(e)
		} else {
			st[k] = add
		}
	}
	if m.overwrite {
		for k, e := range st {
			if extractable(k) && (keep == "" || k != keep && !strings.HasPrefix(k, keep+sepCh)) {
				st[k] = join(e)
			}
		}
		for _, p := range a.curParams {
			if _, ok := st[p]; !ok && extractable(p) && p != keep && !m.create {
				st[p] = add // EXTR_IF_EXISTS: a parameter is defined
			}
		}
	}
	if m.create {
		mark(extractKey)
	}
	if m.readsUnset() {
		for _, k := range slices.Sorted(maps.Keys(st)) {
			if n, ok := strings.CutPrefix(k, unsetKey); ok && extractable(n) && n != keep {
				mark(n) // unset($p) on some path: EXTR_SKIP, EXTR_PREFIX_SAME set it there
			}
		}
	}
	if m.prefixAll || m.prefixSame || m.prefixIfExists {
		p := anyPrefix // the prefix not written out: any name with a "_" after its first letter may be prefix_key
		if m.prefix != "" {
			p = m.prefix + "_"
		}
		mark(extractKey + ":" + p) // prefix_key for any key (a defined one, for the IF_EXISTS form)
	}
}

// anyPrefix is the extractKey suffix for a prefix extract() was given but not
// written out (extract($_GET, EXTR_PREFIX_ALL, $px)).
const anyPrefix = "*"

// outParams are PHP functions that write a variable passed by reference, by
// the argument written (from 1).
var outParams = map[string][]int{"preg_match": {3}, "preg_match_all": {3}, "parse_str": {2}, "exec": {2, 3}}

// outSubject is the argument (from 1) each of outParams reads.
var outSubject = map[string]int{"preg_match": 2, "preg_match_all": 2, "parse_str": 1, "exec": 1}

// outParamStmt: after preg_match($p, $s, $m), parse_str($q, $out) or
// exec($c, $output), the variable written is defined by the call, so what it
// held before (a value extract() set, say) is gone. parse_str($q, $out) fills
// $out with the fields of $q, decoded: an array holding the subject's input
// (its line breaks may come back from %0d%0a, so no lb). For preg_match and
// exec whether it holds parts of the subject's input is not followed, as
// before: it reads as clean. The variable written being the subject itself
// (preg_match($p, $m, $m), parse_str($q, $q)) keeps what it held.
func (a *analysis) outParamStmt(st state, t []Token) {
	if !a.php {
		return
	}
	for i := 0; i+1 < len(t); i++ {
		w, ok := outParams[t[i].Text]
		if !ok || t[i].Kind != Ident || !t[i+1].op("(") || i > 0 && (memberOp(true, t[i-1]) || t[i-1].word("function")) {
			continue
		}
		c := closeOf(t, i+1)
		if c < 0 {
			continue
		}
		args := splitTop(inside(t, i+1, c), isComma)
		var subj []Token
		if n := outSubject[t[i].Text]; len(args) >= n {
			subj = stripParens(args[n-1])
		}
		for _, x := range w {
			if len(args) < x {
				continue
			}
			if tg := stripParens(args[x-1]); len(tg) == 1 && tg[0].Kind == Var && !(len(subj) == 1 && subj[0].Kind == Var && subj[0].Text == tg[0].Text) {
				v := val{}
				if t[i].Text == "parse_str" && len(subj) > 0 {
					sv := a.argVal(st, subj, false)
					v = val{taint: sv.taint, weak: sv.weak, arr: sv.taint} // the fields of $q, keys and values
				}
				a.setTarget(st, tg, v, "=", false)
			}
		}
	}
}

// extractEntry is what a variable the state does not hold reads as after
// extract() of input set variables whose names are not known: the input, when
// an extractKey marker covers its name.
func extractEntry(s state, k string) (entry, bool) {
	if !extractable(k) {
		return entry{}, false
	}
	if e, ok := s[extractKey]; ok {
		return e, true
	}
	root := k
	if i := strings.Index(k, sepCh); i >= 0 {
		root = k[:i]
	}
	for i := 2; i < len(root); i++ {
		if root[i] == '_' {
			if e, ok := s[extractKey+":"+root[1:i+1]]; ok {
				return e, true
			}
			if e, ok := s[extractKey+":"+anyPrefix]; ok {
				return e, true
			}
		}
	}
	return entry{}, false
}

// extractable reports whether a state key is a plain PHP variable or a path
// under one, which extract() can set.
func extractable(k string) bool {
	root := k
	if i := strings.Index(k, sepCh); i >= 0 {
		root = k[:i]
	}
	return len(root) > 1 && root[0] == '$' && root != "$this" && root != "$GLOBALS" && !strings.HasPrefix(root, "$_")
}

func isIdentName(s string) bool {
	if s == "" || !isIdentStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isIdentChar(s[i]) {
			return false
		}
	}
	return true
}

// litKey marks, in a state, that a variable holds a value written in the code
// with no input in it ($o = ['test_form' => false], const opts = { shell: true },
// $f = LIBXML_NOENT); the value is kept in a.lits. One key per name, so the state
// does not grow with every assignment; a name given two different values in the
// file counts as not known.
const litKey = "\x00lit:"

// recordLit records x = <value with no input> for the argument conditions of
// the sinks, and forgets it on any other assignment to x.
func (a *analysis) recordLit(st state, t []Token) {
	for len(t) > 0 && t[0].Kind == Ident && declWords[t[0].Text] {
		t = t[1:]
	}
	if len(t) >= 2 && (t[0].Kind == Var || t[0].Kind == Ident) && t[1].Kind == Op && t[1].Text != "=" && phpAssignOps[t[1].Text] {
		// $name .= ...: its end, or its value, is no longer known
		delete(st, extKey+t[0].Text)
		delete(st, litKey+t[0].Text)
		if a.extLits != nil {
			a.extLits[t[0].Text] = false
		}
	}
	if len(t) < 3 || !(t[0].Kind == Var || t[0].Kind == Ident && !a.kw[t[0].Text]) || !t[1].op("=") {
		return
	}
	name := t[0].Text
	rhs := t[2:]
	if n := len(rhs); n > 0 && rhs[n-1].op(";") {
		rhs = rhs[:n-1]
	}
	if len(rhs) > 0 && len(rhs) <= 256 && a.fixedExtEnd(st, rhs) {
		st[extKey+name] = entry{san: true} // $basename = $base . '-image' . $ext: ends with a fixed extension
	} else {
		delete(st, extKey+name)
	}
	if len(rhs) == 0 || len(rhs) > 256 || len(rhs) == 1 && rhs[0].Text == name || a.rawInput(st, rhs) {
		if _, ok := st[litKey+name]; ok {
			delete(st, litKey+name)
		}
		return
	}
	if a.lits == nil {
		a.lits = map[string][]Token{}
	}
	if old, seen := a.lits[name]; seen && (old == nil || !tokensEqual(old, rhs)) {
		a.lits[name] = nil // two different values: not known
	} else {
		a.lits[name] = rhs
	}
	if a.extLits == nil {
		a.extLits = map[string]bool{}
	}
	isExt := len(rhs) == 1 && rhs[0].Kind == Str && len(rhs[0].Parts) == 0 && fixedExtRe.MatchString(rhs[0].Text)
	if prev, seen := a.extLits[name]; seen {
		isExt = isExt && prev
	}
	a.extLits[name] = isExt
	if a.arrs == nil {
		a.arrs = map[string][]Token{}
	}
	if old, seen := a.arrs[name]; seen && (old == nil || !tokensEqual(old, rhs)) {
		a.arrs[name] = nil // the same, within the function (litArray)
	} else {
		a.arrs[name] = rhs
	}
	st[litKey+name] = entry{san: true}
}

// fixedExtRe is an extension written out at the end of a name, of a type a web
// server serves as data: '.png', '-a.pdf'. One it may run or treat as markup
// (.php, .phtml, .phar, .html, .svg, .htaccess) is not one.
var fixedExtRe = regexp.MustCompile(`(?i)\.(jpe?g|png|gif|webp|avif|bmp|ico|tiff?|txt|csv|tsv|json|pdf|zip|gz|tgz|7z|mp3|mp4|m4a|ogg|oga|wav|webm|mov|avi|docx?|xlsx?|pptx?|odt|ods|rtf|epub)$`)

// fixedExtEnd reports whether a name built in arg ends with a fixed
// extension: its last operand is a string written out ending in one, or a
// variable holding a value written in the code on every path, every value the
// file gives it being one (extLits).
func (a *analysis) fixedExtEnd(st state, arg []Token) bool {
	join := "+"
	if a.php {
		join = "."
	}
	ops := splitTop(arg, isOp(join))
	if len(ops) == 0 {
		return false
	}
	last := stripParens(ops[len(ops)-1])
	if len(last) != 1 {
		return false
	}
	switch tk := last[0]; {
	case tk.Kind == Str:
		return len(tk.Parts) == 0 && fixedExtRe.MatchString(tk.Text)
	case tk.Kind == Var || tk.Kind == Ident:
		if a.writtenOtherwise(tk.Text) {
			return false // foreach (... as $ext), &$ext, list($ext) = ..., extract(): not read
		}
		if e, ok := st[extKey+tk.Text]; ok && e.san {
			return true // assigned a name ending with one on every path
		}
		e, ok := st[litKey+tk.Text]
		return ok && e.san && a.extLits[tk.Text]
	}
	return false
}

// writtenOtherwise reports whether the file writes name some way recordLit
// does not follow: a foreach target, a reference, a destructuring, or any
// extract() (which may set it). Worked out once per name.
func (a *analysis) writtenOtherwise(name string) bool {
	fl := a.flags()
	if v, ok := fl.wrote[name]; ok {
		return v
	}
	t := a.ftoks
	w := a.setsAnyName()
	for i := 0; i < len(t) && !w; i++ {
		if t[i].Text == name && (t[i].Kind == Var || t[i].Kind == Ident) && i > 0 {
			p := t[i-1]
			w = p.op("&") || p.word("as") || (p.op("[") || p.op(",") || p.op("(")) && destructuredAt(t, i)
		}
	}
	fl.wrote[name] = w
	return w
}

// setsAnyName reports whether the file calls extract() or parse_str() with
// one argument, which may set any variable: worked out once per file, not
// once per name (writtenOtherwise).
//
// fileFlags holds what only the file's tokens decide (writtenOtherwise,
// setsAnyName, arrDynamic): one per scanned file, shared by the analysis of
// every rule and every summary of it, as they read the same ftoks.
type fileFlags struct {
	wrote     map[string]bool            // names the file writes some way recordLit does not follow
	setsAny   *bool                      // the file calls extract() or one-argument parse_str()
	arrDyn    *bool                      // the file writes variables by a computed name or through $GLOBALS
	shadow    map[string]shadowState     // nameShadowed of a file scanned on its own, by name and receiver
	index     *fileIndex                 // localIndex: the file's own imports
	lbNS      *bool                      // the file declares a namespace (lineBreakStripAt)
	lbUses    map[string]bool            // ... and the functions its use function clauses name, lower case
	pyBinds   map[string]map[string]bool // Python: the modules each name's import statements bind it to (pyImportBinds)
	funcs     *fileFuncs                 // the file's functions, for a pass with no summaries (ownBareCall)
	otherBind map[string][]int           // boundOtherwise: by name, the scopes of its other bindings (-1: the file)
	scopes    *fileScopes                // the file's function bodies (scopes)
}

// flags returns the analysis's fileFlags, made for it alone when the file's
// scan gave none.
func (a *analysis) flags() *fileFlags {
	if a.fflags == nil {
		a.fflags = &fileFlags{}
	}
	if a.fflags.wrote == nil {
		a.fflags.wrote = map[string]bool{}
	}
	return a.fflags
}
func (a *analysis) setsAnyName() bool {
	fl := a.flags()
	if fl.setsAny == nil {
		t, w := a.ftoks, false
		for i := 0; i < len(t) && !w; i++ {
			w = wordFold(t[i], "extract") && i+1 < len(t) && t[i+1].op("(") || parseStrScope(t, i)
		}
		fl.setsAny = &w
	}
	return *fl.setsAny
}

// destructuredAt reports whether the name at t[i] is an item of a [...] or
// list(...) that is assigned to.
func destructuredAt(t []Token, i int) bool {
	depth := 0
	for j := i - 1; j >= 0 && i-j < 256; j-- {
		switch {
		case isClose(t[j]):
			depth++
		case isOpen(t[j]) && depth > 0:
			depth--
		case isOpen(t[j]):
			if t[j].op("[") && j > 0 && (t[j-1].Kind == Var || t[j-1].Kind == Ident || t[j-1].op("]") || t[j-1].op(")")) {
				return false // $a[$ext]: an index, read
			}
			c := closeOf(t, j)
			return c+1 < len(t) && t[c+1].op("=") && (t[j].op("[") || t[j].op("(") && j > 0 && t[j-1].word("list"))
		}
	}
	return false
}

// extKey marks, in a state, that a variable holds a name ending with a fixed
// extension (fixedExtEnd) on every path that reaches here.
const extKey = "\x00ext:"

// expandLits returns region with each argument that is a variable recorded by
// recordLit replaced by its value, so when and unless see the options it holds.
func (a *analysis) expandLits(st state, region []Token) []Token {
	if len(a.lits) == 0 {
		return region
	}
	var out []Token
	changed := false
	for _, arg := range splitTop(region, isComma) {
		if len(out) > 0 {
			out = append(out, Token{Kind: Op, Text: ","})
		}
		if len(arg) == 1 && (arg[0].Kind == Var || arg[0].Kind == Ident) {
			if v := a.litOf(st, arg[0].Text); v != nil {
				out = append(out, v...)
				changed = true
				continue
			}
		}
		out = append(out, arg...)
	}
	if !changed {
		return region
	}
	return out
}

func (a *analysis) litOf(st state, name string) []Token {
	if e, ok := st[litKey+name]; ok && e.san {
		return a.lits[name] // nil when the name was given different values
	}
	return nil
}

// textMatch finds a text pattern in a string literal's text, outside its
// interpolations: in "SELECT * FROM t $where" the $where is a variable, not text.
func textMatch(p *pat, tk Token) []int {
	var ends []int // where each interpolation ends, worked out once
	for _, loc := range p.text.FindAllStringIndex(tk.Text, -1) {
		if ends == nil {
			ends = make([]int, len(tk.Parts))
			for k := range tk.Parts {
				ends[k] = partEnd(tk, k)
			}
		}
		// The last interpolation starting at or before the match: the
		// interpolations follow each other, so only it can hold the match.
		k := sort.Search(len(tk.Parts), func(k int) bool { return tk.Parts[k].Off > loc[0] }) - 1
		if k < 0 || loc[0] >= ends[k] {
			return loc
		}
	}
	return nil
}

// localFunc reports whether a function or method of this name is defined in the
// file: then what it returns is not guessed from its name (get_, render_): it
// passes on an argument that is the input, unless its summary says otherwise.
func (a *analysis) localFunc(name string) bool {
	if a.sc == nil {
		return false
	}
	if a.locals == nil {
		a.locals = map[string]bool{}
		for _, infos := range a.sc.funcs {
			for _, fi := range infos {
				a.locals[fi.f.name] = true
			}
		}
	}
	return a.locals[name]
}

// condAssign follows assignments written in a condition: if ($x = $_GET['y']),
// if ($x === 'a' || ($x = f())).
func (a *analysis) condAssign(st state, cond []Token) {
	var walk func(t []Token, depth int)
	walk = func(t []Token, depth int) {
		t = stripParens(t)
		if depth > 8 || len(t) == 0 {
			return
		}
		parts := splitTop(t, func(x Token) bool { return x.op("&&") || x.op("||") || x.word("and") || x.word("or") })
		if len(parts) > 1 {
			for _, p := range parts {
				walk(p, depth+1)
			}
			return
		}
		for len(t) > 0 && t[0].op("!") {
			t = stripParens(t[1:])
		}
		if i := indexTop(t, 0, isAssignOp); i > 0 && t[i].Text == "=" {
			a.assignStmt(st, t)
		}
	}
	walk(cond, 0)
}

// memberLitKey returns the phpDefines key of a class constant or property read:
// self::KEY and static::KEY give "::KEY", self::$key "::$key", $this->key "->key".
func memberLitKey(v []Token) string {
	if len(v) != 3 {
		return ""
	}
	switch {
	case v[0].Kind == Ident && v[1].op("::") && (v[2].Kind == Ident || v[2].Kind == Var):
		return "::" + v[2].Text
	case v[0].Kind == Var && v[0].Text == "$this" && (v[1].op("->") || v[1].op("?->")) && v[2].Kind == Ident:
		return "->" + v[2].Text
	}
	return ""
}

// propMods start a PHP property declaration.
var propMods = words("public protected private var static readonly")

// phpDefines reads define('NAME', 'text') with literal arguments in a PHP file,
// and the class constants and properties declared with a literal string:
// const KEY = '...' as "::KEY", private $key = '...' as "->key", static $key
// as "::$key". A name declared twice with different values, or a property the
// file assigns elsewhere ($this->key = getenv(...)), is not known ("").
func phpDefines(lang string, toks []Token) map[string]string {
	if lang != "php" {
		return nil
	}
	var out map[string]string
	put := func(k, v string) {
		if out == nil {
			out = map[string]string{}
		}
		if old, dup := out[k]; dup && old != v {
			v = ""
		}
		out[k] = v
	}
	litAt := func(i int) (string, bool) { // a plain string ending the declaration at i
		if i+1 < len(toks) && toks[i].Kind == Str && len(toks[i].Parts) == 0 && toks[i].Flags&FlagShell == 0 && (toks[i+1].op(";") || toks[i+1].op(",")) {
			return toks[i].Text, true
		}
		return "", false
	}
	for i := 0; i+3 < len(toks); i++ {
		switch {
		case toks[i].word("const") && !(i > 0 && memberOp(true, toks[i-1])):
			n := i + 1
			if n+1 < len(toks) && toks[n].Kind == Ident && toks[n+1].Kind == Ident {
				n++ // const string KEY = ...
			}
			if n+2 < len(toks) && toks[n].Kind == Ident && toks[n+1].op("=") {
				v, ok := litAt(n + 2)
				if !ok {
					v = ""
				}
				put("::"+toks[n].Text, v)
			}
		case toks[i].Kind == Var && toks[i+1].op("=") && i > 0:
			m := i - 1
			for m > 0 && (toks[m].Kind == Ident && !propMods[toks[m].Text] || toks[m].op("?") || toks[m].op("|")) {
				m-- // the type: ?string, int|string
			}
			if !propMods[toks[m].Text] || toks[m].Kind != Ident {
				continue
			}
			static := false
			for k := m; k >= 0 && toks[k].Kind == Ident && propMods[toks[k].Text]; k-- {
				static = static || toks[k].Text == "static"
			}
			v, ok := litAt(i + 2)
			if !ok {
				v = ""
			}
			if static {
				put("::"+toks[i].Text, v)
			} else {
				put("->"+toks[i].Text[1:], v)
			}
		case toks[i].Kind == Var && toks[i].Text == "$this" && (toks[i+1].op("->") || toks[i+1].op("?->")) && toks[i+2].Kind == Ident && isAssignOp(toks[i+3]):
			put("->"+toks[i+2].Text, "") // assigned in a method: not the declared value
		case toks[i].Kind == Ident && (toks[i].Text == "self" || toks[i].Text == "static") && toks[i+1].op("::") && toks[i+2].Kind == Var && isAssignOp(toks[i+3]):
			put("::"+toks[i+2].Text, "")
		}
	}
	for i := 0; i+5 < len(toks); i++ {
		if !toks[i].word("define") || !toks[i+1].op("(") || toks[i+2].Kind != Str || !toks[i+3].op(",") || i > 0 && memberOp(true, toks[i-1]) {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		// a value that is no plain string (define('ABSPATH', $_GET['b'])) is not
		// known: the name is still this file's, so it is no framework constant
		v := ""
		if toks[i+4].Kind == Str && len(toks[i+4].Parts) == 0 && toks[i+5].op(")") {
			v = toks[i+4].Text
		}
		if _, dup := out[toks[i+2].Text]; dup {
			v = "" // defined twice: not known
		}
		out[toks[i+2].Text] = v
	}
	return out
}

// constName reports whether name is written as a constant (SECRET_KEY, JWT_KEY).
func constName(name string) bool {
	upper := false
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9' || c == '_':
		default:
			return false
		}
	}
	return upper
}

// netPrefixOK: in ssrf, open-redirect and xss a prefix check must compare with a
// prefix that keeps the request on a known host (fixedText). startswith('/') lets
// "//evil.com" through, and excluding "//" and "/\\" as well is not enough: the
// browser drops tabs and newlines from a URL, so "/\t/evil.com" becomes
// "//evil.com". Only a host check (url_has_allowed_host_and_scheme,
// wp_validate_redirect, Uri::isInternal) makes the target safe.
func (a *analysis) netPrefixOK(st state, args [][]Token) bool {
	if !netClasses[a.r.rule.Class] {
		return true
	}
	for _, arg := range args {
		if len(arg) == 1 && arg[0].Kind == Str && len(arg[0].Parts) == 0 && a.fixedText(arg[0].Text) {
			return true
		}
	}
	return false
}

// plainSubject returns the key of the value a prefix check is about, when it is
// a plain variable or path: urlparse(u).path.startswith('/app/') checks a part
// of u, so it cleans nothing, and neither do the names in the prefix.
func (a *analysis) plainSubject(args [][]Token) []keyRef {
	if len(args) == 0 {
		return nil
	}
	subject := stripParens(args[0])
	if _, _, ok := a.pathKey(subject); !ok {
		return nil
	}
	for _, t := range subject {
		if t.op("(") {
			return nil // a call in the path
		}
	}
	return a.keysOf(subject)
}

// keyValue returns the value under key (any case) in an object, dict or array
// literal: { Location: v }, {'Location': v}, ['Location' => v], array(...), or
// nil when arg is not such a literal or has no such key.
func keyValue(arg []Token, key string) []Token {
	arg = stripParens(arg)
	var body []Token
	switch {
	case len(arg) > 1 && (arg[0].op("{") || arg[0].op("[")) && closeOf(arg, 0) == len(arg)-1:
		body = inside(arg, 0, len(arg)-1)
	case len(arg) > 2 && arg[0].word("array") && arg[1].op("(") && closeOf(arg, 1) == len(arg)-1:
		body = inside(arg, 1, len(arg)-1)
	default:
		return nil
	}
	for _, item := range splitTop(body, isComma) {
		if len(item) < 3 || !(item[1].op(":") || item[1].op("=>")) || item[0].Kind != Ident && item[0].Kind != Str {
			continue
		}
		if strings.EqualFold(item[0].Text, key) {
			return item[2:]
		}
	}
	return nil
}

// hostKeyValues reads an array literal ([...] or array(...)) for host_keys:
// the values under the keys named, and the value at index 0 (Yii reads
// $route[0] as the route): the first value without a key, wherever it is,
// and one under the key 0, '0' or "0". It answers true when every item is a
// value (no key) or a key written out as one plain string; false, to read
// the argument whole, when it is not such a literal or an item is a spread
// (...$x) or a key that is not one plain string (a constant, a variable, a
// concatenation, a string with an interpolation or an escape), a number
// other than 0, or a string that looks like a number ('1', '00', '-1':
// PHP may make it an integer key).
func hostKeyValues(arg []Token, keys []string) ([][]Token, bool) {
	arg = stripParens(arg)
	var body []Token
	switch {
	case len(arg) > 1 && arg[0].op("[") && closeOf(arg, 0) == len(arg)-1:
		body = inside(arg, 0, len(arg)-1)
	case len(arg) > 2 && arg[0].word("array") && arg[1].op("(") && closeOf(arg, 1) == len(arg)-1:
		body = inside(arg, 1, len(arg)-1)
	default:
		return nil, false
	}
	var out [][]Token
	unkeyed := false
	for _, item := range splitTop(body, isComma) {
		if len(item) == 0 {
			continue // a trailing comma
		}
		if item[0].op("...") {
			return nil, false
		}
		kv := splitTop(item, func(t Token) bool { return t.op("=>") })
		if len(kv) == 1 {
			if !unkeyed {
				unkeyed = true
				out = append(out, item) // the first value without a key: Yii's route, $route[0]; a route \evil.example can become /\evil.example
			}
			continue // a later value without a key: a part of the path (CakePHP encodes it)
		}
		if len(kv) != 2 || len(kv[0]) != 1 {
			return nil, false
		}
		key := kv[0][0]
		if key.Kind == Num {
			if key.Text != "0" {
				return nil, false // 1 => ..., 0x0 => ...: read whole
			}
			out = append(out, kv[1]) // [0 => $route]: Yii's route
			continue
		}
		// a key counts as written out only as one string with nothing in it
		// to work out: no interpolation ("_h{$x}") and no escape ("\x5fhost")
		if key.Kind != Str || len(key.Parts) > 0 || strings.Contains(key.Text, "\\") {
			return nil, false
		}
		if key.Text == "0" {
			out = append(out, kv[1]) // ['0' => $route]: PHP makes it the key 0
			continue
		}
		if numericLike(key.Text) {
			return nil, false // '1', '00', '-1': maybe an integer key
		}
		for _, k := range keys {
			if key.Text == k {
				out = append(out, kv[1])
			}
		}
	}
	return out, true
}

// numericLike reports whether an array key string may be read as a number:
// a digit, or a sign before one, at its start.
func numericLike(s string) bool {
	s = strings.TrimLeft(s, "+-")
	return s != "" && s[0] >= '0' && s[0] <= '9'
}

// canonKey marks, in a state, that a variable holds a canonical path: the
// result of realpath() and the like, with no "..", "." or link left in it.
const canonKey = "\x00canon:"

// canonFuncs make a path canonical, per language: the whole call must be one.
var canonFuncs = func() map[string][]*pat {
	out := map[string][]*pat{}
	for lang, list := range map[string][]string{
		"php":    {"realpath("},
		"python": {"os.path.realpath(", "os.path.abspath(", "os.path.normpath(", "realpath(", "abspath(", "normpath("},
		"js":     {"path.resolve(", "path.normalize(", "path.join(", "fs.realpathSync(", "realpathSync(", "fs.promises.realpath("}, // Node's join normalizes; Python's does not
	} {
		for _, f := range list {
			p, err := compilePattern(lang, f, false)
			if err != nil {
				panic(err)
			}
			out[lang] = append(out[lang], p)
		}
	}
	return out
}()

// canonical reports whether t is a canonical path: a canonFuncs call, a
// Python Path ending in .resolve(), or a variable assigned one.
func (a *analysis) canonical(st state, t []Token) bool {
	t = stripParens(t)
	for len(t) > 0 && (t[0].word("await") || t[0].op("@")) {
		t = t[1:]
	}
	if len(t) == 0 {
		return false
	}
	if key, _, ok := a.pathKey(t); ok {
		e, found := st[canonKey+key]
		return found && e.san
	}
	n := len(t)
	if a.py && n >= 4 && t[n-1].op(")") && t[n-2].op("(") && t[n-3].word("resolve") && t[n-4].op(".") {
		return true
	}
	for _, p := range canonFuncs[a.lang()] {
		if m := len(p.toks); m < n && p.at(t, 0, true) && closeOf(t, m-1) == n-1 {
			return true
		}
	}
	return false
}

// relKey marks, in a state, that a variable holds path.relative(base, x) for a
// base no input reached: relKey+rel+"\x00"+x, with relKey+rel itself set, so a
// new value of rel can drop what it knew.
const relKey = "\x00rel:"

var relativePat = func() *pat {
	p, err := compilePattern("js", "path.relative(", false)
	if err != nil {
		panic(err)
	}
	return p
}()

// relativeOf returns the keys of x when t is path.relative(base, x), or a
// variable assigned one, the base is clean and x a canonical, absolute path. Walking the
// state is charged to the budget, so the work limit and the clock bound it.
func (a *analysis) relativeOf(st state, t []Token) []keyRef {
	t = stripParens(t)
	n := len(t)
	if key, _, ok := a.pathKey(t); ok {
		if e, found := st[relKey+key]; !found || !e.san {
			return nil
		}
		if !a.b.charge(len(st)) {
			return nil
		}
		var out []keyRef
		pre := relKey + key + "\x00"
		for k, e := range st {
			if e.san && strings.HasPrefix(k, pre) {
				out = append(out, keyRef{key: k[len(pre):], src: e.src})
			}
		}
		slices.SortFunc(out, func(x, y keyRef) int { return strings.Compare(x.key, y.key) })
		return out
	}
	m := len(relativePat.toks)
	if m >= n || !relativePat.at(t, 0, true) || closeOf(t, m-1) != n-1 {
		return nil
	}
	args := splitTop(t[m:n-1], isComma)
	if len(args) != 2 || a.expr(st, args[0], false).taint {
		return nil
	}
	// Only a plain path, and a canonical one: what the check says of a + b is
	// not said of a or b, and Node resolves a relative x against the working
	// directory, not the base (path.relative("/srv/f", "../srv/f/x") is "x" from
	// /app, while path.join("/srv/f", "../srv/f/x") is /srv/srv/f/x).
	key, _, ok := a.pathKey(stripParens(args[1]))
	if !ok || !a.canonical(st, args[1]) {
		return nil
	}
	if e, found := st[anchorKey+key]; !found || !e.san {
		return nil // path.normalize(input) is canonical, not absolute
	}
	return a.keysOf(args[1])
}

// anchorKey marks, in a state, that a variable holds an absolute path: one
// path.relative and every sink resolve alike.
const anchorKey = "\x00anchor:"

var absCalls, joinCalls = func() ([]*pat, []*pat) {
	mk := func(list ...string) []*pat {
		var out []*pat
		for _, f := range list {
			p, err := compilePattern("js", f, false)
			if err != nil {
				panic(err)
			}
			out = append(out, p)
		}
		return out
	}
	return mk("path.resolve(", "fs.realpathSync(", "realpathSync(", "fs.promises.realpath("), mk("path.join(", "path.normalize(")
}()

// anchored reports whether t is provably an absolute path: a literal starting
// with "/", __dirname, path.resolve() or realpath() of anything, path.join() or
// path.normalize() of such a first part, a concatenation starting with one, or a
// name holding one. Anything else fails closed: a relative path, even with a
// clean first part, normalizes to one that may start with ".." (from /app,
// "../app/media/f" is inside media), which a join to another folder follows out.
func (a *analysis) anchored(st state, t []Token, depth int) bool {
	t = stripParens(t)
	for len(t) > 0 && t[0].word("await") {
		t = t[1:]
	}
	n := len(t)
	if n == 0 || depth > maxLitDepth {
		return false
	}
	if n == 1 && t[0].Kind == Str {
		return strings.HasPrefix(t[0].Text, "/") && (len(t[0].Parts) == 0 || t[0].Parts[0].Off > 0)
	}
	if n == 1 && t[0].word("__dirname") {
		return true
	}
	for _, p := range absCalls {
		if m := len(p.toks); m < n && p.at(t, 0, true) && closeOf(t, m-1) == n-1 {
			return true
		}
	}
	for _, p := range joinCalls {
		if m := len(p.toks); m < n && p.at(t, 0, true) && closeOf(t, m-1) == n-1 {
			args := splitTop(t[m:n-1], isComma)
			return len(args) > 0 && a.anchored(st, args[0], depth+1)
		}
	}
	if parts := splitTop(t, isOp("+")); len(parts) > 1 {
		return a.anchored(st, parts[0], depth+1)
	}
	if key, _, ok := a.pathKey(t); ok {
		if e, found := st[anchorKey+key]; found && e.san {
			return true
		}
		if n == 1 {
			if lv := a.litOf(st, t[0].Text); lv != nil {
				return a.anchored(st, lv, depth+1)
			}
		}
	}
	return false
}

// setRelative records, after rel = rhs, what rel is the relative path of. Any
// assignment forgets the relative paths of the value it changes (x = ... after
// rel = path.relative(base, x) leaves rel about the old x). relKey alone marks
// a state that holds any, so a state without one costs no walk.
func (a *analysis) setRelative(st state, key string, rhs []Token, plain bool) {
	if _, any := st[relKey]; any && a.b.charge(len(st)) {
		for k := range st {
			if x, ok := strings.CutPrefix(k, relKey); ok {
				if i := strings.Index(x, "\x00"); i >= 0 && (x[i+1:] == key || strings.HasPrefix(x[i+1:], key+sepCh)) {
					delete(st, k)
				}
			}
		}
	}
	if _, had := st[relKey+key]; had && a.b.charge(len(st)) {
		pre := relKey + key + "\x00"
		for k := range st {
			if k == relKey+key || strings.HasPrefix(k, pre) {
				delete(st, k)
			}
		}
	}
	if plain && a.anchored(st, rhs, 0) {
		st[anchorKey+key] = entry{san: true}
	} else {
		delete(st, anchorKey+key)
	}
	if !plain {
		return
	}
	xs := a.relativeOf(st, rhs)
	if len(xs) == 0 || len(stripParens(rhs)) == 1 {
		return // a copy of another relative path is not followed
	}
	st[relKey], st[relKey+key] = entry{san: true}, entry{san: true}
	for _, x := range xs {
		st[relKey+key+"\x00"+x.key] = entry{san: true, src: x.src}
	}
}

// escapeCheck reads rel.startsWith("..") on a relative path from a clean base
// (path.relative(base, x), or a variable holding one): it is true when x leaves
// the base, so where it is false x stays inside. "../" and ".." + path.sep
// leave out rel === ".." alone, the base's parent folder itself, which no file
// sink can read or write as a file. Shentu runs on Linux, where the relative
// path of one absolute path to another is never absolute (on Windows a path on
// another drive is, which path.isAbsolute(rel) would have to catch).
func (a *analysis) escapeCheck(st state, atom []Token) []keyRef {
	n := len(atom)
	if !a.js || a.r.rule.Class != "path-traversal" || n < 6 || !atom[n-1].op(")") {
		return nil
	}
	open := openOf(atom, n-1)
	if open < 2 || !atom[open-1].word("startsWith") || !atom[open-2].op(".") {
		return nil
	}
	arg := atom[open+1 : n-1]
	switch parts := splitTop(arg, isOp("+")); {
	case len(arg) == 1 && arg[0].Kind == Str && len(arg[0].Parts) == 0 && (arg[0].Text == ".." || arg[0].Text == "../"):
	case len(parts) == 2 && len(parts[0]) == 1 && parts[0][0].Kind == Str && len(parts[0][0].Parts) == 0 && parts[0][0].Text == "..":
		if key, _, ok := a.pathKey(parts[1]); !ok || strings.ReplaceAll(key, sepCh, "") != "path.sep" {
			return nil
		}
	default:
		return nil
	}
	return a.relativeOf(st, atom[:open-2])
}

// canonPrefix: a prefix check on a path (str_starts_with($p, $base),
// strpos($p, $base) === 0) means nothing unless the path checked is canonical:
// "/var/www/uploads/../../etc/passwd" starts with "/var/www/uploads/". One of
// the values compared must be such a path. Only path-traversal compares
// paths; other classes (URLs in ssrf, options in cmdi) are not about them.
func (a *analysis) canonPrefix(st state, args [][]Token) bool {
	if a.r.rule.Class != "path-traversal" {
		return true
	}
	for _, arg := range args {
		if a.canonical(st, arg) {
			return true
		}
	}
	return false
}

// literalKeys returns the keys of an array, object or dict literal: [$f => SORT_ASC]
// gives $f. An item without a key ([$f], a list) is its own key, as a column
// list is; a spread (...$x) counts whole. ok is false when arg is not a literal.
func literalKeys(arg []Token, php bool) (keys [][]Token, ok bool) {
	arg = stripParens(arg)
	var body []Token
	switch {
	case len(arg) > 1 && (arg[0].op("{") || arg[0].op("[")) && closeOf(arg, 0) == len(arg)-1:
		body = inside(arg, 0, len(arg)-1)
	case php && len(arg) > 2 && arg[0].word("array") && arg[1].op("(") && closeOf(arg, 1) == len(arg)-1:
		body = inside(arg, 1, len(arg)-1)
	default:
		return nil, false
	}
	sep := isOp(":")
	if php {
		sep = isOp("=>")
	}
	for _, item := range splitTop(body, isComma) {
		if k := indexTop(item, 0, sep); k > 0 {
			item = item[:k]
		}
		if len(item) > 0 {
			keys = append(keys, item)
		}
	}
	return keys, true
}

// configStart reports whether a string starts with an interpolated value that
// holds no input (a configured base: process.env.API, settings.BASE_URL, a
// constant) and the literal text right after it starts a path, a query or a
// fragment: `${process.env.API}/v1?q=${x}`. The base decides the host; the input
// after the path cannot. As the base may be empty or a bare path, that path must
// be a fixed prefix by itself (fixedText): `${base}/${x}` is not.
func (a *analysis) configStart(st state, tk Token) bool {
	if tk.Kind != Str || len(tk.Parts) == 0 || tk.Parts[0].Off != 0 && !(tk.Parts[0].Off == 1 && tk.Text[0] == '$') {
		return false
	}
	p := tk.Parts[0]
	if len(p.Toks) == 0 || a.rawInput(st, p.Toks) {
		return false
	}
	from := min(skipInterp(tk.Text, 0), len(tk.Text))
	to := len(tk.Text)
	if len(tk.Parts) > 1 {
		to = max(from, min(tk.Parts[1].Off, len(tk.Text)))
	}
	seg := tk.Text[from:to] // the literal text between the base and the next value
	// the base may be empty or a bare path, so the text after it must hold on its
	// own: "/posts?slug=" does, "/" (then //evil.example) does not
	return seg != "" && strings.IndexByte("/?#", seg[0]) >= 0 && a.fixedText(seg)
}
