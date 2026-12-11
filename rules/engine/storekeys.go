package engine

import (
	"maps"
	"slices"
	"strings"
)

// Stored input (second order): WordPress keeps a value under a literal key, in
// an option, a transient or an object's meta, and gives it back by the same
// key. A value written there from the request (update_option('k',
// $_POST['k'])) is input again where it is read (get_option('k')), in any file
// of the project. Only a literal key on both sides pairs: a key made at run
// time, a custom table or an SQL column does not. A write stores input for a
// rule when the request read it holds is a source of the rule and no call
// around it is a sanitizer of the rule; a cast, a numeric or boolean call, a
// comparison, or the request only in a condition (empty($_POST['x']) ? 0 : 1)
// stores none for any rule, nor does a character whitelist that keeps out what
// the rule's sink needs (charkeep.go). The value may be a local the same function
// assigned the request to before ($p = sanitize_text_field($_POST['p']);
// update_user_meta($id, 'p', $p)), one assignment deep. A finding these reads
// alone make names the writes (Finding.Stored).

// storeRef is a write of the request under a literal key.
type storeRef struct {
	Kind string     `json:"k"` // option, site_option, transient, site_transient, user, post, term, comment
	Key  string     `json:"y"`
	Line int        `json:"l"`
	Srcs []storeSrc `json:"s"` // each request read in the value
}

// storeSrc is one request read in a stored value: the source as rules write
// it ($_POST, filter_input(, ->get_param() and the calls around it, lower case.
type storeSrc struct {
	Src  string   `json:"s"`
	Wrap []string `json:"w,omitempty"`
	Keep string   `json:"o,omitempty"` // the bytes a character whitelist lets through, last on the way to the store (charkeep.go); "" none
}

// StoreSite is a write of request input under a key (Finding.Stored).
type StoreSite struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Key  string `json:"key"`
	keep string // what character whitelists let through when only they keep the rule's sink safe (charkeep.go): it stores input where a decoder may make more of it
}

// maxStored caps the writes a finding names.
const maxStored = 4

// storeFn is a store call: its kind and the positions (from 1) of the key and,
// for a write, the value.
type storeFn struct {
	kind     string
	key, val int
}

var storeWrites = map[string]storeFn{
	"update_option": {"option", 1, 2}, "add_option": {"option", 1, 2},
	"update_site_option": {"site_option", 1, 2}, "add_site_option": {"site_option", 1, 2},
	"set_transient": {"transient", 1, 2}, "set_site_transient": {"site_transient", 1, 2},
	"update_user_meta": {"user", 2, 3}, "add_user_meta": {"user", 2, 3},
	"update_post_meta": {"post", 2, 3}, "add_post_meta": {"post", 2, 3},
	"update_term_meta": {"term", 2, 3}, "add_term_meta": {"term", 2, 3},
	"update_comment_meta": {"comment", 2, 3}, "add_comment_meta": {"comment", 2, 3},
}

var storeReads = map[string]storeFn{
	"get_option": {"option", 1, 0}, "get_site_option": {"site_option", 1, 0},
	"get_transient": {"transient", 1, 0}, "get_site_transient": {"site_transient", 1, 0},
	"get_user_meta": {"user", 2, 0}, "get_the_author_meta": {"user", 1, 0},
	"get_post_meta": {"post", 2, 0}, "get_term_meta": {"term", 2, 0}, "get_comment_meta": {"comment", 2, 0},
}

// storeSupers are the request's superglobals a stored value may read.
var storeSupers = words("$_GET $_POST $_REQUEST $_COOKIE $_FILES")

// storeREST are the methods of a WordPress REST request returning its input.
var storeREST = words("get_param get_params get_json_params get_body_params get_query_params")

// storeBool are calls whose result is a number or a boolean whatever the
// value: no injection in any rule.
var storeBool = words("intval absint floatval boolval isset empty in_array array_key_exists count strlen is_numeric " +
	"wp_validate_boolean rest_sanitize_boolean filter_var")

// storeCmp are operators whose result is a boolean.
var storeCmp = words("== === != !== < > <= >= <=> instanceof !")

// storeCall reports the store call at t[i] (a function, not a method or a
// declaration), in the table given.
func storeCall(t []Token, i int, tab map[string]storeFn) (storeFn, bool) {
	if i+1 >= len(t) || t[i].Kind != Ident || !t[i+1].op("(") || i > 0 && (memberOp(true, t[i-1]) || t[i-1].word("function") || t[i-1].word("new")) {
		return storeFn{}, false
	}
	f, ok := tab[strings.ToLower(t[i].Text)]
	return f, ok
}

// storeKey returns a string literal argument without interpolation.
func storeKey(arg []Token) (string, bool) {
	arg = stripParens(arg)
	if len(arg) != 1 || arg[0].Kind != Str || len(arg[0].Parts) != 0 || arg[0].Text == "" {
		return "", false
	}
	return arg[0].Text, true
}

// storeRefs lists the writes of the request under a literal key in a PHP file.
func storeRefs(tree []*stmt) []storeRef {
	var out []storeRef
	var scope func(ss []*stmt, depth int, params []Token)
	scope = func(ss []*stmt, depth int, params []Token) {
		if depth > maxNest {
			return
		}
		lv := &locals{vals: map[string][][]Token{}, odd: map[string]bool{}, other: map[string]bool{}, noKeep: depth == 0}
		lv.uses(params)
		var walk func(ss []*stmt, d int, f func(s *stmt))
		walk = func(ss []*stmt, d int, f func(s *stmt)) {
			if d > maxNest {
				return
			}
			for _, s := range ss {
				f(s)
				walk(s.body, d+1, f)
				walk(s.els, d+1, f)
				walk(s.orelse, d+1, f)
				for _, h := range s.handlers {
					walk(h, d+1, f)
				}
				for _, c := range s.cases {
					walk(c, d+1, f)
				}
			}
		}
		walk(ss, depth, lv.add)
		walk(ss, depth, func(s *stmt) {
			out = append(out, storeWritesIn(s.toks, lv)...)
			for _, f := range s.funcs {
				scope(f.body, depth+1, f.params)
			}
			if s.fn != nil {
				scope(s.fn.body, depth+1, s.fn.params)
			}
		})
	}
	scope(tree, 0, nil)
	return out
}

// locals are the values a function gives its locals, in any block and order:
// a stored local may hold any of them (a whitelist or a sanitizer in one
// branch alone does not make the others safe).
//
// A character whitelist counts only for a local every use of which in the
// function is one of: the left of a plain $c = ...; inside the value of such
// an assignment to it; the value stored (update_option('k', $c)). Any other
// use (an argument, use (...), global, a parameter, an element written, ...)
// leaves it the raw request, and so does any extract(, $$, ${, $GLOBALS,
// include, require, eval, one-argument parse_str or mb_parse_str, or assert
// given a string in the function, or code outside any function.
type locals struct {
	vals   map[string][][]Token // each = or compound (.= +=) assignment's value
	odd    map[string]bool      // written some other way (by reference, foreach, list, an element, inside an expression): its values are not known safe
	other  map[string]bool      // used some other way than the three a whitelist allows
	noKeep bool                 // no whitelist counts in the function
}

// noKeepWords may give any local a value: no whitelist counts where they are.
var noKeepWords = words("extract include include_once require require_once eval")

// fillsLocals reports a call at t[k] that may give any local a value: parse_str
// or mb_parse_str with one argument, or assert given code as a string.
func fillsLocals(t []Token, k int) bool {
	if k+2 >= len(t) || !t[k+1].op("(") {
		return false
	}
	switch strings.ToLower(t[k].Text) {
	case "parse_str", "mb_parse_str":
		c := closeOf(t, k+1)
		return c > k+2 && argIndex(t, k+1, c) == 0
	case "assert":
		return t[k+2].Kind == Str
	}
	return false
}

// uses records tokens where every local named is used some other way.
func (lv *locals) uses(t []Token) {
	for _, x := range t {
		if x.Kind == Var {
			lv.other[x.Text] = true
		}
	}
}

// keepUses records, for one statement, the locals used some other way than a
// whitelist allows, and what makes no whitelist count in the function.
func (lv *locals) keepUses(s *stmt) {
	t := s.toks
	for _, f := range s.funcs {
		lv.uses(f.uses) // use (&$c), use ($c)
		if f.arrow {
			for _, b := range f.body {
				lv.uses(b.toks) // fn () => ...: the enclosing locals
			}
		}
	}
	own := ""
	if s.kind == sSimple && len(t) > 2 && t[0].Kind == Var && t[1].op("=") {
		own = t[0].Text
	}
	ok := make([]bool, len(t))
	for i := range t {
		if f, isW := storeCall(t, i, storeWrites); isW {
			if c := closeOf(t, i+1); c > i+1 {
				for k := i + 2; k < c && k < len(t); k++ {
					if argIndex(t, i+1, k) == f.val-1 {
						ok[k] = true // the value stored
					}
				}
			}
		}
	}
	for k, x := range t {
		switch {
		case x.Kind == Var && x.Text == "$GLOBALS",
			x.Text == "$" && x.Kind != Str, // $$n, ${'n'}
			x.Kind == Ident && (noKeepWords[strings.ToLower(x.Text)] || fillsLocals(t, k)):
			lv.noKeep = true
		case x.Kind != Var || ok[k] || own != "" && x.Text == own:
		default:
			lv.other[x.Text] = true
		}
	}
}

// add records the assignments of one statement.
func (lv *locals) add(s *stmt) {
	lv.keepUses(s)
	t := s.toks
	if s.kind == sSimple && len(t) > 2 && t[0].Kind == Var && t[1].Kind == Op && phpAssignOps[t[1].Text] {
		lv.vals[t[0].Text] = append(lv.vals[t[0].Text], slices.Clone(trimSemi(t[2:])))
	}
	if o := slices.IndexFunc(t, func(x Token) bool { return x.op("(") || x.op("[") }); o >= 0 && o <= 1 && (o == 0 || t[0].word("list")) {
		// list($a, $b) = ..., [$a, $b] = ...
		if c := closeOf(t, o); c+1 < len(t) && t[c+1].Kind == Op && phpAssignOps[t[c+1].Text] {
			for _, x := range t[o:c] {
				if x.Kind == Var {
					lv.odd[x.Text] = true
				}
			}
		}
	}
	for k, tk := range t {
		if tk.Kind != Var || k == 0 && s.kind == sSimple && len(t) > 1 && t[1].Kind == Op && phpAssignOps[t[1].Text] {
			continue
		}
		j := k + 1
		for j < len(t) && t[j].op("[") {
			j = closeOf(t, j) + 1
		}
		if k > 0 && (t[k-1].op("&") || t[k-1].word("as") || t[k-1].op("=>")) || j < len(t) && t[j].Kind == Op && phpAssignOps[t[j].Text] {
			lv.odd[tk.Text] = true
		}
	}
}

func trimSemi(t []Token) []Token {
	for len(t) > 0 && t[len(t)-1].op(";") {
		t = t[:len(t)-1]
	}
	return t
}

// storeWritesIn reads the store writes of one statement; lv holds the values
// the function gives its locals.
func storeWritesIn(t []Token, lv *locals) []storeRef {
	var out []storeRef
	for i := range t {
		f, ok := storeCall(t, i, storeWrites)
		if !ok {
			continue
		}
		args := callArgs(t, i+1)
		if f.val > len(args) {
			continue
		}
		key, ok := storeKey(args[f.key-1])
		if !ok {
			continue
		}
		v := args[f.val-1]
		srcs := requestReads(v)
		for j, tk := range v {
			if tk.Kind != Var || storeSupers[tk.Text] {
				continue
			}
			for _, val := range lv.vals[tk.Text] {
				for _, s := range requestReads(val) {
					if outer, keep, ok := wrapsAt(v, j, s.Keep); ok {
						s.Wrap = slices.Compact(slices.Sorted(slices.Values(append(s.Wrap, outer...))))
						s.Keep = keep
						if lv.odd[tk.Text] {
							s.Wrap, s.Keep = nil, "" // written some other way too: the raw request
						}
						if lv.other[tk.Text] {
							s.Keep = "" // used some other way: a whitelist does not count
						}
						srcs = append(srcs, s)
					}
				}
			}
		}
		if len(srcs) == 0 {
			continue
		}
		if lv.noKeep {
			for k := range srcs {
				srcs[k].Keep = ""
			}
		}
		out = append(out, storeRef{Kind: f.kind, Key: key, Line: t[i].Line, Srcs: srcs})
	}
	return out
}

// requestReads lists the request reads of an expression that reach its value
// as text, each with the calls around it.
func requestReads(e []Token) []storeSrc {
	var out []storeSrc
	for j, tk := range e {
		src := ""
		switch {
		case tk.Kind == Var && storeSupers[tk.Text]:
			src = tk.Text
		case tk.Kind == Ident && j+1 < len(e) && e[j+1].op("(") && j > 0 && memberOp(true, e[j-1]) && e[j-1].Text != "::" && storeREST[strings.ToLower(tk.Text)]:
			src = "->" + strings.ToLower(tk.Text) + "("
		case tk.Kind == Ident && j+1 < len(e) && e[j+1].op("(") && strings.EqualFold(tk.Text, "filter_input") && (j == 0 || !memberOp(true, e[j-1])):
			if args := callArgs(e, j+1); len(args) > 2 && numericFilters[filterOf(args)] {
				continue
			}
			src = "filter_input("
		default:
			continue
		}
		w, keep, ok := wrapsAt(e, j, "")
		if !ok {
			continue
		}
		out = append(out, storeSrc{Src: src, Wrap: slices.Compact(slices.Sorted(slices.Values(w))), Keep: keep})
	}
	return out
}

// wrapsAt returns the calls around e[j], lower case, and what a character
// whitelist among them lets through (keep: what one before e lets through);
// ok is false when what e makes of it is a number or a boolean (a cast, a
// numeric or boolean call, a comparison) or e reads it only in a ternary's
// condition.
func wrapsAt(e []Token, j int, keep string) ([]string, string, bool) {
	var out []string
	pos := j // the start of the part of e holding e[j], at the level looked at
	for {
		open := -1 // the group around pos
		depth := 0
		for k := pos - 1; k >= 0; k-- {
			switch {
			case e[k].op(")") || e[k].op("]"):
				depth++
			case e[k].op("(") || e[k].op("["):
				if depth > 0 {
					depth--
				} else if open < 0 {
					open = k
				}
			}
			if open >= 0 {
				break
			}
		}
		end := len(e)
		if open >= 0 {
			end = closeOf(e, open)
		}
		if castBefore(e, pos) || !plainIn(e, open+1, end, pos) {
			return nil, "", false
		}
		if open < 0 {
			return out, keep, true
		}
		if e[open].op("[") && open > 0 && (e[open-1].Kind == Var || e[open-1].Kind == Ident || e[open-1].op(")") || e[open-1].op("]")) {
			return nil, "", false // an index: the request picks an element, the value is not it
		}
		if e[open].op("(") {
			if open > 0 && e[open-1].Kind == Ident {
				n := strings.ToLower(e[open-1].Text)
				if storeBool[n] || strings.HasPrefix(n, "is_") {
					return nil, "", false
				}
				keep = keepThrough(e, open, pos, n, keep)
				out = append(out, n)
				pos = open - 1
				continue
			}
		}
		pos = open
	}
}

// castBefore reports whether a cast ((int), (bool)) is written right before e[p].
func castBefore(e []Token, p int) bool {
	return p >= 3 && e[p-1].op(")") && e[p-2].Kind == Ident && numericCasts[strings.ToLower(e[p-2].Text)] && e[p-3].op("(")
}

// plainIn reports whether, in e[from:to] at its own level, nothing makes a
// boolean of the part at pos (a comparison) or reads it only as a ternary's
// condition (a ? after it).
func plainIn(e []Token, from, to, pos int) bool {
	depth := 0
	for k := from; k < to && k < len(e); k++ {
		switch {
		case e[k].op("(") || e[k].op("["):
			depth++
		case e[k].op(")") || e[k].op("]"):
			depth--
		case depth != 0:
		case e[k].Kind == Op && storeCmp[e[k].Text] || e[k].word("instanceof"):
			return false
		case e[k].op("?") && k > pos:
			return false
		case e[k].op("?"):
			return true // a branch of the ternary: what came before is the condition
		}
	}
	return true
}

// storeReadKeys lists the store reads of a file with a literal key, as
// "kind\x00key", sorted.
func storeReadKeys(toks []Token) []string {
	var out []string
	for i := range toks {
		f, ok := storeCall(toks, i, storeReads)
		if !ok {
			continue
		}
		if args := callArgs(toks, i+1); f.key <= len(args) {
			if k, ok := storeKey(args[f.key-1]); ok {
				out = append(out, f.kind+"\x00"+k)
			}
		}
	}
	return slices.Compact(slices.Sorted(slices.Values(out)))
}

// storeSite is a write and the file it is written in.
type storeSite struct {
	file string
	ref  storeRef
}

// indexStores gathers the writes of the project's PHP files by kind and key,
// the files in path order.
func (p *Project) indexStores() {
	p.stores = map[string][]storeSite{}
	for _, f := range slices.Sorted(maps.Keys(p.files)) {
		fi := p.files[f]
		if fi.Lang != "php" || fi.Limited {
			continue
		}
		for _, s := range fi.Stores {
			k := s.Kind + "\x00" + s.Key
			p.stores[k] = append(p.stores[k], storeSite{f, s})
		}
	}
}

// storedFor returns, by "kind\x00key", the writes storing input for rule r:
// a request read that is a source of r with no sanitizer of r around it.
func (p *Project) storedFor(r *crule) map[string][]StoreSite {
	if p == nil || len(p.stores) == 0 || r.rule.Lang != "php" {
		return nil
	}
	if m, ok := p.storedBy[r.rule.ID]; ok {
		return m
	}
	srcs := map[string]bool{}
	for _, s := range r.sources {
		srcs[s.raw] = true
	}
	san := map[string]bool{}
	for _, s := range r.sanitizers {
		san[sanName(s.raw)] = true
	}
	var m map[string][]StoreSite
	for _, k := range slices.Sorted(maps.Keys(p.stores)) {
		for _, w := range p.stores[k] {
			in, plain, keep := false, false, ""
			for _, s := range w.ref.Srcs {
				if !srcs[s.Src] || slices.ContainsFunc(s.Wrap, func(c string) bool { return san[c] }) {
					continue
				}
				in = true
				if keepSafe(r.rule.ID, s.Keep) {
					keep += s.Keep
				} else {
					plain = true
				}
			}
			if !in {
				continue
			}
			if plain {
				keep = ""
			}
			if m == nil {
				m = map[string][]StoreSite{}
			}
			m[k] = append(m[k], StoreSite{Path: w.file, Line: w.ref.Line, Key: w.ref.Key, keep: keep})
		}
	}
	if p.storedBy == nil {
		p.storedBy = map[string]map[string][]StoreSite{}
	}
	p.storedBy[r.rule.ID] = m
	return m
}

// sanName is the function or method name a sanitizer pattern names, lower
// case: esc_html( and ->prepare( and Path::isBasePath( name esc_html, prepare
// and isbasepath.
func sanName(raw string) string {
	raw = strings.TrimSuffix(raw, "(")
	for _, sep := range []string{"->", "::", "."} {
		if i := strings.LastIndex(raw, sep); i >= 0 {
			raw = raw[i+len(sep):]
		}
	}
	return strings.ToLower(raw)
}

// storedIn reports whether a file reading these keys reads one the project
// stores input under for rule r.
func (p *Project) storedIn(r *crule, readKeys []string) bool {
	if len(readKeys) == 0 {
		return false
	}
	m := p.storedFor(r)
	return slices.ContainsFunc(readKeys, func(k string) bool { return m[k] != nil })
}

// storedSites lists the writes of the keys read that store input for a file
// calling decs (decoders, charkeep.go), at most maxStored.
func (p *Project) storedSites(r *crule, hit map[string]bool, decs map[string]bool) []StoreSite {
	m := p.storedFor(r)
	var out []StoreSite
	for _, k := range slices.Sorted(maps.Keys(hit)) {
		for _, s := range m[k] {
			if s.keep == "" || decodable(s.keep, decs) {
				out = append(out, s)
			}
		}
	}
	if len(out) > maxStored {
		out = out[:maxStored]
	}
	return out
}

// storedAt reports whether t[i] reads a key the project stores input under for
// the rule (get_option('k')), and returns where the source ends, as a
// source pattern written for the call would.
func (a *analysis) storedAt(t []Token, i int) (int, bool) {
	if !a.php || a.proj == nil || a.noStore {
		return 0, false
	}
	f, ok := storeCall(t, i, storeReads)
	if !ok {
		return 0, false
	}
	m := a.proj.storedFor(a.r)
	if len(m) == 0 {
		return 0, false
	}
	args := callArgs(t, i+1)
	if f.key > len(args) {
		return 0, false
	}
	k, ok := storeKey(args[f.key-1])
	if !ok || !slices.ContainsFunc(m[f.kind+"\x00"+k], func(s StoreSite) bool { return s.keep == "" || decodable(s.keep, a.decoders()) }) {
		return 0, false
	}
	if a.storedHit == nil {
		a.storedHit = map[string]bool{}
	}
	a.storedHit[f.kind+"\x00"+k] = true
	return i + 2, true
}
