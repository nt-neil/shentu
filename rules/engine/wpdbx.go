package engine

import (
	"maps"
	"slices"
	"strings"
)

// WordPress plugins reach $wpdb through other files too: a global alias set
// once ($db = $wpdb in a bootstrap function, global $db elsewhere), a property
// a parent class sets ($this->db = $wpdb in a base repository's constructor),
// or an object of the plugin's own class kept in a global ($dbw = new DbWrap()
// at load, global $dbw; $dbw->select($sql) elsewhere). wpdbProps (lex_wpdb.go)
// sees one file; this is what the project adds, read from every file's
// wpdbFacts in the index. What may be written some way not read here makes
// nothing known: the uses allowed are listed, not the writes refused.
//
//   - a global $x is $wpdb where a function declares it global, or at the top
//     of a file ($x-> is rewritten to $wpdb->), when every use of the name $x
//     in the project, in any scope, is global $x, $x-> or $x = $wpdb, and one
//     such assignment is at the top of a file or in a function that declares
//     $x global. Any other use (an argument, &, a string, foreach, list(),
//     unset, a parameter, $GLOBALS['x'] other than $GLOBALS['x']->) makes $x
//     unknown;
//   - a global $x has class C (globalClass) on the same terms with $x = new C
//     in place of $x = $wpdb: its method calls are followed into C like a
//     local's after $x = new C, and what a method does with its argument (to a
//     $wpdb sink as is, through prepare first) is its summary's to say;
//   - a property is $wpdb in a class when every assignment of it in the class
//     and its ancestors gives $wpdb (each class found once in the project and
//     using no trait), and every write of ->name or ::$name in the project,
//     whatever the receiver, gives $wpdb: another write, or ->name used where
//     it may be written (&, an argument, foreach, list(), unset), makes it
//     unknown.
//
// What writes globals without naming them turns the globals off for the whole
// project: eval(), extract() by reference or with flags not written out,
// &$GLOBALS or $GLOBALS whole, $GLOBALS[$k] written, and $$name, ${...},
// extract() and parse_str() without a result at the top of a file. In a
// function those last write its own variables, so they count as uses of the
// globals it declares (global $db) only.
//
// A file scanned on its own is not changed: only the project's pass reads
// these.

// wpdbFacts lists what a PHP file uses that the project reads above, in a
// fixed order:
//
//	"g\x00$x\x00w"        $x = $wpdb
//	"g\x00$x\x00n\x00C"   $x = new C (C qualified as the file names it)
//	"g\x00$x\x00x"        any other use of $x than global $x and $x->
//	"e\x00$x"             one of the first two at the top of the file or where $x is declared global
//	"p\x00class\x00prop\x00w" / "...\x00x" a property of class (lower case) given $wpdb / anything else
//	"q\x00name\x00w" / "...\x00x" ->name or ::$name, any receiver, given $wpdb / written otherwise or maybe
//	"t\x00class"          a class that uses a trait
//	"o"                   a write to globals it does not name
func wpdbFacts(toks []Token, fi *fileIndex) []string {
	cl := closers(toks)
	opener := make([]int, len(toks))
	for k := range opener {
		opener[k] = -1
	}
	for k, c := range cl {
		if c > k && c < len(toks) {
			opener[c] = k
		}
	}
	scope, traits, _ := phpClassScopes(toks, cl)
	body, globals, head := phpFuncGlobals(toks, cl)
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, sc := range slices.Sorted(maps.Keys(traits)) {
		if len(traits[sc]) > 0 && sc != "" && !strings.HasPrefix(sc, "new@") {
			add("t\x00" + strings.ToLower(sc))
		}
	}
	for i := range toks {
		tk := toks[i]
		if tk.Kind == Str {
			for _, v := range strVars(tk) {
				add("g\x00" + v + "\x00x") // "{$db->prefix}": in a string, not a plain read
			}
			continue
		}
		if wpdbProjectOff(toks, cl, i) {
			add("o")
			continue
		}
		// A property by its name, whatever the receiver: ->db and ::$db.
		if (tk.op("->") || tk.op("?->")) && i+1 < len(toks) && toks[i+1].Kind == Ident && !(i+2 < len(toks) && toks[i+2].op("(")) ||
			tk.op("::") && i+1 < len(toks) && toks[i+1].Kind == Var {
			if v := propUse(toks, cl, opener, i); v != "" {
				add("q\x00" + strings.TrimPrefix(toks[i+1].Text, "$") + "\x00" + v)
			}
		}
		if prop, n := wpdbPropAt(toks, i); n > 0 {
			sc := scope[i]
			if sc == "" || strings.HasPrefix(sc, "new@") || i+n >= len(toks) {
				continue
			}
			key := "p\x00" + strings.ToLower(sc) + "\x00" + prop + "\x00"
			switch {
			case indirectWrite(toks, cl, i):
				add(key + "x")
			case toks[i+n].Kind == Op && phpAssignOps[toks[i+n].Text]:
				if v, _ := wpdbValue(toks, cl, i+n); v == "w" {
					add(key + "w")
				} else {
					add(key + "x")
				}
			}
			continue
		}
		if unnamedGlobalWrite(toks, cl, i) {
			// In a function it writes the function's own variables, of which
			// only those it declares global reach the globals.
			if b := body[i]; b >= 0 {
				for _, g := range slices.Sorted(maps.Keys(globals[b])) {
					if g != "$wpdb" {
						add("g\x00" + g + "\x00x")
					}
				}
			} else if scope[i] == "" {
				add("o")
			}
			continue
		}
		if tk.Kind == Var && tk.Text == "$GLOBALS" && (i == 0 || !memberOp(true, toks[i-1])) {
			name, ok := globalsKey(toks, i)
			switch {
			case !ok || i > 0 && toks[i-1].op("&"):
				add("o") // $GLOBALS whole, or by reference: any global
			case name == "":
				if globalsWritten(toks, cl, i) {
					add("o") // $GLOBALS[$k] = ...: which global is not known
				}
			case name != "$wpdb" && !(i+4 < len(toks) && (toks[i+4].op("->") || toks[i+4].op("?->"))):
				add("g\x00" + name + "\x00x") // anything but $GLOBALS['x']->
			}
			continue
		}
		if tk.Kind != Var || tk.Text == "$this" || tk.Text == "$wpdb" || tk.Text == "$GLOBALS" ||
			i > 0 && (memberOp(true, toks[i-1]) || toks[i-1].op("$")) {
			continue
		}
		// Every other use of a name, in any scope, is one of global $x, $x->
		// (a call or property read on it) and $x = $wpdb or $x = new C; any
		// other makes $x unknown. An assignment at the top of a file, or in a
		// function that declares $x global, is what $x holds ("e").
		key := "g\x00" + tk.Text + "\x00"
		switch {
		case globalDecl(toks, i):
		case i+1 < len(toks) && (toks[i+1].op("->") || toks[i+1].op("?->")):
		case i+1 < len(toks) && toks[i+1].op("=") && !head[i] && !(i > 0 && toks[i-1].word("static")):
			b := body[i]
			glob := b < 0 && scope[i] == "" || b >= 0 && globals[b][tk.Text]
			switch v, cls := wpdbValue(toks, cl, i+1); {
			case v == "w":
				add(key + "w")
			case v == "n" && qualifyClass(cls, fi) != "":
				add(key + "n\x00" + qualifyClass(cls, fi))
			default:
				add(key + "x")
				continue
			}
			if glob {
				add("e\x00" + tk.Text)
			}
		default:
			add(key + "x")
		}
	}
	slices.Sort(out)
	return out
}

// strVars lists the variables an interpolated string names.
func strVars(t Token) []string {
	var out []string
	for _, p := range t.Parts {
		for _, x := range p.Toks {
			switch {
			case x.Kind == Var && x.Text != "$this" && x.Text != "$wpdb":
				out = append(out, x.Text)
			case x.Kind == Str:
				out = append(out, strVars(x)...)
			}
		}
	}
	return out
}

// globalDecl reports whether toks[i] is in a global statement: global $a, $b;
func globalDecl(toks []Token, i int) bool {
	j := i - 1
	for j >= 0 && (toks[j].op(",") || toks[j].Kind == Var) {
		j--
	}
	return j >= 0 && toks[j].word("global")
}

// wpdbProjectOff reports what writes any global, named nowhere, wherever it
// is: eval(...), extract() by reference or with flags that are not written
// out (extract($a, EXTR_REFS), extract($a, $flags)).
func wpdbProjectOff(toks []Token, cl []int, i int) bool {
	tk := toks[i]
	if tk.Kind != Ident || i+1 >= len(toks) || !toks[i+1].op("(") || cl[i+1] >= len(toks) ||
		i > 0 && (memberOp(true, toks[i-1]) || toks[i-1].word("function") || toks[i-1].word("new")) {
		return false
	}
	switch strings.ToLower(tk.Text) {
	case "eval":
		return true
	case "extract":
		args := splitTop(toks[i+2:cl[i+1]], isComma)
		if len(args) < 2 {
			return false
		}
		for _, x := range args[1] {
			if !(x.Kind == Ident && strings.HasPrefix(strings.ToUpper(x.Text), "EXTR_") && !strings.EqualFold(x.Text, "EXTR_REFS") || x.op("|") || x.Kind == Num) {
				return true
			}
		}
	}
	return false
}

// propUse reads the property at toks[i] (-> or ::) and the name after it:
// "w" for an assignment of $wpdb, "x" for any other write, or a use that may
// write it (by reference, a foreach target, in list() or [...] =, unset, an
// argument of a call), "" for a read.
func propUse(toks []Token, cl, opener []int, i int) string {
	end := i + 2
	for end < len(toks) && toks[end].op("[") && cl[end] < len(toks) {
		end = cl[end] + 1
	}
	if end < len(toks) && (toks[end].Kind == Op && phpAssignOps[toks[end].Text] || toks[end].op("++") || toks[end].op("--")) {
		if end == i+2 {
			if v, _ := wpdbValue(toks, cl, end); v == "w" {
				return "w"
			}
		}
		return "x"
	}
	s := recvStart(toks, opener, i)
	if indirectWrite(toks, cl, s) || foreachTarget(toks, s) || varWrittenBy(toks, s) {
		return "x"
	}
	if end < len(toks) && (toks[end].op(",") || toks[end].op(")")) && s > 0 && (toks[s-1].op("(") || toks[s-1].op(",")) {
		if o := enclosingOpen(toks, s); o > 0 && toks[o].op("(") && phpCallOpen(toks, o) {
			return "x" // f($this->db): the callee may take it by reference
		}
	}
	return ""
}

// recvStart is the first token of the receiver chain before toks[i]:
// $a->b()->c, C::$d, $x[1]->y.
func recvStart(toks []Token, opener []int, i int) int {
	k := i - 1
	for k >= 0 {
		if isClose(toks[k]) && opener[k] >= 0 {
			k = opener[k]
			if toks[k].op("(") && !(k > 0 && (toks[k-1].Kind == Ident || toks[k-1].Kind == Var || isClose(toks[k-1]))) {
				return k // (expr)->p
			}
			k--
			continue
		}
		if toks[k].Kind == Var || toks[k].Kind == Ident {
			if k > 1 && (memberOp(true, toks[k-1]) || toks[k-1].op(`\`)) {
				k -= 2
				continue
			}
			return k
		}
		return k + 1
	}
	return 0
}

var notCallsPHP = words("if elseif while for foreach switch match isset empty unset array list catch fn function use echo print return and or not include include_once require require_once")

// phpCallOpen reports whether the "(" at toks[o] opens a call's arguments.
func phpCallOpen(toks []Token, o int) bool {
	p := toks[o-1]
	return p.Kind == Ident && !notCallsPHP[strings.ToLower(p.Text)] || p.Kind == Var || isClose(p)
}

// wpdbValue reads what the assignment operator at toks[op] gives: "w" for
// $wpdb (= $wpdb, =& $wpdb, = &$wpdb, through a chain = $y = $wpdb or
// = $this->p = $wpdb), "n" and the class for new C(...), "x" otherwise. The
// statement must end there.
func wpdbValue(toks []Token, cl []int, op int) (string, string) {
	if !toks[op].op("=") {
		return "x", ""
	}
	k := op + 1
	for steps := 0; k < len(toks) && steps < 8; steps++ {
		if toks[k].op("&") {
			k++
			continue
		}
		if k+1 < len(toks) && toks[k].Kind == Var && toks[k].Text != "$wpdb" && toks[k+1].op("=") && (k == 0 || !memberOp(true, toks[k-1])) {
			k += 2 // = $y = ...
			continue
		}
		if _, n := wpdbPropAt(toks, k); n > 0 && k+n < len(toks) && toks[k+n].op("=") {
			k += n + 1 // = $this->p = ...
			continue
		}
		break
	}
	end := func(j int) bool { return j >= len(toks) || toks[j].op(";") }
	switch {
	case k < len(toks) && toks[k].Kind == Var && toks[k].Text == "$wpdb" && end(k+1):
		return "w", ""
	case k+1 < len(toks) && toks[k].word("new") && (toks[k+1].Kind == Ident || toks[k+1].op(`\`)):
		cls := qualifiedName(toks, k+1)
		j := k + 1
		for j < len(toks) && (toks[j].Kind == Ident || toks[j].op(`\`)) {
			j++
		}
		if j < len(toks) && toks[j].op("(") && cl[j] < len(toks) {
			j = cl[j] + 1
		}
		if cls != "" && end(j) {
			return "n", cls
		}
	}
	return "x", ""
}

// unnamedGlobalWrite reports whether toks[i] starts a write whose variable is
// not written out: $$name, ${expr}, extract(...), parse_str($s) with no
// result argument. Any of them may set any global. ($$x reads count too: a
// write through them is not told from a read here, and they are rare.)
func unnamedGlobalWrite(toks []Token, cl []int, i int) bool {
	tk := toks[i]
	if tk.op("$") && i+1 < len(toks) && (toks[i+1].Kind == Var || toks[i+1].op("{") || toks[i+1].op("$")) {
		return i == 0 || !memberOp(true, toks[i-1]) && !toks[i-1].op("::") // not $o->$$p or C::$$p
	}
	if tk.Kind != Ident || i+1 >= len(toks) || !toks[i+1].op("(") || cl[i+1] >= len(toks) ||
		i > 0 && (memberOp(true, toks[i-1]) || toks[i-1].op("::") || toks[i-1].word("function") || toks[i-1].word("new")) {
		return false
	}
	switch strings.ToLower(tk.Text) {
	case "extract":
		return true
	case "parse_str":
		depth := 0
		for k := i + 2; k < cl[i+1]; k++ {
			switch {
			case isOpen(toks[k]):
				depth++
			case isClose(toks[k]):
				depth--
			case depth == 0 && toks[k].op(","):
				return false // parse_str($s, $out): into $out
			}
		}
		return true
	}
	return false
}

// globalsKey reads $GLOBALS[...] at toks[i]: the global it names ("$db" for
// $GLOBALS['db']) or "" when the key is not a plain string; ok is false
// without an index.
func globalsKey(toks []Token, i int) (string, bool) {
	if i+1 >= len(toks) || !toks[i+1].op("[") {
		return "", false
	}
	if i+3 < len(toks) && toks[i+2].Kind == Str && toks[i+3].op("]") {
		s := toks[i+2].Text
		if len(s) >= 3 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] && len(toks[i+2].Parts) == 0 &&
			!strings.ContainsAny(s[1:len(s)-1], `\$'"`) {
			return "$" + s[1:len(s)-1], true
		}
	}
	return "", true
}

// globalsWritten reports whether $GLOBALS[...] at toks[i] (an element of it,
// or deeper) is written: assigned, taken by reference, a foreach target, in
// list() or [...] =, unset.
func globalsWritten(toks []Token, cl []int, i int) bool {
	j := i + 1
	for j < len(toks) && toks[j].op("[") && cl[j] < len(toks) {
		j = cl[j] + 1
	}
	if j < len(toks) && (toks[j].Kind == Op && phpAssignOps[toks[j].Text] || toks[j].op("++") || toks[j].op("--")) {
		return true
	}
	return indirectWrite(toks, cl, i) || foreachTarget(toks, i) || varWrittenBy(toks, i)
}

// enclosingOpen is the index of the bracket toks[i] is directly inside, or -1.
func enclosingOpen(toks []Token, i int) int {
	depth := 0
	for j := i - 1; j >= 0 && i-j < 256; j-- {
		switch {
		case isClose(toks[j]):
			depth++
		case isOpen(toks[j]) && depth > 0:
			depth--
		case isOpen(toks[j]):
			return j
		}
	}
	return -1
}

// varWrittenBy reports whether toks[i] is written by what it stands in:
// unset($x), static $x, catch (E $x), an arrow function's parameter fn($x).
func varWrittenBy(toks []Token, i int) bool {
	if i > 0 && toks[i-1].word("static") {
		return true
	}
	o := enclosingOpen(toks, i)
	if o <= 0 || !toks[o].op("(") {
		return false
	}
	switch strings.ToLower(toks[o-1].Text) {
	case "unset", "fn", "catch":
		return toks[o-1].Kind == Ident
	}
	return false
}

// qualifyClass names a class as the file writes it in full (\N\C), "" where
// the file has several namespaces and the one it is written in is unknown.
func qualifyClass(c string, fi *fileIndex) string {
	if strings.HasPrefix(c, `\`) {
		return c
	}
	if fi == nil || fi.MultiNS {
		return ""
	}
	short, rest, _ := strings.Cut(c, `\`)
	switch u := fi.Uses[strings.ToLower(short)]; {
	case u != "":
		if rest != "" {
			u += `\` + rest
		}
		return `\` + strings.TrimPrefix(u, `\`)
	case fi.Namespace != "":
		return `\` + fi.Namespace + `\` + c
	}
	return `\` + c
}

// phpFuncGlobals gives each token the opening brace of the innermost
// function body it is in (-1 at the top of the file, a class's body
// included), each body the variables it declares global, and marks a
// function's header (function f($a = 1) use ($b): T), which is no body's.
func phpFuncGlobals(toks []Token, cl []int) (body []int, globals map[int]map[string]bool, head []bool) {
	opens := map[int]bool{}
	head = make([]bool, len(toks))
	for i, tk := range toks {
		if !tk.word("function") || i > 0 && (memberOp(true, toks[i-1]) || toks[i-1].op("::")) {
			continue
		}
		j := i + 1
		for j < len(toks) && (toks[j].op("&") || toks[j].Kind == Ident) {
			j++
		}
		if j >= len(toks) || !toks[j].op("(") || cl[j] >= len(toks) {
			continue
		}
		for j = cl[j] + 1; j < len(toks) && j-i < 512 && !toks[j].op("{") && !toks[j].op(";"); j++ {
			if toks[j].op("(") && cl[j] < len(toks) {
				j = cl[j] // use (...)
			}
		}
		if j < len(toks) && toks[j].op("{") {
			opens[j] = true
		}
		for k := i; k < j && k < len(toks); k++ {
			head[k] = true
		}
	}
	body = make([]int, len(toks))
	globals = map[int]map[string]bool{}
	var stack []int
	for i := range toks {
		for len(stack) > 0 && i > cl[stack[len(stack)-1]] {
			stack = stack[:len(stack)-1]
		}
		body[i] = -1
		if len(stack) > 0 {
			body[i] = stack[len(stack)-1]
		}
		if opens[i] && cl[i] < len(toks) {
			stack = append(stack, i)
		}
		if toks[i].word("global") && body[i] >= 0 && (i == 0 || !memberOp(true, toks[i-1])) {
			for k := i + 1; k < len(toks) && !toks[k].op(";"); k++ {
				if toks[k].Kind == Var {
					if globals[body[i]] == nil {
						globals[body[i]] = map[string]bool{}
					}
					globals[body[i]][toks[k].Text] = true
				}
			}
		}
	}
	return body, globals, head
}

// wpdbProject is what the project's files assign, gathered once.
type wpdbProject struct {
	glob  map[string]string          // global → "w" ($wpdb only), the class (new of one class only), or "x"
	props map[string]map[string]bool // file + class + property → "w"/"x" seen
	trait map[string]bool            // file + class: uses a trait
	propx map[string]bool            // property name: written something else, or used where it may be, anywhere
	any   bool                       // some file has a wpdb global or property
}

func (p *Project) wpdbX() *wpdbProject {
	if p.wpdb != nil {
		return p.wpdb
	}
	w := &wpdbProject{glob: map[string]string{}, props: map[string]map[string]bool{}, trait: map[string]bool{}, propx: map[string]bool{}}
	off := false
	ev := map[string]bool{} // globals assigned at the top of a file or where declared global
	for _, f := range slices.Sorted(maps.Keys(p.files)) {
		fi := p.files[f]
		if fi.Lang != "php" {
			continue
		}
		for _, s := range fi.Wpdb {
			parts := strings.Split(s, "\x00")
			switch parts[0] {
			case "o":
				off = true
			case "e":
				ev[parts[1]] = true
			case "q":
				if parts[2] == "x" {
					w.propx[parts[1]] = true
				}
			case "g":
				v := parts[2]
				if v == "n" {
					v = strings.ToLower(parts[3])
				}
				switch old, ok := w.glob[parts[1]]; {
				case !ok:
					w.glob[parts[1]] = v
				case old != v:
					w.glob[parts[1]] = "x"
				}
				if v == "w" {
					w.any = true
				}
			case "p":
				k := f + "\x00" + parts[1] + "\x00" + parts[2]
				if w.props[k] == nil {
					w.props[k] = map[string]bool{}
				}
				w.props[k][parts[3]] = true
				if parts[3] == "w" {
					w.any = true
				}
			case "t":
				w.trait[f+"\x00"+parts[1]] = true
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(w.glob)) {
		// Some file writes a global it does not name: no global is known to be
		// only $wpdb, or only an object of one class. Nor one only a function's
		// own variable of the same name is given that.
		if off || !ev[k] {
			w.glob[k] = "x"
		}
	}
	p.wpdb = w
	return w
}

// globalClass is the class every global assignment of name in the project
// makes an object of, qualified, or "".
func (p *Project) globalClass(name string) string {
	if c := p.wpdbX().glob[name]; c != "w" && c != "x" {
		return c
	}
	return ""
}

// propWpdb reports whether the property is $wpdb in class cls of file f: its
// every assignment in the class and its ancestors gives $wpdb, and there is one.
func (p *Project) propWpdb(f, cls, prop string) bool {
	w := p.wpdbX()
	if _, name, _ := strings.Cut(prop, ":"); w.propx[strings.TrimPrefix(name, "$")] {
		return false // ->db or ::$db written something else somewhere, whatever the receiver
	}
	unsure, ambig := p.unsure, p.ambig // the class lookups below are not a call's
	defer func() { p.unsure, p.ambig = unsure, ambig }()
	any := false
	for depth := 0; depth < 6; depth++ {
		lc := strings.ToLower(cls)
		if w.trait[f+"\x00"+lc] {
			return false
		}
		got := w.props[f+"\x00"+lc+"\x00"+prop]
		if got["x"] {
			return false
		}
		any = any || got["w"]
		fi := p.files[f]
		if fi == nil {
			return false
		}
		var ci *classIndex
		n := 0
		for k := range fi.Classes {
			if strings.EqualFold(fi.Classes[k].Name, cls) {
				ci, n = &fi.Classes[k], n+1
			}
		}
		if n != 1 {
			return false // declared twice in the file, or not found: which one is not known
		}
		if ci.Parent == "" {
			return any
		}
		g, pc := p.class(f, fi, ci.Parent)
		if g == "" {
			return false // an ancestor outside the project may set it
		}
		f, cls = g, pc.Name
	}
	return false
}

// wpdbXfile rewrites, in a PHP file of the project, the globals and
// properties the project shows to be $wpdb, as wpdbProps does within a file.
func (p *Project) wpdbXfile(f string, toks []Token) []Token {
	if p == nil || !p.wpdbX().any || p.files[f] == nil || p.files[f].Lang != "php" {
		return toks
	}
	w := p.wpdbX()
	cl := closers(toks)
	scope, _, _ := phpClassScopes(toks, cl)
	body, globals, _ := phpFuncGlobals(toks, cl)
	memo := map[string]bool{}
	var out []Token
	for i := 0; i < len(toks); i++ {
		n, yes := 0, false
		if prop, m := wpdbPropAt(toks, i); m > 0 {
			if sc := scope[i]; i+m < len(toks) && toks[i+m].op("->") && sc != "" && !strings.HasPrefix(sc, "new@") {
				k := sc + "\x00" + prop
				v, ok := memo[k]
				if !ok {
					v = p.propWpdb(f, sc, prop)
					memo[k] = v
				}
				n, yes = m, v
			}
		} else if tk := toks[i]; tk.Kind == Var && tk.Text != "$wpdb" && tk.Text != "$this" && i+1 < len(toks) && toks[i+1].op("->") &&
			(i == 0 || !memberOp(true, toks[i-1]) && !toks[i-1].op("::") && !toks[i-1].op("$")) && w.glob[tk.Text] == "w" {
			if b := body[i]; b < 0 || globals[b][tk.Text] {
				n, yes = 1, true
			}
		}
		if yes {
			if out == nil {
				out = append(make([]Token, 0, len(toks)), toks[:i]...)
			}
			out = append(out, Token{Kind: Var, Text: "$wpdb", Line: toks[i].Line})
			i += n - 1
			continue
		}
		if out != nil {
			out = append(out, toks[i])
		}
	}
	if out == nil {
		return toks
	}
	return out
}

// wpdbMaybe reports whether a PHP file calls through a property ($this->p->,
// self::$p->) or a variable it declares global (global $x; $x->): another
// file may make it $wpdb, so the file may hold a $wpdb sink.
func wpdbMaybe(toks []Token) bool {
	glob := map[string]bool{}
	for i, tk := range toks {
		if tk.word("global") {
			for k := i + 1; k < len(toks) && !toks[k].op(";"); k++ {
				if toks[k].Kind == Var && toks[k].Text != "$wpdb" {
					glob[toks[k].Text] = true
				}
			}
		}
	}
	for i := range toks {
		if _, n := wpdbPropAt(toks, i); n > 0 && i+n < len(toks) && toks[i+n].op("->") {
			return true
		}
		if toks[i].Kind == Var && glob[toks[i].Text] && i+1 < len(toks) && toks[i+1].op("->") {
			return true
		}
	}
	return false
}
