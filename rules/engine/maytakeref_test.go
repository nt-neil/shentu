package engine

import "testing"

// mayTakeRef reads the file's declarations of the callee. These rows pin
// what it reads: every "function NAME(" of the file, methods included,
// names compared ignoring case, all declarations of a name; not
// "function &NAME(" nor a closure. A name the file does not declare falls
// to the PHP internals, the by-value list, then (no project here) "may".
func TestMayTakeRefDeclarations(t *testing.T) {
	cases := []struct {
		name, src, call string
		k               int
		want            bool
	}{
		{"by value", "function f($a) {}\nf($x);", "f", 0, false},
		{"by reference", "function f(&$a) {}\nf($x);", "f", 0, true},
		{"another parameter by reference", "function f($a, &$b) {}\nf($x, $y);", "f", 0, false},
		{"declared twice, the second by reference", "function f($a) {}\nfunction f(&$a) {}\nf($x);", "f", 0, true},
		{"declared twice, the first by reference", "function f(&$a) {}\nfunction f($a) {}\nf($x);", "f", 0, true},
		{"declared twice, both by value", "function f($a) {}\nfunction f($b) {}\nf($x);", "f", 0, false},
		{"a method of that name by reference", "class C { function f(&$a) {} }\nf($x);", "f", 0, true},
		{"a method of that name by value", "class C { function f($a) {} }\nf($x);", "f", 0, false},
		{"a method and a function of that name", "class C { function f($a) {} }\nfunction f(&$a) {}\nf($x);", "f", 0, true},
		{"the name in another case", "function F(&$a) {}\nf($x);", "f", 0, true},
		{"the call in another case", "function f($a) {}\nF($x);", "F", 0, false},
		{"non-ASCII name in another case", "function Äb(&$a) {}\näb($x);", "äb", 0, true},
		{"a name equal ignoring case only by Unicode folding (ſ is s)", "function ſort($a) {}\nsort($x);", "sort", 0, false},
		{"returns by reference: not read, not declared here", "function &f($a) {}\nf($x);", "f", 0, true},
		{"returns by reference, an internal name", "function &trim($a) {}\ntrim($x);", "trim", 0, false},
		{"a closure is not a declaration", "$c = function (&$a) {};\nf($x);", "f", 0, true},
		{"rest by reference, before it", "function f($a, &...$r) {}\nf($x, $y);", "f", 0, false},
		{"rest by reference, at it", "function f($a, &...$r) {}\nf($x, $y);", "f", 1, true},
		{"rest by reference, past it", "function f($a, &...$r) {}\nf($x, $y, $z, $w);", "f", 3, true},
		{"an internal function by reference", "sort($x);", "sort", 0, true},
		{"an internal function by value", "trim($x);", "trim", 0, false},
		{"unknown, no project", "g($x);", "g", 0, true},
		{"declared after the call", "f($x);\nfunction f(&$a) {}", "f", 0, true},
	}
	for _, c := range cases {
		toks := LexPHP("<?php\n" + c.src)
		n := -1
		for i := len(toks) - 2; i >= 0; i-- { // the last call of that name
			if toks[i].Kind == Ident && toks[i].Text == c.call && toks[i+1].op("(") && (i == 0 || !toks[i-1].word("function")) {
				n = i
				break
			}
		}
		if n < 0 {
			t.Fatalf("%s: no call of %s", c.name, c.call)
		}
		a := &analysis{php: true, ftoks: toks}
		if got := a.mayTakeRef(toks, n, c.k); got != c.want {
			t.Errorf("%s: mayTakeRef = %v, want %v", c.name, got, c.want)
		}
	}
}
