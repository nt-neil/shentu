package engine

import (
	"errors"
	"testing"
)

// TestTSXTypeArguments: in .tsx, "<" right after a component's name in an
// opening tag starts type arguments (<List<Item> />), which end at the matching
// ">" (">>" and ">>>" close two and three); the tag goes on after them. Before,
// their ">" ended the tag: the attributes and "/>" were read as element text and
// a self-closing element never closed (the rest of the file was not analysed).
func TestTSXTypeArguments(t *testing.T) {
	cases := []struct{ name, src, want string }{
		{"self-closing", "const v = <A<B> c={x} />;\nconst s = 'x';",
			`const v = < A < B > c = { x } / > ; const s = "x" ;`},
		{"two arguments", "const v = <A<B, C> c={x} />;\nconst s = 'x';",
			`const v = < A < B , C > c = { x } / > ; const s = "x" ;`},
		{"string arguments", "const v = <A<'x', 'y'> c={x} />;\nconst s = 'x';",
			`const v = < A < "x" , "y" > c = { x } / > ; const s = "x" ;`},
		{"closing tag after >>", "const v = <A<B>>{n => <C />}</A>;\nconst s = 'x';",
			`const v = < A < B >> { n => < C / > } < / A > ; const s = "x" ;`},
		{"nested arguments", "const v = <A<B<C>> d={x} />;\nconst s = 'x';",
			`const v = < A < B < C >> d = { x } / > ; const s = "x" ;`},
		{"closing tag after >>>", "const v = <A<B<C>>>{x}</A>;\nconst s = 'x';",
			`const v = < A < B < C >>> { x } < / A > ; const s = "x" ;`},
		{"dotted name", "const v = <ui.List<B> c={x} />;\nconst s = 'x';",
			`const v = < ui . List < B > c = { x } / > ; const s = "x" ;`},
		{"quote in an attribute", "const v = <A<B> title=\"it's\" c={x} />;\nconst s = 'x';",
			`const v = < A < B > title = "it's" c = { x } / > ; const s = "x" ;`},
		{"code after it among children", "const v = <P>{a && (<A<B> x={f(y)} />)}<C /></P>;\nconst s = 'x';",
			`const v = < P > { a && ( < A < B > x = { f ( y ) } / > ) } < C / > < / P > ; const s = "x" ;`},
		// Unchanged: type arguments and assertions inside an attribute's code,
		// generic arrow functions, comparisons.
		{"generic call in an attribute", "const v = <A b={f<T>(x)} />;\nconst s = 'x';",
			`const v = < A b = { f ( x ) } / > ; const s = "x" ;`},
		{"assertion in an attribute", "const v = <A b={x as Y<Z>} />;\nconst s = 'x';",
			`const v = < A b = { x } / > ; const s = "x" ;`},
		{"generic arrow function", "const f = <T,>(x: T) => x;\nconst s = 'x';",
			`const f = ( x ) => x ; const s = "x" ;`},
		{"comparison in an attribute", "const v = <A b={a < c} />;\nconst s = 'x';",
			`const v = < A b = { a < c } / > ; const s = "x" ;`},
	}
	for _, c := range cases {
		b := newBudget(DefaultLimits)
		if got := tsText(lexTS(c.src, b, true)); got != c.want || b.partial {
			t.Errorf("%s: partial %v\n got %s\nwant %s", c.name, b.partial, got, c.want)
		}
	}
}

// TestTSXTypeArgumentsBuiltIn: a one-word lowercase tag is a built-in element,
// which takes no type arguments: "<div<B>" reads as before (the tag ends at the
// ">", the file is reported as not fully analysed).
func TestTSXTypeArgumentsBuiltIn(t *testing.T) {
	b := newBudget(DefaultLimits)
	src := "const v = <div<B> c={x} />;\nconst s = 'x';"
	if got, want := tsText(lexTS(src, b, true)), `const v = < div < B > { x }`; got != want || !b.partial {
		t.Errorf("partial %v\n got %s\nwant %s", b.partial, got, want)
	}
}

// TestTSXTypeArgumentsSink: code after an element with type arguments is
// analysed, on the product path.
func TestTSXTypeArgumentsSink(t *testing.T) {
	e := engineForTest(t)
	for _, el := range []string{"<A<B> c={1} />", "<A<'x', 'y'> c={1} />", "<A<B>>{n => <C />}</A>", "<ui.List<B<C>> c={1} />"} {
		src := "app.get('/x', (req, res) => { const v = " + el + "; exec(req.query.c); });\n"
		fs, _, err := e.ScanTimed("tsx", "x.tsx", []byte(src))
		if len(fs) == 0 || errors.Is(err, ErrPartial) {
			t.Errorf("%s: %d findings, err %v; exec after the element must be reported and the file read to the end", el, len(fs), err)
		}
	}
}
