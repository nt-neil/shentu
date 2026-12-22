package engine

import (
	"slices"
	"strings"
)

// numConv are the PHP printf conversions that write a number whatever the value
// is: digits, a sign, a point, an exponent. %c is not one (chr(60) is "<").
const numConv = "bdeEfFgGouxX"

// fmtTransl are the WordPress translation calls whose result is the format
// itself, translated: the strings they are given (the first two of _n and
// _nx, singular and plural) are read as the format.
// Their other arguments (_x's context, the text domain) must be literals:
// Laravel's __ takes the values to put into the format next
// (__(':n items', ['n' => $in])), so a call with anything else is not known.
// _n's and _nx's count only picks one of the strings and may be anything.
var fmtTransl = map[string]int{"__": 1, "_x": 1, "esc_html__": 1, "esc_attr__": 1, "_n": 2, "_nx": 2}

// fmtCount are the translation calls of fmtTransl whose argument after the
// strings is a count.
var fmtCount = map[string]bool{"_n": true, "_nx": true}

// fmtLitArg reports whether arg is a string literal with nothing inside it, or a
// number.
func fmtLitArg(arg []Token) bool {
	arg = stripParens(arg)
	return len(arg) == 1 && (arg[0].Kind == Str && len(arg[0].Parts) == 0 || arg[0].Kind == Num)
}

// numArgs reports, for a PHP printf or sprintf call's arguments (the format
// first), which hold nothing of the input in the text: the format, known in
// full, and the values it writes only as numbers: every placeholder
// naming the value has a numeric conversion, and at least one names it. Such a
// value adds nothing of the input to the text (sprintf('%d', $_GET['n'])).
// nil when the format is not known in full: a part of it is not written out
// (a variable, a call, a value inside the string), a placeholder is not one
// PHP takes or names no value, or a translation's strings (_n's singular and
// plural) do not agree. A translation file could put %s where the code has
// %d; it is the site's own, not the request's, and is trusted.
func (a *analysis) numArgs(st state, args [][]Token) []bool {
	if !a.php || len(args) < 2 {
		return nil
	}
	for _, arg := range args {
		if len(arg) > 0 && arg[0].op("...") {
			return nil // printf('%d %s', ...$a): which values the spread fills is not known
		}
	}
	format := stripParens(args[0])
	if len(format) == 0 {
		return nil
	}
	var texts [][]Token
	if k := fmtTransl[format[0].Text]; k > 0 && format[0].Kind == Ident && len(format) > 2 && format[1].op("(") && closeOf(format, 1) == len(format)-1 {
		targs := splitTop(inside(format, 1, len(format)-1), isComma)
		if len(targs) < k {
			return nil
		}
		for j, ta := range targs[k:] {
			if !fmtLitArg(ta) && !(j == 0 && fmtCount[format[0].Text]) {
				return nil // __('%d :name', ['name' => $in]): Laravel's __ puts the values into the format
			}
		}
		texts = targs[:k]
	} else {
		texts = [][]Token{format}
	}
	var out []bool
	for _, text := range texts {
		if v := stripParens(text); len(v) == 1 && v[0].Kind == Var && a.arrUnsure(v[0].Text) {
			return nil // a format variable written some way its literal does not follow: a reference, global, extract()
		}
		f := a.formatText(st, text)
		if strings.IndexByte(f, 0) >= 0 {
			return nil
		}
		num := fmtNum(f, len(args))
		if num == nil || out != nil && !slices.Equal(out, num) {
			return nil
		}
		out = num
	}
	// The format is known in full, so it holds nothing of the input either:
	// _n's count picks one of the strings, it is not written.
	out[0] = true
	return out
}

// fmtNum is numArgs over the format text f, for a call of nargs arguments.
func fmtNum(f string, nargs int) []bool {
	used := make([]bool, nargs)
	num := make([]bool, nargs)
	for k := range num {
		num[k] = true
	}
	seq := 0
	for i := 0; i < len(f); i++ {
		if f[i] != '%' {
			continue
		}
		j, n, numbered, conv := fmtSpec(f, i, nargs, true)
		switch {
		case conv == '%':
			i = j
			continue
		case conv == 0:
			return nil // PHP 8 throws: nothing is written, but read as unknown
		}
		if !numbered {
			seq++
			n = seq
		}
		if n < 1 || n >= nargs {
			return nil // names no value: PHP throws
		}
		used[n] = true
		num[n] = num[n] && strings.IndexByte(numConv, conv) >= 0
		i = j
	}
	for k := range num {
		num[k] = num[k] && used[k]
	}
	return num
}

// textArgs leaves out of a PHP sprintf or printf call's arguments the values
// its format writes only as numbers (numArgs); other calls' are returned as
// they are. A value also assigned there (printf('%d', $x = $_GET['x'])) stays:
// $x holds the input as it was sent.
func (a *analysis) textArgs(st state, name string, args [][]Token) [][]Token {
	if name != "sprintf" && name != "printf" {
		return args
	}
	num := a.numArgs(st, args)
	if num == nil {
		return args
	}
	var out [][]Token
	for k, arg := range args {
		if !num[k] || slices.ContainsFunc(arg, isAssignOp) {
			out = append(out, arg)
		}
	}
	return out
}
