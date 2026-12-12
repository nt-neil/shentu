package engine

// superForward reports whether a Python method sink called at t[i] (the "."
// before the name) on the receiver recv is super().m(...) inside a method of
// the same name m, in library mode: an override handing its parameters to the
// parent class (def raw(self, fileids=None): return super().raw(...)). That
// line forwards what the caller gave; it uses nothing, so it is no sink of its
// own. A call of the override elsewhere (reader.raw(x), Model.objects.raw(sql))
// still is: by the sink's name, or through the override's summary, which is
// analysed without this (a.summ set), so a tainted argument a caller passes
// still reaches the parent's call. Only library mode, where the parameters
// are what is taken as input (outside it, a parameter is not, and request
// input written in the line itself is still reported); only Python, only in a
// class, only super() with no arguments, only the very name of the method
// being analysed.
func (a *analysis) superForward(t []Token, i int, recv []Token) bool {
	if !a.lib || !a.py || a.summ != nil || a.cls == "" || a.fname == "" || i+1 >= len(t) || t[i+1].Kind != Ident {
		return false
	}
	if len(recv) != 3 || !recv[0].word("super") || !recv[1].op("(") || !recv[2].op(")") {
		return false
	}
	return t[i+1].Text == a.fname
}
