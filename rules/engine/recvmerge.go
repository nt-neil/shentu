package engine

import (
	"slices"
	"strconv"
)

// A method sink of a library the project never names (receivers) is left out
// where the project's pass follows calls (Project.ownMethodOnly). The file on
// its own (ScanTimed) knows no project, and a caller runs it before the
// project is indexed and keeps its result by the file's content alone; so its
// findings are weighed when they are merged with the project's: FilterOwn,
// once the project is indexed, by app_code_audit and cvebench alike.

// OwnSinks is, of a finding of the file on its own, what FilterOwn weighs:
// the method each sink call that reported the line named, and the findings
// of rules that left the line to this one (yields_to). A caller keeping
// findings between scans keeps it with Finding.Sinks and SetSinks; a finding
// without it is always kept.
type OwnSinks struct {
	// Methods: per sink call, its method, "" for a sink that is not one (a
	// function, a summary, a text sink).
	Methods []string `json:"m,omitempty"`
	// Yielded: findings left to this one, each with its own Methods.
	Yielded []YieldedFinding `json:"y,omitempty"`
}

// YieldedFinding is a finding a rule with yields_to left to another rule.
type YieldedFinding struct {
	Finding Finding  `json:"f"`
	Methods []string `json:"m,omitempty"`
}

// Sinks returns what FilterOwn weighs of f; nil for a finding of a project's
// pass, or one read back without it.
func (f Finding) Sinks() *OwnSinks { return f.sinks }

// SetSinks gives f back what Sinks returned (a finding kept between scans).
func (f *Finding) SetSinks(s *OwnSinks) { f.sinks = s }

// holdYielded gives each finding left out by yields_to to the findings kept on
// its line of the rules it yields to, directly or through one of them.
func holdYielded(out, yielded []Finding, rules map[string]*crule) {
	for _, y := range yielded {
		to := map[string]bool{}
		next := []string{y.RuleID}
		for len(next) > 0 {
			id := next[0]
			next = next[1:]
			if r := rules[id]; r != nil {
				for _, t := range r.rule.YieldsTo {
					if !to[t] {
						to[t] = true
						next = append(next, t)
					}
				}
			}
		}
		var ms []string
		if y.sinks != nil {
			ms = y.sinks.Methods
		}
		held := y
		held.sinks = nil
		for i := range out {
			f := &out[i]
			if f.sinks != nil && to[f.RuleID] && f.Path == y.Path && f.Line == y.Line {
				f.sinks.Yielded = append(f.sinks.Yielded, YieldedFinding{held, ms})
			}
		}
	}
}

// FilterOwn leaves out of found, the findings of a file on its own, those
// whose every sink call is a method the project's pass leaves out
// (ownMethodOnly: the project never names the rule's library, a class of it
// declares the method, and every file was indexed to its end). A finding left
// to such a one by yields_to comes back, weighed the same way, unless a
// finding it was left to stays. left counts the findings left out. Call it
// before merging found with the project's pass, so that a line that pass also
// reports keeps that finding. A nil project leaves found as it is.
func (p *Project) FilterOwn(found []Finding) (kept []Finding, left int) {
	if p == nil {
		return found, 0
	}
	drop := make([]bool, len(found))
	for i, f := range found {
		if f.sinks != nil {
			drop[i] = p.ownOnly(f.RuleID, f.Path, f.sinks.Methods)
		}
	}
	// A finding held by several: back only when none of them stays.
	key := func(f Finding) string { return f.RuleID + "\x00" + f.Path + "\x00" + strconv.Itoa(f.Line) }
	held := map[string]bool{} // held by a finding that stays
	for i, f := range found {
		if !drop[i] && f.sinks != nil {
			for _, y := range f.sinks.Yielded {
				held[key(y.Finding)] = true
			}
		}
	}
	back := map[string]bool{}
	for i, f := range found {
		if !drop[i] {
			kept = append(kept, f)
			continue
		}
		left++
		for _, y := range f.sinks.Yielded {
			k := key(y.Finding)
			if held[k] || back[k] {
				continue
			}
			back[k] = true
			if p.ownOnly(y.Finding.RuleID, y.Finding.Path, y.Methods) {
				left++
				continue
			}
			yf := y.Finding
			yf.sinks = &OwnSinks{Methods: slices.Clone(y.Methods)}
			kept = append(kept, yf)
		}
	}
	return kept, left
}

// ownOnly reports whether every sink call of methods, of a finding of rule id
// in path, is a method sink the project's pass leaves out.
func (p *Project) ownOnly(id, path string, methods []string) bool {
	r := p.e.ruleByID(baseLang(LangOf(path)), id)
	if r == nil || len(methods) == 0 {
		return false
	}
	for _, m := range methods {
		if m == "" || !p.ownMethodOnly(r, m) {
			return false
		}
	}
	return true
}

// ruleByID is the compiled rule of an id among a language's, nil when the
// engine has none.
func (e *Engine) ruleByID(lang, id string) *crule {
	for _, r := range e.byLang[lang] {
		if r.rule.ID == id {
			return r
		}
	}
	return nil
}
