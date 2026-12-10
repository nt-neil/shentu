package tools

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Red Hat's advisories of a module stream (nodejs:22) are in OSV as ranges
// from 0 to that stream's fix: every other stream's package, and the
// non-modular one, is older than it and would be reported. rhelStreams keeps
// of a package's advisories those of its own stream (or, for a package not
// from a module, those not of a module), by each advisory's record.

// moduleRelease marks a module build's release (2.module+el9.4.0+21731+...).
var moduleRelease = regexp.MustCompile(`\.module[+_]el\d`)

// advisoryStreams are the name:stream an advisory's summary names
// ("Red Hat Security Advisory: nodejs:22 security update").
var advisoryStreams = regexp.MustCompile(`\b([A-Za-z0-9][\w.+-]*):([A-Za-z0-9][\w.]*)\b`)

// rhelRecord is what rhelStreams reads of an OSV record.
type rhelRecord struct {
	Summary  string   `json:"summary"`
	Aliases  []string `json:"aliases"`
	Upstream []string `json:"upstream"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// streamOf tells whether advisory r applies to pkg of module stream module
// ("" when not from a module): unsure when r is a module's and names no
// stream, or names fixed versions of both kinds for pkg.
func streamOf(r rhelRecord, pkg, module string, ecos []string) (keep, unsure bool) {
	mod, plain := 0, 0
	for _, a := range r.Affected {
		if a.Package.Name != pkg || !slices.Contains(ecos, a.Package.Ecosystem) {
			continue
		}
		for _, rg := range a.Ranges {
			for _, e := range rg.Events {
				switch f := e["fixed"]; {
				case f == "":
				case moduleRelease.MatchString(f):
					mod++
				default:
					plain++
				}
			}
		}
	}
	switch {
	case mod > 0 && plain > 0, mod == 0 && plain == 0: // both kinds, or no fix named: kept, unsure
		return true, true
	case plain > 0:
		return module == "", false
	}
	if module == "" {
		return false, false
	}
	named := advisoryStreams.FindAllString(r.Summary, -1)
	if len(named) == 0 {
		return true, true
	}
	return slices.Contains(named, module), false
}

// rhelStreams filters ids, the advisories found for pkg (of module stream
// module), by their records, fetched once each into recs (kept for the KEV
// check's CVEs). dropped are the other streams' advisories; unsure are kept
// without being told: their record unread, or not saying.
func rhelStreams(ctx context.Context, hc *http.Client, recs *sync.Map, pkg, module string, ids, ecos []string) (kept []string, dropped, unsure int) {
	type res struct{ keep, unsure bool }
	out := make([]res, len(ids))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r, ok := rhelRecordOf(ctx, hc, recs, id)
			if !ok {
				out[i] = res{true, true}
				return
			}
			k, u := streamOf(r, pkg, module, ecos)
			out[i] = res{k, u}
		}()
	}
	wg.Wait()
	for i, id := range ids {
		switch {
		case !out[i].keep:
			dropped++
		default:
			kept = append(kept, id)
			if out[i].unsure {
				unsure++
			}
		}
	}
	return kept, dropped, unsure
}

// rhelRecordOf is id's OSV record, from recs or fetched (and kept there).
func rhelRecordOf(ctx context.Context, hc *http.Client, recs *sync.Map, id string) (rhelRecord, bool) {
	if r, ok := recs.Load(id); ok {
		return r.(rhelRecord), true
	}
	var r rhelRecord
	if getJSON(ctx, hc, osvAPI+"/vulns/"+id, &r) != nil {
		return rhelRecord{}, false
	}
	recs.Store(id, r)
	return r, true
}

// isRedHat: the feed is Red Hat's (OSV's Red Hat:enterprise_linux:...).
func isRedHat(ecos []string) bool {
	return len(ecos) > 0 && strings.HasPrefix(ecos[0], "Red Hat:")
}
