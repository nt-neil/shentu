package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/nt-neil/shentu/detect"
	"github.com/nt-neil/shentu/hostenv"
	"github.com/nt-neil/shentu/internal/netfail"
)

var packageVulns = Tool{
	Name: "package_vulns",
	Description: "Checks installed OS packages against the OSV vulnerability database (online, api.osv.dev) and marks vulnerabilities that CISA lists as actively exploited (KEV); fix those first. Without arguments returns affected packages, vulnerability IDs and the exploited ones; with package set, returns the summary, severity and fixed version of that package's vulnerabilities. " +
		"affected_packages is the number of package names affected: a package at several versions counts once; each version is its own entry. total_vulns counts each advisory once per source build: one found for several packages built from one source rpm (glibc-common, glibc-devel) is one, while each version of a package (two kernels) counts separately. An entry with via is a source package looked up at the version the installed packages via names were built from (Rocky Linux, SUSE), or that Debian signed packages via names were signed from (their Built-Using): upgrade those packages. " +
		"Without package set, fix_available counts the vulnerabilities a fix is known to be out for; fix_unconfirmed the rest, not known either way (unconfirmed is not \"no fix\"; fix_note says how each is told). " +
		"partial says what could not be checked (an advisory feed or topic that failed): those packages may have fixes pending. ecosystems_not_queried lists ecosystems the host may have that OSV does not carry; ecosystems lists every one queried when there are several (SUSE). kev_unchecked counts vulnerabilities not checked against KEV (lookups failed, or over 300 for one package): exploited ones among them are not marked. " +
		"packages_not_checked lists packages the package manager knows but that were not checked, with their state: half-installed or a state not read (no version known to be on the disk), then config-files (only their configuration left); the first 20, packages_not_checked_more counts the rest. Packages not fully installed (unpacked, half-configured...) are checked at the version recorded, and named in partial.",
	Params: schema(`{"type":"object","properties":{
		"package":{"type":"string","description":"show details for this package"}}}`),
	Run: func(ctx context.Context, env *Env, args json.RawMessage) (any, error) {
		var a struct {
			Package string `json:"package"`
		}
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		return PackageVulns(ctx, env.HTTP, a.Package)
	},
}

type pkg struct{ Name, Version string }

const osvAPI = "https://api.osv.dev/v1"

// osvMaxPages is how many pages of advisories (1000 each) one package is
// read to; past it the rest are said not checked.
const osvMaxPages = 10

// PackageVulns queries OSV for every installed package.
func PackageVulns(ctx context.Context, hc *http.Client, detailFor string) (map[string]any, error) {
	out, _, err := packageVulnsAll(ctx, hc, detailFor)
	return out, err
}

// PackageVulnsSurface is PackageVulns' overview, and every affected
// installed package's advisories as the vulnerability surface's entries
// (attack detection, plan 0743f0 P5): the list the overview cuts for the
// model, whole.
func PackageVulnsSurface(ctx context.Context, hc *http.Client) (map[string]any, []detect.PackageVuln, error) {
	return packageVulnsAll(ctx, hc, surfaceDetail)
}

// surfaceDetail is packageVulnsAll's detailFor for the surface: no package's
// detail, and every entry's CVEs looked up (surfaceCVEs).
const surfaceDetail = "\x00surface"

// surfaceCVELookups bounds the advisories looked up for their CVEs past the
// KEV check (KEV unavailable, or past its 300 per package).
const surfaceCVELookups = 3000

// maxNotChecked is how many packages_not_checked lists; the rest are counted.
const maxNotChecked = 20

func packageVulnsAll(ctx context.Context, hc *http.Client, detailFor string) (map[string]any, []detect.PackageVuln, error) {
	forSurface := detailFor == surfaceDetail
	if forSurface {
		detailFor = ""
	}
	switch hostSource().Info().GOOS { // the host read, so a fixture of another OS is checked as that OS
	case "windows":
		out, err := msrcVulns(ctx, hc, cacheDir, winSource())
		surface, note := phpWinSurface(ctx, hc) // php-cgi under Apache: CVE-2024-4577, CVE-2024-8926
		surface = append(surface, roleCVESurface(out)...)
		if note != "" && out != nil {
			out["php_cgi"] = note
		}
		return out, surface, err
	case "darwin":
		out, err := macOSVulns(ctx, hc)
		return out, nil, err
	case "freebsd":
		return freebsdVulns(ctx, hc)
	case "openbsd":
		return openbsdVulns(ctx)
	}
	eco, feed, set, setPartial, err := installedSet(ctx)
	if err != nil {
		return nil, nil, err
	}
	items := set.Items
	var signedUnread []string
	var signedVia map[pkg]string
	if feed.Kind == "osv" && slices.ContainsFunc(feed.Ecosystems, func(e string) bool { return strings.HasPrefix(e, "Debian:") }) {
		items, signedVia, signedUnread = debianSigned(items)
	}
	pkgs, installedN, srcQ, srcUnsure := pkgsOf(items, feed.Kind == "osv" && bySourceRPM(feed.Ecosystems))
	maps.Copy(srcQ, signedVia) // looked up for signed packages only: their own entries
	if len(pkgs) == 0 {        // a package list that parsed to nothing is not "no vulnerabilities"
		return nil, nil, fmt.Errorf("cannot tell: no installed packages were read from the %s package list", eco)
	}
	type affected struct {
		Package string   `json:"package"`
		Version string   `json:"version"`
		IDs     []string `json:"ids"`
	}
	// packageNames is how many packages are affected: names, so a package
	// at two versions (two kernels; a source looked up at the version others
	// were built from, its own entry) is one (S-461-6); each version is its
	// row. more are names found by other checks only (third-party upstreams).
	packageNames := func(found []affected, more map[string]bool) int {
		names := maps.Clone(more)
		if names == nil {
			names = map[string]bool{}
		}
		for _, a := range found {
			names[a.Package] = true
		}
		return len(names)
	}
	var found []affected
	var advisories map[string]hostenv.Advisory // ALAS id -> advisory (Amazon Linux)
	var rhelRecs sync.Map                      // Red Hat: OSV records read for the module streams, by id
	var elsOnly []string                       // RHEL 7: advisories found in ELS's ecosystem only (their fix only with it)
	partial := ""                              // what could not be checked
	total := 0
	switch feed.Kind {
	case "alas", "elsa":
		plat, _ := hostPlatform()
		hits, advs, failed, err := alasAffected(ctx, hc, feed, hostenv.RPMArch(plat.Arch), items)
		if len(failed) > 0 {
			partial = "not checked, so their packages may have fixes pending: " + strings.Join(failed, "; ")
		}
		if err != nil {
			src := "Amazon Linux security advisories (ALAS)"
			if feed.Kind == "elsa" {
				src = "Oracle Linux security advisories (ELSA) from yum.oracle.com"
			}
			if errors.Is(err, errCacheDropped) {
				return nil, nil, fmt.Errorf("%s: a damaged cached copy was dropped; the next run fetches it again: %w", src, err)
			}
			return nil, nil, fmt.Errorf("%s unavailable (is the server online?): %w", src, err)
		}
		advisories = advs
		for _, h := range hits {
			total += len(h.IDs)
			found = append(found, affected(h))
		}
	default:
		type query struct {
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Version   string `json:"version"`
			PageToken string `json:"page_token,omitempty"`
		}
		at := map[string]int{} // package and version -> index in found (SLES asks one ecosystem per module; two kernels are two)
		var cut []string       // packages OSV had more pages for than are read
		type srcHit struct {
			p  pkg
			id string
		}
		var srcHits []srcHit // the source lookups' advisories, in order
		inELS, inMain := map[string]bool{}, map[string]bool{}
		for _, e := range feed.Ecosystems {
			for start := 0; start < len(pkgs); start += 500 {
				chunk := pkgs[start:min(start+500, len(pkgs))]
				qs := make([]query, len(chunk))
				idx := make([]int, len(chunk)) // query -> its package in chunk
				for i, p := range chunk {
					qs[i].Package.Name, qs[i].Package.Ecosystem, qs[i].Version = p.Name, e, feed.FeedVersion(p.Version)
					idx[i] = i
				}
				// OSV gives at most 1000 advisories a query (the kernel has
				// more): the rest come on the pages its next_page_token names,
				// asked again until none is left.
				for page := 0; len(qs) > 0; page++ {
					if page == osvMaxPages {
						for _, i := range idx {
							cut = append(cut, chunk[i].Name)
						}
						break
					}
					var resp struct {
						Results []struct {
							Vulns []struct {
								ID string `json:"id"`
							} `json:"vulns"`
							NextPageToken string `json:"next_page_token"`
						} `json:"results"`
					}
					if err := postJSON(ctx, hc, osvAPI+"/querybatch", map[string]any{"queries": qs}, &resp); err != nil {
						return nil, nil, fmt.Errorf("OSV query failed (is the server online?): %w", err)
					}
					var nqs []query
					var nidx []int
					for i, r := range resp.Results {
						if i >= len(qs) {
							continue
						}
						c := chunk[idx[i]]
						if r.NextPageToken != "" {
							q := qs[i]
							q.PageToken = r.NextPageToken
							nqs, nidx = append(nqs, q), append(nidx, idx[i])
						}
						if len(r.Vulns) == 0 {
							continue
						}
						for _, v := range r.Vulns {
							if e == hostenv.RHELELS7 {
								inELS[v.ID] = true
							} else {
								inMain[v.ID] = true
							}
						}
						if _, ok := srcQ[c]; ok { // a source's: counted after, less what installed packages found
							for _, v := range r.Vulns {
								srcHits = append(srcHits, srcHit{c, v.ID})
							}
							continue
						}
						k, ok := at[c.Name+"\x00"+c.Version]
						if !ok {
							k = len(found)
							at[c.Name+"\x00"+c.Version] = k
							found = append(found, affected{Package: c.Name, Version: c.Version})
						}
						for _, v := range r.Vulns {
							if !slices.Contains(found[k].IDs, v.ID) {
								found[k].IDs = append(found[k].IDs, v.ID)
								total++
							}
						}
					}
					qs, idx = nqs, nidx
				}
			}
		}
		// A source's advisory is counted unless an installed package found
		// it: under the source's name (with an installed package's of that
		// name when there is one).
		byInstalled := map[string]bool{}
		for _, a := range found {
			for _, id := range a.IDs {
				byInstalled[id] = true
			}
		}
		for _, h := range srcHits {
			if byInstalled[h.id] {
				continue
			}
			// Its own entry, at the version looked up (an installed package
			// of the name may be at another, fixed one), via the packages
			// built from it, the ones to upgrade.
			key := h.p.Name + "\x00" + h.p.Version
			k, ok := at[key]
			if !ok {
				k = len(found)
				at[key] = k
				found = append(found, affected{Package: h.p.Name, Version: h.p.Version})
			}
			if !slices.Contains(found[k].IDs, h.id) {
				found[k].IDs = append(found[k].IDs, h.id)
				total++
			}
		}
		if len(cut) > 0 {
			slices.Sort(cut)
			partial = strings.TrimPrefix(partial+"; "+fmt.Sprintf("OSV listed more than %d pages of advisories for %s: the rest not checked", osvMaxPages, strings.Join(slices.Compact(cut), ", ")), "; ")
		}
		if isRedHat(feed.Ecosystems) { // each package keeps its own module stream's advisories
			modules := map[string]string{}
			for _, p := range items {
				if p.Module != "" {
					modules[p.Name] = p.Module
				}
			}
			var kept []affected
			unsure, over := 0, 0
			var left atomic.Int64
			left.Store(maxRHELRecords)
			for _, a := range found {
				ids, d, u, o := rhelStreams(ctx, hc, &rhelRecs, &left, a.Package, modules[a.Package], a.IDs, feed.Ecosystems)
				over += o
				total -= d
				unsure += u
				if len(ids) > 0 {
					a.IDs = ids
					kept = append(kept, a)
				}
			}
			found = kept
			for _, a := range found {
				for _, id := range a.IDs {
					if inELS[id] && !inMain[id] && !slices.Contains(elsOnly, id) {
						elsOnly = append(elsOnly, id)
					}
				}
			}
			slices.Sort(elsOnly)
			if slices.Contains(feed.Ecosystems, hostenv.RHELELS7) { // RHEL 7 has no module streams
				if over > 0 {
					partial = strings.TrimPrefix(partial+"; "+fmt.Sprintf("%d Red Hat advisories kept without their record read (more than %d to read): not told whether they apply to the installed package", over, maxRHELRecords), "; ")
				}
				if unsure > 0 {
					partial = strings.TrimPrefix(partial+"; "+fmt.Sprintf("%d Red Hat advisories kept without telling whether they apply to the installed package (record unread, or it names no fixed version)", unsure), "; ")
				}
			} else {
				if over > 0 {
					partial = strings.TrimPrefix(partial+"; "+fmt.Sprintf("%d Red Hat advisories kept without their record read (more than %d to read): their module stream not told, they may be another stream's", over, maxRHELRecords), "; ")
				}
				if unsure > 0 {
					partial = strings.TrimPrefix(partial+"; "+fmt.Sprintf("%d Red Hat advisories kept without telling whether they are of the package's module stream (record unread, or it names none): they may be another stream's", unsure), "; ")
				}
			}
		}
	}
	// An advisory found for two packages of one source build (rpm's
	// glibc-common and glibc-devel, both of glibc-2.34-60.el9) is one
	// vulnerability: counted once in total_vulns and fix_available, still
	// listed in each package's entry. Two kernels are two builds, two.
	build := map[pkg]string{} // an installed package -> its source rpm build
	installs := map[string]int{}
	for _, p := range items {
		installs[p.Name+"\t"+p.Arch]++
	}
	for _, p := range items {
		if p.SrcRPMVR == "" {
			continue
		}
		n := p.SrcRPM
		if n == "" {
			n = p.Name
		}
		if installs[p.Name+"\t"+p.Arch] == 1 {
			build[pkg{sourceOf(p), p.Version}] = "srpm\x00" + n + "\x00" + p.SrcRPMVR
			continue
		}
		// rpm's source query is read by name and architecture: for a name
		// installed more than once there (kernels) it tells one version-release
		// for all, so the package's own version stands in for its build's. The
		// source name is still right. kernel-core and kernel-modules of one
		// kernel share their version and so their build. A subpackage whose
		// version differs from its source rpm's (perl's modules) only ever
		// splits a build here, counting more, never less.
		build[pkg{sourceOf(p), p.Version}] = "srpmv\x00" + n + "\x00" + p.Version
	}
	firstIDs := make([][]string, len(found)) // each entry's IDs not counted for its build already
	counted := map[string]bool{}
	for i, a := range found {
		b, ok := build[pkg{a.Package, a.Version}]
		if !ok { // no source rpm read (or not rpm): the entry is its own build
			b = "pkg\x00" + a.Package + "\x00" + a.Version
		}
		for _, id := range a.IDs {
			if counted[b+"\x00"+id] {
				total--
				continue
			}
			counted[b+"\x00"+id] = true
			firstIDs[i] = append(firstIDs[i], id)
		}
	}
	out := map[string]any{"ecosystem": eco, "packages_checked": installedN, "affected_packages": packageNames(found, nil), "total_vulns": total}
	if len(srcUnsure) > 0 {
		listed, more := srcUnsure, ""
		if len(listed) > maxSrcUnsure {
			listed, more = listed[:maxSrcUnsure], fmt.Sprintf(", and %d more", len(srcUnsure)-maxSrcUnsure)
		}
		partial = strings.TrimPrefix(partial+"; not looked up by source package, its epoch not told (no installed package of it at its version-release, or several epochs): "+strings.Join(listed, ", ")+more, "; ")
	}
	if len(signedUnread) > 0 {
		partial = strings.TrimPrefix(partial+"; not checked, Debian's signed packages whose source is not told (its advisories name the unsigned one): "+strings.Join(signedUnread, ", "), "; ")
	}
	if setPartial != "" { // the package list was read in part: those packages are not checked either
		partial = strings.TrimPrefix(partial+"; package list: "+setPartial, "; ")
	}
	if partial != "" {
		out["partial"] = partial
	}
	if len(feed.NotQueried) > 0 {
		out["ecosystems_not_queried"] = feed.NotQueried
	}
	if feed.Note != "" {
		out["ecosystems_note"] = feed.Note
	}
	if len(set.NotChecked) > 0 { // known to the package manager, not installed in full: not checked, said
		nc := set.NotChecked
		if len(nc) > maxNotChecked { // a long-run host may keep dozens of config-files (old kernels)
			out["packages_not_checked_more"] = len(nc) - maxNotChecked
			nc = nc[:maxNotChecked]
		}
		out["packages_not_checked"] = nc
	}
	up, upWhy := upstreamCompare(ctx, set) // third-party PHP and nginx, against php.net's and nginx.org's advisories
	thirdPartyOut(out, set, up, upWhy)
	if len(feed.Ecosystems) > 1 { // SUSE: one per module; ecosystem shows the first only
		out["ecosystems"] = feed.Ecosystems
	}
	if len(elsOnly) > 0 { // RHEL 7: found in ELS's advisories only
		out["fix_only_extended_support"] = elsOnly
		out["fix_only_extended_support_note"] = "these advisories are in Red Hat's Extended Life Cycle Support (ELS) for RHEL 7 only: their fixed packages come with that subscription (whether this host has it is not read); the vulnerability is there either way"
	}
	if feed.Kind == "elsa" && feed.Release == "7" { // checked 2026-12-13: OL7's newest public advisory 2024-12-23
		out["public_fixes_ended"] = "Oracle's public yum publishes no new Oracle Linux 7 advisories: later fixes come only with Oracle's Extended Support (ULN), so what is found here may not be all"
	}
	hint := feed.Upgrade
	if hint == "" {
		hint = upgradeHint(eco)
	}
	if hint != "" {
		out["upgrade_command"] = hint
	}
	cvesOf := func(id string) ([]string, bool) {
		if r, ok := rhelRecs.Load(id); ok { // read already for the module streams
			r := r.(rhelRecord)
			return cveRe.FindAllString(strings.Join(append(r.Aliases, r.Upstream...), " "), -1), true
		}
		return osvCVEs(ctx, hc, id)
	}
	if advisories != nil {
		cvesOf = func(id string) ([]string, bool) { return advisories[id].CVEs, true }
	}
	// What the KEV check looks up is kept for the surface's entries: their
	// advisories (DSA-, USN-, RLSA-, ALAS) name their CVEs only there.
	var cveMu sync.Mutex
	cveMemo := map[string][]string{}
	lookup := cvesOf
	cvesOf = func(id string) ([]string, bool) {
		c, ok := lookup(id)
		if ok {
			cveMu.Lock()
			cveMemo[id] = c
			cveMu.Unlock()
		}
		return c, ok
	}
	// The upstream hits, counted in the summary every reader goes by (the
	// patrol, the report, the model) as OSV's are: by source package and CVE.
	// The binaries of one source (php8.3-fpm, -cli) are one affected package,
	// as OSV names them, and a CVE OSV already reports for that source (also
	// as an advisory's alias, a DSA's CVE) is not counted again.
	ups := upstreamBySource(up)
	osvHas := map[srcCVE]bool{}
	inFound := map[string]bool{}
	for _, a := range found {
		inFound[a.Package] = true
		if !ups.sources[a.Package] {
			continue
		}
		for _, id := range a.IDs {
			cves := cveRe.FindAllString(strings.ToUpper(id), -1)
			if len(cves) == 0 {
				cves, _ = cvesOf(id)
				cves, _ = releaseCVEs(id, cves, a.IDs)
			}
			for _, c := range cves {
				osvHas[srcCVE{a.Package, c}] = true
			}
		}
	}
	newSources := map[string]bool{}
	for _, k := range ups.order {
		if !osvHas[k] {
			total++
			if !inFound[k.src] {
				newSources[k.src] = true
			}
		}
	}
	out["total_vulns"], out["affected_packages"] = total, packageNames(found, newSources)
	_, osr := hostPlatform()
	if e := endOfSupportFor(osr); e != nil {
		// Past its support: advisories since may be missing from the feed, so
		// none found must not read as none (the daily report says so too).
		// Said once the total is final (after the third-party upstreams).
		out["end_of_support"] = *e
		note := "no vulnerability found here does not mean none: "
		if total > 0 {
			note = "more may be missing: "
		}
		out["end_of_support_note"] = note + e.Release + " ended " + e.What + " on " + e.Ended + " (" + e.Source + "), so advisories published since may be missing or have no fix data"
		if e.Extended != "" { // RHEL 7: ELS's advisories were asked too
			out["end_of_support_note"] = note + e.Release + " ended " + e.What + " on " + e.Ended + " (" + e.Source + "); the advisories since are " + e.Extended + "'s, asked too: their fixes come with that subscription"
		}
	}
	// Of them, those a fix is known to be out for, told without reading each
	// advisory (I-8): the rest are not known either way, never "no fix".
	fixed := 0
	for _, ids := range firstIDs { // once per build, as total_vulns
		fixed += fixKnownCount(ids, advisories)
	}
	upFixed := map[srcCVE]bool{}
	for _, h := range up {
		for _, id := range h.Affected {
			if h.Fixed != "" {
				upFixed[srcCVE{h.Source, id}] = true
			}
		}
	}
	for _, k := range ups.order {
		if !osvHas[k] && upFixed[k] {
			fixed++
		}
	}
	if total > 0 {
		out["fix_available"], out["fix_unconfirmed"], out["fix_note"] = fixed, total-fixed, fixNote
	}
	exploited := map[pkg][]Exploit{} // package and version -> KEV matches (S-461-5: an entry of the name at another version has its own)
	kev, kevErr := loadKEV(ctx, hc)  // kept for the upstream entries of the surface
	if err := kevErr; err != nil {
		out["kev"] = "CISA KEV list unavailable: " + err.Error()
	} else {
		var all []Exploit
		unchecked := 0
		var unsureMu sync.Mutex
		var unsure []string // USNs whose CVEs could not be told to apply here
		for _, a := range found {
			ids := a.IDs
			list, n := matchKEV(kev, ids, func(id string) ([]string, bool) {
				c, ok := cvesOf(id)
				c, u := releaseCVEs(id, c, ids) // a USN's CVEs of other releases are not this host's
				if u {
					unsureMu.Lock()
					unsure = append(unsure, id)
					unsureMu.Unlock()
					return nil, false // not checked against KEV: counted in kev_unchecked
				}
				return c, ok
			})
			unchecked += n
			for _, e := range list {
				e.Package, e.Version = a.Package, a.Version
				exploited[pkg{a.Package, a.Version}] = append(exploited[pkg{a.Package, a.Version}], e)
				// The list (the patrol's KEV alert reads it): one per package and
				// CVE, as before entries were split by version (N-482-1); its
				// version the first found, each entry marking its own.
				if i := slices.IndexFunc(all, func(x Exploit) bool { return x.Package == e.Package && x.CVE == e.CVE }); i >= 0 {
					for _, b := range e.Binaries {
						if !slices.Contains(all[i].Binaries, b) {
							all[i].Binaries = append(all[i].Binaries, b)
						}
					}
					continue
				}
				all = append(all, e)
			}
		}
		// Upstream's, as OSV's (the patrol's KEV alert reads this list): one
		// per source package and CVE, naming the binaries; OSV's own entry
		// for it, when there is one, gets them instead of a second entry.
		for _, k := range ups.order {
			e, ok := kev[k.cve]
			if !ok {
				continue
			}
			if i := slices.IndexFunc(all, func(x Exploit) bool { return x.Package == k.src && x.CVE == k.cve }); i >= 0 {
				all[i].Binaries = ups.binaries[k]
				continue
			}
			all = append(all, Exploit{Package: k.src, Version: ups.version[k.src], ID: k.cve, CVE: k.cve, Name: e.Name, Added: e.Added,
				Ransomware: e.Ransomware == "Known", Binaries: ups.binaries[k]})
		}
		out["actively_exploited"] = all
		switch {
		case unchecked > 0:
			out["kev_unchecked"] = unchecked
			out["kev"] = fmt.Sprintf("%d vulnerabilities could not be checked against the CISA KEV list (their CVEs could not be looked up, or over 300 for one package): exploited ones among them are not marked", unchecked)
			if len(unsure) > 0 {
				slices.Sort(unsure)
				out["kev"] = out["kev"].(string) + fmt.Sprintf("; for %s, whether its CVEs apply to this release could not be told (the package has no CVE-named advisory to tell by)", strings.Join(slices.Compact(unsure), ", "))
			}
		case len(all) == 0:
			out["kev"] = "none of these vulnerabilities is on the CISA KEV list of actively exploited vulnerabilities"
		}
	}
	// The surface's entries: every affected package's every advisory, in the
	// ecosystem a signature's range names (OSV's Debian:12, Red Hat...).
	osEco := eco
	if len(feed.Ecosystems) > 0 {
		osEco = feed.Ecosystems[0]
	}
	if feed.Kind == "alas" {
		osEco = "Amazon Linux"
	}
	if feed.Kind == "elsa" {
		osEco = "Oracle Linux"
	}
	var surface []detect.PackageVuln
	for _, a := range found {
		for _, id := range a.IDs {
			v := detect.PackageVuln{Source: "os", Ecosystem: osEco, Package: a.Package, Version: a.Version, ID: id}
			// Its CVEs: in the id (CVE-, DEBIAN-CVE-, UBUNTU-CVE-), else as
			// the KEV check looked them up (an ALAS advisory's, OSV's
			// aliases); a signature written for a CVE finds the entry.
			v.CVEs = cveRe.FindAllString(strings.ToUpper(id), -1)
			if len(v.CVEs) == 0 {
				cveMu.Lock()
				v.CVEs = cveMemo[id] // a USN's: this release's kept below
				cveMu.Unlock()
				if v.CVEs == nil && advisories != nil {
					v.CVEs = advisories[id].CVEs
				}
			}
			for _, e := range exploited[pkg{a.Package, a.Version}] {
				if e.ID == id {
					v.KEV, v.KEVSince, v.KEVCVE = true, e.Added, e.CVE
					if v.CVE == "" {
						v.CVE = e.CVE
					}
				}
			}
			surface = append(surface, v)
		}
	}
	surface = append(surface, upstreamSurface(up, kev)...)
	missing := 0
	if forSurface {
		// The KEV check did not look up every advisory's CVEs (the list
		// unavailable, or past 300 for one package): those it did not,
		// looked up now; those still unknown are said.
		missing = surfaceCVEs(surface, cveMemo, &cveMu, lookup)
	}
	// A USN's CVEs, from the KEV check or the lookup just made, are every
	// release's: this release's kept, as for KEV (N-258-1); a USN that
	// cannot tell is missing.
	idsOf := map[string][]string{}
	for _, a := range found {
		idsOf[a.Package] = a.IDs
	}
	for i := range surface {
		if v := &surface[i]; v.Source == "os" && strings.HasPrefix(v.ID, "USN-") {
			var u bool
			if v.CVEs, u = releaseCVEs(v.ID, v.CVEs, idsOf[v.Package]); u {
				missing++
			}
		}
	}
	if forSurface && missing > 0 {
		out["surface_cves_missing"] = missing
	}
	for i := range surface {
		if v := &surface[i]; v.CVE == "" && len(v.CVEs) > 0 {
			v.CVE = v.CVEs[0]
		}
	}
	sort.SliceStable(found, func(i, j int) bool {
		ei, ej := len(exploited[pkg{found[i].Package, found[i].Version}]), len(exploited[pkg{found[j].Package, found[j].Version}])
		if ei != ej {
			return ei > ej
		}
		return len(found[i].IDs) > len(found[j].IDs)
	})
	known := false
	for _, a := range found {
		known = known || a.Package == detailFor
	}
	if detailFor != "" && !known {
		// A wrong name (models send "*" or a binary name) gets the overview, not an empty answer.
		out["note"] = fmt.Sprintf("no affected package is named %q; this is the overview", detailFor)
		detailFor = ""
	}
	if detailFor == "" {
		// Counts and a few IDs keep the overview small enough for small local models.
		type row struct {
			Package string   `json:"package"`
			Version string   `json:"version"`
			Count   int      `json:"vulns"`
			Sample  []string `json:"sample_ids"`
			Exploit int      `json:"actively_exploited,omitempty"`
			Fixed   int      `json:"fix_available"`
			Via     string   `json:"via,omitempty"` // a source package looked up for these installed packages
		}
		var rows []row
		for i, a := range found {
			if i >= 20 {
				out["top"] = "only the 20 packages with the most vulnerabilities are listed; call again with package set for details"
				break
			}
			rows = append(rows, row{a.Package, a.Version, len(a.IDs), a.IDs[:min(3, len(a.IDs))], len(exploited[pkg{a.Package, a.Version}]), fixKnownCount(a.IDs, advisories), srcQ[pkg{a.Package, a.Version}]})
		}
		out["affected"] = rows
		return out, surface, nil
	}
	type detail struct {
		ID       string `json:"id"`
		Summary  string `json:"summary"`
		Severity any    `json:"severity,omitempty"`
		Fixed    string `json:"fixed_version,omitempty"`
		Exploit  string `json:"actively_exploited,omitempty"`
		// Version and Via: of an advisory found by a source package looked
		// up at another version than the installed package of its name.
		Version string `json:"version,omitempty"`
		Via     string `json:"via,omitempty"`
	}
	var details []detail
	for _, a := range found {
		if a.Package != detailFor {
			continue
		}
		for i, id := range a.IDs {
			if i >= 20 {
				break
			}
			if adv, ok := advisories[id]; ok { // ALAS: not in OSV; the advisory itself says it
				d := detail{ID: id, Summary: strings.Join(adv.CVEs, ", "), Severity: adv.Severity, Fixed: adv.Fixed[a.Package]}
				for _, e := range exploited[pkg{a.Package, a.Version}] {
					if e.ID == id {
						d.Exploit = e.CVE + ": " + e.Name + " (CISA KEV since " + e.Added + ")"
					}
				}
				details = append(details, d)
				continue
			}
			var v struct {
				Summary  string `json:"summary"`
				Details  string `json:"details"`
				Severity any    `json:"severity"`
				Affected []struct {
					Ranges []struct {
						Events []map[string]string `json:"events"`
					} `json:"ranges"`
				} `json:"affected"`
			}
			if err := getJSON(ctx, hc, osvAPI+"/vulns/"+id, &v); err != nil {
				details = append(details, detail{ID: id, Summary: "details unavailable: " + err.Error()})
				continue
			}
			d := detail{ID: id, Summary: v.Summary, Severity: v.Severity}
			if via := srcQ[pkg{a.Package, a.Version}]; via != "" {
				d.Version, d.Via = a.Version, via
			}
			for _, e := range exploited[pkg{a.Package, a.Version}] {
				if e.ID == id {
					d.Exploit = e.CVE + ": " + e.Name + " (CISA KEV since " + e.Added + ")"
				}
			}
			if d.Summary == "" {
				d.Summary = firstLine(v.Details, 200)
			}
			for _, af := range v.Affected {
				for _, r := range af.Ranges {
					for _, e := range r.Events {
						if f := e["fixed"]; f != "" {
							d.Fixed = f
						}
					}
				}
			}
			details = append(details, d)
		}
	}
	// The counts are the overview's, of every package: not this one's (S-273-1).
	delete(out, "fix_available")
	delete(out, "fix_unconfirmed")
	delete(out, "fix_note")
	out["package"] = detailFor
	out["vulns"] = details
	return out, surface, nil
}

// maxSrcUnsure is how many sources not looked up partial names.
const maxSrcUnsure = 20

// fixPrefixes are advisories that are a distribution's update notice, issued
// with the fixed package: one listed for the installed version means a fix
// is out.
var fixPrefixes = []string{"DSA-", "DLA-", "USN-", "RLSA-", "ALSA-", "RHSA-", "RHBA-", "RHEA-", "SUSE-SU-", "openSUSE-SU-"}

const fixNote = "fix_available: the advisory is a distribution's update notice (DSA, DLA, USN, RLSA, ALSA, RHSA, SUSE-SU) or an ALAS naming a fixed version newer than the installed one, so a fixed package is out; or php.net or nginx.org has released a fixed version upstream, which the repository the package came from (sury, for one) may not have packaged yet. " +
	"fix_unconfirmed: whether a fix is out was not read (the overview does not fetch each advisory's OSV record); unconfirmed does not mean there is no fix. Call with package set for each one's fixed_version."

// fixKnownCount counts the advisories of ids a fix is known to be out for:
// an update notice (fixPrefixes), or an ALAS (listed only when its fixed
// version is newer than the installed one).
func fixKnownCount(ids []string, alas map[string]hostenv.Advisory) int {
	n := 0
	for _, id := range ids {
		_, ok := alas[id]
		for _, p := range fixPrefixes {
			ok = ok || strings.HasPrefix(id, p)
		}
		if ok {
			n++
		}
	}
	return n
}

// kevURL is CISA's catalog of vulnerabilities known to be exploited in the wild.
var kevURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

type kevEntry struct {
	Name       string `json:"vulnerabilityName"`
	Added      string `json:"dateAdded"`
	Ransomware string `json:"knownRansomwareCampaignUse"`
}

// Exploit is an installed package vulnerability that CISA lists as exploited in the wild.
type Exploit struct {
	Package    string `json:"package"`
	Version    string `json:"version"`
	ID         string `json:"id"`
	CVE        string `json:"cve"`
	Name       string `json:"name"`
	Added      string `json:"kev_since"`
	Ransomware bool   `json:"used_by_ransomware,omitempty"`
	// Binaries are the installed packages of Package (a source package) the
	// upstream compare found affected (php8.3-fpm, php8.3-cli).
	Binaries []string `json:"binaries,omitempty"`
	// Via is AppHit's: the global npm package to update instead.
	Via string `json:"update_instead,omitempty"`
}

// surfaceCVEs fills the CVEs of surface's entries neither their id nor
// the KEV check (memo) gave, by lookup, at most surfaceCVELookups, 8 at a
// time; it gives how many are left without (lookup failed, or past it).
// An advisory OSV knows no CVE for is not missing.
func surfaceCVEs(surface []detect.PackageVuln, memo map[string][]string, mu *sync.Mutex, lookup func(string) ([]string, bool)) (missing int) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	var cnt sync.Mutex
	asked := 0
	for i := range surface {
		v := &surface[i]
		if len(v.CVEs) > 0 || v.KEVCVE != "" {
			continue
		}
		mu.Lock()
		_, done := memo[v.ID]
		mu.Unlock()
		if done {
			continue
		}
		if asked++; asked > surfaceCVELookups {
			cnt.Lock()
			missing++
			cnt.Unlock()
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			c, ok := lookup(v.ID)
			if !ok {
				cnt.Lock()
				missing++
				cnt.Unlock()
				return
			}
			v.CVEs = c
		}()
	}
	wg.Wait()
	return missing
}

func loadKEV(ctx context.Context, hc *http.Client) (map[string]kevEntry, error) {
	var feed struct {
		Vulnerabilities []struct {
			CVE string `json:"cveID"`
			kevEntry
		} `json:"vulnerabilities"`
	}
	if err := getJSON(ctx, hc, kevURL, &feed); err != nil {
		return nil, err
	}
	m := make(map[string]kevEntry, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		m[kevKey(v.CVE)] = v.kevEntry
	}
	return m, nil
}

// kevKey is a CVE ID as loadKEV's map has it: upper case, no spaces around.
// CISA writes them so; a list that one day did not would otherwise miss.
func kevKey(id string) string { return strings.ToUpper(strings.TrimSpace(id)) }

var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// matchKEV returns the KEV entries for ids. Debian and Ubuntu IDs contain the CVE;
// others (RLSA, ALSA) are resolved with cves, concurrently and at most 300 of them.
func matchKEV(kev map[string]kevEntry, ids []string, cves func(id string) ([]string, bool)) (found []Exploit, unchecked int) {
	var mu sync.Mutex
	var out []Exploit
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	// The cap is on IDs whose CVEs are looked up (a DSA, a USN); one naming
	// its CVE (DEBIAN-CVE-…, Linux's hundreds) costs no lookup. Past the cap,
	// not looked up: said, never taken as "not exploited".
	var direct, lookups []string
	for _, id := range ids {
		if cveRe.MatchString(id) {
			direct = append(direct, id)
		} else {
			lookups = append(lookups, id)
		}
	}
	if len(lookups) > 300 {
		unchecked = len(lookups) - 300
		lookups = lookups[:300]
	}
	ids = append(direct, lookups...)
	for _, id := range ids {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			list := cveRe.FindAllString(id, -1)
			if len(list) == 0 {
				sem <- struct{}{}
				var ok bool
				list, ok = cves(id)
				<-sem
				if !ok {
					mu.Lock()
					unchecked++
					mu.Unlock()
				}
			}
			for _, c := range list {
				if e, ok := kev[c]; ok {
					mu.Lock()
					out = append(out, Exploit{ID: id, CVE: c, Name: e.Name, Added: e.Added, Ransomware: e.Ransomware == "Known"})
					mu.Unlock()
				}
			}
		}(id)
	}
	wg.Wait()
	// One CVE often has several advisory IDs (DSA, DLA, DEBIAN-CVE, the CVE itself): report it once.
	sort.Slice(out, func(i, j int) bool { return out[i].ID+out[i].CVE < out[j].ID+out[j].CVE })
	seen := map[string]bool{}
	var uniq []Exploit
	for _, e := range out {
		if !seen[e.CVE] {
			seen[e.CVE] = true
			uniq = append(uniq, e)
		}
	}
	return uniq, unchecked
}

// releaseCVEs are the CVEs of advisory id that apply to the host's release.
// A USN covers every Ubuntu release it fixed, and its aliases name CVEs only
// some of them have (USN-7980-1 names CVE-2025-11187, which OSV has for
// 25.10 and 26.04, not 24.04): of a USN, only the CVEs OSV also lists for
// this package, as UBUNTU-CVE-... or the CVE itself (ids, the package's
// advisories), are kept. A CVE of another release is never marked
// exploited on this host. Other advisories are per release already.
//
// unsure: the package has no CVE-named advisory to tell by, so none of the
// USN's CVEs is known to apply (nor kept: that would bring other releases'
// back); the caller says so.
func releaseCVEs(id string, cves, ids []string) (out []string, unsure bool) {
	if !strings.HasPrefix(id, "USN-") {
		return cves, false
	}
	has := map[string]bool{}
	for _, x := range ids {
		for _, c := range cveRe.FindAllString(strings.ToUpper(x), -1) {
			has[c] = true
		}
	}
	if len(has) == 0 {
		return nil, len(cves) > 0
	}
	for _, c := range cves {
		if has[c] {
			out = append(out, c)
		}
	}
	return out, false
}

// osvCVEs returns the CVEs an OSV advisory covers (aliases and upstream).
// osvCVEs is the CVEs an OSV id stands for; ok is false when OSV could not
// be asked (offline, rate limited), which is not "no CVE".
func osvCVEs(ctx context.Context, hc *http.Client, id string) ([]string, bool) {
	var v struct {
		Aliases  []string `json:"aliases"`
		Upstream []string `json:"upstream"`
	}
	if getJSON(ctx, hc, osvAPI+"/vulns/"+id, &v) != nil {
		return nil, false
	}
	return cveRe.FindAllString(strings.Join(append(v.Aliases, v.Upstream...), " "), -1), true
}

func upgradeHint(eco string) string {
	switch {
	case strings.HasPrefix(eco, "Debian"), strings.HasPrefix(eco, "Ubuntu"):
		return "apt-get update && apt-get upgrade"
	case strings.HasPrefix(eco, "Rocky"), strings.HasPrefix(eco, "AlmaLinux"), strings.HasPrefix(eco, "Red Hat"):
		return "dnf upgrade --security"
	case strings.HasPrefix(eco, "Alpine"):
		return "apk upgrade"
	}
	return ""
}

// installedPackages lists packages from hostenv's packages fact, named as
// the distribution's security feed names them (dpkg's source packages, apk
// origins, rpm names), duplicates dropped, order kept, and the feed: OSV
// (Debian, Ubuntu, Alpine, RHEL, Rocky, Alma, SUSE, openSUSE) or ALAS (Amazon
// Linux). eco names the distribution in the result.
func installedPackages(ctx context.Context) (string, hostenv.PatchFeed, []pkg, error) {
	eco, feed, set, _, err := installedSet(ctx)
	if err != nil {
		return "", feed, nil, err
	}
	pkgs, _, _, _ := pkgsOf(set.Items, feed.Kind == "osv" && bySourceRPM(feed.Ecosystems))
	return eco, feed, pkgs, nil
}

// pkgsOf names each item as the security feed does (dpkg's source
// package), one per name and version; installed counts them. With bySrc,
// an rpm package's source rpm (SrcRPM) is also looked up, at its
// version-release (SrcRPMVR) and the epoch of the installed packages built
// from it at that version-release: Rocky Linux's and SUSE's advisories in
// OSV may name only the source (AlmaLinux's name every binary package).
// srcQ are those lookups, to the installed packages built from each (the
// first three); one the same as an installed package's (name and version)
// is not added. unsure names the sources not looked up: no package
// of theirs at their version-release, or several epochs.
// debianKernelVersion is the form of the linux source's version (6.1.194-1,
// 6.12.12-1~bpo12+1), which Debian gives the signed kernel images too.
var debianKernelVersion = regexp.MustCompile(`^\d+\.\d+(\.\d+)?-\d+[0-9A-Za-z.+~]*$`)

// builtUsingRe is one Built-Using entry: a source package and the version
// built from ("grub2 (= 2.06-13+deb12u2)").
var builtUsingRe = regexp.MustCompile(`^([a-z0-9][a-z0-9.+-]+) \(= ([0-9][A-Za-z0-9.+~:-]*)\)$`)

// debianSigned is items with Debian's signed packages looked up by the
// source OSV's advisories name. A signed kernel image (source linux-signed-
// <arch>) as linux at its own version (6.1.194-1, linux's; its source's,
// 6.1.194+1, is the signing package's). Another signed package (grub's,
// shim's, fwupd's) as the one source and version its Built-Using names
// (grub-efi-amd64-signed 1+2.06+13+deb12u2: grub2 2.06-13+deb12u2), which
// is what was signed, whatever the unsigned packages installed are at; via
// names, for a source and version no unsigned package installed is at, the
// signed packages it was looked up for. A signed source's package whose
// Built-Using was read and is empty has no other source built in
// (shim-signed-common): looked up by its own source, as any package.
// unread names the signed packages not looked up, and why: a kernel image
// whose version is not of linux's form, a Built-Using not read (with the
// package's own why), or not one source and version; each name and
// version once (a package of several architectures).
func debianSigned(items []hostenv.Package) (out []hostenv.Package, via map[pkg]string, unread []string) {
	out = make([]hostenv.Package, len(items))
	copy(out, items)
	fromBU := map[int]bool{}
	said := map[pkg]bool{} // S-483-1: a package of several architectures said once
	say := func(p hostenv.Package, s string) {
		if k := (pkg{p.Name, p.Version}); !said[k] {
			said[k] = true
			unread = append(unread, s)
		}
	}
	for i, p := range out {
		switch {
		case strings.HasPrefix(p.Source, "linux-signed-") && debianKernelVersion.MatchString(p.Version):
			out[i].Source = "linux"
		case strings.HasPrefix(p.Source, "linux-signed-"):
			say(p, p.Name+" "+p.Version+" (source "+p.Source+")")
		case hostenv.SignedSource(sourceOf(p)): // its own name when the source is (grub-efi-amd64-signed)
			src := sourceOf(p)
			m := builtUsingRe.FindStringSubmatch(p.BuiltUsing)
			switch {
			case m != nil && !strings.HasSuffix(m[1], "-signed"):
				out[i].Source, out[i].Version = m[1], m[2]
				fromBU[i] = true
			case p.BuiltUsing != "":
				say(p, fmt.Sprintf("%s %s (source %s; Built-Using %q is not one source and version)", p.Name, p.Version, src, p.BuiltUsing))
			case p.BuiltUsingRead:
				// none: no other source built in (shim-signed-common, its
				// scripts): looked up by its own source, as any package
			case p.BuiltUsingWhy != "": // its own (N-483-1): its query's failure, no line, lines that differ
				say(p, fmt.Sprintf("%s %s (source %s; Built-Using not read: %s)", p.Name, p.Version, src, p.BuiltUsingWhy))
			default: // nothing said why (facts collected before it was)
				say(p, fmt.Sprintf("%s %s (source %s; Built-Using not read)", p.Name, p.Version, src))
			}
		}
	}
	unsigned := map[pkg]bool{} // what the packages not signed are looked up as
	for i, p := range out {
		if !fromBU[i] {
			unsigned[pkg{sourceOf(p), p.Version}] = true
		}
	}
	via = map[pkg]string{}
	for i, p := range out {
		if k := (pkg{p.Source, p.Version}); fromBU[i] && !unsigned[k] {
			via[k] = strings.TrimPrefix(via[k]+", "+items[i].Name+" (its Built-Using)", ", ")
		}
	}
	return out, via, unread
}

func pkgsOf(items []hostenv.Package, bySrc bool) (pkgs []pkg, installed int, srcQ map[pkg]string, unsure []string) {
	for _, p := range items {
		pkgs = append(pkgs, pkg{sourceOf(p), p.Version})
	}
	pkgs = uniq(pkgs)
	installed = len(pkgs)
	srcQ = map[pkg]string{}
	if !bySrc {
		return pkgs, installed, srcQ, nil
	}
	type srpm struct{ name, vr string }
	var order []srpm
	epochs := map[srpm]map[string]bool{}
	wanted := map[srpm]bool{}  // a package of it has another name
	via := map[srpm][]string{} // those packages
	for _, p := range items {
		if p.SrcRPMVR == "" {
			continue
		}
		k := srpm{p.SrcRPM, p.SrcRPMVR}
		if k.name == "" {
			k.name = p.Name
		}
		if epochs[k] == nil {
			epochs[k] = map[string]bool{}
			order = append(order, k)
		}
		if e, vr, ok := strings.Cut(p.Version, ":"); ok && vr == p.SrcRPMVR {
			epochs[k][e] = true
		}
		if p.SrcRPM != "" {
			wanted[k] = true
			if !slices.Contains(via[k], p.Name) {
				via[k] = append(via[k], p.Name)
			}
		}
	}
	have := map[pkg]bool{}
	for _, p := range pkgs {
		have[p] = true
	}
	for _, k := range order {
		if !wanted[k] {
			continue
		}
		if len(epochs[k]) != 1 {
			unsure = append(unsure, k.name+"-"+k.vr)
			continue
		}
		var e string
		for e = range epochs[k] {
		}
		q := pkg{k.name, e + ":" + k.vr}
		if !have[q] {
			pkgs = append(pkgs, q)
			v := via[k]
			if len(v) > 3 {
				v = append(v[:3:3], fmt.Sprintf("%d more", len(via[k])-3))
			}
			srcQ[q] = strings.Join(v, ", ")
		}
	}
	return uniq(pkgs), installed, srcQ, unsure
}

// bySourceRPM: the ecosystems whose advisories name source rpms only.
func bySourceRPM(ecos []string) bool {
	for _, e := range ecos {
		if strings.HasPrefix(e, "Rocky Linux:") || strings.HasPrefix(e, "SUSE:") || strings.HasPrefix(e, "openSUSE:") {
			return true
		}
	}
	return false
}

// installedSet is the package fact as collected: every item (several
// versions of one name, with their architecture) and the feed (with the
// amazon-linux-extras topics on Amazon Linux 2).
func installedSet(ctx context.Context) (string, hostenv.PatchFeed, hostenv.PackageSet, string, error) {
	_, osr := hostPlatform()
	id, ver := osr["ID"], osr["VERSION_ID"]
	feed := hostenv.PatchFeedFor(osr)
	if feed.Kind == "" {
		if id == "amzn" {
			if e := endOfSupportFor(osr); e != nil {
				return "", feed, hostenv.PackageSet{}, "", fmt.Errorf("cannot tell: %s ended %s on %s (%s) and has no security feed here", e.Release, e.What, e.Ended, e.Source)
			}
			return "", feed, hostenv.PackageSet{}, "", errors.New("cannot tell: Amazon Linux " + ver + " is past its end of life and has no security feed here")
		}
		if id == "rhel" || id == "centos" || id == "ol" {
			// No advisories read for them here: say so, never "nothing found".
			eol := ""
			if e := endOfSupportFor(osr); e != nil {
				eol = fmt.Sprintf("; %s ended %s on %s (%s)", e.Release, e.What, e.Ended, e.Source)
			}
			return "", feed, hostenv.PackageSet{}, "", errors.New("cannot tell: " + id + " " + ver + " has no security data source here, so its packages are not checked (Red Hat Enterprise Linux 7, 8 and 9, Rocky Linux, AlmaLinux and Oracle Linux 7 to 10 are)" + eol)
		}
		return "", feed, hostenv.PackageSet{}, "", errors.New("unsupported distribution for package_vulns: " + id + " " + ver)
	}
	eco := ""
	if len(feed.Ecosystems) > 0 {
		eco = feed.Ecosystems[0]
	}
	if feed.Kind == "alas" {
		eco = "Amazon Linux " + feed.Release
	}
	if feed.Kind == "elsa" {
		eco = "Oracle Linux " + feed.Release
	}
	set := linux.Packages(ctx, hostSource(), osr)
	if !set.Known() {
		cmd := map[string]string{"dpkg": "dpkg-query", "rpm": "rpm", "apk": "/lib/apk/db/installed"}[set.Value.Manager]
		if cmd == "" {
			cmd = "packages"
		}
		return "", feed, hostenv.PackageSet{}, "", fmt.Errorf("%s: %s", cmd, set.Detail)
	}
	if set.Value.Feed != nil {
		feed = *set.Value.Feed
	}
	if feed.NoSource != "" { // Oracle Linux: never "nothing found" for advisories not read
		return "", feed, hostenv.PackageSet{}, "", errors.New("cannot tell: Oracle Linux " + feed.Release + "'s advisories are not read: " + feed.NoSource)
	}
	partial := "" // what the package list itself could not read (e.g. amzn2-extras.repo)
	if set.Status == hostenv.StatusPartial {
		partial = set.Detail
	}
	if set.Value.SrcRPMUnread != "" && feed.Kind == "osv" && bySourceRPM(feed.Ecosystems) {
		partial = strings.TrimPrefix(partial+"; source package names not read ("+set.Value.SrcRPMUnread+"): a package whose advisories name its source package only is missed", "; ")
	}
	if set.Value.ModulesUnread != "" && (feed.Kind == "osv" && isRedHat(feed.Ecosystems) || feed.Kind == "elsa") {
		partial = strings.TrimPrefix(partial+"; module streams not read ("+set.Value.ModulesUnread+"): a package from a module is checked as if it were not, so its own stream's advisories are missed and the others' may be reported", "; ")
	}
	return eco, feed, set.Value, partial, nil
}

// thirdPartyOut names the packages that came from a repository other than
// the distribution's. OSV publishes the distribution's packages only, so
// these were compared as if the distribution had built them and matched
// nothing: that silence is not "no vulnerabilities", and says so.
func thirdPartyOut(out map[string]any, set hostenv.PackageSet, up []upstreamHit, why map[string]string) {
	type thirdParty struct {
		Package string `json:"package"`
		Version string `json:"version"`
		Origin  string `json:"origin"`
		FoundBy string `json:"found_by"`
		Why     string `json:"why,omitempty"` // a PHP or nginx package not compared with its upstream: why
	}
	compared := map[string]bool{}
	for _, h := range up {
		compared[h.Package] = true
	}
	var tp []thirdParty
	for _, it := range set.Items {
		if it.Origin != "" && !compared[it.Name] {
			tp = append(tp, thirdParty{it.Name, it.Version, it.Origin, it.OriginBy, why[it.Name]})
		}
	}
	if len(up) > 0 {
		out["third_party_upstream"] = up
	}
	if len(tp) > 0 {
		out["third_party_unchecked"] = tp
		out["third_party_note"] = fmt.Sprintf("%d package(s) came from other repositories than the distribution's; OSV does not cover them, so they were not checked against their own advisories", len(tp))
	}
	if len(set.ThirdParty) > 0 {
		out["third_party_repositories"] = set.ThirdParty
		if len(tp) == 0 {
			out["third_party_note"] = "third-party repositories are configured, but which packages they installed is unknown: those packages were checked as the distribution's own, and may not be covered"
		}
	}
	if len(set.OriginNotes) > 0 {
		out["origin_unread"] = set.OriginNotes
	}
}

func uniq(in []pkg) []pkg {
	seen := map[pkg]bool{}
	var out []pkg
	for _, p := range in {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func firstLine(s string, n int) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	return Cut(s, n)
}

func postJSON(ctx context.Context, hc *http.Client, url string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return doJSON(hc, req, out)
}

func getJSON(ctx context.Context, hc *http.Client, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	return doJSON(hc, req, out)
}

func doJSON(hc *http.Client, req *http.Request, out any) error {
	resp, err := hc.Do(req)
	if err != nil {
		return netfail.Wrap(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s: HTTP %d", req.URL.Host, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(netfail.Body(resp.Body)).Decode(out)
}
