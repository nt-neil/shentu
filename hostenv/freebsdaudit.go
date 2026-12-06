package hostenv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// VuXMLPath is the FreeBSD vulnerability database pkg audit reads; pkg
// audit -F (periodic's daily security run) fetches it.
const VuXMLPath = "/var/db/pkg/vuln.xml"

// VuXMLMaxAge is how old the database may be before pkg audit's answer is
// not taken: a stale database misses every advisory published since.
const VuXMLMaxAge = 7 * 24 * time.Hour

var pkgAuditArgv = []string{FreeBSDPkg, "audit", "--raw=json-compact"}

// Audit is pkg audit's answer: how many packages it checked (pkg query's
// list), against a database of DBTime, and the vulnerable ones.
type Audit struct {
	Checked int
	DBTime  time.Time
	Vulns   []AuditVuln
}

// AuditVuln is one installed package's VuXML entries.
type AuditVuln struct {
	Package, Version string
	IDs              []string            // VuXML ids (the vid of each entry)
	CVEs             map[string][]string // an id's CVEs
}

var (
	vuxmlIDRe = regexp.MustCompile(`vuxml\.freebsd\.org/freebsd/([0-9a-f-]{36})\.html`)
	auditCVE  = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
)

// FreeBSDAudit runs pkg audit against the installed packages. Anything
// that keeps its answer from being taken whole is an error, never "no
// vulnerabilities": pkg missing, the database missing or older than
// VuXMLMaxAge, pkg failing, or output not understood.
func FreeBSDAudit(ctx context.Context, src Source) (Audit, error) {
	var a Audit
	if !exists(src, FreeBSDPkg) {
		return a, errors.New("pkg is not installed")
	}
	st, err := Stat(src, VuXMLPath)
	if err != nil {
		return a, fmt.Errorf("the vulnerability database %s could not be read (run pkg audit -F): %w", VuXMLPath, err)
	}
	a.DBTime = st.ModTime
	if age := src.Info().RecordedAt.Sub(st.ModTime); age > VuXMLMaxAge {
		return a, fmt.Errorf("the vulnerability database %s is %d days old (run pkg audit -F; periodic's daily security run keeps it fresh)", VuXMLPath, int(age.Hours()/24))
	}
	r, err := RunUnmasked(ctx, src, pkgAuditArgv)
	if err != nil {
		return a, fmt.Errorf("pkg audit: %w", err)
	}
	if r.ExitCode != 0 && r.ExitCode != 1 { // 1: vulnerable packages found
		return a, fmt.Errorf("pkg audit: %w", cmdErr(nil, r))
	}
	// As the FreeBSD 14.5 runner answered (pkg 2.x): pkg_count is the
	// number of vulnerable packages, each with issue_count entries; it
	// names no count of packages checked, which pkg query gives.
	var raw struct {
		PkgCount *int `json:"pkg_count"`
		Packages map[string]struct {
			Version    string            `json:"version"`
			IssueCount *int              `json:"issue_count"`
			Issues     []json.RawMessage `json:"issues"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(r.Stdout, &raw); err != nil || raw.PkgCount == nil {
		return a, fmt.Errorf("pkg audit's answer was not understood (%v)", err)
	}
	if *raw.PkgCount != len(raw.Packages) || (*raw.PkgCount > 0) != (r.ExitCode == 1) {
		return a, fmt.Errorf("pkg audit's answer does not add up: %d vulnerable, %d listed, exit %d", *raw.PkgCount, len(raw.Packages), r.ExitCode)
	}
	installed := FreeBSDCollector{}.Packages(ctx, src)
	if installed.Status != StatusOK {
		return a, fmt.Errorf("the installed packages could not be listed: %s", installed.Detail)
	}
	a.Checked = len(installed.Value.Items)
	for name, p := range raw.Packages {
		if p.IssueCount == nil || *p.IssueCount != len(p.Issues) {
			return a, fmt.Errorf("pkg audit's answer does not add up for %s: issue_count and its entries differ", name)
		}
		v := AuditVuln{Package: name, Version: p.Version, CVEs: map[string][]string{}}
		for _, is := range p.Issues {
			text := strings.ToLower(string(is))
			m := vuxmlIDRe.FindStringSubmatch(text)
			if m == nil {
				return a, fmt.Errorf("pkg audit: an entry for %s names no VuXML id", name)
			}
			v.IDs = append(v.IDs, m[1])
			cves := auditCVE.FindAllString(strings.ToUpper(text), -1)
			slices.Sort(cves)
			v.CVEs[m[1]] = slices.Compact(cves)
		}
		if p.Version == "" || len(v.IDs) == 0 {
			return a, fmt.Errorf("pkg audit: %s is listed without a version or an entry", name)
		}
		a.Vulns = append(a.Vulns, v)
	}
	slices.SortFunc(a.Vulns, func(x, y AuditVuln) int { return strings.Compare(x.Package, y.Package) })
	return a, nil
}
