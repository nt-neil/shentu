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

// VuXMLMinSize is the least a whole database weighs: the one recorded on
// the runner (FreeBSD 14.5, December 2026) is 10.6 MB.
const VuXMLMinSize = 1 << 20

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
	vuxmlIDRe = regexp.MustCompile(`^https://vuxml\.freebsd\.org/freebsd/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.html$`)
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
	// A database that is not a plain file, too small to be one, or dated
	// ahead of the host's clock is not taken (S-392-1): pkg might answer
	// "nothing vulnerable" from it.
	switch {
	case !st.Mode.IsRegular():
		return a, fmt.Errorf("the vulnerability database %s is not a regular file (run pkg audit -F)", VuXMLPath)
	case st.Size < VuXMLMinSize:
		return a, fmt.Errorf("the vulnerability database %s is %d bytes, too small to be whole (run pkg audit -F)", VuXMLPath, st.Size)
	case st.ModTime.After(src.Info().RecordedAt.Add(24 * time.Hour)):
		return a, fmt.Errorf("the vulnerability database %s is dated %s, ahead of this host's clock", VuXMLPath, st.ModTime.UTC().Format("2006-01-02 15:04 UTC"))
	}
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
	if !JSONUniqueKeys(r.Stdout) { // a repeated pkg_count or package: only the last would be read (N-392-2)
		return a, errors.New("pkg audit's answer was not understood (a name repeated in an object)")
	}
	if err := auditKnownKeys(r.Stdout); err != nil {
		return a, fmt.Errorf("pkg audit's answer was not understood (%v)", err)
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
			var issue struct {
				URL string `json:"url"`
			}
			if err := json.Unmarshal(is, &issue); err != nil {
				return a, fmt.Errorf("pkg audit: an entry for %s was not understood", name)
			}
			text := strings.ToLower(string(is))
			m := vuxmlIDRe.FindStringSubmatch(strings.ToLower(issue.URL)) // the id from url alone (S-392-2)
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

// The names pkg audit writes, as the runner answered. encoding/json
// matches a name in any case ("PKG_COUNT" fills pkg_count) and skips
// unknown ones: a name outside these, in any case, is not understood
// (S-392-5), so a changed format says it cannot tell.
var (
	auditTopKeys   = []string{"pkg_count", "packages"}
	auditPkgKeys   = []string{"version", "issue_count", "issues", "reverse dependencies"}
	auditIssueKeys = []string{"Affected versions", "description", "cve", "url"}
)

func auditKnownKeys(b []byte) error {
	known := func(raw json.RawMessage, names []string, where string) (map[string]json.RawMessage, error) {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("%s: %v", where, err)
		}
		for k := range m {
			if !slices.Contains(names, k) {
				return nil, fmt.Errorf("%s: unknown name %q", where, k)
			}
		}
		return m, nil
	}
	top, err := known(b, auditTopKeys, "the answer")
	if err != nil || top["packages"] == nil {
		return err
	}
	var pkgs map[string]json.RawMessage
	if err := json.Unmarshal(top["packages"], &pkgs); err != nil {
		return fmt.Errorf("packages: %v", err)
	}
	for name, raw := range pkgs {
		p, err := known(raw, auditPkgKeys, name)
		if err != nil {
			return err
		}
		if p["issues"] == nil {
			continue
		}
		var issues []json.RawMessage
		if err := json.Unmarshal(p["issues"], &issues); err != nil {
			return fmt.Errorf("%s: issues: %v", name, err)
		}
		for _, is := range issues {
			if _, err := known(is, auditIssueKeys, name+": an issue"); err != nil {
				return err
			}
		}
	}
	return nil
}
