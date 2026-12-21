package tools

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/nt-neil/shentu/detect"
	"github.com/nt-neil/shentu/hostenv"
)

// Third-party packages compared with their upstream's advisories (plan
// cd58fb, PR-B). OSV publishes the distributions' advisories only, so PHP
// from deb.sury.org, the ondrej PPA or Remi's repository, and nginx from
// nginx.org, matched nothing there. For these two the upstream versions are
// known here (php.net's of 2026-11-19 and 2026-12-17 and nginx.org's of
// 2026-11-18, 2026-11-23 and 2026-12-09, the tables of the
// PHP and nginx checks): a third-party package of them is compared with
// those, and a CVE its changelog names (a backported fix) is not reported.
// The package scan's own OSV results are kept: an outdated build can be
// older than the distribution's fix, and OSV then says so rightly.

// upstreamHit is a third-party package compared with its upstream.
type upstreamHit struct {
	Package    string   `json:"package"`
	Source     string   `json:"source"` // the source package, as OSV is asked (php8.3 for php8.3-fpm)
	Version    string   `json:"version"`
	Origin     string   `json:"origin"`
	Upstream   string   `json:"upstream"` // php or nginx
	Affected   []string `json:"affected,omitempty"`
	Fixed      string   `json:"fixed,omitempty"`
	Backported []string `json:"backported,omitempty"` // in the range, named in the package's changelog
	AsOf       string   `json:"as_of"`                // the tables' date: CVEs published since are not known
}

// upstreamAsOf is the date of the PHP and nginx checks' tables.
const upstreamAsOf = "2026-12-17"

// newerThanTables: a version past the newest release the tables know (PHP
// 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1; nginx 1.30.9, 1.31.11) may have CVEs
// published since; it is not compared, never "none affected".
var newerThanTables = "newer than the " + upstreamAsOf + " tables: CVEs published since are not known here"

func phpNewer(v [3]int) bool {
	newest := 0
	for m := range phpLatest {
		newest = max(newest, m)
	}
	return v[0] > 8 || v[1] > newest || v[2] > phpLatest[v[1]]
}

func nginxNewer(v [3]int) bool {
	return v[0] > 1 || v[1] > 31 || v[1] == 31 && v[2] > nginxLatest.mainline || v[1] == 30 && v[2] > nginxLatest.stable
}

// phpSAPIPackage: Debian's and sury's php8.3-cli, -fpm, -cgi and
// libapache2-mod-php8.3; Remi's php83-php-cli...; Remi's modular php-cli.
var phpSAPIPackage = regexp.MustCompile(`^(?:php\d\.\d-(cli|fpm|cgi)|libapache2-mod-php\d\.\d|php\d\d-php-(cli|fpm|cgi)|php-(cli|fpm|cgi))(?::[a-z0-9]+)?$`)

// upstreamCompare compares the set's third-party PHP and nginx packages
// with their upstream. why names, for a third-party package of them that
// could not be compared, the reason; the other third-party packages are
// neither in hits nor in why.
func upstreamCompare(ctx context.Context, set hostenv.PackageSet) (hits []upstreamHit, why map[string]string) {
	why = map[string]string{}
	for _, it := range set.Items {
		if it.Origin == "" {
			continue
		}
		h := upstreamHit{Package: it.Name, Source: sourceOf(it), Version: it.Version, Origin: it.Origin, AsOf: upstreamAsOf}
		var ids []string
		switch m := phpSAPIPackage.FindStringSubmatch(it.Name); {
		case m != nil:
			h.Upstream = "php"
			v, ok := phpRelease(it.Version)
			switch {
			case !ok:
				why[it.Name] = "the PHP version could not be read"
				continue
			case phpEOL(v) && phpFixedIn(v, phpFPMCVEs, phpStatusCVE, phpCGICVE, phpOtherCVEs, phpOther1217CVEs, phpApacheCVEs) == 0:
				// An ended branch behind its last release (8.2 before 8.2.37) is
				// still compared: the CVEs that release fixed are open on it.
				why[it.Name] = fmt.Sprintf("PHP %d.%d is a branch php.net no longer fixes", v[0], v[1])
				continue
			case phpNewer(v):
				why[it.Name] = newerThanTables
				continue
			}
			sapi := m[1] + m[2] + m[3] // "" for mod_php: the engine only
			lists := [][]phpCVE{phpOtherCVEs, phpOther1217CVEs}
			switch sapi {
			case "fpm":
				lists = append(lists, phpFPMCVEs, phpStatusCVE)
			case "cgi":
				lists = append(lists, phpCGICVE)
			case "":
				lists = append(lists, phpApacheCVEs)
			}
			for _, l := range lists {
				ids = append(ids, phpAffected(v, l)...)
			}
			if len(ids) > 0 {
				h.Fixed = fmt.Sprintf("%d.%d.%d", v[0], v[1], phpFixedIn(v, lists...))
			}
		case strings.TrimSuffix(it.Name, ":"+archOf(it.Name)) == "nginx":
			h.Upstream = "nginx"
			v, ok := nginxRelease(it.Version)
			if !ok {
				why[it.Name] = "the nginx version could not be read"
				continue
			}
			if nginxNewer(v) {
				why[it.Name] = newerThanTables
				continue
			}
			var fix nginxFix // the release that fixes all of them
			for _, c := range slices.Concat(nginxH2CVEs, nginxTLS13CVE, nginxMailCVE, nginxSubreqCVE, nginxQUICOCSPCVE, nginxOtherCVEs) {
				if len(nginxAffected(it.Version, []nginxCVE{c})) > 0 {
					ids = append(ids, c.id)
					fix = nginxFix{max(fix.mainline, c.fix.mainline), max(fix.stable, c.fix.stable)}
				}
			}
			if len(ids) > 0 {
				h.Fixed = fmt.Sprintf("1.31.%d", fix.mainline)
				if v[0] == 1 && v[1] <= 30 {
					h.Fixed = fmt.Sprintf("1.30.%d", fix.stable)
				}
			}
		default:
			continue
		}
		if len(ids) > 0 {
			cl := upstreamChangelog(ctx, it.Name, set.Manager)
			for _, id := range ids {
				if mentionsCVE(cl, id) {
					h.Backported = append(h.Backported, id)
				} else {
					h.Affected = append(h.Affected, id)
				}
			}
		}
		hits = append(hits, h)
	}
	return hits, why
}

// archOf is the ":arm64" of a multiarch package name, "" for none.
func archOf(name string) string {
	if _, a, ok := strings.Cut(name, ":"); ok {
		return a
	}
	return ""
}

// upstreamChangelog is a package's changelog on the host read: Debian's
// changelog.Debian.gz, or rpm's.
func upstreamChangelog(ctx context.Context, name, manager string) string {
	name, _, _ = strings.Cut(name, ":")
	switch manager {
	case "dpkg":
		if b, err := hostenv.ReadFileMax(hostSource(), "/usr/share/doc/"+name+"/changelog.Debian.gz", 16<<20); err == nil {
			if z, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
				text, _ := io.ReadAll(io.LimitReader(z, 16<<20))
				return string(text)
			}
		}
	case "rpm":
		if out, err := phpRun(ctx, hostenv.RPMChangelogArgv(name)); err == nil {
			return string(out)
		}
	}
	return ""
}

// upstreamSurface is the vulnerability surface's entries of hits: one per
// CVE, in the upstream's ecosystem, marked KEV from kev (nil: unknown).
func upstreamSurface(hits []upstreamHit, kev map[string]kevEntry) []detect.PackageVuln {
	var out []detect.PackageVuln
	for _, h := range hits {
		for _, id := range h.Affected {
			v := detect.PackageVuln{Source: "os", Ecosystem: "upstream:" + h.Upstream, Package: h.Package, Version: h.Version,
				ID: id, CVE: id, CVEs: []string{id}, Fixed: h.Fixed}
			if e, ok := kev[id]; ok {
				v.KEV, v.KEVSince, v.KEVCVE = true, e.Added, id
			}
			out = append(out, v)
		}
	}
	return out
}

// sourceOf is the name OSV is asked about: dpkg's source package when it
// differs, else the package's own.
func sourceOf(p hostenv.Package) string {
	if p.Source != "" {
		return p.Source
	}
	return p.Name
}

// srcCVE is one CVE of one source package.
type srcCVE struct{ src, cve string }

// upstreamSources are the hits' affected CVEs by source package and CVE, in
// the hits' order, with the binaries each is found in.
type upstreamSources struct {
	order    []srcCVE
	binaries map[srcCVE][]string
	version  map[string]string // source -> the version of its first affected binary
	sources  map[string]bool
}

func upstreamBySource(hits []upstreamHit) upstreamSources {
	u := upstreamSources{binaries: map[srcCVE][]string{}, version: map[string]string{}, sources: map[string]bool{}}
	for _, h := range hits {
		for _, id := range h.Affected {
			k := srcCVE{h.Source, id}
			if _, ok := u.binaries[k]; !ok {
				u.order = append(u.order, k)
			}
			u.binaries[k] = append(u.binaries[k], h.Package)
			if _, ok := u.version[h.Source]; !ok {
				u.version[h.Source] = h.Version
			}
			u.sources[h.Source] = true
		}
	}
	return u
}
