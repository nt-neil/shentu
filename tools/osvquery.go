package tools

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// Every query to OSV by name and version goes through here. What a lock
// file, a METADATA or a package database gives as a name or version is
// whatever its writer put there, and OSV (measured 2026-12-22) fails a
// whole batch for one empty name (HTTP 400) or one of 2048 characters (HTTP
// 500), and matches a version it cannot parse (a git URL, dev-master) to
// advisories that say nothing of it.

// osvMaxName is the longest name asked about: 1500 characters still get an
// answer.
const osvMaxName, osvMaxVersion = 1024, 256

// osvForm is what an ecosystem's names and versions look like.
type osvForm struct{ name, version *regexp.Regexp }

var osvForms = map[string]osvForm{
	// Names: validate-npm-package-name's rules for packages already published
	// (capitals and !~*'() too). Versions: semver.
	"npm": {regexp.MustCompile(`^(@[A-Za-z0-9_.!~*'()-]+/[A-Za-z0-9_!~*'()-][A-Za-z0-9_.!~*'()-]*|[A-Za-z0-9!~*'()][A-Za-z0-9_.!~*'()-]*)$`),
		regexp.MustCompile(`^v?\d+\.\d+\.\d+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)},
	// packaging.python.org, name normalization; pypa/packaging's
	// VERSION_PATTERN (PEP 440), epoch and local version included.
	"PyPI": {regexp.MustCompile(`(?i)^([A-Z0-9]|[A-Z0-9][A-Z0-9._-]*[A-Z0-9])$`),
		regexp.MustCompile(`(?i)^v?(\d+!)?\d+(\.\d+)*([._-]?(alpha|a|beta|b|preview|pre|c|rc)[._-]?\d*)?(-\d+|[._-]?(post|rev|r)[._-]?\d*)?([._-]?dev[._-]?\d*)?(\+[a-z0-9]+([._-][a-z0-9]+)*)?$`)},
	// golang.org/x/mod's module.CheckPath and semver.IsValid; pseudo-versions
	// and +incompatible are of that form.
	"Go": {regexp.MustCompile(`^[a-z0-9.][a-z0-9.-]*\.[a-z0-9.-]*[a-z0-9-](/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*$`),
		regexp.MustCompile(`^v(0|[1-9]\d*)(\.(0|[1-9]\d*)(\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?)?)?$`)},
	// composer/semver's VersionParser: classical and date versions with a
	// stability. A branch (dev-master, 2.x-dev) is no version to compare.
	"Packagist": {regexp.MustCompile(`(?i)^[a-z0-9]([_.-]*[a-z0-9]+)*/[a-z0-9]([_.-]*[a-z0-9]+)*$`),
		regexp.MustCompile(`(?i)^v?(\d{1,5}(\.\d+){0,3}|\d{4}([.:-]?\d{2}){1,6}([.:-]?\d{1,3}){0,2})[._-]?((stable|beta|b|rc|alpha|a|patch|pl|p)([.-]?\d+)*)?([.-]?dev)?(\+\S+)?$`)},
	// Gem::Specification's name and Gem::Version's patterns.
	"RubyGems": {regexp.MustCompile(`^[a-zA-Z0-9._-]+$`),
		regexp.MustCompile(`^[0-9]+(\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)},
}

// osvOSForm is for the distributions' ecosystems: the characters dpkg, rpm
// (with its macros' %{}) and apk write in a name and version.
var osvOSForm = osvForm{regexp.MustCompile(`^[A-Za-z0-9._+%{}:-]+$`), regexp.MustCompile(`^[A-Za-z0-9._+%{}:~^-]*[0-9][A-Za-z0-9._+%{}:~^-]*$`)}

// osvAskable reports whether a name and version can be asked about.
func osvAskable(eco string, p pkg) bool {
	f, ok := osvForms[eco]
	if !ok {
		f = osvOSForm
	}
	return len(p.Name) <= osvMaxName && len(p.Version) <= osvMaxVersion && f.name.MatchString(p.Name) && f.version.MatchString(p.Version)
}

// osvSplit keeps the packages that can be asked about; odd is how many
// cannot, to be said as not checked.
func osvSplit(eco string, pkgs []pkg) (ok []pkg, odd int) {
	for _, p := range pkgs {
		if osvAskable(eco, p) {
			ok = append(ok, p)
		}
	}
	return ok, len(pkgs) - len(ok)
}

// osvAsker asks OSV about packages. One serves a whole check: what it may
// spend on finding the packages OSV refuses is bounded for all of it.
type osvAsker struct {
	hc    *http.Client
	extra int  // requests spent on narrowing a refused batch
	ok    bool // some query was answered
	down  bool // osvMaxBlind requests in a row had no answer: OSV itself fails
}

const (
	osvBatchSize = 500
	osvMaxExtra  = 200 // for one check; one refused package of 500 takes 18
	osvMaxBlind  = 20  // without an answer to any part, it is OSV that fails
)

// osvFound is what OSV knows of the packages asked about.
type osvFound struct {
	ids     [][]string // advisories, by package
	refused []pkg      // OSV gives no answer about these
	cut     []pkg      // OSV had more advisories for these than were read
}

type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

type osvAnswer struct {
	Vulns []struct {
		ID string `json:"id"`
	} `json:"vulns"`
	NextPageToken string `json:"next_page_token"`
	refused       bool
}

// lookup asks about pkgs in one ecosystem; version spells a version the
// way its records do (nil: as it is). OSV gives the advisories in pages:
// the rest are asked for by next_page_token until none is left.
func (a *osvAsker) lookup(ctx context.Context, eco string, pkgs []pkg, version func(string) string) (osvFound, error) {
	out := osvFound{ids: make([][]string, len(pkgs))}
	for start := 0; start < len(pkgs); start += osvBatchSize {
		chunk := pkgs[start:min(start+osvBatchSize, len(pkgs))]
		qs, idx := make([]osvQuery, len(chunk)), make([]int, len(chunk))
		for i, p := range chunk {
			qs[i].Package.Name, qs[i].Package.Ecosystem, qs[i].Version = p.Name, eco, p.Version
			if version != nil {
				qs[i].Version = version(p.Version)
			}
			idx[i] = start + i // query -> its package
		}
		for page := 0; len(qs) > 0; page++ {
			if page == osvMaxPages {
				for _, i := range idx {
					out.cut = append(out.cut, pkgs[i])
				}
				break
			}
			answers, err := a.batch(ctx, qs)
			if err != nil {
				return out, err
			}
			var nqs []osvQuery
			var nidx []int
			for i, r := range answers {
				p := idx[i]
				switch {
				case r.refused && page == 0:
					out.refused = append(out.refused, pkgs[p])
				case r.refused:
					out.cut = append(out.cut, pkgs[p])
				}
				for _, v := range r.Vulns {
					out.ids[p] = append(out.ids[p], v.ID)
				}
				if r.NextPageToken != "" {
					q := qs[i]
					q.PageToken = r.NextPageToken
					nqs, nidx = append(nqs, q), append(nidx, p)
				}
			}
			qs, idx = nqs, nidx
		}
	}
	return out, nil
}

// batch asks one batch. When OSV refuses it as a whole, it is halved until
// the packages it refuses are alone; when nothing of it gets an answer, the
// batch's error is returned.
func (a *osvAsker) batch(ctx context.Context, qs []osvQuery) ([]osvAnswer, error) {
	answers, err := a.post(ctx, qs)
	if err == nil || a.down || !osvRefusal(err) {
		a.ok = a.ok || err == nil
		return answers, err
	}
	answered, blind, short := false, 0, false // short: the extra requests ran out
	var narrow func(qs []osvQuery) ([]osvAnswer, error)
	narrow = func(qs []osvQuery) ([]osvAnswer, error) { // qs together is refused
		out := make([]osvAnswer, 0, len(qs))
		if len(qs) > 1 {
			for _, half := range [][]osvQuery{qs[:len(qs)/2], qs[len(qs)/2:]} {
				if short = short || a.extra >= osvMaxExtra; short || !answered && blind >= osvMaxBlind {
					break
				}
				a.extra++
				got, err := a.post(ctx, half)
				switch {
				case err == nil:
					answered, a.ok = true, true
				case !osvRefusal(err):
					return nil, err
				default:
					blind++
					if got, err = narrow(half); err != nil {
						return nil, err
					}
				}
				out = append(out, got...)
			}
		}
		for len(out) < len(qs) { // alone, or not narrowed further
			out = append(out, osvAnswer{refused: true})
		}
		return out, nil
	}
	answers, nerr := narrow(qs)
	if nerr != nil {
		return nil, nerr
	}
	// Nothing here answered: OSV fails, not these packages. But once the extra
	// requests ran out that was not found out, and an OSV that answered before
	// is not down: these are said as not checked, what was found is kept.
	if !answered && !(short && a.ok) {
		a.down = blind >= osvMaxBlind
		return nil, err
	}
	return answers, nil
}

// osvRefusal reports an answer that a query in the batch may have caused:
// not a network failure, a limit or a server that is away.
func osvRefusal(err error) bool {
	var h *httpStatusError
	return errors.As(err, &h) && (h.code == http.StatusBadRequest || h.code == http.StatusRequestEntityTooLarge || h.code == http.StatusInternalServerError)
}

func (a *osvAsker) post(ctx context.Context, qs []osvQuery) ([]osvAnswer, error) {
	var resp struct {
		Results []osvAnswer `json:"results"`
	}
	if err := postJSON(ctx, a.hc, osvAPI+"/querybatch", map[string]any{"queries": qs}, &resp); err != nil {
		return nil, err
	}
	if len(resp.Results) != len(qs) { // answers are told apart by their place only
		return nil, fmt.Errorf("OSV answered %d of %d queries", len(resp.Results), len(qs))
	}
	return resp.Results, nil
}

// pkgNames lists packages for a note, cut after ten. Their names have
// passed osvAskable.
func pkgNames(ps []pkg) string {
	seen := map[string]bool{}
	var l []string
	for _, p := range ps {
		if !seen[p.Name] {
			seen[p.Name] = true
			l = append(l, p.Name)
		}
	}
	sort.Strings(l)
	if len(l) > 10 {
		return strings.Join(l[:10], ", ") + fmt.Sprintf(" (+%d)", len(l)-10)
	}
	return strings.Join(l, ", ")
}
