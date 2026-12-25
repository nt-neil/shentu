package main

import (
	"bytes"
	"embed"
	"encoding/xml"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/nt-neil/shentu/rules"
)

//go:embed templates/*.html templates/site.css templates/watch.js templates/fonts templates/img
var tmplFS embed.FS

// Lang is one language of the site: where its pages go and its words.
type Lang struct {
	Code   string // "en", "zh-TW"
	Dir    string // "" or "zh-TW/"
	Root   string // the way back to the site root from its pages
	Other  string // the other language's path from here
	OtherN string // the other language's name
	T      map[string]string
}

// RuleView is a rule as the catalog shows it.
type RuleView struct {
	ID, CWE, Severity, Title, Fix, Class, Lang string
	Vulnerable, Safe                           string // one sample of each kind, secrets masked
	VulnNote, SafeNote                         string
	Frameworks                                 []string
}

// Group is the rules of one language and class.
type Group struct {
	Lang, Class string
	Rules       []RuleView
}

type page struct {
	L        Lang
	Page     string // the page's file name, for the navigation
	Base     string
	Rules    []RuleView
	Groups   []Group
	Langs    []string
	Classes  []string
	Routes   map[string][]string // language → frameworks with route models
	Releases []Release
	Latest   []Release
	Main     *Bench
	Holdout  *Bench
	TS       *Bench
	Attack   *AttackEval
	Count    int
	Repo     string // the public repository, for every link to the source
}

// repo is where Shentu's source, issues and releases are.
const repo = "https://github.com/twlucker/shentu"

var langNames = map[string]string{"php": "PHP", "python": "Python", "js": "JavaScript / TypeScript"}

func build(root, src, out, base string) error {
	rs, err := rules.Load()
	if err != nil {
		return err
	}
	routes, err := rules.LoadRoutes()
	if err != nil {
		return err
	}
	rels, err := parseChangelog(filepath.Join(root, "CHANGELOG.md"))
	if err != nil {
		return err
	}
	if err := fillReleases(rels, src, currentSnapshot(rs, routes)); err != nil {
		return err
	}
	zhPath := filepath.Join(root, "CHANGELOG.zh-TW.md")
	zhRels, err := parseChangelog(zhPath)
	if err != nil {
		return err
	}
	if zhRels, err = translate(rels, zhRels, zhPath); err != nil {
		return err
	}
	p := page{Base: base, Routes: map[string][]string{}, Count: len(rs), Repo: repo}
	for _, r := range rs {
		p.Rules = append(p.Rules, view(r))
	}
	sort.Slice(p.Rules, func(i, j int) bool {
		a, b := p.Rules[i], p.Rules[j]
		if a.Lang != b.Lang {
			return langOrder(a.Lang) < langOrder(b.Lang)
		}
		if a.Class != b.Class {
			return a.Class < b.Class
		}
		return a.ID < b.ID
	})
	seenL, seenC := map[string]bool{}, map[string]bool{}
	for _, r := range p.Rules {
		if n := len(p.Groups); n == 0 || p.Groups[n-1].Lang != r.Lang || p.Groups[n-1].Class != r.Class {
			p.Groups = append(p.Groups, Group{Lang: r.Lang, Class: r.Class})
		}
		g := &p.Groups[len(p.Groups)-1]
		g.Rules = append(g.Rules, r)
		if !seenL[r.Lang] {
			seenL[r.Lang] = true
			p.Langs = append(p.Langs, r.Lang)
		}
		if !seenC[r.Class] {
			seenC[r.Class] = true
			p.Classes = append(p.Classes, r.Class)
		}
	}
	sort.Strings(p.Classes)
	for _, r := range routes {
		if !contains(p.Routes[r.Lang], r.Framework) {
			p.Routes[r.Lang] = append(p.Routes[r.Lang], r.Framework)
		}
	}
	// The bench results shown are those of the newest release that has them.
	for _, r := range rels {
		dir := filepath.Join(src, "bench", r.Version)
		if p.Main, err = loadBench(filepath.Join(dir, "cves.md")); err != nil {
			return err
		}
		if p.Main == nil {
			continue
		}
		if p.Holdout, err = loadBench(filepath.Join(dir, "holdout.md")); err != nil {
			return err
		}
		if p.TS, err = loadBench(filepath.Join(dir, "cves-ts.md")); err != nil {
			return err
		}
		break
	}
	if p.Main == nil {
		return fmt.Errorf("no bench results in %s/bench", src)
	}
	if p.Attack, err = loadAttackEval(root); err != nil {
		return err
	}
	css, err := tmplFS.ReadFile("templates/site.css")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(out, "zh-TW"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "site.css"), css, 0o644); err != nil {
		return err
	}
	js, err := tmplFS.ReadFile("templates/watch.js")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "watch.js"), js, 0o644); err != nil {
		return err
	}
	// The display faces, subsets of Noto Serif TC (OFL) with their license,
	// and the guardian picture with its credits.
	assets := []string{"fonts/serif-light.woff2", "fonts/serif-black.woff2", "fonts/OFL.txt", "img/guardian-night.webp", "img/CREDITS.md"}
	// the scenes of the night-watch scroll, when they are there
	if scenes, err := tmplFS.ReadDir("templates/img/scroll"); err == nil {
		for _, e := range scenes {
			assets = append(assets, "img/scroll/"+e.Name())
		}
	}
	for _, f := range assets {
		b, err := tmplFS.ReadFile("templates/" + f)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(out, filepath.Dir(f)), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, f), b, 0o644); err != nil {
			return err
		}
	}
	// Pages served as files: no Jekyll processing on GitHub Pages.
	if err := os.WriteFile(filepath.Join(out, ".nojekyll"), nil, 0o644); err != nil {
		return err
	}
	for _, l := range languages() {
		for _, name := range []string{"index", "rules", "bench", "install", "releases"} {
			t, err := template.New("layout.html").Funcs(funcs(l)).ParseFS(tmplFS, "templates/layout.html", "templates/"+name+".html")
			if err != nil {
				return err
			}
			p.L, p.Page, p.Releases = l, name+".html", rels
			if l.Code == "zh-TW" {
				p.Releases = zhRels
			}
			p.Latest = p.Releases[:min(3, len(p.Releases))]
			var b bytes.Buffer
			if err := t.Execute(&b, p); err != nil {
				return fmt.Errorf("%s%s: %w", l.Dir, name, err)
			}
			if err := os.WriteFile(filepath.Join(out, l.Dir, name+".html"), b.Bytes(), 0o644); err != nil {
				return err
			}
		}
	}
	feed, err := atom(rels, base)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "feed.xml"), feed, 0o644)
}

func writeSnapshot(src, version string) error {
	if !verRe.MatchString(version) {
		return fmt.Errorf("version %q is not X.Y.Z", version)
	}
	rs, err := rules.Load()
	if err != nil {
		return err
	}
	routes, err := rules.LoadRoutes()
	if err != nil {
		return err
	}
	dir := filepath.Join(src, "rules-history")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, version+".txt"), []byte(currentSnapshot(rs, routes).text()), 0o644)
}

func langOrder(l string) int {
	return map[string]int{"php": 0, "python": 1, "js": 2}[l]
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func view(r rules.Rule) RuleView {
	v := RuleView{ID: r.ID, CWE: r.CWE, Severity: r.Severity, Title: r.Title, Fix: r.Fix, Class: r.Class, Lang: r.Lang, Frameworks: r.Frameworks}
	for _, s := range r.Samples {
		code := mask(strings.Trim(s.Code, "\n"))
		switch {
		case s.Kind == "vulnerable" && v.Vulnerable == "":
			v.Vulnerable, v.VulnNote = code, s.Note
		case s.Kind == "safe" && v.Safe == "":
			v.Safe, v.SafeNote = code, s.Note
		}
	}
	return v
}

var (
	// a rule's test placeholder for a secret, filled in at test time
	secretMark = regexp.MustCompile(`__SECRET__|__[A-Z]+_SECRET__`)
	// a long run of key-like characters in quotes: shown as an obvious fake
	keyLike  = regexp.MustCompile(`(["'])[A-Za-z0-9_\-+/=.]{20,}(["'])`)
	hasDigit = regexp.MustCompile(`[0-9]`)
	hasAlpha = regexp.MustCompile(`[A-Za-z]`)
)

// mask replaces anything in a sample that looks like a credential with a value
// that is obviously not one, so the published site holds no key, real or not.
func mask(code string) string {
	code = secretMark.ReplaceAllString(code, "EXAMPLE-NOT-A-SECRET")
	return keyLike.ReplaceAllStringFunc(code, func(m string) string {
		inner := m[1 : len(m)-1]
		if !hasDigit.MatchString(inner) || !hasAlpha.MatchString(inner) || strings.Contains(inner, "/") && !strings.ContainsAny(inner, "+=") {
			return m // a path, a word or a number, not a key
		}
		return m[:1] + "EXAMPLE-NOT-A-SECRET" + m[len(m)-1:]
	})
}

func funcs(l Lang) template.FuncMap {
	tr := func(k string) string { // as "t" below, for the river's label widths
		if s, ok := l.T[k]; ok {
			return s
		}
		return k
	}
	return template.FuncMap{
		"t": func(k string) string {
			if s, ok := l.T[k]; ok {
				return s
			}
			return k
		},
		// tf is t with numbers put in its %d and %s.
		"tf": func(k string, args ...any) string {
			if s, ok := l.T[k]; ok {
				return fmt.Sprintf(s, args...)
			}
			return k
		},
		"langName":  func(s string) string { return langNames[s] },
		"className": func(c string) string { return className(l, c) },
		"item":      item,
		"join":      strings.Join,
		"sub":       func(a, b int) int { return a - b },
		"seq":       func(n int) []int { return make([]int, n) },
		"div":       func(a, b int) int { return (a + b - 1) / b },
		"list":      func(s ...string) []string { return s },
		// the release history, oldest first, and how old each entry looks
		"rev": func(rs []Release) []Release {
			out := make([]Release, len(rs))
			for i, r := range rs {
				out[len(rs)-1-i] = r
			}
			return out
		},
		"age": func(i, n int) string {
			if n < 2 {
				return "0"
			}
			return fmt.Sprintf("%.2f", 1-float64(i)/float64(n-1))
		},
		// where a release sits along the river, in percent of its width
		"xpos": func(i, n int) string {
			if n < 2 {
				return "50"
			}
			return fmt.Sprintf("%.1f", 7+86*float64(i)/float64(n-1))
		},
		// from which river width each lamp's label has room (riverlabels.go)
		"labmin":   func(rs []Release) []int { return riverLabels(rs, tr) },
		"labsteps": func(rs []Release) []int { return labelSteps(riverLabels(rs, tr)) },
		"groups":   groups,
		"pct": func(a, b int) string {
			if b <= 0 {
				return "0%"
			}
			return fmt.Sprintf("%.1f%%", 100*float64(a)/float64(b))
		},
		// the words of the chronicle: founded, rules enshrined, restored, in progress
		"chron": func(r Release, first bool) string {
			switch {
			case first:
				return "hist.found"
			case r.Date == "":
				return "hist.pending"
			case len(r.Added) > 0:
				return "hist.add"
			}
			return "hist.mend"
		},
		"benchKind": benchKind,
		// the character on a severity's seal
		"seal": func(sev string) string {
			return map[string]string{"critical": "極", "high": "高", "medium": "中", "low": "低"}[sev]
		},
		"signed": func(n int) string {
			if n > 0 {
				return fmt.Sprintf("+%d", n)
			}
			return fmt.Sprint(n)
		},
	}
}

// benchKind sorts a bench summary row into its section: the total, the
// source of the cases, the package ecosystem or the vulnerability class.
func benchKind(group string) string {
	switch group {
	case "all":
		return "total"
	case "rule source", "independent":
		return "source"
	case "composer", "npm", "pypi", "wordpress-plugin", "go", "maven", "nuget", "rubygems", "crates.io":
		return "registry"
	}
	return "class"
}

// itemGroup is the lines of a release under one heading of the river.
type itemGroup struct {
	Key   string // the words of the heading: grp.reach, grp.sharp, grp.light, or a section's grp.fixed, grp.upgrade, grp.known
	Items []string
}

var (
	lightRe = regexp.MustCompile(`(?i)heap|cgroup|memory|workers|記憶體|並行`)
	sharpRe = regexp.MustCompile(`(?i)false positive|known issue|誤報|已知問題`)
	// cveRe: a line naming a CVE is about what Shentu sees, even when it
	// says "memory" or "workers" of the flaw (nginx's HTTP/2 crash).
	cveRe = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d+`)
)

// groups sorts a release's lines into what Shentu now sees (reach), how
// precisely (sharp) and how lightly it runs (light), for the river's card;
// the lines of a "###" section (fixes, upgrade notes, known issues) are a
// group of their own. Lines are sorted by their English text, so both
// languages group them alike.
func groups(r Release) []itemGroup {
	g := []itemGroup{{Key: "grp.reach"}, {Key: "grp.sharp"}, {Key: "grp.light"}, {Key: "grp.fixed"}, {Key: "grp.upgrade"}, {Key: "grp.known"}}
	section := map[string]int{"fixed": 3, "upgrade": 4, "known": 5}
	for i, it := range r.Items {
		en := it
		if i < len(r.English) {
			en = r.English[i]
		}
		k := 0
		switch {
		case i < len(r.Sections) && r.Sections[i] != "":
			k = section[r.Sections[i]]
		case lightRe.MatchString(en) && !cveRe.MatchString(en):
			k = 2
		case sharpRe.MatchString(en):
			k = 1
		}
		g[k].Items = append(g[k].Items, it)
	}
	out := g[:0]
	for _, x := range g {
		if len(x.Items) > 0 {
			out = append(out, x)
		}
	}
	return out
}

var codeRe = regexp.MustCompile("`([^`]+)`")

// cjkSpace is a space against full-width punctuation, which Chinese text
// never has (the code tags around it already keep it apart).
var cjkSpace = regexp.MustCompile(` +([，。、；：！？）」』])|([（「『，。、；：！？]) +`)

// linkRe is a Markdown link into the repository itself; other links stay text.
// A link inside a code span is never a link: item cuts code spans out first.
var linkRe = regexp.MustCompile(`\[([^\]` + "`" + `]+)\]\((` + regexp.QuoteMeta(repo) + `/[^()\s"<>]+)\)`)

// item renders a changelog line: text, with `code` in code tags and links
// into the repository as links.
func item(s string) template.HTML {
	s = cjkSpace.ReplaceAllString(s, "$1$2")
	var b strings.Builder
	last := 0
	for _, m := range codeRe.FindAllStringSubmatchIndex(s, -1) {
		b.WriteString(itemText(s[last:m[0]]))
		b.WriteString("<code>" + template.HTMLEscapeString(s[m[2]:m[3]]) + "</code>")
		last = m[1]
	}
	b.WriteString(itemText(s[last:]))
	return template.HTML(b.String())
}

func itemText(s string) string {
	var b strings.Builder
	last := 0
	for _, m := range linkRe.FindAllStringSubmatchIndex(s, -1) {
		if leavesPath(s[m[4]:m[5]]) {
			continue // stays text, written with what follows
		}
		b.WriteString(template.HTMLEscapeString(s[last:m[0]]))
		b.WriteString(`<a href="` + template.HTMLEscapeString(s[m[4]:m[5]]) + `">` + template.HTMLEscapeString(s[m[2]:m[3]]) + "</a>")
		last = m[1]
	}
	b.WriteString(template.HTMLEscapeString(s[last:]))
	return b.String()
}

// leavesPath reports a URL whose path could step out of the repository: a /..,
// an encoded dot (%2e, either case) or a backslash, which browsers read as a
// slash. Such a link stays text.
func leavesPath(u string) bool {
	l := strings.ToLower(u)
	return strings.Contains(l, "/..") || strings.Contains(l, "%2e") || strings.Contains(l, `\`)
}

// atom is the releases as an Atom feed, the released ones only.
func atom(rels []Release, base string) ([]byte, error) {
	type link struct {
		Href string `xml:"href,attr"`
		Rel  string `xml:"rel,attr,omitempty"`
	}
	type content struct {
		Type string `xml:"type,attr"`
		Body string `xml:",chardata"`
	}
	type entry struct {
		Title   string  `xml:"title"`
		ID      string  `xml:"id"`
		Updated string  `xml:"updated"`
		Link    link    `xml:"link"`
		Content content `xml:"content"`
	}
	type feed struct {
		XMLName xml.Name `xml:"http://www.w3.org/2005/Atom feed"`
		Title   string   `xml:"title"`
		ID      string   `xml:"id"`
		Updated string   `xml:"updated"`
		Links   []link   `xml:"link"`
		Author  struct {
			Name string `xml:"name"`
		} `xml:"author"`
		Entries []entry `xml:"entry"`
	}
	f := feed{Title: "Shentu releases", ID: base + "feed.xml", Links: []link{{Href: base + "feed.xml", Rel: "self"}, {Href: base + "releases.html"}}}
	f.Author.Name = "Shentu"
	for _, r := range rels {
		if r.Date == "" {
			continue
		}
		if f.Updated == "" {
			f.Updated = r.Date + "T00:00:00Z"
		}
		var b strings.Builder
		b.WriteString("<ul>")
		for _, it := range r.Items {
			b.WriteString("<li>" + string(item(it)) + "</li>")
		}
		b.WriteString("</ul>")
		if len(r.Added) > 0 || len(r.Removed) > 0 {
			fmt.Fprintf(&b, "<p>Rules: %d added, %d removed.</p>", len(r.Added), len(r.Removed))
		}
		f.Entries = append(f.Entries, entry{Title: "Shentu v" + r.Version, ID: base + "releases.html#v" + r.Version,
			Updated: r.Date + "T00:00:00Z", Link: link{Href: base + "releases.html#v" + r.Version}, Content: content{Type: "html", Body: b.String()}})
	}
	if f.Updated == "" {
		return nil, fmt.Errorf("CHANGELOG.md has no dated release for the feed")
	}
	out, err := xml.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(out, '\n')...), nil
}
