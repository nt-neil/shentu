package hostenv

import (
	"context"
	"encoding/json"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// auditHost is freebsdHost with stat, for the database's age.
type auditHost struct {
	*fakeHost
	st map[string]FileStat
}

func (h auditHost) Stat(p string) (FileStat, error) {
	if s, ok := h.st[p]; ok {
		return s, nil
	}
	return FileStat{}, &fs.PathError{Op: "stat", Path: p, Err: fs.ErrNotExist}
}

// The shape the FreeBSD 14.5 runner's pkg audit answered (the recorded
// fixture); the entries here are written for the test.
const auditOneVuln = `{"pkg_count":1,"packages":{"curl":{"version":"7.80.0","issue_count":2,"issues":[` +
	`{"Affected versions":["curl<8.4.0"],"description":"curl -- SOCKS5 heap buffer overflow","cve":["CVE-2023-38545","CVE-2023-38546"],"url":"https://vuxml.FreeBSD.org/freebsd/d6c19e8c-6806-11ee-9464-b42e991fc52e.html"},` +
	`{"Affected versions":["curl<8.0.0"],"description":"curl -- multiple vulnerabilities","url":"https://vuxml.FreeBSD.org/freebsd/0f8c4d3e-c3a2-11ed-9a4c-e34d5d4e8d79.html"}]}}}`

func TestFreeBSDAudit(t *testing.T) {
	fresh := FileStat{Mode: 0o444, Size: 10683868, ModTime: time.Date(2026, 11, 11, 3, 0, 0, 0, time.UTC)} // a day before recordedAt; the runner's size
	with := func(f func(*FileStat)) *FileStat { st := fresh; f(&st); return &st }
	for name, c := range map[string]struct {
		db      *FileStat
		out     string
		exit    int
		noPkg   bool
		noQuery bool
		want    string // error text; "" for a good answer
		vulns   int
		cves    int
	}{
		"one vulnerable": {db: &fresh, out: auditOneVuln, exit: 1, vulns: 1, cves: 2},
		"none":           {db: &fresh, out: `{"pkg_count":0}`, exit: 0},
		"no database":    {out: auditOneVuln, exit: 1, want: "could not be read"},
		"stale database": {db: with(func(s *FileStat) { s.ModTime = s.ModTime.Add(-8 * 24 * time.Hour) }), out: auditOneVuln, exit: 1, want: "days old"},
		// S-392-1: a database pkg might read as "nothing vulnerable"
		"dated in the future": {db: with(func(s *FileStat) { s.ModTime = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) }), out: `{"pkg_count":0}`, want: "ahead of this host's clock"},
		"empty database":      {db: with(func(s *FileStat) { s.Size = 0 }), out: `{"pkg_count":0}`, want: "too small"},
		"database a folder":   {db: with(func(s *FileStat) { s.Mode = fs.ModeDir | 0o755; s.Size = 4096 }), out: `{"pkg_count":0}`, want: "not a regular file"},
		// S-392-2: the id from url alone, not from another field
		"id only in description": {db: &fresh, out: strings.Replace(strings.Replace(auditOneVuln, `"url":"https://vuxml.FreeBSD.org/freebsd/d6c19e8c-6806-11ee-9464-b42e991fc52e.html"`, `"url":"https://example.org/a"`, 1),
			`"description":"curl -- SOCKS5 heap buffer overflow"`, `"description":"see https://vuxml.FreeBSD.org/freebsd/d6c19e8c-6806-11ee-9464-b42e991fc52e.html"`, 1), exit: 1, want: "no VuXML id"},
		"not json":          {db: &fresh, out: "pkg: vulnxml file /var/db/pkg/vuln.xml does not exist", exit: 1, want: "not understood"},
		"no count":          {db: &fresh, out: `{"packages":{}}`, exit: 0, want: "not understood"},
		"exit 1, none":      {db: &fresh, out: `{"pkg_count":0}`, exit: 1, want: "does not add up"},
		"exit 0, one":       {db: &fresh, out: auditOneVuln, exit: 0, want: "does not add up"},
		"count mismatch":    {db: &fresh, out: strings.Replace(auditOneVuln, `"pkg_count":1`, `"pkg_count":2`, 1), exit: 1, want: "does not add up"},
		"issue count off":   {db: &fresh, out: strings.Replace(auditOneVuln, `"issue_count":2`, `"issue_count":3`, 1), exit: 1, want: "issue_count"},
		"no issue count":    {db: &fresh, out: strings.Replace(auditOneVuln, `"issue_count":2,`, ``, 1), exit: 1, want: "issue_count"},
		"no package list":   {db: &fresh, out: auditOneVuln, exit: 1, noQuery: true, want: "could not be listed"},
		"pkg fails":         {db: &fresh, out: "", exit: 70, want: "pkg audit"},
		"entry without id":  {db: &fresh, out: strings.ReplaceAll(auditOneVuln, "vuxml.FreeBSD.org", "example.org"), exit: 1, want: "no VuXML id"},
		"pkg not installed": {db: &fresh, noPkg: true, want: "not installed"},
	} {
		h := auditHost{freebsdHost(), map[string]FileStat{}}
		if c.db != nil {
			h.st[VuXMLPath] = *c.db
		}
		if !c.noPkg {
			h.st[FreeBSDPkg] = FileStat{Mode: 0o755}
		}
		h.cmds[argvKey(pkgAuditArgv)] = CmdResult{Stdout: []byte(c.out), ExitCode: c.exit}
		if c.noQuery {
			delete(h.cmds, argvKey(pkgQueryArgv))
		}
		a, err := FreeBSDAudit(context.Background(), h)
		if c.want != "" {
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v, want %q", name, err, c.want)
			}
			continue
		}
		if err != nil || a.Checked != 2 || len(a.Vulns) != c.vulns { // freebsdHost's pkg query lists 2
			t.Errorf("%s: %+v %v", name, a, err)
			continue
		}
		if c.vulns > 0 {
			v := a.Vulns[0]
			if v.Package != "curl" || v.Version != "7.80.0" || len(v.IDs) != 2 || len(v.CVEs["d6c19e8c-6806-11ee-9464-b42e991fc52e"]) != c.cves || len(v.CVEs["0f8c4d3e-c3a2-11ed-9a4c-e34d5d4e8d79"]) != 0 {
				t.Errorf("%s: %+v", name, v)
			}
		}
	}
}

// A VuXML id in pkg audit's answer names a published advisory: kept when
// it is an issue's whole url; the same address anywhere else (a
// description, a package name) is masked like any UUID (N-392-1), and
// text that looks like a placeholder stays as it is (S-392-3).
func TestMaskKeepsVuXMLIDs(t *testing.T) {
	id := "e1dd9b5a-" + "6d5d-11f0-b2d4-" + "a8a1599412c6" // assembled: no machine id in the source
	mach := "0f3c2b1a-" + "aaaa-4bbb-8ccc-" + "1234567890ab"
	url := func(u string) string { return "https://vuxml.FreeBSD.org/freebsd/" + u + ".html" }
	out := `{"pkg_count":2,"packages":{"sudo":{"version":"1.8.31","issue_count":1,"issues":[{"cve":["CVE-2021-3156"],"url":"` + url(id) +
		`","description":"` + url(mach) + ` vuxml-url-0-end"}]},"` + url(mach) + `":{"version":"1","issue_count":1,"issues":[{"url":"` + url(id) + `"}]}}}` + "\n"
	h := freebsdHost()
	h.cmds[argvKey(pkgAuditArgv)] = CmdResult{Stdout: []byte(out), ExitCode: 1}
	rec := NewRecorder(h)
	rec.Run(context.Background(), pkgAuditArgv)
	dir := filepath.Join(t.TempDir(), "fx")
	if err := rec.Save(dir, &Masker{}); err != nil {
		t.Fatal(err)
	}
	rp, err := LoadReplay(dir)
	if err != nil {
		t.Fatal(err)
	}
	r, err := rp.Run(context.Background(), pkgAuditArgv)
	got := string(r.Stdout)
	if err != nil || strings.Contains(got, mach) || strings.Count(got, url(id)) != 2 || !strings.Contains(got, "vuxml-url-0-end") || !strings.HasSuffix(got, "}\n") {
		t.Errorf("replayed: %q %v", got, err)
	}
	var v map[string]any
	if json.Unmarshal(r.Stdout, &v) != nil || len(v["packages"].(map[string]any)) != 2 {
		t.Errorf("not the same JSON: %q", got)
	}
}

// Nothing to mask: the answer is kept byte for byte, as recorded on the
// runner (the fixture is what this masker writes).
func TestMaskPkgAuditUnchanged(t *testing.T) {
	rp, err := LoadReplay("testdata/freebsd/freebsd14-runner-root")
	if err != nil {
		t.Fatal(err)
	}
	r, err := rp.Run(context.Background(), pkgAuditArgv)
	if err != nil {
		t.Fatal(err)
	}
	m := &Masker{}
	m.init()
	if got := m.pkgAudit(string(r.Stdout), true, true); got != string(r.Stdout) {
		t.Errorf("masked again:\n%s\nwas\n%s", got, r.Stdout)
	}
}

// N-392-2: a key named twice in one object. Decoding keeps the last and
// drops the others unseen; the masker masks such an answer as text, so
// the dropped value cannot carry a machine id into the fixture.
func TestMaskPkgAuditRepeatedKeys(t *testing.T) {
	id := "e1dd9b5a-" + "6d5d-11f0-b2d4-" + "a8a1599412c6"
	mach := "0f3c2b1a-" + "aaaa-4bbb-8ccc-" + "1234567890ab"
	url := func(u string) string { return "https://vuxml.FreeBSD.org/freebsd/" + u + ".html" }
	issue := `{"url":"` + url(id) + `"}`
	for name, out := range map[string]string{
		"description": `{"pkg_count":1,"packages":{"sudo":{"version":"1","issue_count":1,"issues":[{"url":"` + url(id) + `","description":"` + mach + `","description":"plain"}]}}}`,
		"top note":    `{"note":"` + mach + `","note":"x","pkg_count":1,"packages":{"sudo":{"version":"1","issue_count":1,"issues":[` + issue + `]}}}`,
		"package":     `{"pkg_count":1,"packages":{"x":{"version":"` + mach + `","issue_count":1,"issues":[` + issue + `]},"x":{"version":"1","issue_count":1,"issues":[` + issue + `]}}}`,
		"url":         `{"pkg_count":1,"packages":{"sudo":{"version":"1","issue_count":1,"issues":[{"url":"` + url(mach) + `","url":"` + url(id) + `"}]}}}`,
	} {
		m := &Masker{}
		m.init()
		if got := m.pkgAudit(out, true, true); strings.Contains(got, mach) {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// N-392-2: the parser refuses a repeated name too: a second pkg_count or
// package would hide the first.
func TestFreeBSDAuditRepeatedKeys(t *testing.T) {
	fresh := FileStat{Mode: 0o444, Size: 10683868, ModTime: time.Date(2026, 11, 11, 3, 0, 0, 0, time.UTC)}
	issue := `{"url":"https://vuxml.FreeBSD.org/freebsd/d6c19e8c-6806-11ee-9464-b42e991fc52e.html"}`
	for name, out := range map[string]string{
		"pkg_count":   `{"pkg_count":2,"pkg_count":1,"packages":{"curl":{"version":"7","issue_count":1,"issues":[` + issue + `]}}}`,
		"package":     `{"pkg_count":1,"packages":{"curl":{"version":"7","issue_count":1,"issues":[` + issue + `]},"curl":{"version":"8","issue_count":1,"issues":[` + issue + `]}}}`,
		"url":         `{"pkg_count":1,"packages":{"curl":{"version":"7","issue_count":1,"issues":[{"url":"x","url":"https://vuxml.FreeBSD.org/freebsd/d6c19e8c-6806-11ee-9464-b42e991fc52e.html"}]}}}`,
		"description": `{"pkg_count":1,"packages":{"curl":{"version":"7","issue_count":1,"issues":[{"description":"a","description":"b","url":"https://vuxml.FreeBSD.org/freebsd/d6c19e8c-6806-11ee-9464-b42e991fc52e.html"}]}}}`,
	} {
		h := auditHost{freebsdHost(), map[string]FileStat{VuXMLPath: fresh, FreeBSDPkg: {Mode: 0o755}}}
		h.cmds[argvKey(pkgAuditArgv)] = CmdResult{Stdout: []byte(out), ExitCode: 1}
		if _, err := FreeBSDAudit(context.Background(), h); err == nil || !strings.Contains(err.Error(), "not understood") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestJSONUniqueKeys(t *testing.T) {
	for in, want := range map[string]bool{
		`{"a":1,"b":{"a":2},"c":[{"a":1},{"a":2}]}`: true,
		`{"a":1,"a":2}`:             false,
		`{"a":{"b":1,"b":1}}`:       false,
		`[{"a":1,"a":1}]`:           false,
		`{"a":[1,{"b":[]}],"c":{}}`: true,
		`{"a":1}{"a":1}`:            true, // two documents: checked one by one
		`{"a":`:                     false,
		`{"ab":1,"ab":2}`:           false, // the same name, escaped
	} {
		if got := JSONUniqueKeys([]byte(in)); got != want {
			t.Errorf("%s: %v", in, got)
		}
	}
}

// S-392-5: a name pkg audit does not write, or one of its names in
// another case (encoding/json would read "PKG_COUNT" as pkg_count), is
// not understood.
func TestFreeBSDAuditUnknownKeys(t *testing.T) {
	fresh := FileStat{Mode: 0o444, Size: 10683868, ModTime: time.Date(2026, 11, 11, 3, 0, 0, 0, time.UTC)}
	issue := `"url":"https://vuxml.FreeBSD.org/freebsd/d6c19e8c-6806-11ee-9464-b42e991fc52e.html"`
	one := func(top, pkg, is string) string {
		return `{` + top + `"pkg_count":1,"packages":{"curl":{` + pkg + `"version":"7","issue_count":1,"issues":[{` + is + issue + `}]}}}`
	}
	for name, out := range map[string]string{
		"top, other case":  `{"PKG_COUNT":0}`,
		"top, both cases":  `{"pkg_count":0,"Pkg_Count":1}`,
		"top, unknown":     one(`"vulnerable":true,`, ``, ``),
		"package, case":    `{"pkg_count":1,"packages":{"curl":{"Version":"7","issue_count":1,"issues":[{` + issue + `}]}}}`,
		"package, unknown": one(``, `"fixed":"8",`, ``),
		"issue, case":      `{"pkg_count":1,"packages":{"curl":{"version":"7","issue_count":1,"issues":[{"URL":"x",` + issue + `}]}}}`,
		"issue, unknown":   one(``, ``, `"severity":"high",`),
		"packages not map": `{"pkg_count":1,"packages":[1]}`,
	} {
		h := auditHost{freebsdHost(), map[string]FileStat{VuXMLPath: fresh, FreeBSDPkg: {Mode: 0o755}}}
		exit := 1
		if strings.HasPrefix(name, "top, ") && name != "top, unknown" {
			exit = 0
		}
		h.cmds[argvKey(pkgAuditArgv)] = CmdResult{Stdout: []byte(out), ExitCode: exit}
		if _, err := FreeBSDAudit(context.Background(), h); err == nil || !strings.Contains(err.Error(), "not understood") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// S-392-4: a UUID right after a letter, digit or _ is masked; one inside a
// longer run of hex digits is no UUID and stays.
func TestMaskUUIDBoundary(t *testing.T) {
	id := "0f3c2b1a-" + "aaaa-4bbb-8ccc-" + "1234567890ab"
	m := &Masker{}
	m.init()
	for in, masked := range map[string]bool{
		"x" + id:                  true,
		"mod_" + id + ".bin":      true,
		"g" + id + "z":            true,
		"9" + id:                  false, // a digit is hex: a longer run
		"SnippingTool-" + id:      true,
		"{" + id + "}":            true,
		id:                        true,
		"a" + id:                  false, // 9 hex digits first: not a UUID
		id + "c":                  false,
		"deadbeef" + id + "-0000": false,
	} {
		got := m.text(in, true, true)
		if strings.Contains(got, id) == masked {
			t.Errorf("%q → %q", in, got)
		}
	}
}
