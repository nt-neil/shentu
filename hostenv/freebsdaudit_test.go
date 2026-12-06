package hostenv

import (
	"context"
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
	`{"Affected":["curl<8.4.0"],"description":"curl -- SOCKS5 heap buffer overflow","cve":["CVE-2023-38545","CVE-2023-38546"],"url":"https://vuxml.FreeBSD.org/freebsd/d6c19e8c-6806-11ee-9464-b42e991fc52e.html"},` +
	`{"Affected":["curl<8.0.0"],"description":"curl -- multiple vulnerabilities","url":"https://vuxml.FreeBSD.org/freebsd/0f8c4d3e-c3a2-11ed-9a4c-e34d5d4e8d79.html"}]}}}`

func TestFreeBSDAudit(t *testing.T) {
	fresh := FileStat{Mode: 0o644, ModTime: time.Date(2026, 11, 11, 3, 0, 0, 0, time.UTC)} // a day before recordedAt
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
		"one vulnerable":    {db: &fresh, out: auditOneVuln, exit: 1, vulns: 1, cves: 2},
		"none":              {db: &fresh, out: `{"pkg_count":0}`, exit: 0},
		"no database":       {out: auditOneVuln, exit: 1, want: "could not be read"},
		"stale database":    {db: &FileStat{ModTime: fresh.ModTime.Add(-8 * 24 * time.Hour)}, out: auditOneVuln, exit: 1, want: "days old"},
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
// recorded; any other UUID there is still masked.
func TestMaskKeepsVuXMLIDs(t *testing.T) {
	id := "e1dd9b5a-" + "6d5d-11f0-b2d4-" + "a8a1599412c6" // assembled: no machine id in the source
	other := "0f3c2b1a-" + "aaaa-4bbb-8ccc-" + "1234567890ab"
	out := `{"pkg_count":1,"packages":{"sudo":{"version":"1.8.31","issue_count":1,"issues":[{"cve":["CVE-2021-3156"],"url":"https://vuxml.FreeBSD.org/freebsd/` + id + `.html","description":"` + other + `"}]}}}`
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
	if s := string(r.Stdout); err != nil || !strings.Contains(s, "/freebsd/"+id+".html") || strings.Contains(s, other) {
		t.Errorf("replayed: %q %v", s, err)
	}
}
