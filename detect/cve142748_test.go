package detect

import (
	"bufio"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/detect/sig"
)

// cve142748Surface is a host the Windows role check found running IIS
// with ASP.NET (3.5 or 4.x) and missing the CVE-2026-142748 fix, in the shape
// tools.roleCVESurface gives it (#437: no version, the KB as the fix).
func cve142748Surface() Surface {
	return Build(nil, []PackageVuln{{Source: "os", Ecosystem: "Windows", Package: "IIS with ASP.NET", ID: "CVE-2026-142748", CVE: "CVE-2026-142748", Severity: "critical", Fixed: "KB5137284"}})
}

// TestCVE2026142748Signature: the W3C logs IIS wrote on GitHub's Windows
// Server 2022 and 2025 runners (iislog-probe.yml: URL shapes sent to
// 127.0.0.1, no code), read through the W3C parser. Each line is named by
// its user agent (shentu-iislog-probe/NAME). The full shapes are L2 on a
// host with the vulnerability and noise on one without; each mark alone,
// and ordinary URLs, are neither.
func TestCVE2026142748Signature(t *testing.T) {
	ss, err := sig.Load()
	if err != nil {
		t.Fatal(err)
	}
	m := NewMatcher(ss)
	want := map[string][]string{
		// "/(X(A))/a%E2%80%A8b/.../.../c.aspx/s/..?\..\..\..\x": stem "/a\u2028b/.../.../c.aspx/?\", query ".\..\..\x"
		"shape-short": {"cve-2026-142748-aspnet-line-separator", "cve-2026-142748-aspnet-backslash-query", "cve-2026-142748-aspnet-query-in-path"},
		// no query: the line separator and four three-dot segments
		"shape-noq": {"cve-2026-142748-aspnet-line-separator"},
		// "/(X(A))/a%E2%80%A8b\....\c.aspx\s\..?\..\..\x": IIS turns the
		// backslashes into slashes, stem "/a\u2028b/..../c.aspx/?\", query
		// ".\..\x"; one four-dot segment, so only the line separator's
		"bs-shape": {"cve-2026-142748-aspnet-line-separator"},
		// "/a\...\...\c.aspx" is logged "/a/.../.../c.aspx" and four and five
		// dots as sent: the segments alone, no other mark
		"bs-threedot": nil, "fourfive": nil,
		// controls, one mark each or none
		"base": nil, "cookieless": nil, "cookieless-s": nil, "threedot": nil, "dotdotq": nil, "ls-enc": nil,
		"ls-raw": nil, "rdq-enc": nil, "long": nil, "plain-dots": nil, "plain-query": nil,
	}
	for _, f := range []string{"iis-cve-2026-142748-w2022.log", "iis-cve-2026-142748-w2025.log"} {
		fh, err := os.Open(filepath.Join("testdata", f))
		if err != nil {
			t.Fatal(err)
		}
		p := W3CParser("")
		seen := map[string]bool{}
		sc := bufio.NewScanner(fh)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			line := sc.Bytes()
			if p.Directive(line) {
				continue
			}
			r, ok := p.Parse(line)
			if !ok {
				t.Errorf("%s: a line the runner's IIS wrote did not parse: %q", f, line)
				continue
			}
			name := strings.TrimPrefix(r.UserAgent, "shentu-iislog-probe/")
			w, known := want[name]
			if !known {
				t.Errorf("%s: unexpected line %q", f, line)
				continue
			}
			seen[name] = true
			q := m.Match(Normalize(r))
			var got []string
			for _, h := range q.Hits {
				if strings.HasPrefix(h.Signature, "cve-2026-142748-") {
					got = append(got, h.Signature)
				}
			}
			slices.Sort(got)
			ws := slices.Clone(w)
			slices.Sort(ws)
			if !slices.Equal(got, ws) {
				t.Errorf("%s %s (%s?%s): signatures %v, want %v", f, name, r.Path, r.Query, got, ws)
				continue
			}
			g := NewJudge(cve142748Surface(), ss).Judge(q)
			hit := len(g.Candidates) == 1 && g.Candidates[0].Level == LevelPayload
			if hit != (len(w) > 0) {
				t.Errorf("%s %s: %+v, want an L2 candidate %v", f, name, g, len(w) > 0)
			}
			if len(w) > 0 {
				n := NewJudge(Build(nil, nil), ss).Judge(q)
				if len(n.Candidates) != 0 || !hasSig(n.Noise, w[0]) {
					t.Errorf("%s %s, no vulnerability on the host: %+v, want noise only", f, name, n)
				}
			}
		}
		fh.Close()
		if err := sc.Err(); err != nil {
			t.Fatal(err)
		}
		for name := range want {
			if !seen[name] {
				t.Errorf("%s: no line for %s", f, name)
			}
		}
	}
}

// TestCVE2026142748Edges: the dot segments' count and bounds, on
// made-up paths (as a W3C stem is logged: decoded once).
func TestCVE2026142748Edges(t *testing.T) {
	ss, err := sig.Load()
	if err != nil {
		t.Fatal(err)
	}
	m := NewMatcher(ss)
	for _, c := range []struct {
		name, path, query string
		hit               bool
	}{
		{"two apart, line separator", "/a/.../b/.../c.aspx/\u2028x", "", true},
		{"two at the end, paragraph separator", "/a\u2029b/.../...", "", true},
		{"sent encoded (%2e)", "/a/%2e%2e%2e/%2E%2E%2E/c.aspx", `\..\x`, true},
		{"one three-dot segment and a line separator (the write-up's second example)", "/a/.../c.aspx/\u2028x", "", true},
		{"four dots, read as \"..\" too", "/a/..../..../c.aspx", `\..\x`, true},
		{"five dots, read as \"..\" too", "/a/...../c.aspx/\u2028x", "", true},
		{"one three-dot segment, backslashes in the query (control)", "/a/.../c.aspx", `\..\x`, false},
		{"two dots are an ordinary dot segment (control)", "/a/../../c.aspx/\u2028x", `\..\x`, false},
		{"dots inside a name (control)", "/a/x.../...y/c.aspx", `\..\x`, false},
		{"forward slashes in the query (control)", "/a/.../.../c.aspx", "p=../../x", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			q := m.Match(Normalize(AccessRecord{Method: "GET", Path: strings.ReplaceAll(c.path, "%", "%25"), Query: c.query}))
			if c.name == "sent encoded (%2e)" { // as sent, not as IIS logs it
				q = m.Match(Normalize(AccessRecord{Method: "GET", Path: c.path, Query: c.query}))
			}
			got := false
			for _, h := range q.Hits {
				got = got || strings.HasPrefix(h.Signature, "cve-2026-142748-")
			}
			if got != c.hit {
				t.Errorf("%s?%s: hits %+v, want a CVE-2026-142748 hit %v", c.path, c.query, q.Hits, c.hit)
			}
		})
	}
}
