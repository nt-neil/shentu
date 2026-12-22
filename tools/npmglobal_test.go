package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

// npmFeeds answers OSV's querybatch for npm packages (name@version → ids)
// and the KEV catalog; it keeps every npm query.
type npmFeeds struct {
	mu      sync.Mutex
	vulns   map[string][]string
	aliases map[string][]string
	kev     []string
	queries []string
}

func (f *npmFeeds) RoundTrip(r *http.Request) (*http.Response, error) {
	var body any
	switch {
	case strings.HasSuffix(r.URL.Path, "/querybatch"):
		var q struct {
			Queries []struct {
				Package struct{ Name, Ecosystem string }
				Version string
			}
		}
		json.NewDecoder(r.Body).Decode(&q)
		res := make([]map[string]any, len(q.Queries))
		f.mu.Lock()
		for i, x := range q.Queries {
			res[i] = map[string]any{}
			if x.Package.Ecosystem != "npm" {
				continue
			}
			key := x.Package.Name + "@" + x.Version
			f.queries = append(f.queries, key)
			var vs []map[string]string
			for _, id := range f.vulns[key] {
				vs = append(vs, map[string]string{"id": id})
			}
			if vs != nil {
				res[i]["vulns"] = vs
			}
		}
		f.mu.Unlock()
		body = map[string]any{"results": res}
	case strings.Contains(r.URL.Path, "/vulns/"):
		body = map[string]any{"aliases": f.aliases[r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]]}
	default: // the KEV catalog
		var vs []map[string]string
		for _, c := range f.kev {
			vs = append(vs, map[string]string{"cveID": c, "vulnerabilityName": "Test Bug", "dateAdded": "2026-11-01"})
		}
		body = map[string]any{"vulnerabilities": vs}
	}
	b, _ := json.Marshal(body)
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(b))), Request: r}, nil
}

// npmPkg writes dir/<name>/package.json.
func npmPkg(t *testing.T, nm, name, version string) string {
	t.Helper()
	d := filepath.Join(nm, filepath.FromSlash(name))
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(d, "package.json"), []byte(`{"name":"`+name+`","version":"`+version+`","dependencies":{}}`), 0o644)
	return d
}

// Global npm packages, which come with no lock file, are checked against
// OSV as npm: a user's nvm folder and the system's, the packages they bring
// along too, a scoped one; links (npm link) and unreadable ones are said.
// On integ none of them was queried.
func TestAppVulnsNpmGlobal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix global folders and links")
	}
	noSystemSitePackages(t)
	sys := filepath.Join(t.TempDir(), "usr", "lib", "node_modules")
	npmGlobalSystem = []string{sys}
	npmPkg(t, sys, "npm", "10.8.2")

	root := t.TempDir()
	nm := filepath.Join(root, "alice", ".nvm", "versions", "node", "v22.12.0", "lib", "node_modules")
	rc := npmPkg(t, nm, "redis-commander", "1.0.1")
	npmPkg(t, filepath.Join(rc, "node_modules"), "express", "4.17.1")
	npmPkg(t, filepath.Join(rc, "node_modules"), "@scope/inner", "2.0.0")
	npmPkg(t, nm, "@acme/cli", "3.1.0")
	os.MkdirAll(filepath.Join(nm, ".bin"), 0o755)
	os.WriteFile(filepath.Join(nm, ".package-lock.json"), []byte("{}"), 0o644)
	os.MkdirAll(filepath.Join(nm, "broken"), 0o755)
	os.WriteFile(filepath.Join(nm, "broken", "package.json"), []byte("{not json"), 0o644)
	linked := npmPkg(t, t.TempDir(), "my-tool", "0.0.1")
	os.Symlink(linked, filepath.Join(nm, "my-tool"))

	f := &npmFeeds{
		vulns:   map[string][]string{"redis-commander@1.0.1": {"GHSA-ffqj-cp2f-gx9w"}, "express@4.17.1": {"GHSA-test-express"}},
		aliases: map[string][]string{"GHSA-test-express": {"CVE-2026-90001"}},
		kev:     []string{"CVE-2026-90001"},
	}
	out, err := AppVulns(context.Background(), &http.Client{Transport: f}, []string{root})
	if err != nil {
		t.Fatal(err)
	}
	if out["npm_global"] != 2 {
		t.Errorf("npm_global %v, want 2", out["npm_global"])
	}
	for _, q := range []string{"npm@10.8.2", "redis-commander@1.0.1", "express@4.17.1", "@scope/inner@2.0.0", "@acme/cli@3.1.0"} {
		if !slices.Contains(f.queries, q) {
			t.Errorf("%s not queried: %v", q, f.queries)
		}
	}
	if slices.Contains(f.queries, "my-tool@0.0.1") {
		t.Errorf("a linked package was read: %v", f.queries)
	}
	var got *AppResult
	for _, r := range out["files"].([]AppResult) {
		if r.Path == nm {
			got = &r
		}
	}
	if got == nil || got.Ecosystem != "npm" || got.Kind != "node_modules" || got.Packages != 4 || len(got.Affected) != 2 ||
		len(got.Exploited) != 1 || got.Exploited[0].Package != "express" {
		t.Fatalf("nvm folder: %+v", got)
	}
	partial, _ := out["partial"].(string)
	if !strings.Contains(partial, nm+" 有 1 個套件是 symlink") || !strings.Contains(partial, nm+" 有 1 個套件的 package.json 讀不到") {
		t.Errorf("partial: %q", partial)
	}
}
