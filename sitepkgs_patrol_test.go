package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/tools"
)

// kevLiteLLM answers OSV and KEV: litellm 1.30.0 has an advisory for a
// CVE on the KEV list.
type kevLiteLLM struct{}

func (kevLiteLLM) RoundTrip(r *http.Request) (*http.Response, error) {
	var body any = map[string]any{"vulnerabilities": []map[string]string{{"cveID": "CVE-2026-40217", "vulnerabilityName": "Test Bug", "dateAdded": "2026-11-01"}}}
	switch {
	case strings.HasSuffix(r.URL.Path, "/querybatch"):
		var q struct {
			Queries []struct {
				Package struct{ Name string }
				Version string
			}
		}
		json.NewDecoder(r.Body).Decode(&q)
		res := make([]map[string]any, len(q.Queries))
		for i, x := range q.Queries {
			res[i] = map[string]any{}
			if x.Package.Name+"@"+x.Version == "litellm@1.30.0" {
				res[i]["vulns"] = []map[string]string{{"id": "GHSA-test-lite"}}
			}
		}
		body = map[string]any{"results": res}
	case strings.Contains(r.URL.Path, "/vulns/"):
		body = map[string]any{"aliases": []string{"CVE-2026-40217"}}
	}
	b, _ := json.Marshal(body)
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(b))), Request: r}, nil
}

// The daily patrol pushes an installed Python package being exploited, as
// installed (not "pins"), and a .pth that runs code no known tool wrote; a
// file that looks like a tool's own, in a folder a user can write, is said
// in the daily report, not pushed.
func TestPatrolSitePackagesFindings(t *testing.T) {
	t.Cleanup(tools.SetSitePackagesForTest(nil))
	root := t.TempDir()
	sp := filepath.Join(root, "app", "venv", "lib", "python3.12", "site-packages")
	os.MkdirAll(filepath.Join(sp, "litellm-1.30.0.dist-info"), 0o755)
	os.WriteFile(filepath.Join(sp, "litellm-1.30.0.dist-info", "METADATA"), []byte("Name: litellm\nVersion: 1.30.0\n"), 0o644)
	os.WriteFile(filepath.Join(sp, "_virtualenv.pth"), []byte("import _virtualenv\n"), 0o644)
	os.WriteFile(filepath.Join(root, "app", "venv", "pyvenv.cfg"), []byte("home = /usr/bin\nvirtualenv = 20.25.0\n"), 0o644) // virtualenv's own venv, in a folder a user can write
	os.WriteFile(filepath.Join(sp, "zz.pth"), []byte("import os\n"), 0o644)
	r, err := tools.AppVulns(context.Background(), &http.Client{Transport: kevLiteLLM{}}, []string{root})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]finding{}
	for _, f := range appVulnFindings(r) {
		got[f.Key] = f
	}
	kev := got["kev:"+sp+":litellm:CVE-2026-40217"]
	if kev.Severity != "critical" || !strings.Contains(kev.Summary, sp+" has litellm 1.30.0 installed") || !strings.Contains(kev.zh, "安裝了 litellm 1.30.0") {
		t.Errorf("kev finding %+v", kev)
	}
	pth := got["pth:"+filepath.Join(sp, "zz.pth")]
	if pth.Severity != "warning" || !strings.Contains(pth.zh, "有 1 行會在每次啟動 Python 時執行") {
		t.Errorf("pth finding %+v", pth)
	}
	if len(got) != 2 {
		t.Errorf("findings %v", got)
	}
	// virtualenv's file there is not proven: said in the daily report, not pushed
	if l := pthUnproven(r, true); !strings.Contains(l, "1 個 `.pth` 看起來是工具自己寫的") || !strings.Contains(l, filepath.Join(sp, "_virtualenv.pth")+" (virtualenv)") {
		t.Errorf("daily line %q", l)
	}
}

// A Docker image's package being exploited is said as the image's, to be
// rebuilt.
func TestPatrolImageFinding(t *testing.T) {
	r := map[string]any{"files": []tools.AppResult{{Path: "docker-image:app:1", Ecosystem: "PyPI", Kind: "image",
		Exploited: []tools.Exploit{{Package: "litellm", Version: "1.30.0", ID: "GHSA-test-lite", CVE: "CVE-2026-40217", Name: "Test Bug"}}}}}
	f := appVulnFindings(r)
	if len(f) != 1 || f[0].Severity != "critical" || !strings.Contains(f[0].Summary, "Docker image docker-image:app:1 has litellm 1.30.0 installed") || !strings.Contains(f[0].zh, "請用修正過的版本重建映像") {
		t.Errorf("%+v", f)
	}
}

// A global npm folder's package being exploited is said as installed
// there, to be upgraded, not as a lock file's.
func TestPatrolNpmGlobalFinding(t *testing.T) {
	r := map[string]any{"files": []tools.AppResult{{Path: "/usr/lib/node_modules", Ecosystem: "npm", Kind: "node_modules",
		Exploited: []tools.Exploit{{Package: "express", Version: "4.17.1", ID: "GHSA-test-express", CVE: "CVE-2026-90001", Name: "Test Bug"}}}}}
	f := appVulnFindings(r)
	if len(f) != 1 || f[0].Severity != "critical" || !strings.Contains(f[0].Summary, "/usr/lib/node_modules has express 4.17.1 installed") || !strings.Contains(f[0].zh, "請升級") {
		t.Errorf("%+v", f)
	}
}

// A dependency another global package brings along is updated with that
// package: npm's own with npm.
func TestPatrolNpmGlobalDependency(t *testing.T) {
	r := map[string]any{"files": []tools.AppResult{{Path: "/usr/lib/node_modules", Ecosystem: "npm", Kind: "node_modules",
		Exploited: []tools.Exploit{{Package: "tar", Version: "6.2.1", ID: "GHSA-test-tar", CVE: "CVE-2026-90002", Name: "Test Bug", Via: "npm"}}}}}
	f := appVulnFindings(r)
	if len(f) != 1 || f[0].Severity != "critical" || !strings.Contains(f[0].Summary, "as a dependency of npm") || !strings.Contains(f[0].Summary, "update npm itself") ||
		!strings.Contains(f[0].zh, "請更新 npm 本身") {
		t.Errorf("%+v", f)
	}
}

// A package pinned under npm aliases is said by its own name and theirs;
// pinned under its own name as well, both copies are said.
func TestPatrolNpmAliasFinding(t *testing.T) {
	for _, c := range []struct {
		names  []string
		more   int
		en, zh string
	}{
		{[]string{"old-minimist"}, 0, "pins minimist 1.2.5 under an npm alias (old-minimist), which", "用 npm 別名鎖定了 minimist 1.2.5（別名：old-minimist）"},
		{[]string{"minimist", "a", "b"}, 0, "pins minimist 1.2.5 under its own name and an npm alias (a, b), which", "用本名和 npm 別名都鎖定了 minimist 1.2.5（別名：a、b）"},
		{[]string{"a", "b"}, 3, "under an npm alias (a, b and 3 more), which", "（別名：a、b 等 5 個）"},
	} {
		names := tools.NpmNames{InstalledAs: c.names, MoreAliases: c.more}
		r := map[string]any{"files": []tools.AppResult{{Path: "/srv/app/package-lock.json", Ecosystem: "npm",
			Exploited: []tools.Exploit{{Package: "minimist", Version: "1.2.5", ID: "GHSA-test-minimist", CVE: "CVE-2026-90003", Name: "Test Bug", NpmNames: names}}}}}
		f := appVulnFindings(r)
		if len(f) != 1 || f[0].Severity != "critical" || !strings.Contains(f[0].Summary, c.en) || !strings.Contains(f[0].zh, c.zh) {
			t.Errorf("%+v", f)
		}
	}
}
