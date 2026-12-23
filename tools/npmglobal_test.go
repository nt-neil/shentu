package tools

import (
	"context"
	"encoding/json"
	"fmt"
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
	for _, h := range got.Affected {
		if want := map[string]string{"express": "redis-commander"}[h.Package]; h.Via != want {
			t.Errorf("%s: update %q instead, want %q", h.Package, h.Via, want)
		}
	}
	if got.Exploited[0].Via != "redis-commander" {
		t.Errorf("exploited: %+v", got.Exploited[0])
	}
	if !strings.Contains(partial, nm+" 有 1 個套件是 symlink") || !strings.Contains(partial, nm+" 有 1 個套件的 package.json 讀不到") {
		t.Errorf("partial: %q", partial)
	}
}

// Packages with names or versions that are not asked about do not move the
// advisories to a neighbour: each is said of its own package, with the global
// package that brings it, in a lock file and in a global folder.
func TestAppVulnsOddNpmNames(t *testing.T) {
	npmFolders(t)
	noSystemSitePackages(t)
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"},
		"node_modules/_a":{"version":"0.0.1"},"node_modules/ansi":{"version":"git+ssh://git@example.com/a.git#abc"},
		"node_modules/minimist":{"version":"1.2.5"},"node_modules/ms":{"version":"2.1.3"}}}`), 0o644)
	nm := filepath.Join(root, ".npm-global", "lib", "node_modules")
	npmPkg(t, nm, "_x", "0.0.1")
	npmPkg(t, nm, "a b", "1.0.0")
	npmPkg(t, filepath.Join(npmPkg(t, nm, "mkdirp", "0.5.1"), "node_modules"), "minimist", "1.2.5")
	npmPkg(t, nm, "ms", "2.1.3")
	f := &npmFeeds{vulns: map[string][]string{"minimist@1.2.5": {"GHSA-xvch-5gv4-984h"}}}
	out, err := appVulnsIn(context.Background(), &http.Client{Transport: f}, []string{root}, false)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]AppHit{}
	for _, r := range out["files"].([]AppResult) {
		got[r.Path] = r.Affected
	}
	want := AppHit{Package: "minimist", Version: "1.2.5", IDs: []string{"GHSA-xvch-5gv4-984h"}}
	inGlobal := want
	inGlobal.Via = "mkdirp"
	for path, w := range map[string]AppHit{filepath.Join(root, "package-lock.json"): want, nm: inGlobal} {
		if g := got[path]; len(g) != 1 || fmt.Sprint(g[0]) != fmt.Sprint(w) {
			t.Errorf("%s: %+v, want %+v", path, g, w)
		}
	}
	// Both of the folder's are said in one line, not in one for each check.
	if p, _ := out["partial"].(string); strings.Count(p, nm) != 1 || !strings.Contains(p, nm+" 有 2 個套件的名稱或版本") {
		t.Errorf("partial: %q", p)
	}
	for _, q := range f.queries {
		if strings.HasPrefix(q, "_") || strings.HasPrefix(q, "a") {
			t.Errorf("asked about %s", q)
		}
	}
}

// npmFolders sets the system's folders, and the owner a link's target must
// have (this user, for root).
func npmFolders(t *testing.T, sys ...string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Unix global folders and links")
	}
	oldS, oldO := npmGlobalSystem, webConfOwner
	t.Cleanup(func() { npmGlobalSystem, webConfOwner = oldS, oldO })
	npmGlobalSystem, webConfOwner = sys, uint32(os.Getuid())
}

// A system folder that is a link (Fedora's /usr/lib/node_modules) is
// followed to a folder only root can write to, once; to any other it is
// said not to be checked.
func TestFindNpmGlobalSystemLink(t *testing.T) {
	base, _ := filepath.EvalSymlinks(t.TempDir())
	real, link, local := filepath.Join(base, "node_modules_22"), filepath.Join(base, "node_modules"), filepath.Join(base, "local")
	npmFolders(t, link, real, local, filepath.Join(base, "none"))
	npmPkg(t, real, "npm", "10.8.2")
	os.Symlink("node_modules_22", link)
	if dirs, notes := findNpmGlobal(nil, true); !slices.Equal(dirs, []string{real}) || len(notes) != 0 {
		t.Errorf("a link to root's folder: %v %v", dirs, notes)
	}
	os.Symlink(filepath.Join(base, "gone"), local)
	if _, notes := findNpmGlobal(nil, true); len(notes) != 1 || !strings.Contains(notes[0], local) {
		t.Errorf("a dangling link: %v", notes)
	}
	os.Remove(local)

	npmGlobalSystem = []string{link}
	os.Chmod(real, 0o777)
	if dirs, notes := findNpmGlobal(nil, true); len(dirs) != 0 || len(notes) != 1 || !strings.Contains(notes[0], link) || !strings.Contains(notes[0], "不是只有 root 能寫入") {
		t.Errorf("a link to a folder anyone can write to: %v %v", dirs, notes)
	}
	os.Chmod(real, 0o755)
	webConfOwner = uint32(os.Getuid()) + 1
	if dirs, notes := findNpmGlobal(nil, true); len(dirs) != 0 || len(notes) != 1 || !strings.Contains(notes[0], link) {
		t.Errorf("a link to another user's folder: %v %v", dirs, notes)
	}
}

// Links in a home are not followed and folders that cannot be read are
// said; a home without npm's folders is not worth a word.
func TestFindNpmGlobalHomes(t *testing.T) {
	npmFolders(t)
	root, _ := filepath.EvalSymlinks(t.TempDir())
	good := filepath.Join(root, "alice", ".npm-global", "lib", "node_modules")
	npmPkg(t, good, "ms", "2.1.3")
	os.MkdirAll(filepath.Join(root, "plain"), 0o755)
	os.WriteFile(filepath.Join(root, "file"), nil, 0o644)
	os.Symlink(filepath.Join(root, "plain"), filepath.Join(root, "current")) // nothing of npm's behind it
	if dirs, notes := findNpmGlobal([]string{root, filepath.Join(root, "none")}, false); !slices.Equal(dirs, []string{good}) || len(notes) != 0 {
		t.Errorf("nothing to say: %v %v", dirs, notes)
	}

	away := filepath.Join(t.TempDir(), "nvm")
	npmPkg(t, filepath.Join(away, "versions", "node", "v22.1.0", "lib", "node_modules"), "ms", "2.1.3")
	os.MkdirAll(filepath.Join(root, "bob"), 0o755)
	os.Symlink(away, filepath.Join(root, "bob", ".nvm"))
	os.Symlink(filepath.Join(root, "alice"), filepath.Join(root, "alias"))
	dirs, notes := findNpmGlobal([]string{root}, false)
	if !slices.Equal(dirs, []string{good}) || len(notes) != 1 || !strings.Contains(notes[0], filepath.Join(root, "bob", ".nvm")) || !strings.Contains(notes[0], filepath.Join(root, "alias")) {
		t.Errorf("links in homes: %v %v", dirs, notes)
	}

	if os.Getuid() == 0 {
		return // root reads them all
	}
	closed, nvm := filepath.Join(root, "carol"), filepath.Join(root, "dave", ".nvm", "versions", "node")
	os.MkdirAll(filepath.Join(closed, ".nvm"), 0o755)
	os.MkdirAll(nvm, 0o755)
	os.Chmod(closed, 0)
	os.Chmod(nvm, 0)
	defer func() { os.Chmod(closed, 0o755); os.Chmod(nvm, 0o755) }()
	_, notes = findNpmGlobal([]string{root}, false)
	all := strings.Join(notes, "\n")
	if len(notes) != 2 || !strings.Contains(all, closed+"（permission denied）") || !strings.Contains(all, nvm+"（permission denied）") || strings.Count(all, closed) != 1 {
		t.Errorf("homes that cannot be read: %v", notes)
	}
}

// One package with a made-up name or version does not hide the folder's
// others: it is left out and counted.
func TestReadNpmGlobalOddNames(t *testing.T) {
	npmFolders(t)
	nm := filepath.Join(t.TempDir(), "node_modules")
	npmPkg(t, nm, "minimist", "1.2.5")
	npmPkg(t, nm, "qs", "v6.5.2")
	for i, c := range [][2]string{{strings.Repeat("a", 5000), "1.0.0"}, {"a b", "1.0.0"}, {"x/../y", "1.0.0"}, {"ms", "any"}, {"ms", "2.1.3 x"}, {"ms", "2.1"}, {"_x", "0.0.1"}} {
		d := filepath.Join(nm, "odd"+string(rune('a'+i)))
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "package.json"), []byte(`{"name":"`+c[0]+`","version":"`+c[1]+`"}`), 0o644)
	}
	npmPkg(t, filepath.Join(nm, "odda", "node_modules"), "inner", "1.0.0")
	r := readNpmGlobal(nm)
	if !slices.Equal(r.pkgs, []pkg{{"inner", "1.0.0"}, {"minimist", "1.2.5"}, {"qs", "v6.5.2"}}) || len(r.notes) != 1 || !strings.Contains(r.notes[0], "有 7 個套件的名稱或版本不符合 npm 的格式") {
		t.Errorf("%+v", r)
	}
	if r.via[pkg{"inner", "1.0.0"}] != "odda" {
		t.Errorf("via: %v", r.via)
	}
}

// npm's own dependencies are to be updated with npm; one that is installed
// by itself too is to be updated itself.
func TestReadNpmGlobalVia(t *testing.T) {
	npmFolders(t)
	nm := filepath.Join(t.TempDir(), "node_modules")
	npm := npmPkg(t, nm, "npm", "10.8.2")
	npmPkg(t, filepath.Join(npmPkg(t, filepath.Join(npm, "node_modules"), "cacache", "18.0.3"), "node_modules"), "tar", "6.2.1")
	npmPkg(t, filepath.Join(npm, "node_modules"), "ms", "2.1.3")
	npmPkg(t, nm, "ms", "2.1.3")
	r := readNpmGlobal(nm)
	want := map[pkg]string{{"cacache", "18.0.3"}: "npm", {"tar", "6.2.1"}: "npm", {"ms", "2.1.3"}: "", {"npm", "10.8.2"}: ""}
	if len(r.pkgs) != len(want) {
		t.Errorf("%+v", r.pkgs)
	}
	for p, by := range want {
		if r.via[p] != by {
			t.Errorf("%v: %q, want %q", p, r.via[p], by)
		}
	}
}
