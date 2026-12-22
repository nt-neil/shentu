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
	"strconv"
	"strings"
	"testing"
)

func TestOSVAskable(t *testing.T) {
	long := strings.Repeat("a", osvMaxName+1)
	for eco, c := range map[string]struct{ ok, odd []pkg }{
		"npm": {
			[]pkg{{"minimist", "1.2.5"}, {"@babel/traverse", "7.23.0-beta.1"}, {"JSONStream", "1.3.5"}, {"@types/node", "22.0.0+build.5"}, {"left-pad.js", "0.0.1-0"}, {"@foo/_bar", "1.0.0"}},
			[]pkg{{"", "1.0.0"}, {long, "1.0.0"}, {"minimist", ""}, {"minimist", "git+ssh://git@example.com/x.git#abc"}, {"minimist", "npm:other@1.0.0"}, {"minimist", "latest"}, {".bin", "1.0.0"}, {"a b", "1.0.0"}, {"@scope", "1.0.0"}},
		},
		"PyPI": {
			[]pkg{{"django", "3.2"}, {"Django", "3.2rc1"}, {"zope.interface", "1!2.0"}, {"torch", "2.4.1+cu121"}, {"x", "1.0.post1"}, {"a_b", "1.0a2.dev3+local.7"}, {"pytz", "2024.1"}, {"y", "v1.0-1"}, {"z", "1.0-beta_2"}},
			[]pkg{{"django", "2004d"}, {"django", "unknown"}, {"django", "file:///srv/x"}, {"-django", "3.2"}, {"django", "3.2 IGNORE"}, {"django", "1.0+"}, {"", "1.0"}},
		},
		"Go": {
			[]pkg{{"golang.org/x/text", "v0.3.0"}, {"golang.org/x/crypto", "v0.0.0-20190308221718-c2843e01d9a2"}, {"example.com/m", "v1.2.4-0.20191109021931-daa7c04131f5"},
				{"example.com/m", "v1.2.3-pre.0.20191109021931-daa7c04131f5"}, {"github.com/dgrijalva/jwt-go", "v3.2.0+incompatible"}, {"go4.org", "v0.0.0-20230225012048-214862532bf5"},
				{"github.com/BurntSushi/toml", "v1.4.0"}, {"gopkg.in/yaml.v3", "v3.0.1"}, {"example.com/m/v2", "v2.0.0-rc.1"}, {"git.sr.ht/~sbinet/gg", "v0.5.0"}},
			[]pkg{{"golang.org/x/text", "master"}, {"golang.org/x/text", "0.3.0"}, {"text", "v0.3.0"}, {"golang.org//text", "v0.3.0"}, {"golang.org/x/text", "v0.3.0.1"}, {"golang.org/x/te xt", "v0.3.0"}},
		},
		"Packagist": {
			[]pkg{{"symfony/http-kernel", "4.4.0"}, {"a/b", "1.0"}, {"a/b", "1.0.0.4"}, {"a/b", "2.0.0-RC1"}, {"a/b", "2.0.0-beta.2"}, {"a/b", "1.0-p1"}, {"a/b", "20240115"}, {"a/b", "2024.01.15"}, {"A_c/d.e", "1.0.0"}, {"a/b", "1.0.0+build"}},
			[]pkg{{"symfony/http-kernel", "dev-master"}, {"a/b", "4.4.x-dev"}, {"php", "8.3.0"}, {"a/b", ""}, {"a/b/c", "1.0"}},
		},
		"RubyGems": {
			[]pkg{{"nokogiri", "1.15.0"}, {"rails", "7.1.0.beta1"}, {"rails", "7.1.0.rc1"}, {"aws-sdk_x", "3"}},
			[]pkg{{"nokogiri", ">= 1.0"}, {"nokogiri", "master"}, {"no kogiri", "1.0"}},
		},
		"Debian:12": {
			[]pkg{{"libstdc++6", "12.2.0-14+deb12u1"}, {"php8.3", "1:8.3.14-1+0~20241122.1+debian12~1.gbp1"}},
			[]pkg{{"", "1.0"}, {"bash", ""}, {"bash", "none"}, {"ba sh", "1.0"}, {long, "1.0"}},
		},
		"Rocky Linux:9":   {[]pkg{{"kernel-core", "0:5.14.0-503.11.1.el9_5"}, {"python3.11", "3.11.7~rc1^git1-1.el9"}}, nil},
		"Alpine:v3.20":    {[]pkg{{"openssl", "3.3.2-r1"}, {".build-deps", "20241201.120000"}, {"busybox", "1.36.1_git20240101-r3"}}, nil},
		"SUSE:Linux 15.6": {[]pkg{{"libopenssl3", "3.1.4-150600.5.15.1"}}, nil},
	} {
		for _, p := range c.ok {
			if !osvAskable(eco, p) {
				t.Errorf("%s: %s %s refused", eco, p.Name, p.Version)
			}
		}
		for _, p := range c.odd {
			if osvAskable(eco, p) {
				t.Errorf("%s: %.40q %q taken", eco, p.Name, p.Version)
			}
		}
	}
}

// pickyOSV answers as OSV does: the whole batch fails when it holds a name
// it refuses. Every package has one advisory, named after it.
type pickyOSV struct {
	refuse []string
	code   int  // of a refused batch
	short  bool // leaves the last answer out
	pages  int  // of advisories, one a page
	calls  int
}

func (o *pickyOSV) RoundTrip(r *http.Request) (*http.Response, error) {
	code, body := 200, `{"vulnerabilities":[]}`
	switch {
	case strings.HasSuffix(r.URL.Path, "/querybatch"):
		o.calls++
		var q struct {
			Queries []struct {
				Package   struct{ Name string }
				PageToken string `json:"page_token"`
			}
		}
		json.NewDecoder(r.Body).Decode(&q)
		var res []map[string]any
		for _, x := range q.Queries {
			if slices.Contains(o.refuse, x.Package.Name) || slices.Contains(o.refuse, "*") {
				code = o.code
			}
			id, page := "GHSA-"+x.Package.Name, 0
			if x.PageToken != "" {
				page, _ = strconv.Atoi(x.PageToken)
				id += "-p" + x.PageToken
			}
			a := map[string]any{"vulns": []map[string]string{{"id": id}}}
			if page+1 < o.pages {
				a["next_page_token"] = strconv.Itoa(page + 1)
			}
			res = append(res, a)
		}
		if o.short {
			res = res[:len(res)-1]
		}
		b, _ := json.Marshal(map[string]any{"results": res})
		body = string(b)
	case strings.Contains(r.URL.Path, "/vulns/"):
		body = `{"aliases":[]}`
	}
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func TestOSVLookupRefused(t *testing.T) {
	var pkgs []pkg
	for i := range 700 {
		pkgs = append(pkgs, pkg{fmt.Sprintf("p%d", i), "1.0.0"})
	}
	ask := func(o *pickyOSV) (osvFound, *osvAsker, error) {
		a := &osvAsker{hc: &http.Client{Transport: o}}
		got, err := a.lookup(context.Background(), "npm", pkgs, nil)
		return got, a, err
	}
	// Two refused packages: said by name, every other one is still checked.
	for _, code := range []int{400, 500} {
		got, _, err := ask(&pickyOSV{refuse: []string{"p0", "p650"}, code: code})
		if err != nil || len(got.refused) != 2 || got.refused[0].Name != "p0" || got.refused[1].Name != "p650" {
			t.Fatalf("HTTP %d: refused %v, %v", code, got.refused, err)
		}
		for i, ids := range got.ids {
			if want := i != 0 && i != 650; want != (len(ids) == 1 && ids[0] == "GHSA-"+pkgs[i].Name) {
				t.Fatalf("HTTP %d: %s got %v", code, pkgs[i].Name, ids)
			}
		}
	}
	// OSV itself failing is the check's error, soon, and no later batch is
	// narrowed again.
	o := &pickyOSV{refuse: []string{"*"}, code: 500}
	if got, a, err := ask(o); err == nil || !a.down || o.calls > osvMaxBlind+2 {
		t.Errorf("OSV down: %v, %d calls, down %v, %v", got.refused, o.calls, a.down, err)
	}
	o = &pickyOSV{refuse: []string{"*"}, code: 503}
	if _, _, err := ask(o); err == nil || o.calls != 1 {
		t.Errorf("HTTP 503 was narrowed: %d calls, %v", o.calls, err)
	}
	// A batch of one refused package is an error, but no proof that OSV is down.
	a := &osvAsker{hc: &http.Client{Transport: &pickyOSV{refuse: []string{"p0"}, code: 400}}}
	if _, err := a.lookup(context.Background(), "npm", pkgs[:1], nil); err == nil || a.down {
		t.Errorf("one refused package: down %v, %v", a.down, err)
	}
	if got, err := a.lookup(context.Background(), "npm", pkgs[:3], nil); err != nil || len(got.refused) != 1 || len(got.ids[2]) != 1 {
		t.Errorf("the next file: %v, %v", got, err)
	}
	// An OSV that never answers is an error for every file, also once the
	// extra requests ran out.
	a = &osvAsker{hc: &http.Client{Transport: &pickyOSV{refuse: []string{"*"}, code: 500}}}
	for i := range 60 {
		if got, err := a.lookup(context.Background(), "npm", pkgs[:3], nil); err == nil || a.extra > osvMaxExtra {
			t.Fatalf("file %d with OSV failing: %v, %d extra requests, no error", i, got, a.extra)
		}
	}
	// More refused ones than may be narrowed, over two batches: what was found
	// is kept and the rest is said as refused, never as without advisories.
	var many []string
	for i := 0; i < 700; i += 2 {
		many = append(many, fmt.Sprintf("p%d", i))
	}
	got, a, err := ask(&pickyOSV{refuse: many, code: 400})
	if err != nil || a.extra > osvMaxExtra {
		t.Fatalf("many refused: %d extra requests, %v", a.extra, err)
	}
	for i, ids := range got.ids {
		if len(ids) == 0 && !slices.Contains(got.refused, pkgs[i]) {
			t.Fatalf("%s has no advisories and is not said", pkgs[i].Name)
		}
	}
	if len(got.refused) == len(pkgs) {
		t.Error("nothing found was kept")
	}
}

// A lock file's odd entries are counted and said; the others are checked.
func TestAppVulnsOddPackages(t *testing.T) {
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "composer.lock"), []byte(`{"packages":[{"name":"a/good","version":"v1.2.0"},{"name":"a/branch","version":"dev-master"},{"name":"","version":"1.0"}]}`), 0o644)
	os.WriteFile(filepath.Join(dir, "Gemfile.lock"), []byte("GEM\n  specs:\n    nokogiri (1.15.0-x86_64-linux)\n      racc (~> 1.4)\n    rack (3.0.0)\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/m\n\ngo 1.24\n\nrequire (\n\tgo4.org v0.0.0-20230225012048-214862532bf5\n\tgolang.org/x/text v0.3.0 // indirect\n)\n"), 0o644)
	out, err := appVulnsIn(context.Background(), &http.Client{Transport: &pickyOSV{refuse: []string{"rack"}, code: 500}}, []string{dir}, false)
	if err != nil {
		t.Fatal(err)
	}
	hits := map[string]string{}
	for _, f := range out["files"].([]AppResult) {
		if f.Error != "" {
			t.Errorf("%s: %s", f.Path, f.Error)
		}
		for _, h := range f.Affected {
			hits[h.Package] = h.Version
		}
	}
	want := map[string]string{"a/good": "1.2.0", "nokogiri": "1.15.0", "go4.org": "v0.0.0-20230225012048-214862532bf5", "golang.org/x/text": "v0.3.0"}
	if fmt.Sprint(hits) != fmt.Sprint(want) {
		t.Errorf("checked %v, want %v", hits, want)
	}
	p, _ := out["partial"].(string)
	for _, s := range []string{"composer.lock 有 2 個套件", "Gemfile.lock 有 1 個套件 OSV 不接受查詢，沒有檢查：rack"} {
		if !strings.Contains(p, s) {
			t.Errorf("partial lacks %q: %s", s, p)
		}
	}
	if strings.Contains(p, "dev-master") {
		t.Errorf("an odd entry's own text: %s", p)
	}
}

// An answer with fewer results than queries is an error of the file, not
// packages without advisories.
func TestAppVulnsAnswerMissing(t *testing.T) {
	r := scanLock(t, &pickyOSV{short: true}, "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"},"node_modules/b":{"version":"1.0.0"}}}`)
	if !strings.Contains(r.Error, "OSV answered 1 of 2 queries") {
		t.Errorf("error %q, affected %v", r.Error, r.Affected)
	}
}

// Advisories past the first page of an application package are read.
func TestAppVulnsPages(t *testing.T) {
	r := scanLock(t, &pickyOSV{pages: 3}, "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}`)
	if len(r.Affected) != 1 || !slices.Equal(r.Affected[0].IDs, []string{"GHSA-a", "GHSA-a-p1", "GHSA-a-p2"}) {
		t.Errorf("affected %v, error %q", r.Affected, r.Error)
	}
}

// A Go module whose path has no slash (go4.org) is checked.
func TestAppVulnsGoModuleNoPath(t *testing.T) {
	r := scanLock(t, &pickyOSV{}, "go.mod", "module example.com/m\n\ngo 1.24\n\nrequire go4.org v0.0.0-20230225012048-214862532bf5\n")
	if len(r.Affected) != 1 || r.Affected[0].Package != "go4.org" {
		t.Errorf("affected %v, error %q", r.Affected, r.Error)
	}
}

// scanLock is what app_vulns says of one lock file.
func scanLock(t *testing.T, o *pickyOSV, name, body string) AppResult {
	t.Helper()
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644)
	out, err := appVulnsIn(context.Background(), &http.Client{Transport: o}, []string{dir}, false)
	if err != nil {
		t.Fatal(err)
	}
	files := out["files"].([]AppResult)
	if len(files) != 1 {
		t.Fatalf("%s: %d results", name, len(files))
	}
	return files[0]
}

// A lock file that is empty, too large, unreadable or not in its format is
// said to be not checked; a valid one that locks nothing is no failure.
func TestLockfileUnread(t *testing.T) {
	const format = "not checked: not in the format its name says, or empty"
	for name, c := range map[string]struct{ none, bad []string }{
		"package-lock.json": {[]string{`{"name":"x","lockfileVersion":1}`, `{"lockfileVersion":3,"packages":{}}`}, []string{"", "{}", `{"lockfileVersion":3,"packages":`, `[]`}},
		"composer.lock":     {[]string{`{"packages":[],"packages-dev":[]}`}, []string{"", "{}", "null", `{"packages":{}`}},
		"requirements.txt":  {[]string{"", "# none\n"}, []string{"\xff\xfed\x00j\x00"}},
		"Pipfile.lock":      {[]string{`{"_meta":{},"default":{},"develop":{}}`}, []string{"", "{}", `{"default":[1]}`}},
		"poetry.lock":       {[]string{"package = []\n\n[metadata]\nlock-version = \"2.0\"\n"}, []string{"", "# x\n", "[[package]\n"}},
		"go.mod":            {[]string{"module x\n\ngo 1.24\n"}, []string{"", "go 1.24\n"}},
		"Gemfile.lock":      {[]string{"GEM\n  specs:\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n"}, []string{"", "source 'https://rubygems.org'\n"}},
	} {
		for _, b := range c.none {
			if r := scanLock(t, &pickyOSV{}, name, b); r.Error != "" || r.Packages != 0 {
				t.Errorf("%s with no packages %q: %q, %d packages", name, b, r.Error, r.Packages)
			}
		}
		for _, b := range c.bad {
			if r := scanLock(t, &pickyOSV{}, name, b); r.Error != format {
				t.Errorf("%s %q: error %q", name, b, r.Error)
			}
		}
	}
	if r := scanLock(t, &pickyOSV{}, "Gemfile.lock", "GEM\n  specs:\n<<<<<<< HEAD\n    rack (3.0.0)\n"); !strings.Contains(r.Error, "merge conflicts") {
		t.Errorf("merge conflict: %q", r.Error)
	}
	// One that cannot be read or is too large, beside one that is checked.
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	dir := t.TempDir()
	for _, d := range []string{"denied", "large", "ok"} {
		os.Mkdir(filepath.Join(dir, d), 0o755)
		os.WriteFile(filepath.Join(dir, d, "go.mod"), []byte("module x\n\nrequire example.com/a v1.0.0\n"), 0o644)
	}
	os.Truncate(filepath.Join(dir, "large", "go.mod"), maxLockfile+1)
	os.Chmod(filepath.Join(dir, "denied", "go.mod"), 0)
	out, err := appVulnsIn(context.Background(), &http.Client{Transport: &pickyOSV{}}, []string{dir}, false)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]AppResult{}
	for _, f := range out["files"].([]AppResult) {
		got[filepath.Base(filepath.Dir(f.Path))] = f
	}
	if len(got["ok"].Affected) != 1 || !strings.Contains(got["large"].Error, "larger than 20 MiB") {
		t.Errorf("beside a large one: %+v", got)
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 && !strings.Contains(got["denied"].Error, "could not be read") {
		t.Errorf("unreadable: %+v", got["denied"])
	}
}

// Lock files of the kinds not read are listed as not checked, after the
// others, and change nothing of what was found; past 100 they are counted.
func TestAppVulnsOtherLocks(t *testing.T) {
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	scan := func(dir string) (map[string]any, []AppResult) {
		out, err := appVulnsIn(context.Background(), &http.Client{Transport: &pickyOSV{}}, []string{dir}, false)
		if err != nil {
			t.Fatal(err)
		}
		return out, out["files"].([]AppResult)
	}
	dir := t.TempDir()
	kinds := []string{"Cargo.lock", "bun.lock", "bun.lockb", "pdm.lock", "pnpm-lock.yaml", "uv.lock", "yarn.lock"}
	for _, n := range kinds {
		os.WriteFile(filepath.Join(dir, n), nil, 0o644)
	}
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}`), 0o644)
	os.Mkdir(filepath.Join(dir, "node_modules"), 0o755)
	os.WriteFile(filepath.Join(dir, "node_modules", "yarn.lock"), nil, 0o644)
	out, files := scan(dir)
	if len(files) != 1+len(kinds) || out["lock_files"] != 1+len(kinds) || out["total_vulns"] != 1 || out["partial"] != nil {
		t.Fatalf("out %v", out)
	}
	if files[0].Error != "" || len(files[0].Affected) != 1 {
		t.Errorf("package-lock.json beside them: %+v", files[0])
	}
	for i, n := range kinds {
		if f := files[i+1]; filepath.Base(f.Path) != n || f.Unread != "lock_other" || !strings.HasPrefix(f.Error, "not checked: ") {
			t.Errorf("%s: %+v", n, f)
		}
	}
	// Only such a file: said, not "no lock files found".
	dir = t.TempDir()
	os.WriteFile(filepath.Join(dir, "yarn.lock"), nil, 0o644)
	if out, files = scan(dir); len(files) != 1 || out["note"] != nil {
		t.Errorf("only a yarn.lock: %v", out)
	}
	// Many: they take no place of a lock file that is read.
	dir = t.TempDir()
	for i := range 130 {
		os.Mkdir(filepath.Join(dir, fmt.Sprintf("a%03d", i)), 0o755)
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("a%03d", i), "yarn.lock"), nil, 0o644)
	}
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n\nrequire example.com/a v1.0.0\n"), 0o644)
	out, files = scan(dir)
	if p, _ := out["partial"].(string); len(files) != 101 || len(files[0].Affected) != 1 || !strings.Contains(p, "另外 30 個") {
		t.Errorf("130 of them: %d files, partial %v", len(files), out["partial"])
	}
}

// At the limit of 100 lock files, the paths with more are named; exactly 100
// is all of them.
func TestAppVulnsLockfileLimit(t *testing.T) {
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	a, b, empty := t.TempDir(), t.TempDir(), t.TempDir()
	add := func(root, name string) {
		os.Mkdir(filepath.Join(root, name), 0o755)
		os.WriteFile(filepath.Join(root, name, "go.mod"), []byte("module x\n"), 0o644)
	}
	scan := func() (int, string) {
		out, err := appVulnsIn(context.Background(), &http.Client{Transport: &pickyOSV{}}, []string{a, b, empty}, false)
		if err != nil {
			t.Fatal(err)
		}
		p, _ := out["partial"].(string)
		return len(out["files"].([]AppResult)), p
	}
	for i := range maxLockfiles {
		add(a, fmt.Sprintf("p%03d", i))
	}
	if n, p := scan(); n != maxLockfiles || p != "" {
		t.Errorf("exactly the limit: %d files, partial %q", n, p)
	}
	add(a, "q")
	if n, p := scan(); n != maxLockfiles || !strings.HasSuffix(p, "還有沒看的："+a) {
		t.Errorf("one more: %d files, partial %q", n, p)
	}
	add(b, "q")
	if n, p := scan(); n != maxLockfiles || !strings.HasSuffix(p, "還有沒看的："+a+"、"+b) {
		t.Errorf("another path too: %d files, partial %q", n, p)
	}
}
