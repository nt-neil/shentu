package tools

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
	"github.com/nt-neil/shentu/rules/engine"
)

const ownWhereRule = "php-sqli-yii-query"

// ownWhere: a.php passes input to the project's own Q::where(), and the
// project names no framework: the file on its own reports it, the project
// leaves it out (engine.Project.FilterOwn).
var ownWhere = map[string]string{
	"q.php": "<?php\nclass Q {\n  function where($w) {\n    return $this;\n  }\n}\n",
	"a.php": "<?php\nrequire 'q.php';\n$q = new Q();\n$q->where(\"id = \" . $_GET['id']);\n",
}

// aboveHost is this machine with no library file (libraryAbove) outside dir,
// wherever the tests run, but for those of errs: nil, there; else the error.
type aboveHost struct {
	*hostenv.Live
	dir  string
	errs map[string]error
}

func (h aboveHost) Lstat(p string) (hostenv.FileStat, error) {
	if err, ok := h.errs[p]; ok {
		return hostenv.FileStat{Mode: 0o644}, err
	}
	if n := filepath.Base(p); (n == "composer.json" || n == "composer.lock" || n == "vendor") && !strings.HasPrefix(p, h.dir+string(filepath.Separator)) {
		return hostenv.FileStat{}, &fs.PathError{Op: "lstat", Path: p, Err: fs.ErrNotExist}
	}
	return h.Live.Lstat(p)
}

func useAboveHost(t *testing.T, dir string, errs map[string]error) {
	old := hostSource
	hostSource = func() hostenv.Source { return aboveHost{&hostenv.Live{}, dir, errs} }
	t.Cleanup(func() { hostSource = old })
}

// An audit of part of a project does not leave out what the whole project's
// would report: with a composer.json, composer.lock or vendor/ above the
// folder audited, or one that cannot be told, the files are not taken to name
// every library.
func TestAppCodeAuditOwnMethodPartOfProject(t *testing.T) {
	const yii, other = `{"require": {"yiisoft/yii2": "~2.0"}}`, `{"require": {"monolog/monolog": "^3"}}`
	for _, c := range []struct {
		name  string
		files map[string]string // besides app/a.php and app/q.php
		scan  string            // the folder audited
		link  string            // a link to app/ there, audited instead
		above string            // errs: this file in the folder above the test's
		err   error
		want  bool // reported
	}{
		{name: "nothing above", scan: "app"},
		{name: "the whole project, composer.json names the library", files: map[string]string{"composer.json": yii}, scan: ".", want: true},
		{name: "the whole project, composer.json names another", files: map[string]string{"composer.json": other}, scan: "."},
		{name: "composer.json above", files: map[string]string{"composer.json": yii}, scan: "app", want: true},
		{name: "composer.json above names another library: not read", files: map[string]string{"composer.json": other}, scan: "app", want: true},
		{name: "composer.lock above", files: map[string]string{"composer.lock": "{}"}, scan: "app", want: true},
		{name: "vendor/ above", files: map[string]string{"vendor/x/y/z.php": "<?php\n"}, scan: "app", want: true},
		{name: "composer.json in the folder audited names the library", files: map[string]string{"app/composer.json": yii}, scan: "app", want: true},
		{name: "composer.json in the folder audited names another", files: map[string]string{"app/composer.json": other}, scan: "app"},
		{name: "a link to the folder: above is where it leads", files: map[string]string{"composer.json": yii}, link: "www", want: true},
		{name: "a link to the folder, nothing above", link: "www"},
		{name: "further up, outside the app paths", scan: "app", above: "composer.json", want: true},
		{name: "above cannot be read", scan: "app", above: "composer.json", err: fs.ErrPermission, want: true},
		{name: "vendor above cannot be read", scan: "app", above: "vendor", err: fs.ErrPermission, want: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := newKeptAudit(t, nil)
			files := map[string]string{"proj/app/a.php": ownWhere["a.php"], "proj/app/q.php": ownWhere["q.php"]}
			for n, b := range c.files {
				files["proj/"+n] = b
			}
			for n, b := range files {
				p := filepath.Join(k.dir, filepath.FromSlash(n))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(b), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var errs map[string]error
			if c.above != "" {
				errs = map[string]error{filepath.Join(filepath.Dir(k.dir), c.above): c.err}
			}
			useAboveHost(t, k.dir, errs)
			root := filepath.Join(k.dir, "proj", c.scan)
			if c.link != "" {
				if onWindows() {
					t.Skip("a root that is a link is not followed there (watchRoot)")
				}
				root = filepath.Join(k.dir, c.link)
				if err := os.Symlink(filepath.Join(k.dir, "proj", "app"), root); err != nil {
					t.Fatal(err)
				}
				root += string(filepath.Separator) + "." // cleaned by the audit
			}
			res := AppCodeAudit(context.Background(), []string{root}, nil)
			if c.link != "" && res.Files == 0 {
				// the walk does not follow a root that is a link; what is above it is told all the same
				if got := libraryAbove(hostSource(), cleanRoots([]string{root})); got != c.want {
					t.Errorf("libraryAbove = %v, want %v", got, c.want)
				}
				return
			}
			got := slices.ContainsFunc(res.Findings, func(f CodeFinding) bool { return f.Rule == ownWhereRule })
			if got != c.want || (res.InjectionOwnMethod == 0) != c.want {
				t.Errorf("reported %v, %d left out; want reported %v", got, res.InjectionOwnMethod, c.want)
			}
		})
	}
}

// Calls followed across files: a library file above the folder audited changes
// nothing there. The project's own where(), reached through a helper in another
// file, stays left out, as before the files' own findings were weighed.
func TestAppCodeAuditOwnMethodAcrossFilesPartOfProject(t *testing.T) {
	const yii = `{"require": {"yiisoft/yii2": "~2.0"}}`
	for _, c := range []struct {
		name string
		comp string // where composer.json is; "" nowhere
		want bool   // reported
	}{
		{"nothing above", "", false},
		{"composer.json above", "proj/composer.json", false},
		{"composer.json in the folder audited names the library", "proj/app/composer.json", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := newKeptAudit(t, nil)
			files := map[string]string{
				"proj/app/q.php": ownWhere["q.php"],
				"proj/app/f.php": "<?php\nfunction rows_of($id) {\n  global $q;\n  $q->where(\"id = \" . $id);\n}\n",
				"proj/app/a.php": "<?php\nrequire 'q.php';\nrequire 'f.php';\nrows_of($_GET['id']);\n",
			}
			if c.comp != "" {
				files[c.comp] = yii
			}
			for n, b := range files {
				p := filepath.Join(k.dir, filepath.FromSlash(n))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(b), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			useAboveHost(t, k.dir, nil)
			res := AppCodeAudit(context.Background(), []string{filepath.Join(k.dir, "proj", "app")}, nil)
			got := slices.ContainsFunc(res.Findings, func(f CodeFinding) bool { return f.Rule == ownWhereRule })
			if res.Files != 3 && c.comp != "proj/app/composer.json" || got != c.want {
				t.Errorf("%d files, reported %v; want reported %v", res.Files, got, c.want)
			}
		})
	}
}

// A folder reached through a link has two folders above it, as written and
// where the link leads; a library file above either one keeps the finding.
func TestAppCodeAuditOwnMethodThroughLink(t *testing.T) {
	if onWindows() {
		t.Skip("symbolic links there need a privilege")
	}
	const comp = `{"require": {"yiisoft/yii2": "~2.0"}}`
	for _, c := range []struct {
		name string
		comp string // where composer.json is; "" nowhere
		scan string
		want bool // reported
	}{
		{"composer.json beside the link", "srv/p/composer.json", "srv/p/app/src", true},
		{"composer.json beside the link, folders below it", "srv/p/composer.json", "srv/p/app/src/a/b", true},
		{"composer.json further up than the link", "srv/composer.json", "srv/p/app/src/a/b", true},
		{"composer.json where the link leads", "data/composer.json", "srv/p/app/src/a/b", true},
		{"none on either side", "", "srv/p/app/src", false},
		{"none on either side, folders below the link", "", "srv/p/app/src/a/b", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := newKeptAudit(t, nil)
			code := "data/app" + strings.TrimPrefix(c.scan, "srv/p/app")
			files := map[string]string{code + "/a.php": ownWhere["a.php"], code + "/q.php": ownWhere["q.php"], "srv/p/README": ""}
			if c.comp != "" {
				files[c.comp] = comp
			}
			for n, b := range files {
				p := filepath.Join(k.dir, n)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(b), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(filepath.Join(k.dir, "data", "app"), filepath.Join(k.dir, "srv", "p", "app")); err != nil {
				t.Fatal(err)
			}
			useAboveHost(t, k.dir, nil)
			res := AppCodeAudit(context.Background(), []string{filepath.Join(k.dir, c.scan)}, nil)
			got := slices.ContainsFunc(res.Findings, func(f CodeFinding) bool { return f.Rule == ownWhereRule })
			if res.Files != 2 || got != c.want || (res.InjectionOwnMethod == 0) != c.want {
				t.Errorf("%d files, reported %v, %d left out; want 2, reported %v", res.Files, got, res.InjectionOwnMethod, c.want)
			}
		})
	}
}

// A root written relative to the working folder is looked above all the same.
func TestLibraryAboveRelativeRoot(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "p", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "p", "composer.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(dir, "p"))
	if !libraryAbove(&hostenv.Live{}, []string{"app"}) {
		t.Error("the composer.json above app is not seen")
	}
}

// The audit leaves the file's own finding out once the project is indexed,
// counts it, and does the same from the results it kept (the second audit
// does not scan a.php on its own again).
func TestAppCodeAuditOwnMethod(t *testing.T) {
	k := newKeptAudit(t, ownWhere)
	useAboveHost(t, k.dir, nil)
	for i := range 2 {
		k.mu.Lock()
		k.own = nil
		k.mu.Unlock()
		res := AppCodeAudit(context.Background(), []string{k.dir}, nil)
		for _, f := range res.Findings {
			if f.Rule == ownWhereRule {
				t.Errorf("audit %d: %s:%d %s reported", i+1, filepath.Base(f.Path), f.Line, f.Rule)
			}
		}
		if res.InjectionOwnMethod == 0 {
			t.Errorf("audit %d: no finding counted as left out", i+1)
		}
		if i == 1 && slices.Contains(k.own, "a.php") {
			t.Errorf("the second audit scanned a.php on its own again: %v", k.own)
		}
	}
}

// What the project's pass reports on the same line stays: the file's own
// finding is left out before the two are merged, not after.
func TestAppCodeAuditOwnMethodFilterBeforeMerge(t *testing.T) {
	k := newKeptAudit(t, ownWhere)
	useAboveHost(t, k.dir, nil)
	calls := projectScan
	projectScan = func(pr *engine.Project, p string, b []byte, skip map[string]bool) (engine.CallsPart, error) {
		res, err := calls(pr, p, b, skip)
		if filepath.Base(p) == "a.php" {
			res.Found = append(res.Found, engine.Finding{RuleID: ownWhereRule, Path: p, Line: 4, Severity: "critical", Tier: "alert"})
		}
		return res, err
	}
	found, _ := k.run()
	if !slices.Contains(found, "a.php:4 "+ownWhereRule) {
		t.Errorf("the project's pass's finding at a.php:4 is gone: %v", found)
	}
}

// Kept results keep the file-alone pass's Sinks by index; results without
// them (kept before) leave every finding in.
func TestPassResultSinks(t *testing.T) {
	e, err := injectionEngine()
	if err != nil {
		t.Fatal(err)
	}
	pr := e.NewProject([]string{"q.php"}, func(p string) ([]byte, error) { return []byte(ownWhere[p]), nil }, engine.ProjectOptions{})
	own, _, err := e.ScanTimed("php", "a.php", []byte(ownWhere["a.php"]))
	if err != nil {
		t.Fatal(err)
	}
	if _, left := pr.FilterOwn(own); left == 0 {
		t.Fatalf("nothing to leave out in %v", own)
	}
	b, err := json.Marshal(&passResult{Found: own, Sinks: keepSinks(own)})
	if err != nil {
		t.Fatal(err)
	}
	var back passResult
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if _, left := pr.FilterOwn(back.found()); left == 0 {
		t.Errorf("read back with Sinks: nothing left out")
	}
	old := passResult{Found: back.Found} // as kept before Sinks
	if kept, left := pr.FilterOwn(old.found()); left != 0 || len(kept) != len(own) {
		t.Errorf("read back without Sinks: %d left out, %d of %d kept", left, len(kept), len(own))
	}
	var f engine.Finding // a finding's own JSON does not hold them
	if fb, err := json.Marshal(own[0]); err != nil || json.Unmarshal(fb, &f) != nil || f.Sinks() != nil || own[0].Sinks() == nil {
		t.Errorf("a finding's JSON holds Sinks: %v", f.Sinks())
	}
}
