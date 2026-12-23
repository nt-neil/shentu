package tools

import (
	"context"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

func TestRequirementsUnpinned(t *testing.T) {
	for name, c := range map[string]struct {
		body     string
		pins     []pkg
		unpinned int
		refs     []string
	}{
		"pinned, as pip-compile writes": {"# by pip-compile\n--index-url https://pypi.example/simple\ndjango==3.2.0 \\\n    --hash=sha256:00 \\\n    --hash=sha256:11\n    # via -r requirements.in\nrequests[socks] == 2.25.1 ; python_version < \"3.12\"  # why\n", []pkg{{"django", "3.2.0"}, {"requests", "2.25.1"}}, 0, nil},
		"byte order mark, ===":          {"\ufeffflask===2.0.0\r\n", []pkg{{"flask", "2.0.0"}}, 0, nil},
		"ranges and no version":         {"flask>=2\nrequests\nurllib3~=2.0\ndjango==3.2.*\n", nil, 4, nil},
		"git, URL, local, editable": {"git+https://git.example/a.git@v1#egg=a\nb @ https://files.example/b-1.0.zip\nhttps://files.example/c-1.0-py3-none-any.whl\n./d\n-e .\n--editable=./f\n",
			nil, 6, nil},
		"other files": {"-r base.txt\n-rdev.txt\n--requirement=../x.txt\n-c constraints.txt # pins\n--constraint https://files.example/c.txt\n-r base.txt\na==1.0\n",
			[]pkg{{"a", "1.0"}}, 0, []string{"base.txt", "dev.txt", "../x.txt", "constraints.txt", "https://files.example/c.txt"}},
		"several options in a line, long ones shortened": {"--index-url https://pypi.example/simple -r base.txt --constr=c.txt\n--pre --requirem dev.txt --edit ./x -e./y\n--require-hashes\n--extra-index-url https://files.example/simple\n",
			nil, 2, []string{"base.txt", "c.txt", "dev.txt"}},
		"a line joined, a comment not": {"a \\\n==1.0\n# b \\\nc==2.0\nd==3.0 \\", []pkg{{"a", "1.0"}, {"c", "2.0"}, {"d", "3.0"}}, 0, nil},
	} {
		pins, unpinned, refs, err := requirements([]byte(c.body))
		if err != nil || !slices.Equal(pins, c.pins) || unpinned != c.unpinned || !slices.Equal(refs, c.refs) {
			t.Errorf("%s: %v, %d unpinned, refs %q, %v", name, pins, unpinned, refs, err)
		}
	}
}

func TestPipfileUnpinned(t *testing.T) {
	pins, unpinned, err := pipfileLocked([]byte(`{"_meta":{"hash":{"sha256":"00"},"pipfile-spec":6,"requires":{"python_version":"3.12"},"sources":[{"name":"pypi"}]},"docs":{"sphinx":{"version":"==7.0.0"},"theme":{"path":"./theme"}},"default":{"a":{"version":"==1.0"},"b":{"git":"https://git.example/b.git","ref":"0"},"c":{"path":".","editable":true}},"develop":{"d":{"version":"*"}}}`))
	slices.SortFunc(pins, func(a, b pkg) int { return strings.Compare(a.Name, b.Name) })
	if err != nil || !slices.Equal(pins, []pkg{{"a", "1.0"}, {"sphinx", "7.0.0"}}) || unpinned != 4 {
		t.Errorf("%v, %d unpinned, %v", pins, unpinned, err)
	}
}

// deniedDirs is a host with folders this user may not list, and paths
// (noStat) that cannot be looked at at all, as a mount of another user's.
type deniedDirs struct {
	treeHost
	denied, noStat []string
}

func (h deniedDirs) Lstat(p string) (hostenv.FileStat, error) {
	if slices.Contains(h.noStat, p) {
		return hostenv.FileStat{}, &fs.PathError{Op: "lstat", Path: p, Err: fs.ErrPermission}
	}
	return h.treeHost.Lstat(p)
}

// Where only some of a folder's entries cannot be looked at, those are
// named, not the folder, whose other entries were checked.
func TestLockfilesUnreadPaths(t *testing.T) {
	files := map[string]string{
		"/home/u/a/requirements.txt": "a==1.0\n",
		"/home/u/mnt/x":              "",
		"/home/u/z/requirements.txt": "z==1.0\n",
		"/home/v/p/x":                "",
		"/home/v/q/x":                "",
	}
	withHost(t, deniedDirs{treeHost: treeHost{files: files}, noStat: []string{"/home/u/mnt", "/home/v/p", "/home/v/q"}})
	out, _, _, _, left := findLockfiles([]string{"/home"})
	if len(out) != 2 || !slices.Equal(left.unread, []string{"/home/u/mnt", "/home/v"}) {
		t.Errorf("%d lock files, not read: %q", len(out), left.unread)
	}
	// The root itself.
	withHost(t, deniedDirs{treeHost: treeHost{files: files}, noStat: []string{"/home"}})
	if out, _, _, _, left := findLockfiles([]string{"/home"}); len(out) != 0 || !slices.Equal(left.unread, []string{"/home"}) {
		t.Errorf("the root: %d lock files, not read: %q", len(out), left.unread)
	}
}

// npm reads npm-shrinkwrap.json in place of a package-lock.json beside it:
// so does the scan, or one vulnerability would be told twice.
func TestShrinkwrapBesidePackageLock(t *testing.T) {
	const lock = `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}`
	withHost(t, treeHost{files: map[string]string{
		"/srv/both/npm-shrinkwrap.json": lock, "/srv/both/package-lock.json": lock,
		"/srv/both/sub/package-lock.json": lock, "/srv/link/package-lock.json": lock,
	}, links: map[string]string{"/srv/link/npm-shrinkwrap.json": "/srv/both/npm-shrinkwrap.json"}})
	var got []string
	for _, l := range FindLockfiles([]string{"/srv"}) {
		got = append(got, l.Path)
	}
	// A link is not followed, so the package-lock.json beside it is read.
	if want := []string{"/srv/both/npm-shrinkwrap.json", "/srv/both/sub/package-lock.json", "/srv/link/package-lock.json"}; !slices.Equal(got, want) {
		t.Errorf("read %q, want %q", got, want)
	}
}

// An npm-shrinkwrap.json that cannot be read, or gives no package, takes
// nothing away: the package-lock.json beside it is checked, and it is itself
// said to be not checked. Where both can be read, one of them tells.
func TestShrinkwrapNotRead(t *testing.T) {
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	const lock = `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}`
	for _, c := range []struct {
		name, shrinkwrap string
		hits             []string // the files with the vulnerability
		unread           bool     // the shrinkwrap is said to be not checked
	}{
		{"both read", lock, []string{"npm-shrinkwrap.json"}, false},
		{"damaged", `{"lockfileVersion":3,"pack`, []string{"package-lock.json"}, true},
		{"too large", strings.Repeat(" ", maxLockfile+1), []string{"package-lock.json"}, true},
		{"no package", `{"lockfileVersion":3,"packages":{}}`, []string{"package-lock.json"}, false},
	} {
		withHost(t, treeHost{files: map[string]string{"/srv/npm-shrinkwrap.json": c.shrinkwrap, "/srv/package-lock.json": lock}})
		out, err := appVulnsIn(context.Background(), &http.Client{Transport: &pickyOSV{}}, []string{"/srv"}, false)
		if err != nil {
			t.Fatal(err)
		}
		var hits []string
		unread := false
		rs, _ := out["files"].([]AppResult)
		for _, r := range rs {
			name := strings.TrimPrefix(r.Path, "/srv/")
			if len(r.Affected) > 0 {
				hits = append(hits, name)
			}
			unread = unread || name == "npm-shrinkwrap.json" && strings.HasPrefix(r.Error, "not checked: ")
		}
		if !slices.Equal(hits, c.hits) || unread != c.unread || out["total_vulns"] != 1 {
			t.Errorf("%s: %+v, total %v", c.name, rs, out["total_vulns"])
		}
	}
}

func (h deniedDirs) ReadDir(p string) ([]string, error) {
	if slices.Contains(h.denied, p) {
		return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
	}
	return h.treeHost.ReadDir(p)
}

// What a lock file does not pin, the files it takes in that are not read
// and the folders that could not be are counted and said; a file with
// nothing pinned is an error, not one without vulnerabilities.
func TestAppVulnsNotPinned(t *testing.T) {
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	scan := func(files map[string]string, denied ...string) (map[string]any, map[string]AppResult, string) {
		withHost(t, deniedDirs{treeHost: treeHost{files: files}, denied: denied})
		out, err := appVulnsIn(context.Background(), &http.Client{Transport: &pickyOSV{}}, []string{"/srv"}, false)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]AppResult{}
		rs, _ := out["files"].([]AppResult)
		for _, r := range rs {
			got[r.Path] = r
		}
		left, _ := out["lock_files_partial"].([]string)
		return out, got, strings.Join(left, "\n")
	}
	out, got, left := scan(map[string]string{
		"/srv/a/requirements.txt":     "a==1.0\nb>=2\nc\n-r base.txt\n-r sub/requirements.txt\n-c /srv/b/requirements.txt\n",
		"/srv/a/base.txt":             "z==1.0\n",
		"/srv/a/sub/requirements.txt": "d==1.0\n",
		"/srv/b/requirements.txt":     "e\nf>=1\n",
		"/srv/c/Pipfile.lock":         `{"_meta":{},"default":{"g":{"version":"==1.0"},"h":{"git":"https://git.example/h.git"}}}`,
		"/srv/d/npm-shrinkwrap.json":  `{"lockfileVersion":3,"packages":{"node_modules/old":{"name":"real","version":"1.2.5"}}}`,
		"/srv/shut/go.mod":            "module x\n\nrequire example.com/a v1.0.0\n",
	}, "/srv/shut")
	if r := got["/srv/a/requirements.txt"]; r.Error != "" || r.Packages != 1 || r.Unpinned != 2 || r.RefsLeft != 1 || len(r.Affected) != 1 {
		t.Errorf("some pinned, one file of three not read: %+v", r)
	}
	if r := got["/srv/b/requirements.txt"]; r.Error != "not checked: none of its entries is pinned to a version" || r.Unread != "lock_unpinned" || r.Unpinned != 2 {
		t.Errorf("nothing pinned: %+v", r)
	}
	if r := got["/srv/d/npm-shrinkwrap.json"]; len(r.Affected) != 1 || r.Affected[0].Package != "real" || !slices.Equal(r.Affected[0].InstalledAs, []string{"old"}) {
		t.Errorf("npm-shrinkwrap.json: %+v", r)
	}
	want := "找 lock 檔時有 1 個路徑讀不到，沒有檢查：/srv/shut\n" +
		"3 個項目沒有固定版本（或是 git、網址、本機路徑），沒有檢查，在 2 個檔案裡：/srv/a/requirements.txt、/srv/c/Pipfile.lock\n" +
		"-r 或 -c 引用的 1 個檔案沒有檢查，引用它們的有 1 個檔案：/srv/a/requirements.txt"
	if left != want {
		t.Errorf("left out:\n%s\nwant:\n%s", left, want)
	}
	if p, _ := out["partial"].(string); !strings.HasSuffix(p, strings.ReplaceAll(want, "\n", "；")) {
		t.Errorf("partial %q", p)
	}
	// Below the 6th folder nothing is looked into: said where folders are
	// left there, but not for the kinds never looked into.
	_, got, left = scan(map[string]string{
		"/srv/1/2/3/4/5/6/requirements.txt":     "a==1.0\n",
		"/srv/1/2/3/4/5/6/7/requirements.txt":   "b==1.0\n",
		"/srv/1/2/3/4/5/6/8/9/requirements.txt": "c==1.0\n",
		"/srv/1/2/3/4/5/x/node_modules/p/q.js":  "",
		"/srv/1/2/3/4/5/y/z.txt":                "",
	})
	if len(got) != 1 || got["/srv/1/2/3/4/5/6/requirements.txt"].Packages != 1 || left != "找 lock 檔只看到第 6 層資料夾，有 1 個路徑底下更深的沒有檢查：/srv/1/2/3/4/5/6" {
		t.Errorf("past the 6th folder: %v, left out %q", got, left)
	}
	// Everything pinned and read: nothing said.
	if out, _, left := scan(map[string]string{"/srv/a/requirements.txt": "a==1.0\n", "/srv/b/Pipfile.lock": `{"_meta":{},"default":{"g":{"version":"==1.0"}}}`}); left != "" || out["partial"] != nil {
		t.Errorf("all pinned: %v", out["partial"])
	}
}
