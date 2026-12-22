package tools

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/nt-neil/shentu/hostenv"
)

// Globally installed npm packages (npm install -g): they come with no lock
// file, so the lock file scan does not see them. Each global node_modules
// folder is read as a folder of installed packages, each package's
// package.json giving its name and version, the packages they bring along
// (their own node_modules) too, and checked against OSV as npm.

// npmGlobalSystem are the global folders of the system's npm: a distribution's
// or NodeSource's node (prefix /usr), one built or installed by hand
// (/usr/local), Homebrew's.
var npmGlobalSystem = []string{"/usr/lib/node_modules", "/usr/local/lib/node_modules", "/opt/homebrew/lib/node_modules"}

// npmGlobalUser are a user's global folders, under a root of app_paths
// (/root) or a home in it (/home/*): nvm's, and the prefix npm's own docs
// suggest (~/.npm-global).
var npmGlobalUser = []string{".nvm/versions/node/*/lib/node_modules", ".npm-global/lib/node_modules"}

// The read's bounds: past them it is said, never taken as nothing installed.
var (
	npmGlobalDirsMax = 50   // global folders
	npmGlobalPkgsMax = 5000 // packages in one folder, dependencies included
	npmGlobalDepth   = 8    // node_modules inside node_modules
)

// findNpmGlobal returns the global node_modules folders: the system's (when
// system) and those under roots.
func findNpmGlobal(roots []string, system bool) []string {
	src := hostSource()
	var cands []string
	if system {
		cands = append(cands, npmGlobalSystem...)
	}
	for _, r := range roots {
		for _, u := range npmGlobalUser {
			cands = append(cands, r+"/"+u, r+"/*/"+u)
		}
	}
	seen := map[string]bool{}
	var dirs []string
	for _, c := range cands {
		for _, d := range hostenv.Glob(src, c) {
			if st, err := hostenv.Lstat(src, d); err != nil || !st.Mode.IsDir() || seen[d] {
				continue
			}
			seen[d] = true
			dirs = append(dirs, d)
		}
	}
	sort.Strings(dirs)
	return dirs
}

// npmGlobalRead is one global folder read.
type npmGlobalRead struct {
	pkgs  []pkg
	notes []string
}

// readNpmGlobal reads the packages of one global node_modules folder and
// those they bring along.
func readNpmGlobal(dir string) npmGlobalRead {
	var r npmGlobalRead
	src, hp := hostSource(), hostPaths()
	unread, links, cut, deep := 0, 0, 0, 0
	var walk func(nm string, depth int) error
	walk = func(nm string, depth int) error {
		ents, err := lsDir(src, nm)
		if err != nil {
			return err
		}
		var mods []string
		for _, e := range ents {
			switch {
			case strings.HasPrefix(e.name, "."): // .bin, .package-lock.json
			case e.isLink():
				links++ // npm link: the package is elsewhere, a project's own
			case !e.isDir():
			case strings.HasPrefix(e.name, "@"):
				scoped, err := lsDir(src, hp.Join(nm, e.name))
				if err != nil {
					unread++
					continue
				}
				for _, s := range scoped {
					switch {
					case s.isLink():
						links++
					case s.isDir():
						mods = append(mods, hp.Join(nm, e.name, s.name))
					}
				}
			default:
				mods = append(mods, hp.Join(nm, e.name))
			}
		}
		for _, m := range mods {
			if len(r.pkgs) >= npmGlobalPkgsMax {
				cut++
				continue
			}
			b, ok := readHead(src, hp.Join(m, "package.json"), sitePkgHead)
			var pj struct{ Name, Version string }
			if !ok || json.Unmarshal(b, &pj) != nil || pj.Name == "" || pj.Version == "" {
				unread++
				continue
			}
			r.pkgs = append(r.pkgs, pkg{pj.Name, pj.Version})
			sub := hp.Join(m, "node_modules")
			if st, err := hostenv.Lstat(src, sub); err != nil || !st.Mode.IsDir() {
				continue
			}
			if depth+1 > npmGlobalDepth {
				deep++
				continue
			}
			if err := walk(sub, depth+1); err != nil {
				unread++
			}
		}
		return nil
	}
	if err := walk(dir, 0); err != nil {
		r.notes = append(r.notes, dir+" 讀不到（"+errText(err)+"）")
		return r
	}
	if cut > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%s 有 %d 個套件超過單一資料夾 %d 個的上限，沒有檢查", dir, cut, npmGlobalPkgsMax))
	}
	if deep > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%s 有 %d 個套件的 node_modules 超過 %d 層，裡面沒有檢查", dir, deep, npmGlobalDepth))
	}
	if unread > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%s 有 %d 個套件的 package.json 讀不到或沒有名稱、版本，沒有檢查", dir, unread))
	}
	if links > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%s 有 %d 個套件是 symlink（npm link），沒有檢查", dir, links))
	}
	r.pkgs = uniq(r.pkgs)
	sort.Slice(r.pkgs, func(i, j int) bool {
		if r.pkgs[i].Name != r.pkgs[j].Name {
			return r.pkgs[i].Name < r.pkgs[j].Name
		}
		return r.pkgs[i].Version < r.pkgs[j].Version
	})
	return r
}
