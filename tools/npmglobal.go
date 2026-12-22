package tools

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/nt-neil/shentu/detect"
	"github.com/nt-neil/shentu/hostenv"
)

// Globally installed npm packages (npm install -g): they come with no lock
// file, so the lock file scan does not see them. Each global node_modules
// folder is read as a folder of installed packages, each package's
// package.json giving its name and version, the packages they bring along
// (their own node_modules) too, and checked against OSV as npm.
//
// Not covered: Linuxbrew's, fnm's, volta's, asdf's, pnpm's and yarn's global
// folders, and Windows' %APPDATA%\npm.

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

// npmName and npmVersion are what a package.json's name and version must
// look like to be asked about: the file says what whoever can write it wants,
// and OSV fails the whole query for one name of thousands of characters, and
// takes a version that is none for one every advisory affects (2026-12-22).
var (
	npmName    = regexp.MustCompile(`^(@[A-Za-z0-9~._-]+/)?[A-Za-z0-9~_-][A-Za-z0-9~._-]*$`)
	npmVersion = regexp.MustCompile(`^\d{1,15}\.\d{1,15}\.\d{1,15}(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
)

func npmPkgOK(name, version string) bool {
	return len(name) <= 214 && len(version) <= 256 && npmName.MatchString(name) && npmVersion.MatchString(version)
}

// npmMissing reports a folder that is not there: the one reason not to say
// it was not checked. (Also a path the source of a replayed host has not.)
func npmMissing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, hostenv.ErrNotRecorded) || errors.Is(err, hostenv.ErrNoStat) ||
		strings.HasSuffix(err.Error(), "not a directory")
}

// findNpmGlobal returns the global node_modules folders: the system's (when
// system) and those under roots; notes name what could not be looked at.
//
// A system folder that is a symlink (Fedora's /usr/lib/node_modules) is
// followed when its target is root's and no one else can write to it. A
// link in a user's home is not: the user could point it anywhere, and this
// runs as root.
func findNpmGlobal(roots []string, system bool) (dirs, notes []string) {
	src := hostSource()
	if onWindows() { // %APPDATA%\npm is not covered
		return nil, nil
	}
	seen := map[string]bool{}
	add := func(d, real string) {
		if !seen[real] {
			seen[real] = true
			dirs = append(dirs, d)
		}
	}
	var unread, links []string
	noted := map[string]bool{}
	note := func(list *[]string, p, why string) {
		if !noted[p] {
			noted[p] = true
			*list = append(*list, detect.Printable(p)+why)
		}
	}
	noRead := func(p string, err error) { note(&unread, p, "（"+errText(err)+"）") }
	isLink := func(st hostenv.FileStat) bool { return st.Mode&fs.ModeSymlink != 0 }

	if system {
		for _, d := range npmGlobalSystem {
			st, err := hostenv.Lstat(src, d)
			if err != nil {
				if !npmMissing(err) {
					noRead(d, err)
				}
				continue
			}
			real, rerr := hostenv.EvalSymlinks(src, d)
			switch {
			case isLink(st):
				if rerr != nil {
					noRead(d, rerr)
					continue
				}
				t, err := hostenv.Lstat(src, real)
				switch {
				case err != nil:
					noRead(d, err)
				case !t.Mode.IsDir() || t.UID != int(webConfOwner) || t.Mode.Perm()&0o022 != 0:
					note(&links, d, "（連到 "+detect.Printable(real)+"，不是只有 root 能寫入的資料夾）")
				default:
					add(real, real)
				}
			case st.Mode.IsDir():
				if rerr != nil {
					real = d
				}
				add(d, real)
			}
		}
	}

	// walk goes down from the folder cur, never through a link.
	var walk func(cur string, rest []string)
	step := func(p string, rest []string) {
		st, err := hostenv.Lstat(src, p)
		switch {
		case err != nil && !npmMissing(err):
			noRead(path.Dir(p), err)
		case err != nil:
		case isLink(st):
			note(&links, p, "")
		case st.Mode.IsDir():
			walk(p, rest)
		}
	}
	walk = func(cur string, rest []string) {
		if len(rest) == 0 {
			add(cur, cur)
			return
		}
		if rest[0] != "*" {
			step(path.Join(cur, rest[0]), rest[1:])
			return
		}
		names, err := src.ReadDir(cur)
		if err != nil && !npmMissing(err) {
			noRead(cur, err)
		}
		for _, n := range names {
			step(path.Join(cur, n), rest[1:])
		}
	}
	for _, r := range roots {
		names, err := src.ReadDir(r)
		if err != nil && !npmMissing(err) {
			noRead(r, err)
		}
		homes := []string{r}
		for _, n := range names {
			homes = append(homes, path.Join(r, n))
		}
		for i, h := range homes {
			linked := false
			if i > 0 { // the root itself is the configuration's word
				st, err := hostenv.Lstat(src, h)
				if err != nil {
					if !npmMissing(err) {
						noRead(h, err)
					}
					continue
				}
				if linked = isLink(st); !linked && !st.Mode.IsDir() {
					continue
				}
			}
			for _, u := range npmGlobalUser {
				parts := strings.Split(u, "/")
				if !linked {
					walk(h, parts)
				} else if _, err := hostenv.Lstat(src, path.Join(h, parts[0])); err == nil {
					note(&links, h, "") // a link with npm folders behind it
				} else if !npmMissing(err) {
					noRead(h, err)
				}
			}
		}
	}
	sort.Strings(dirs)
	list := func(l []string) string {
		sort.Strings(l)
		s := strings.Join(l[:min(5, len(l))], "、")
		if len(l) > 5 {
			s += fmt.Sprintf(" 等 %d 個", len(l))
		}
		return s
	}
	if len(unread) > 0 {
		notes = append(notes, "資料夾讀不到，裡面有沒有全域 npm 套件沒有檢查："+list(unread))
	}
	if len(links) > 0 {
		notes = append(notes, "全域 npm 資料夾是 symlink，沒有跟過去檢查："+list(links))
	}
	return dirs, notes
}

// npmGlobalRead is one global folder read.
type npmGlobalRead struct {
	pkgs  []pkg
	notes []string
	// via is, for a package that is there only as another one's dependency,
	// the global package that brings it along: the one to update.
	via map[pkg]string
}

// readNpmGlobal reads the packages of one global node_modules folder and
// those they bring along.
func readNpmGlobal(dir string) npmGlobalRead {
	r := npmGlobalRead{via: map[pkg]string{}}
	src, hp := hostSource(), hostPaths()
	unread, odd, links, cut, deep := 0, 0, 0, 0, 0
	top := map[pkg]bool{}
	var walk func(nm, by string, depth int) error
	walk = func(nm, by string, depth int) error {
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
			case e.err != nil:
				unread++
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
					case s.err != nil:
						unread++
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
			owner := by
			if k := (pkg{pj.Name, pj.Version}); !npmPkgOK(pj.Name, pj.Version) {
				odd++
			} else {
				r.pkgs = append(r.pkgs, k)
				if by == "" {
					top[k], owner = true, pj.Name
				} else if r.via[k] == "" {
					r.via[k] = by
				}
			}
			if owner == "" { // its name cannot be said: its folder's
				owner = detect.Printable(hp.Base(m))
			}
			sub := hp.Join(m, "node_modules")
			st, err := hostenv.Lstat(src, sub)
			switch {
			case err != nil && npmMissing(err):
				continue
			case err != nil:
				unread++
				continue
			case st.Mode&fs.ModeSymlink != 0:
				links++
				continue
			case !st.Mode.IsDir():
				continue
			}
			if depth+1 > npmGlobalDepth {
				deep++
				continue
			}
			if err := walk(sub, owner, depth+1); err != nil {
				unread++
			}
		}
		return nil
	}
	if err := walk(dir, "", 0); err != nil {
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
	if odd > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%s 有 %d 個套件的名稱或版本不符合 npm 的格式，沒有檢查", dir, odd))
	}
	if links > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%s 有 %d 個套件是 symlink（npm link），沒有檢查", dir, links))
	}
	for k := range top {
		delete(r.via, k)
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
