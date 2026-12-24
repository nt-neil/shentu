package tools

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"

	"github.com/nt-neil/shentu/hostenv"
)

var appVulns = Tool{
	Name:        "app_vulns",
	Description: "Finds application dependency lock files (npm package-lock.json and npm-shrinkwrap.json, composer.lock, requirements.txt, Pipfile.lock, poetry.lock, go.mod, Gemfile.lock) under the configured app paths and checks them against OSV, marking vulnerabilities that CISA lists as actively exploited. Where npm-shrinkwrap.json and package-lock.json are in one folder both are checked, and what they share is reported with package-lock.json (in_package_lock counts it): which of the two npm uses depends on its version. Lock files of kinds not supported yet (yarn.lock, pnpm-lock.yaml, bun, uv, pdm, Cargo) are listed with an error: their packages were not checked. unpinned counts a file's entries without a version to check (a requirements.txt line without ==, a git or URL install), refs_not_read the files its -r and -c lines name that were not read: say so, they are not free of vulnerabilities. The Python packages installed in site-packages folders (venvs under the app paths, and the system's when no path is given) are checked the same way, as are the global npm packages (npm install -g: the system's when no path is given, nvm's and ~/.npm-global under the app paths; for one with update_instead, advise updating that package, npm itself for npm's own, not the dependency by itself; Linuxbrew's, fnm's, volta's, asdf's, pnpm's, yarn's and Windows' global folders are not covered), and .pth files there that run code at every Python start are listed (known names the tool whose own file it is; one without it is worth a look). Use it for web apps and services, which package_vulns (OS packages) does not cover. installed_as gives the names a package is installed under when npm aliases are among them, its own first if it is there too (installed_as_more: how many more aliases there are): tell the user all of them, each is a copy to upgrade.",
	Params: schema(`{"type":"object","properties":{
		"path":{"type":"string","description":"only lock files under this directory (must be inside the app paths)"}}}`),
	Run: func(ctx context.Context, env *Env, args json.RawMessage) (any, error) {
		var a struct {
			Path string `json:"path"`
		}
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		roots := env.AppPaths
		if a.Path != "" {
			clean := hostPaths().Clean(a.Path) // the host's spelling (S-280-1)
			if !insideAny(clean, env.AppPaths) {
				return nil, fmt.Errorf("path is not inside the app paths: %s", strings.Join(env.AppPaths, ", "))
			}
			roots = []string{clean}
		}
		return appVulnsIn(ctx, env.HTTP, roots, a.Path == "") // the system's site-packages only when not asked about one path
	},
}

// Lockfile is one dependency manifest and what it pins.
type Lockfile struct {
	Path      string `json:"path"`
	Ecosystem string `json:"ecosystem"`
	pkgs      []pkg
	kind      string         // "site-packages", "node_modules": a folder of installed packages, not a lock file
	via       map[pkg]string // node_modules: see npmGlobalRead
	unread    *lockUnread    // why its packages are not known: not the same as none
	alias     map[pkg]NpmNames
	// unpinned is how many entries name no version to check (a line
	// without ==, a git, URL or local install); refs the files a
	// requirements.txt takes in with -r and -c, as written.
	unpinned int
	refs     []string
	inLock   int // see onceBesideLock
}

var lockParsers = map[string]struct {
	eco   string
	parse func([]byte) ([]pkg, error)
}{
	"package-lock.json":   {"npm", parseNpmLock},
	"npm-shrinkwrap.json": {"npm", parseNpmLock}, // the same format, by npm shrinkwrap
	"composer.lock":       {"Packagist", parseComposerLock},
	"requirements.txt":    {"PyPI", parseRequirements},
	"Pipfile.lock":        {"PyPI", parsePipfileLock},
	"poetry.lock":         {"PyPI", parsePoetryLock},
	"go.mod":              {"Go", parseGoMod},
	"Gemfile.lock":        {"RubyGems", parseGemfileLock},
}

// otherLocks are the lock files known by name only: their packages are not
// checked, which is said.
var otherLocks = map[string]string{
	"yarn.lock": "npm", "pnpm-lock.yaml": "npm", "bun.lock": "npm", "bun.lockb": "npm",
	"uv.lock": "PyPI", "pdm.lock": "PyPI", "Cargo.lock": "crates.io",
}

// maxOtherLocks is how many of them are listed; the rest are counted.
const maxOtherLocks = 100

// lockUnread is why a lock file's packages are not known. Key is the daily
// report's text for it (dailytext.go).
type lockUnread struct{ key, text string }

var (
	lockTooLarge = &lockUnread{"lock_large", fmt.Sprintf("larger than %d MiB", maxLockfile>>20)}
	lockNoRead   = &lockUnread{"lock_noread", "the file could not be read"}
	lockFormat   = &lockUnread{"lock_format", "not in the format its name says, or empty"}
	lockConflict = &lockUnread{"lock_conflict", "it has unresolved merge conflicts"}
	lockUnpinned = &lockUnread{"lock_unpinned", "none of its entries is pinned to a version"}
	lockOther    = &lockUnread{"lock_other", "Shentu does not read this kind of lock file yet"}
)

var skipDirs = map[string]bool{"node_modules": true, ".git": true, "vendor": true, "venv": true, ".venv": true,
	"__pycache__": true, "site-packages": true, ".cache": true, "proc": true}

// lockDepth is how many folders below a root are looked into.
const lockDepth = 6

// FindLockfiles walks roots (at most lockDepth levels deep) through the host source
// and returns up to 100 lock files.
func FindLockfiles(roots []string) []Lockfile {
	out, _, _, _, _ := findLockfiles(roots)
	return out
}

// findLockfiles is FindLockfiles, the lock files of kinds not read
// (otherLocks: apart, so that they take no place of those that are), the
// ones skipped as no regular file (S-257-3), the roots left at the limit
// with at least one more lock file in them, and what the walk did not look
// into. Of a requirements.txt's refs, those not among out are kept.
func findLockfiles(roots []string) (out, other []Lockfile, skipped notRegularCount, cut []string, left lockLeft) {
	src := hostSource()
	seen := map[string]bool{}   // left's own
	looked := map[string]bool{} // folders with an entry that could be looked at
	type failed struct {
		path  string
		entry bool // an entry that could not be looked at, not a folder that could not be listed
	}
	var fails []failed
	defer func() {
		// Where none of a folder's entries could be looked at, the folder is
		// said, once; where only some could not (a mount root may not read
		// in a home), each of those.
		for _, f := range fails {
			p := f.path
			if up := hostPaths().Dir(p); f.entry && !looked[up] {
				p = up
			}
			if !seen[p] {
				seen[p] = true
				left.unread = append(left.unread, p)
			}
		}
		hp, found := hostPaths(), map[string]bool{}
		for _, l := range out {
			found[hp.Clean(l.Path)] = true
		}
		for i, l := range out {
			out[i].refs = slices.DeleteFunc(l.refs, func(r string) bool {
				if r = hp.FromSlash(r); !hp.IsAbs(r) {
					r = hp.Join(hp.Dir(l.Path), r)
				}
				return found[hp.Clean(r)]
			})
		}
	}()
	for _, root := range roots {
		hp := hostPaths() // the host's spelling (S-272-2)
		base := strings.Count(hp.Clean(root), hp.Sep)
		hostenv.Walk(src, root, func(p string, st hostenv.FileStat, err error) error {
			if err != nil {
				// gone, or a replay without it: nothing known to be there
				if errors.Is(err, fs.ErrNotExist) || errors.Is(err, hostenv.ErrNotRecorded) || errors.Is(err, hostenv.ErrNoStat) {
					return nil
				}
				fails = append(fails, failed{p, !st.Mode.IsDir() && p != root})
				return nil
			}
			if p != root {
				looked[hp.Dir(p)] = true
			}
			name := filepath.Base(p)
			if st.Mode.IsDir() {
				if skipDirs[name] {
					return filepath.SkipDir
				}
				if strings.Count(p, hp.Sep)-base > lockDepth {
					if up := hp.Dir(p); !seen[up] {
						seen[up] = true
						left.deep = append(left.deep, up)
					}
					return filepath.SkipDir
				}
				return nil
			}
			if eco := otherLocks[name]; eco != "" && st.Mode&fs.ModeSymlink == 0 {
				other = append(other, Lockfile{Path: p, Ecosystem: eco, unread: lockOther})
				return nil
			}
			lp, ok := lockParsers[name]
			if !ok {
				return nil
			}
			if !st.Mode.IsRegular() {
				if st.Mode&fs.ModeSymlink == 0 { // a link is not followed by design
					skipped.add(p)
				}
				return nil
			}
			if len(out) == maxLockfiles { // one more than is read: how many more is not counted
				cut = append(cut, root)
				return filepath.SkipAll
			}
			l := Lockfile{Path: p, Ecosystem: lp.eco}
			if st.Size > maxLockfile {
				l.unread = lockTooLarge
			} else if b, ok := readAt(src, p, maxLockfile, st); !ok { // the file the walk's lstat saw
				l.unread = lockNoRead
			} else {
				parse := lp.parse
				switch name {
				case "package-lock.json", "npm-shrinkwrap.json":
					parse = func(b []byte) (ps []pkg, err error) {
						ps, l.alias, err = npmLocked(b)
						return ps, err
					}
				case "requirements.txt":
					parse = func(b []byte) (ps []pkg, err error) {
						ps, l.unpinned, l.refs, err = requirements(b)
						return ps, err
					}
				case "Pipfile.lock":
					parse = func(b []byte) (ps []pkg, err error) {
						ps, l.unpinned, err = pipfileLocked(b)
						return ps, err
					}
				}
				l.pkgs, l.unread = safeParse(parse, b)
				if l.unread == nil && l.unpinned > 0 && len(l.pkgs) == 0 {
					l.unread = lockUnpinned
				}
			}
			l.pkgs = uniq(l.pkgs)
			out = append(out, l)
			return nil
		})
	}
	return out, other, skipped, cut, left
}

// onceBesideLock takes from an npm-shrinkwrap.json the packages that the
// package-lock.json beside it has in the same version, so that each is told
// once, and counts them (inLock). Both files are read: which one npm goes by
// depends on its version (npm 12 reads package-lock.json only, 11 the other
// one first), and the files do not say which npm it is.
func onceBesideLock(files []Lockfile) {
	hp, locks := hostPaths(), map[string]map[pkg]bool{}
	for _, l := range files {
		if hp.Base(l.Path) == "package-lock.json" {
			has := map[pkg]bool{}
			for _, p := range l.pkgs {
				has[p] = true
			}
			locks[hp.Dir(l.Path)] = has
		}
	}
	for i, l := range files {
		if hp.Base(l.Path) != "npm-shrinkwrap.json" {
			continue
		}
		var own []pkg
		for _, p := range l.pkgs {
			if !locks[hp.Dir(l.Path)][p] {
				own = append(own, p)
			}
		}
		files[i].pkgs, files[i].inLock = own, len(l.pkgs)-len(own)
	}
}

// lockLeft is what the search for lock files did not look into: paths
// that could not be read, and folders at lockDepth with folders below them.
type lockLeft struct{ unread, deep []string }

// lockNotes says what was left out of the lock files read, each a line of
// its own in the daily report; lockUnpinned's files are listed there
// already.
func lockNotes(files []Lockfile, left lockLeft) (notes []string) {
	if len(left.unread) > 0 {
		notes = append(notes, fmt.Sprintf("找 lock 檔時有 %d 個路徑讀不到，沒有檢查：%s", len(left.unread), first5(left.unread)))
	}
	var some, refs []string
	unpinned, nref := 0, 0
	for _, f := range files {
		if f.unpinned > 0 && f.unread == nil {
			some, unpinned = append(some, f.Path), unpinned+f.unpinned
		}
		if len(f.refs) > 0 {
			refs, nref = append(refs, f.Path), nref+len(f.refs)
		}
	}
	if unpinned > 0 {
		notes = append(notes, fmt.Sprintf("%d 個項目沒有固定版本（或是 git、網址、本機路徑），沒有檢查，在 %d 個檔案裡：%s", unpinned, len(some), first5(some)))
	}
	if nref > 0 {
		notes = append(notes, fmt.Sprintf("-r 或 -c 引用的 %d 個檔案沒有檢查，引用它們的有 %d 個檔案：%s", nref, len(refs), first5(refs)))
	}
	if len(left.deep) > 0 {
		notes = append(notes, fmt.Sprintf("找 lock 檔只看到第 %d 層資料夾，有 %d 個路徑底下更深的沒有檢查：%s", lockDepth, len(left.deep), first5(left.deep)))
	}
	return notes
}

// first5 is the first 5 of l.
func first5(l []string) string {
	if len(l) > 5 {
		return strings.Join(l[:5], "、") + fmt.Sprintf(" (+%d)", len(l)-5)
	}
	return strings.Join(l, "、")
}

// readAt reads, through src, the regular file at p a walk's Lstat saw (st):
// not past a link, only if it is still that file, at most max bytes; as
// v0.2.5 readSmallRegular did on the machine.
func readAt(src hostenv.Source, p string, max int64, st hostenv.FileStat) ([]byte, bool) {
	if !st.Mode.IsRegular() || st.Size > max {
		return nil, false
	}
	b, err := hostenv.ReadFileIfSameMax(src, p, st, max)
	return b, err == nil
}

// maxLockfile is the largest lock file read, maxLockfiles how many are.
const maxLockfile, maxLockfiles = 20 << 20, 100

// errLockFormat: a file that is not what its name says, an empty one
// included (its tool writes a header even when nothing is locked).
var errLockFormat = errors.New("not a lock file")

// safeParse keeps one malformed lock file from stopping the scan or the
// patrol: it is an error of its own, never a file without packages. The
// parser's own error, which may quote the file, is not passed on.
func safeParse(parse func([]byte) ([]pkg, error), b []byte) (out []pkg, unread *lockUnread) {
	defer func() {
		if recover() != nil {
			out, unread = nil, lockFormat
		}
	}()
	if mergeConflict.Match(b) {
		return nil, lockConflict
	}
	out, err := parse(b)
	if err != nil {
		return nil, lockFormat
	}
	return out, nil
}

var mergeConflict = regexp.MustCompile(`(?m)^<<<<<<< `)

// AppHit is a vulnerable dependency in a lock file.
type AppHit struct {
	Package string   `json:"package"`
	Version string   `json:"version"`
	IDs     []string `json:"ids"`
	NpmNames
	// Via is the global npm package that brings this one along: npm updates
	// that one, not the dependency by itself.
	Via string `json:"update_instead,omitempty"`
}

// AppResult is the scan of one lock file.
type AppResult struct {
	Path      string    `json:"path"`
	Ecosystem string    `json:"ecosystem"`
	Packages  int       `json:"packages"`
	InLock    int       `json:"in_package_lock,omitempty"` // of them, told with the package-lock.json beside it
	Unpinned  int       `json:"unpinned,omitempty"`        // entries without a version to check
	RefsLeft  int       `json:"refs_not_read,omitempty"`   // files its -r and -c lines name, not read
	Affected  []AppHit  `json:"affected,omitempty"`
	Exploited []Exploit `json:"actively_exploited,omitempty"`
	Error     string    `json:"error,omitempty"`
	// Unread is the daily report's text (dailytext.go) for why a lock file's
	// packages are not known, "lock_other" for a kind not read yet.
	Unread string `json:"-"`
	// Kind is "site-packages" for a folder of installed Python packages,
	// "node_modules" for a global npm folder (Path is the folder), empty
	// for a lock file.
	Kind string `json:"kind,omitempty"`
	// cves: the CVEs each advisory id stands for, as OSV answered the KEV
	// check (a GHSA and a PYSEC id of one vulnerability name the same CVE);
	// for detect (SurfaceApps), not the model.
	cves map[string][]string
}

// AppVulns checks every lock file under roots against OSV and CISA KEV, and
// the Python packages installed in site-packages folders and the global npm
// packages (npm install -g) under roots and the system's.
func AppVulns(ctx context.Context, hc *http.Client, roots []string) (map[string]any, error) {
	return appVulnsIn(ctx, hc, roots, true)
}

func appVulnsIn(ctx context.Context, hc *http.Client, roots []string, system bool) (map[string]any, error) {
	files, other, skipped, cut, notRead := findLockfiles(roots)
	onceBesideLock(files)
	nLock := len(files) + len(other)
	left := lockNotes(files, notRead)
	siteDirs, siteNotes := findSitePackages(roots, system)
	// every site-packages folder found: findSitePackages' own word, never
	// told from partial's length, which other notes add to (N-279-1)
	walked := len(siteNotes) == 0
	var partial []string
	if len(cut) > 0 { // first: the daily report cuts a long line at its end
		partial = append(partial, fmt.Sprintf("lock 檔最多檢查 %d 個，已達上限，這些路徑還有沒看的：%s", maxLockfiles, strings.Join(cut, "、")))
	}
	partial = append(partial, siteNotes...)
	if note := skipped.noteZh("沒有檢查"); note != "" { // lock files no regular file (S-257-3)
		partial = append(partial, note)
	}
	if more := len(other) - maxOtherLocks; more > 0 {
		partial = append(partial, fmt.Sprintf("另外 %d 個目前不支援的 lock 檔（yarn.lock、pnpm-lock.yaml 這類），沒有檢查", more))
		other = other[:maxOtherLocks]
	}
	var pth []PthFile
	for _, d := range siteDirs {
		sd := readSitePackages(d)
		partial = append(partial, sd.notes...)
		pth = append(pth, sd.pth...)
		if len(sd.pkgs) > 0 {
			files = append(files, Lockfile{Path: d, Ecosystem: "PyPI", pkgs: sd.pkgs, kind: "site-packages"})
		}
	}
	npmDirs, npmNotes := findNpmGlobal(roots, system)
	partial = append(partial, npmNotes...)
	if len(npmDirs) > npmGlobalDirsMax {
		partial = append(partial, fmt.Sprintf("全域 npm 資料夾超過 %d 個，其餘沒有檢查", npmGlobalDirsMax))
		npmDirs = npmDirs[:npmGlobalDirsMax]
	}
	for _, d := range npmDirs {
		nr := readNpmGlobal(d)
		partial = append(partial, nr.notes...)
		if len(nr.pkgs) > 0 {
			files = append(files, Lockfile{Path: d, Ecosystem: "npm", pkgs: nr.pkgs, kind: "node_modules", via: nr.via})
		}
	}
	var img imageScan
	if system { // the host's Docker images: the whole host's check, not a path asked about
		img = scanImages(ctx, hostSource())
		files = append(files, img.files...)
		pth = append(pth, img.pth...)
	}
	if unverifiedDistutilsHack(siteDirs, walked) {
		for i := range pth {
			if strings.HasSuffix(pth[i].Path, "distutils-precedence.pth") {
				pth[i].Known, pth[i].Unproven = "", "" // its module may be another's: one to look at
			}
		}
	}
	files = append(files, other...) // last: a broken lock file is named before them
	kev, kevErr := loadKEV(ctx, hc)
	var results []AppResult
	total, kevUnchecked := 0, 0
	osv := &osvAsker{hc: hc}
	for _, f := range files {
		r := AppResult{Path: f.Path, Ecosystem: f.Ecosystem, Packages: len(f.pkgs) + f.inLock, InLock: f.inLock, Unpinned: f.unpinned, RefsLeft: len(f.refs), Kind: f.kind, cves: map[string][]string{}}
		var cmu sync.Mutex
		lookup := func(id string) ([]string, bool) { // matchKEV asks concurrently
			list, ok := osvCVEs(ctx, hc, id)
			if ok {
				cmu.Lock()
				r.cves[id] = list
				cmu.Unlock()
			}
			return list, ok
		}
		if f.unread != nil {
			r.Error, r.Unread = "not checked: "+f.unread.text, f.unread.key
			results = append(results, r)
			continue
		}
		pkgs, odd := osvSplit(f.Ecosystem, f.pkgs)
		if odd > 0 {
			partial = append(partial, fmt.Sprintf("%s 有 %d 個套件的名稱或版本不是 %s 的正式版本格式（例如分支或 git 網址），沒有檢查", f.Path, odd, f.Ecosystem))
		}
		found, err := osv.lookup(ctx, f.Ecosystem, pkgs, nil)
		if err != nil {
			r.Error = "OSV query failed: " + err.Error()
			results = append(results, r)
			continue
		}
		if len(found.refused) > 0 {
			partial = append(partial, fmt.Sprintf("%s 有 %d 個套件 OSV 不接受查詢，沒有檢查：%s", f.Path, len(found.refused), pkgNames(found.refused)))
		}
		if len(found.cut) > 0 {
			partial = append(partial, fmt.Sprintf("%s 有 %d 個套件的公告太多，只檢查了前面的部分：%s", f.Path, len(found.cut), pkgNames(found.cut)))
		}
		for i, list := range found.ids {
			if len(list) == 0 {
				continue
			}
			p := pkgs[i]
			r.Affected = append(r.Affected, AppHit{p.Name, p.Version, list[:min(5, len(list))], f.alias[p], f.via[p]})
			total += len(list)
			if kevErr == nil {
				matched, n := matchKEV(kev, list, lookup)
				kevUnchecked += n
				for _, e := range matched {
					e.Package, e.Version, e.NpmNames, e.Via = p.Name, p.Version, f.alias[p], f.via[p]
					r.Exploited = append(r.Exploited, e)
				}
			}
		}
		sort.Slice(r.Affected, func(i, j int) bool { return len(r.Affected[i].IDs) > len(r.Affected[j].IDs) })
		if len(r.Affected) > 20 {
			r.Affected = r.Affected[:20]
		}
		results = append(results, r)
	}
	out := map[string]any{"searched": roots, "lock_files": nLock, "site_packages": len(siteDirs), "npm_global": len(npmDirs), "total_vulns": total, "files": results}
	if system {
		out["docker_images"] = img.images
		if img.none != "" {
			out["docker_images_note"] = img.none // nothing to check: not a part left out
		}
	}
	if len(pth) > 0 {
		out["pth"] = pth // .pth files that run code at every Python start; Known: a tool's own
	}
	if img.containerd != "" {
		out["docker_images_containerd"] = img.containerd
	}
	if len(img.partial) > 0 {
		out["docker_images_partial"] = img.partial // one line each in the daily report, never cut with the rest
	}
	if len(left) > 0 {
		out["lock_files_partial"] = left // likewise
	}
	// partial says all of it: what was found in part, containerd's store,
	// the images', then the lock files'.
	if img.containerd != "" {
		partial = append(partial, img.containerd)
	}
	partial = append(partial, img.partial...)
	if partial = append(partial, left...); len(partial) > 0 {
		out["partial"] = strings.Join(partial, "；")
	}
	if len(files) == 0 {
		out["note"] = "no lock files found; set [tools] app_paths to where your apps live"
	}
	if kevErr != nil {
		out["kev"] = "CISA KEV list unavailable: " + kevErr.Error()
	} else if kevUnchecked > 0 {
		out["kev_unchecked"] = kevUnchecked
		out["kev"] = fmt.Sprintf("%d vulnerabilities could not be checked against the CISA KEV list: exploited ones among them are not marked", kevUnchecked)
	}
	return out, nil
}

func parseNpmLock(b []byte) ([]pkg, error) {
	ps, _, err := npmLocked(b)
	return ps, err
}

// NpmNames are the names an npm package is installed under, when an alias
// ("old-minimist": "npm:minimist@1.2.5") is among them: its own first where
// the same version is installed under that too, then the aliases.
type NpmNames struct {
	InstalledAs []string `json:"installed_as,omitempty"`
	MoreAliases int      `json:"installed_as_more,omitempty"` // past npmMaxAliases
}

// npmMaxName is npm's own limit for a new package's name; npmMaxAliases how
// many aliases of one package are named: a hostile lock file may hold any
// number.
const npmMaxName, npmMaxAliases = 214, 5

// npmLocked reads a package-lock.json, and the aliases its packages are
// installed under. npm writes one as "old": {"version": "npm:real@1.2.5"} in
// lockfileVersion 1, and as "node_modules/old": {"name": "real", "version":
// "1.2.5"} in 2 and 3 (npm 10.9's own files, 2026-12-22).
func npmLocked(b []byte) ([]pkg, map[pkg]NpmNames, error) {
	names, own := map[pkg]map[string]bool{}, map[pkg]bool{}
	add := func(p pkg, as string) pkg {
		if p.Name == as {
			own[p] = true
		} else if len(as) <= npmMaxName && osvAskable("npm", pkg{as, "1.0.0"}) { // said only when it is a name: the file's text is anyone's
			if names[p] == nil {
				names[p] = map[string]bool{}
			}
			names[p][as] = true
		}
		return p
	}
	var l struct {
		LockfileVersion any                                       `json:"lockfileVersion"`
		Packages        map[string]struct{ Name, Version string } `json:"packages"`
		Dependencies    map[string]json.RawMessage                `json:"dependencies"`
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, nil, err
	}
	if l.LockfileVersion == nil && l.Packages == nil && l.Dependencies == nil {
		return nil, nil, errLockFormat
	}
	var out []pkg
	for k, v := range l.Packages {
		if k == "" || v.Version == "" {
			continue
		}
		i := strings.LastIndex(k, "node_modules/")
		if i < 0 {
			continue // a workspace folder, not an installed package
		}
		as := k[i+len("node_modules/"):]
		if v.Name == "" {
			v.Name = as
		}
		out = append(out, add(pkg{v.Name, v.Version}, as))
	}
	if len(l.Packages) == 0 { // lockfileVersion 1
		var walk func(map[string]json.RawMessage)
		walk = func(deps map[string]json.RawMessage) {
			for name, raw := range deps {
				var d struct {
					Version      string                     `json:"version"`
					Dependencies map[string]json.RawMessage `json:"dependencies"`
				}
				if json.Unmarshal(raw, &d) == nil && d.Version != "" {
					p := pkg{name, d.Version}
					if real, ok := strings.CutPrefix(d.Version, "npm:"); ok {
						if i := strings.LastIndex(real, "@"); i > 0 { // not a scope's own @
							p = pkg{real[:i], real[i+1:]}
						}
					}
					out = append(out, add(p, name))
					walk(d.Dependencies)
				}
			}
		}
		walk(l.Dependencies)
	}
	aliases := map[pkg]NpmNames{}
	for p, set := range names {
		list := slices.Sorted(maps.Keys(set))
		n := NpmNames{MoreAliases: max(0, len(list)-npmMaxAliases)}
		if own[p] {
			n.InstalledAs = []string{p.Name}
		}
		n.InstalledAs = append(n.InstalledAs, list[:min(npmMaxAliases, len(list))]...)
		aliases[p] = n
	}
	return out, aliases, nil
}

func parseComposerLock(b []byte) ([]pkg, error) {
	var l struct {
		Packages    []struct{ Name, Version string } `json:"packages"`
		PackagesDev []struct{ Name, Version string } `json:"packages-dev"`
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, err
	}
	if l.Packages == nil {
		return nil, errLockFormat
	}
	var out []pkg
	for _, p := range append(l.Packages, l.PackagesDev...) {
		out = append(out, pkg{p.Name, strings.TrimPrefix(p.Version, "v")}) // an odd one is counted by osvSplit
	}
	return out, nil
}

// A version followed by * (==1.2.*) is any of several, not a pinned one.
var reqLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([A-Za-z0-9.+!_-]+)(\*?)`)

var reqComment = regexp.MustCompile(`(^|\s)#.*$`)

// reqOptions reads an option line, which may hold several options, a long
// one shortened to what tells it apart (pip's optparse): the files -r and
// -c name, and how many -e. The others (--index-url, --hash) ask for no
// package.
func reqOptions(l string) (refs []string, editable int) {
	f := strings.Fields(l)
	for i := 0; i < len(f); i++ {
		name, val, has := f[i], "", false
		if strings.HasPrefix(name, "--") {
			name, val, has = strings.Cut(name, "=")
		} else if len(name) > 2 {
			name, val, has = name[:2], name[2:], true
		}
		ref := name == "-r" || name == "-c" ||
			len(name) > len("--require") && strings.HasPrefix("--requirement", name) ||
			len(name) > len("--") && strings.HasPrefix("--constraint", name)
		edit := name == "-e" || len(name) > len("--e") && strings.HasPrefix("--editable", name)
		if !ref && !edit {
			continue
		}
		if !has && i+1 < len(f) {
			i++
			val = f[i]
		}
		if edit {
			editable++
		} else {
			refs = append(refs, val)
		}
	}
	return refs, editable
}

func parseRequirements(b []byte) ([]pkg, error) {
	out, _, _, err := requirements(b)
	return out, err
}

// requirements reads the pinned lines, how many others ask for a package
// (a range, no version, a git, URL or local install, an editable one), and
// the files -r and -c name, as written: they are not read here. Lines are
// joined and comments left out as pip does. An empty file is a valid one
// that asks for nothing; one with NUL bytes is not text (or UTF-16, as
// PowerShell's > writes it, which this does not read).
func requirements(b []byte) (out []pkg, unpinned int, refs []string, err error) {
	if bytes.IndexByte(b, 0) >= 0 {
		return nil, 0, nil, errLockFormat
	}
	seen := map[string]bool{}
	line := func(l string) {
		l = strings.TrimSpace(reqComment.ReplaceAllString(l, ""))
		if l == "" {
			return
		}
		if strings.HasPrefix(l, "-") {
			rs, editable := reqOptions(l)
			unpinned += editable
			for _, r := range rs {
				if !seen[r] {
					seen[r] = true
					refs = append(refs, r)
				}
			}
		} else if m := reqLine.FindStringSubmatch(l); m != nil && m[3] == "" {
			out = append(out, pkg{strings.ToLower(m[1]), m[2]})
		} else {
			unpinned++
		}
	}
	var held strings.Builder
	sc := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(b, []byte("\ufeff"))))
	for sc.Scan() {
		l := sc.Text()
		if t, more := strings.CutSuffix(l, `\`); more && !strings.HasPrefix(strings.TrimSpace(l), "#") {
			held.WriteString(t)
			continue
		}
		line(held.String() + l)
		held.Reset()
	}
	line(held.String())
	return out, unpinned, refs, sc.Err()
}

func parsePipfileLock(b []byte) ([]pkg, error) {
	out, _, err := pipfileLocked(b)
	return out, err
}

// pipfileLocked reads a Pipfile.lock, and how many of its entries have no
// version: a git, URL or local install. Besides default and develop, every
// key but _meta is a category of the Pipfile's own, in the same format.
func pipfileLocked(b []byte) (out []pkg, unpinned int, err error) {
	var l map[string]json.RawMessage
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, 0, err
	}
	if l["_meta"] == nil && l["default"] == nil && l["develop"] == nil {
		return nil, 0, errLockFormat
	}
	delete(l, "_meta")
	for _, section := range l {
		var deps map[string]struct{ Version string }
		if err := json.Unmarshal(section, &deps); err != nil {
			return nil, 0, err
		}
		for name, d := range deps {
			if v := strings.TrimPrefix(d.Version, "=="); v != "" && v != d.Version {
				out = append(out, pkg{strings.ToLower(name), v})
			} else {
				unpinned++
			}
		}
	}
	return out, unpinned, nil
}

func parsePoetryLock(b []byte) ([]pkg, error) {
	var l struct {
		Package []struct{ Name, Version string } `toml:"package"`
	}
	md, err := toml.Decode(string(b), &l)
	if err != nil {
		return nil, err
	}
	if !md.IsDefined("package") && !md.IsDefined("metadata") {
		return nil, errLockFormat
	}
	var out []pkg
	for _, p := range l.Package {
		out = append(out, pkg{strings.ToLower(p.Name), p.Version})
	}
	return out, nil
}

var goReq = regexp.MustCompile(`^(?:require\s+)?([a-zA-Z0-9.\-_~/]+\.[a-z0-9]+(?:/[^\s]+)?)\s+(v[0-9][^\s]*)`)

var goModule = regexp.MustCompile(`(?m)^\s*module[\s(]`)

func parseGoMod(b []byte) ([]pkg, error) {
	if !goModule.Match(b) {
		return nil, errLockFormat
	}
	var out []pkg
	for _, l := range strings.Split(string(b), "\n") {
		if m := goReq.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			out = append(out, pkg{m[1], m[2]})
		}
	}
	return out, nil
}

// gemLine is a gem of a specs list. After a "-" in the version comes the
// platform (Bundler's LockfileParser::NAME_VERSION).
var gemLine = regexp.MustCompile(`^    ([A-Za-z0-9._-]+) \(([^)\s-]+)(?:-[^)\s]*)?\)$`)

// gemSection is a section Bundler writes (LockfileParser's constants).
var gemSection = regexp.MustCompile(`(?m)^(GEM|GIT|PATH|PLUGIN SOURCE|PLATFORMS|DEPENDENCIES|CHECKSUMS|RUBY VERSION|BUNDLED WITH)\r?$`)

func parseGemfileLock(b []byte) ([]pkg, error) {
	if !gemSection.Match(b) {
		return nil, errLockFormat
	}
	var out []pkg
	for _, l := range strings.Split(string(b), "\n") {
		if m := gemLine.FindStringSubmatch(strings.TrimRight(l, "\r")); m != nil {
			out = append(out, pkg{m[1], m[2]})
		}
	}
	return out, nil
}
