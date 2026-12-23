package tools

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/nt-neil/shentu/hostenv"
	"github.com/nt-neil/shentu/rules/engine"
)

// The injection results of one audit are kept for the next one (mode 0600,
// next to the code index): per file, its content hash, what the rules found in
// it on its own, what following its calls across files found, and the files
// its calls were followed into. They hold rule ids, paths and line numbers,
// never code. A later audit of the same roots takes a file's results while
// the file is unchanged (and, for calls across files, the files they reached
// and the names the project declares in its language), so its time goes to
// files changed since and to those the last audits had no time for: on a
// project too large for one audit's time, the calls across files are covered
// a part at a time and the summary tells how far that has got.

// callStateVersion changes whenever callState or what it means changes.
const callStateVersion = "3" // 2: findings capped per rule and file; 3: the own pass keeps Sinks

type callState struct {
	Version string                `json:"v"`
	Build   string                `json:"b"`           // the binary, rules and limits the results came from
	Digest  map[string]string     `json:"d,omitempty"` // language → engine.Project.IndexDigest
	Files   map[string]*fileState `json:"f"`
}

type fileState struct {
	Hash  string      `json:"h"`
	Own   *passResult `json:"o,omitempty"` // the file on its own (Engine.Scan)
	Calls *passResult `json:"c,omitempty"` // its calls across files (Project.ScanCallsPart)
	Part  *partResult `json:"p,omitempty"` // ... when the clock cut them short: the rules done so far
	Slow  []string    `json:"s,omitempty"` // rules left out for this content: too slow for one audit
	Deps  []string    `json:"d,omitempty"` // files its functions' calls were followed into
}

// partResult is how far following a file's calls got in audits the clock
// cut short: the rules followed to their end and what they found.
type partResult struct {
	Rules []string         `json:"r"`
	Found []engine.Finding `json:"f,omitempty"` // at most auditMaxPerFile of one rule in one file
	Over  int              `json:"n,omitempty"` // the findings the cap left out
	Ref   int              `json:"m,omitempty"` // ... of reference-tier rules, not in Over
	Cut   bool             `json:"c,omitempty"` // a cap cut one of them short
	Tries map[string]int   `json:"t,omitempty"` // rule → audits in a row the clock cut it short
	// Evidence: of the calls pass, the sinks of the file it reached only with
	// input made clean (engine.CallsPart.Evidence), for CheckedBy.
	Evidence []engine.Evidence `json:"e,omitempty"`
}

type passResult struct {
	Found  []engine.Finding `json:"f,omitempty"` // at most auditMaxPerFile of one rule in one file
	Over   int              `json:"n,omitempty"` // the findings the cap left out
	Ref    int              `json:"m,omitempty"` // ... of reference-tier rules, not in Over
	Reason string           `json:"r,omitempty"` // unfinishedReason; "" when it ran to the end
	Cause  string           `json:"c,omitempty"` // engine.CutOf(err), when Reason is limit or calls
	Gen    bool             `json:"g,omitempty"` // the file is minified or bundled JavaScript
	// Sinks: of the file-alone pass, Found's engine.Finding.Sinks by index,
	// which no finding's JSON holds (engine.Project.FilterOwn).
	Sinks []*engine.OwnSinks `json:"s,omitempty"`
	// Whole: the calls pass ran to its end with nothing cut (engine.WholePass,
	// no rule left out as too slow, and no finding dropped by the per-file cap:
	// Found would not show every line it reports); false for the file-alone
	// pass.
	Whole bool `json:"w,omitempty"`
	// Evidence: of the calls pass, the sinks of the file it reached only with
	// input made clean (engine.CallsPart.Evidence), for CheckedBy.
	Evidence []engine.Evidence `json:"e,omitempty"`
}

// callStateFile is where the results for these roots are kept ("" for none):
// one file per set of roots, as a narrower audit indexes other files.
func callStateFile(roots []string) string {
	idx := codeIndexFile()
	if idx == "" {
		return ""
	}
	rs := make([]string, len(roots))
	for i, r := range roots {
		rs[i] = hostPaths().Clean(r) // the host's spelling (S-280-1)
	}
	sort.Strings(rs)
	sum := sha256.Sum256([]byte(strings.Join(rs, "\x00")))
	return filepath.Join(filepath.Dir(idx), "codecalls-"+hex.EncodeToString(sum[:8])+".json")
}

// auditBuild names what the results depend on besides the code: this binary
// (its size and time), the rules and the engine's limits.
func auditBuild(eng *engine.Engine) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s %+v\n", callStateVersion, eng.Limits)
	if exe, err := os.Executable(); err == nil {
		if info, err := os.Stat(exe); err == nil {
			fmt.Fprintf(h, "%d %d\n", info.Size(), info.ModTime().UnixNano())
		}
	}
	h.Write([]byte(rulesDigest))
	return hex.EncodeToString(h.Sum(nil))
}

func loadCallState(name, build string) *callState {
	st := &callState{Version: callStateVersion, Build: build, Digest: map[string]string{}, Files: map[string]*fileState{}}
	if name == "" {
		return st
	}
	b, err := os.ReadFile(name)
	if err != nil {
		return st
	}
	var old callState
	if json.Unmarshal(b, &old) != nil || old.Version != callStateVersion || old.Build != build || old.Files == nil {
		return st
	}
	if old.Digest == nil {
		old.Digest = map[string]string{}
	}
	return &old
}

// saveCallState writes the state with mode 0600, replacing the old one in one step.
func saveCallState(name string, st *callState) {
	if name == "" {
		return
	}
	b, err := json.Marshal(st)
	if err != nil {
		return
	}
	if os.MkdirAll(filepath.Dir(name), 0o700) != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(name), ".codecalls-")
	if err != nil {
		return
	}
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp.Name())
		}
	}()
	if tmp.Chmod(0o600) != nil {
		tmp.Close()
		return
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return
	}
	if tmp.Close() != nil {
		return
	}
	ok = os.Rename(tmp.Name(), name) == nil
	if ok {
		pruneCallStates(filepath.Dir(name), callStateMax)
	}
}

// callStateMax is how many sets of roots keep their results: each narrower
// audit path has its own file. The ones used longest ago go first.
const callStateMax = 16

// pruneCallStates removes the kept results beyond keep, the least recently
// written first (every audit of those roots writes its file again).
func pruneCallStates(dir string, keep int) {
	names, _ := filepath.Glob(filepath.Join(dir, "codecalls-*.json"))
	if len(names) <= keep {
		return
	}
	type aged struct {
		name string
		mod  int64
	}
	var all []aged
	for _, n := range names {
		if info, err := os.Lstat(n); err == nil && info.Mode().IsRegular() {
			all = append(all, aged{n, info.ModTime().UnixNano()})
		}
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].mod > all[j].mod || all[i].mod == all[j].mod && all[i].name < all[j].name
	})
	for _, a := range all[min(keep, len(all)):] {
		os.Remove(a.name)
		os.Remove(strings.TrimSuffix(a.name, ".json") + ".walk") // its walk's place
	}
}

// own returns the kept result of the file on its own, if its content is the same.
func (st *callState) own(p, hash string) *passResult {
	if fs := st.Files[p]; fs != nil && fs.Hash == hash {
		return fs.Own
	}
	return nil
}

// entry returns the file's state for this content, starting a new one when the
// content changed.
func (st *callState) entry(p, hash string) *fileState {
	fs := st.Files[p]
	if fs == nil || fs.Hash != hash {
		fs = &fileState{Hash: hash}
		st.Files[p] = fs
	}
	return fs
}

// useDigests drops the results across files of the languages whose declared
// names changed: a call may now resolve to another function.
func (st *callState) useDigests(pr *engine.Project, langs []string) {
	for _, lang := range langs {
		d := pr.IndexDigest(lang)
		if st.Digest[lang] == d {
			continue
		}
		st.Digest[lang] = d
		for p, fs := range st.Files {
			if engine.BaseLang(engine.LangOf(p)) == lang { // .ts, .tsx and .jsx index as js
				fs.Calls, fs.Part, fs.Deps = nil, nil, nil
			}
		}
	}
}

// dropStale drops and lists the kept results across files that no longer
// hold: the file changed, or one its calls reached (or theirs, in turn)
// changed or is gone. walked: the audit's walk reached every file; when it did
// not, a file it did not reach (not in hash) is not taken as gone.
func (st *callState) dropStale(hash map[string]string, walked bool) map[string]bool {
	bad := map[string]bool{}
	callers := map[string][]string{}
	var queue []string
	mark := func(f string) {
		if !bad[f] {
			bad[f] = true
			queue = append(queue, f)
		}
	}
	// A file the walk did not reach is unknown while it is still there; one
	// that is gone is stale, and its results go.
	gone := map[string]bool{}
	unknown := func(f string) bool {
		if _, ok := hash[f]; ok || walked {
			return false
		}
		if _, err := os.Lstat(f); errors.Is(err, fs.ErrNotExist) {
			gone[f] = true
			return false
		}
		return true // there, or not readable now (EACCES): kept, not taken as deleted
	}
	for f, fs := range st.Files {
		if fs.Hash != hash[f] && !unknown(f) {
			mark(f)
		}
		for _, d := range fs.Deps {
			callers[d] = append(callers[d], f)
			if g := st.Files[d]; (g == nil || g.Hash != hash[d]) && !unknown(d) {
				mark(d)
			}
		}
	}
	for len(queue) > 0 {
		f := queue[0]
		queue = queue[1:]
		for _, c := range callers[f] {
			mark(c)
		}
	}
	// Their results go now, not when they are scanned again: an audit that has
	// no time for one must not keep it for the next, where the change it
	// depended on would no longer show. What the file's own calls reach (Deps)
	// still holds while the file is unchanged.
	for f := range bad {
		if fs := st.Files[f]; fs != nil {
			fs.Calls, fs.Part = nil, nil
		}
	}
	for f := range gone {
		delete(st.Files, f)
	}
	return bad
}

// addDeps records the files a file's calls were followed into in this audit,
// with those kept from earlier audits of the same content.
func (fs *fileState) addDeps(deps []string) {
	if len(deps) == 0 {
		return
	}
	set := map[string]bool{}
	for _, d := range append(fs.Deps, deps...) {
		set[d] = true
	}
	fs.Deps = fs.Deps[:0]
	for d := range set {
		fs.Deps = append(fs.Deps, d)
	}
	sort.Strings(fs.Deps)
}

// setDeps records the files a file's calls were followed into when every one
// of its rules was followed in this audit: they replace the old ones, so a
// file no longer called does not keep it stale.
func (fs *fileState) setDeps(deps []string) {
	fs.Deps = slices.Clone(deps)
	sort.Strings(fs.Deps)
}

// keepOnly drops the files no longer in the audit.
func (st *callState) keepOnly(hash map[string]string) {
	for p := range st.Files {
		if _, ok := hash[p]; !ok {
			delete(st.Files, p)
		}
	}
}

// walkPos is where a walk the caller's time cut short stopped: the root and
// the path in it.
type walkPos struct {
	Root string `json:"r"` // the root itself: the roots' order may change between audits
	Path string `json:"p"`
}

// walkPosFile is where the walk of these roots keeps its place ("" for none).
func walkPosFile(roots []string) string {
	if f := callStateFile(roots); f != "" {
		return strings.TrimSuffix(f, ".json") + ".walk"
	}
	return ""
}

func loadWalkPos(name string) (walkPos, bool) {
	var p walkPos
	if name == "" {
		return p, false
	}
	b, err := os.ReadFile(name)
	if err != nil || json.Unmarshal(b, &p) != nil || p.Path == "" {
		return walkPos{}, false
	}
	return p, true
}

// saveWalkPos keeps p, or removes the place when the walk went round (nil).
func saveWalkPos(name string, p *walkPos) {
	if name == "" {
		return
	}
	if p == nil {
		os.Remove(name)
		return
	}
	if b, err := json.Marshal(p); err == nil && os.MkdirAll(filepath.Dir(name), 0o700) == nil {
		os.WriteFile(name, b, 0o600)
	}
}

// walkHolds says folder dir holds path ("/" holds every absolute path).
// sep is the host's separator (S-280-1).
func walkHolds(dir, path, sep string) bool {
	return strings.HasPrefix(path, strings.TrimSuffix(dir, sep)+sep)
}

// cleanRoots is roots cleaned as the host spells them, in a new slice.
func cleanRoots(roots []string) []string {
	clean := hostPaths().Clean // a Linux host read on Windows keeps "/" (S-280-1)
	out := make([]string, len(roots))
	for i, r := range roots {
		out[i] = clean(r)
	}
	return out
}

// libraryAbove reports whether a folder above one of roots, up to the top of
// the file system, holds a composer.json, composer.lock or vendor: the audit
// then reads part of a project (its app/ or public/), and what libraries the
// project has is not known, so no file's own finding is left out for naming
// none (FilterOwn). Only their being there is looked at, above the
// root as written and above where its links lead (/srv/p/app a link to
// /data/app: the composer.json is in /srv/p). What cannot be told counts as
// there.
func libraryAbove(src hostenv.Source, roots []string) bool {
	hp := hostenv.PathFor(src)
	for _, root := range roots {
		if !hp.IsAbs(root) {
			abs, err := filepath.Abs(root)
			if err != nil || !onThisMachine(src) {
				return true
			}
			root = abs
		}
		real, err := watchRoot(src, root)
		if errors.Is(err, fs.ErrNotExist) {
			continue // no such root: nothing to audit
		}
		if err != nil || libraryOver(src, hp, root) || real != root && libraryOver(src, hp, real) {
			return true
		}
	}
	return false
}

// libraryOver is libraryAbove for one path, taken as it is written.
func libraryOver(src hostenv.Source, hp hostenv.PathOps, dir string) bool {
	for up := hp.Dir(dir); up != dir; up = hp.Dir(dir) {
		dir = up
		for _, name := range []string{"composer.json", "composer.lock", "vendor"} {
			if _, err := hostenv.Lstat(src, hp.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
				return true
			}
		}
	}
	return false
}

// pathCmp orders paths the way filepath.WalkDir visits them: name by name,
// a folder before what it holds (split at the host's separator: \ for a
// Windows host).
func pathCmp(a, b, sep string) int {
	as, bs := strings.Split(a, sep), strings.Split(b, sep)
	for i := 0; i < len(as) && i < len(bs); i++ {
		if c := strings.Compare(as[i], bs[i]); c != 0 {
			return c
		}
	}
	return len(as) - len(bs)
}

// keepSinks is found's engine.Finding.Sinks, by index, for passResult.Sinks.
func keepSinks(found []engine.Finding) []*engine.OwnSinks {
	var s []*engine.OwnSinks
	for i, f := range found {
		if f.Sinks() != nil {
			if s == nil {
				s = make([]*engine.OwnSinks, len(found))
			}
			s[i] = f.Sinks()
		}
	}
	return s
}

// found is Found with each finding's Sinks given back. Without them (a
// result of another length) a finding is never left out by FilterOwn.
func (k *passResult) found() []engine.Finding {
	if len(k.Sinks) != len(k.Found) {
		return k.Found
	}
	fs := slices.Clone(k.Found)
	for i := range fs {
		fs[i].SetSinks(k.Sinks[i])
	}
	return fs
}
