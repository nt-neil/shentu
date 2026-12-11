package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nt-neil/shentu/hostenv"
)

// Node.js runtimes (plan 53567e, W50). The package scan reads a
// distribution's nodejs against that distribution's advisories; a Node.js
// from nodejs.org (a tarball, nvm), NodeSource or Homebrew matched nothing,
// and an end-of-life one was not said. Each node found here is compared with
// nodejs.org's releases (index.json: which carry security fixes) and the
// release schedule (end of life), read once a day and kept; when they cannot
// be read, the copy kept, else the table below, with the date it is of.
// node is never run: its version is read from the headers installed with it
// (include/node/node_version.h), the package holding it, or nvm's folder.

var (
	nodeIndexURL    = "https://nodejs.org/dist/index.json"
	nodeScheduleURL = "https://raw.githubusercontent.com/nodejs/Release/main/schedule.json"
)

// nodeAsOf is the date of nodeBuiltin, read from the two above.
const nodeAsOf = "2026-12-11"

// nodeBuiltin: per major, the newest release with security fixes and its
// date, the newest release, and the end of life (nodejs.org, 2026-12-11).
var nodeBuiltin = nodeData{
	Sec: map[int]nodeRel{
		20: {[3]int{20, 20, 2}, "2026-03-24"}, 22: {[3]int{22, 24, 0}, "2026-12-07"},
		24: {[3]int{24, 24, 0}, "2026-12-07"}, 26: {[3]int{26, 15, 0}, "2026-12-07"},
	},
	Latest: map[int][3]int{20: {20, 20, 2}, 22: {22, 24, 0}, 24: {24, 24, 0}, 25: {25, 9, 0}, 26: {26, 15, 0}},
	End: map[int]string{16: "2023-09-11", 17: "2022-06-01", 18: "2025-04-30", 19: "2023-06-01", 20: "2026-04-30", 21: "2024-06-01",
		22: "2027-04-30", 23: "2025-06-01", 24: "2028-04-30", 25: "2026-06-01", 26: "2029-04-30", 27: "2030-04-30"},
	LTS:  map[int]string{16: "2021-10-26", 18: "2022-10-25", 20: "2023-10-24", 22: "2024-10-29", 24: "2025-10-28", 26: "2026-10-28", 27: "2027-10-20"},
	AsOf: nodeAsOf,
}

type nodeRel struct {
	V    [3]int
	Date string
}

// nodeData is what the checks read of nodejs.org's data.
type nodeData struct {
	Sec    map[int]nodeRel // per major: the newest release with security fixes
	Latest map[int][3]int  // per major: the newest release
	End    map[int]string  // per major: end of life (YYYY-MM-DD)
	LTS    map[int]string  // per major: when it became LTS
	AsOf   string          // the data's date
}

var nodeVersionRe = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)$`)

// nodeVersion is X.Y.Z of "vX.Y.Z" or "X.Y.Z"; false for anything else (a
// prerelease: v27.0.0-alpha.0).
func nodeVersion(s string) ([3]int, bool) {
	m := nodeVersionRe.FindStringSubmatch(s)
	if m == nil {
		return [3]int{}, false
	}
	var v [3]int
	for i := range v {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return [3]int{}, false
		}
		v[i] = n
	}
	return v, true
}

func nodeLess(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func nodeString(v [3]int) string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }

// nodeDataFrom reads index.json and schedule.json; an error when either is
// not what nodejs.org serves (no stable release, no major's end of life).
func nodeDataFrom(index, schedule []byte) (nodeData, error) {
	var rels []struct {
		Version  string `json:"version"`
		Date     string `json:"date"`
		Security bool   `json:"security"`
	}
	if err := json.Unmarshal(index, &rels); err != nil {
		return nodeData{}, fmt.Errorf("index.json: %w", err)
	}
	var sched map[string]struct {
		LTS string `json:"lts"`
		End string `json:"end"`
	}
	if err := json.Unmarshal(schedule, &sched); err != nil {
		return nodeData{}, fmt.Errorf("schedule.json: %w", err)
	}
	d := nodeData{Sec: map[int]nodeRel{}, Latest: map[int][3]int{}, End: map[int]string{}, LTS: map[int]string{}}
	for _, r := range rels {
		v, ok := nodeVersion(r.Version)
		if !ok {
			continue
		}
		if l, ok := d.Latest[v[0]]; !ok || nodeLess(l, v) {
			d.Latest[v[0]] = v
		}
		if s, ok := d.Sec[v[0]]; r.Security && (!ok || nodeLess(s.V, v)) {
			d.Sec[v[0]] = nodeRel{v, r.Date}
		}
	}
	for k, s := range sched {
		m, err := strconv.Atoi(strings.TrimPrefix(k, "v"))
		if err != nil || !strings.HasPrefix(k, "v") || m == 0 {
			continue // v0.10, v0.12
		}
		if _, err := time.Parse(time.DateOnly, s.End); err == nil {
			d.End[m] = s.End
		}
		if _, err := time.Parse(time.DateOnly, s.LTS); err == nil {
			d.LTS[m] = s.LTS
		}
	}
	if len(d.Latest) == 0 || len(d.End) == 0 {
		return nodeData{}, errors.New("no releases or no end-of-life dates in nodejs.org's data")
	}
	return d, nil
}

// nodeFeedTTL is how long the data read is kept before it is read again.
const nodeFeedTTL = 24 * time.Hour

// nodeFeed is nodejs.org's data: kept from less than a day ago, else read
// (and kept), else the copy kept however old, else nodeBuiltin. stale says
// why the data is not today's ("" when it is).
func nodeFeed(ctx context.Context, hc *http.Client) (d nodeData, stale string) {
	dir := ""
	if cacheDir != "" {
		dir = filepath.Join(cacheDir, "node")
	}
	kept := func(fresh bool) (nodeData, bool) {
		if dir == "" {
			return nodeData{}, false
		}
		st, err := os.Stat(filepath.Join(dir, "index.json"))
		if err != nil || fresh && time.Since(st.ModTime()) > nodeFeedTTL {
			return nodeData{}, false
		}
		ib, err1 := os.ReadFile(filepath.Join(dir, "index.json"))
		sb, err2 := os.ReadFile(filepath.Join(dir, "schedule.json"))
		if err1 != nil || err2 != nil {
			return nodeData{}, false
		}
		d, err := nodeDataFrom(ib, sb)
		d.AsOf = st.ModTime().UTC().Format(time.DateOnly)
		return d, err == nil
	}
	if d, ok := kept(true); ok {
		return d, ""
	}
	var why error
	if hc == nil {
		why = errors.New("not read in this run")
	} else {
		var ib, sb json.RawMessage
		if why = getJSON(ctx, hc, nodeIndexURL, &ib); why == nil {
			why = getJSON(ctx, hc, nodeScheduleURL, &sb)
		}
		if why == nil {
			d, err := nodeDataFrom(ib, sb)
			if err == nil {
				d.AsOf = time.Now().UTC().Format(time.DateOnly)
				nodeKeep(dir, ib, sb)
				return d, ""
			}
			why = err
		}
	}
	reason := "nodejs.org could not be read: " + Cut(why.Error(), 200)
	// the newer of the copy kept (however old) and the data built in: a
	// host long offline that then gets a newer shentu judges by the latter
	if d, ok := kept(false); ok && d.AsOf >= nodeBuiltin.AsOf {
		return d, reason
	}
	return nodeBuiltin, reason
}

// nodeKeep stores the data read, as the MSRC client does: only inside a
// state directory that exists, written whole or not at all.
func nodeKeep(dir string, index, schedule []byte) {
	if dir == "" {
		return
	}
	if _, err := os.Stat(filepath.Dir(cacheDir)); err != nil || os.MkdirAll(dir, 0o700) != nil {
		return
	}
	for name, b := range map[string][]byte{"schedule.json": schedule, "index.json": index} { // index last: its time is the data's
		f, err := os.CreateTemp(dir, ".tmp-*")
		if err != nil {
			return
		}
		_, werr := f.Write(b)
		cerr := f.Close()
		if werr != nil || cerr != nil || os.Rename(f.Name(), filepath.Join(dir, name)) != nil {
			os.Remove(f.Name())
			return
		}
	}
}

// nodeInstall is one node found: its path (symlinks resolved), version,
// and what it is from.
type nodeInstall struct {
	bin, version, from string
}

// nodeBinGlobs are where node is installed outside a package (the official
// tarball, Homebrew) or by a package; nodeHomeGlobs, nvm's in each home.
var (
	nodeBinGlobs = []string{"/usr/bin/node", "/usr/bin/nodejs", "/usr/local/bin/node", "/opt/node*/bin/node", "/opt/nodejs*/bin/node",
		"/usr/local/lib/nodejs/*/bin/node", "/opt/homebrew/bin/node", "/opt/homebrew/opt/node*/bin/node", "/usr/local/opt/node*/bin/node"}
	nodeHomeGlobs = []string{"/root/.nvm/versions/node/v*/bin/node", "/home/*/.nvm/versions/node/v*/bin/node",
		"/Users/*/.nvm/versions/node/v*/bin/node", "/var/root/.nvm/versions/node/v*/bin/node"}
)

// nodeProcs is the process list (a seam for the tests).
var nodeProcs = func() ([]hostenv.Process, bool) {
	o, _ := linux.Processes(hostSource(), nil)
	return o.Value, o.Known()
}

var (
	nodeHeaderRe = regexp.MustCompile(`(?m)^#define NODE_(MAJOR|MINOR|PATCH)_VERSION (\d+)\s*$`)
	nvmPathRe    = regexp.MustCompile(`/\.nvm/versions/node/v(\d+\.\d+\.\d+)/bin/node$`)
	pkgVersionRe = regexp.MustCompile(`^(?:\d+:)?(\d+\.\d+\.\d+)`)
)

// nodeHeaderVersion is the version node_version.h defines; why says why
// none ("" when the file is not there).
func nodeHeaderVersion(src hostenv.Source, bin string) (v, why string) {
	h := path.Join(path.Dir(path.Dir(bin)), "include", "node", "node_version.h")
	b, err := hostenv.ReadFileMax(src, h, 1<<20)
	switch {
	case errors.Is(err, os.ErrNotExist) || errors.Is(err, hostenv.ErrNotRecorded):
		return "", ""
	case err != nil:
		return "", h + " could not be read (" + Cut(err.Error(), 100) + ")"
	}
	got := map[string]string{}
	for _, m := range nodeHeaderRe.FindAllStringSubmatch(string(b), -1) {
		if _, dup := got[m[1]]; !dup {
			got[m[1]] = m[2]
		}
	}
	if len(got) != 3 {
		return "", h + " does not define the version"
	}
	return got["MAJOR"] + "." + got["MINOR"] + "." + got["PATCH"], ""
}

// nodeInstalls finds the node binaries. A distribution's package is left
// out (its advisories are the package scan's); unread are the ones found
// whose version could not be told, and what was not read.
func nodeInstalls(ctx context.Context) (ins []nodeInstall, unread []string) {
	src := hostSource()
	var cands []string
	for _, g := range slices.Concat(nodeBinGlobs, nodeHomeGlobs) {
		cands = append(cands, hostenv.Glob(src, g)...)
	}
	procs, known := nodeProcs()
	for _, p := range procs {
		if b := path.Base(p.Exe); p.Exe != "" && (b == "node" || b == "nodejs") {
			cands = append(cands, strings.TrimSuffix(p.Exe, " (deleted)"))
		}
	}
	seen := map[string]bool{}
	var ids []string
	for _, m := range cands {
		p, err := hostenv.EvalSymlinks(src, m)
		if err != nil || seen[p] {
			continue
		}
		seen[p] = true
		st, err := hostenv.Stat(src, p)
		switch {
		case errors.Is(err, hostenv.ErrNoStat):
		case err != nil || !st.Mode.IsRegular():
			continue
		}
		if st.ID != "" {
			if slices.Contains(ids, st.ID) {
				continue // a hard link of one found
			}
			ids = append(ids, st.ID)
		}
		in := nodeInstall{bin: p}
		pkg, pv, dist, vendor := phpPackage(ctx, p)
		thirdParty := pkg != "" && (strings.Contains(pv, "nodesource") || dist == "rpm" && !phpDistroVendor(vendor))
		if pkg != "" && !thirdParty {
			continue // the distribution's: its advisories speak for it
		}
		hv, why := nodeHeaderVersion(src, p)
		var other, otherFrom string // the version its package or nvm folder gives
		switch {
		case pkg != "":
			if m := pkgVersionRe.FindStringSubmatch(pv); m != nil {
				other, otherFrom = m[1], "its package "+pkg+" "+pv
			}
		case nvmPathRe.MatchString(p):
			other, otherFrom = nvmPathRe.FindStringSubmatch(p)[1], "its nvm folder"
		}
		if hv != "" && other != "" && hv != other { // which is right is not known: not judged
			unread = append(unread, p+" (its version not told: node_version.h says "+hv+", "+otherFrom+" "+other+")")
			continue
		}
		in.version = hv
		if hv == "" {
			in.version = other
		}
		switch {
		case pkg != "":
			in.from = "package " + pkg + " " + pv
		case nvmPathRe.MatchString(p):
			in.from = "nvm"
			if hv == "" {
				in.from = "nvm; version from its folder's name"
			}
		case strings.Contains(p, "/homebrew/") || strings.Contains(p, "/Cellar/"):
			in.from = "Homebrew"
		default:
			in.from = "not from a package"
		}
		if hv == "" && why != "" && in.version != "" { // read from elsewhere: the header's failure kept
			in.from += "; " + why
		}
		if in.version == "" {
			if why == "" {
				why = "no include/node/node_version.h beside it, and no package holds it"
			}
			unread = append(unread, p+" ("+why+")")
			continue
		}
		ins = append(ins, in)
	}
	// What else was not read, said when Node.js is here (a host with none
	// read is not told it has one unchecked).
	if len(ins) > 0 || len(unread) > 0 {
		if !known {
			unread = append(unread, "the running processes' programs (the process list could not be read in full)")
		}
		if !src.Info().Elevated {
			unread = append(unread, "other users' nvm folders (not run as root)")
		}
	}
	return ins, unread
}

// nodeRisks compares each node found with nodejs.org's data: an end-of-life
// major, or a version older than its major's newest security release, is a
// warning. What could not be told is said, never left out.
func nodeRisks(ctx context.Context, hc *http.Client) []Risk {
	ins, unread := nodeInstalls(ctx)
	if len(ins) == 0 && len(unread) == 0 {
		return nil
	}
	var out []Risk
	var d nodeData
	stale := ""
	if len(ins) > 0 {
		d, stale = nodeFeed(ctx, hc)
	}
	now := time.Now().UTC().Format(time.DateOnly)
	var supported []string // the LTS majors not past their end
	majors := make([]int, 0, len(d.LTS))
	for m := range d.LTS {
		majors = append(majors, m)
	}
	sort.Ints(majors)
	for _, m := range majors {
		if d.LTS[m] <= now && d.End[m] > now {
			supported = append(supported, strconv.Itoa(m))
		}
	}
	maxMajor := 0
	for m := range d.Latest {
		maxMajor = max(maxMajor, m)
	}
	for _, in := range ins {
		v, ok := nodeVersion(in.version)
		name := "Node.js " + in.version + " (" + in.bin + ", " + in.from + ")"
		key := "node@" + in.bin + ":"
		switch end, known := d.End[v[0]]; {
		case !ok:
			unread = append(unread, in.bin+" (version "+in.version+" not understood)")
		case known && end <= now || !known && v[0] < minKey(d.End):
			when := ""
			if known {
				when = " on " + end
			}
			out = append(out, Risk{key + "eol", "warning", fmt.Sprintf("%s is a version Node.js no longer fixes (Node.js %d reached end of life%s): "+
				"security fixes since do not reach it. Move to a supported LTS version (%s)", name, v[0], when, strings.Join(supported, ", "))})
		case v[0] > maxMajor || !known:
			unread = append(unread, in.bin+" (Node.js "+in.version+" is newer than nodejs.org's data of "+d.AsOf+")")
		default:
			if s, ok := d.Sec[v[0]]; ok && nodeLess(v, s.V) {
				out = append(out, Risk{key + "outdated", "warning", fmt.Sprintf("%s lacks security fixes Node.js released since: %s (%s) is the newest with them. "+
					"Upgrade to %s or later", name, nodeString(s.V), s.Date, nodeString(d.Latest[v[0]]))})
			}
		}
	}
	if stale != "" && len(ins) > 0 {
		out = append(out, Risk{uncheckedPrefix + "node:feed", "info", "Node.js versions judged by the data of " + d.AsOf + " (" + stale +
			"): security releases since are not known"})
	}
	if len(unread) > 0 {
		out = append(out, Risk{uncheckedPrefix + "node:version", "info", "Node.js could not be checked in full (" + strings.Join(unread, "; ") + ")"})
	}
	return out
}

func minKey(m map[int]string) int {
	k := -1
	for x := range m {
		if k < 0 || x < k {
			k = x
		}
	}
	return k
}

// nodeWindowsUnchecked: on Windows the running node.exe programs are named,
// their versions not checked yet.
func nodeWindowsUnchecked(f *hostenv.Facts) []Risk {
	var exes []string
	for _, p := range f.Processes.Value {
		if strings.EqualFold(winBase(p.Exe), "node.exe") && !slices.Contains(exes, p.Exe) {
			exes = append(exes, p.Exe)
		}
	}
	if len(exes) == 0 {
		return nil
	}
	sort.Strings(exes)
	return []Risk{{uncheckedPrefix + "node:windows", "info", "Node.js runs here (" + strings.Join(exes, ", ") +
		"), and its version is not checked on Windows yet: compare it with nodejs.org's security releases yourself"}}
}
