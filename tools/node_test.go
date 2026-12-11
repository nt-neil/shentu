package tools

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nt-neil/shentu/hostenv"
)

// nodeHost is dirHost run as root or not.
type nodeHost struct {
	dirHost
	root bool
}

func (h nodeHost) Info() hostenv.SourceInfo {
	return hostenv.SourceInfo{GOOS: "linux", Elevated: h.root}
}

func nodeHeader(maj, min, patch int) string {
	return fmt.Sprintf("#ifndef SRC_NODE_VERSION_H_\n#define SRC_NODE_VERSION_H_\n\n#define NODE_MAJOR_VERSION %d\n#define NODE_MINOR_VERSION %d\n#define NODE_PATCH_VERSION %d\n\n#define NODE_VERSION_IS_LTS 1\n", maj, min, patch)
}

// nodeIndex and nodeSchedule are nodejs.org's files cut to a few releases
// (their fields and values as served on 2026-12-11), a prerelease among them.
const nodeIndex = `[
{"version":"v27.0.0-alpha.0.3.0","date":"2026-12-09","security":false,"lts":false},
{"version":"v26.15.0","date":"2026-12-07","security":true,"lts":"Lithium"},
{"version":"v26.14.0","date":"2026-11-30","security":false,"lts":"Lithium"},
{"version":"v24.24.0","date":"2026-12-07","security":true,"lts":"Krypton"},
{"version":"v24.23.1","date":"2026-11-20","security":false,"lts":"Krypton"},
{"version":"v22.24.0","date":"2026-12-07","security":true,"lts":"Jod"},
{"version":"v22.20.0","date":"2026-08-12","security":false,"lts":"Jod"},
{"version":"v20.20.2","date":"2026-03-24","security":true,"lts":"Iron"}]`

const nodeSchedule = `{"v0.12":{"start":"2015-02-06","end":"2016-12-31"},
"v20":{"start":"2023-04-18","lts":"2023-10-24","maintenance":"2024-10-22","end":"2026-04-30","codename":"Iron"},
"v22":{"start":"2024-04-24","lts":"2024-10-29","maintenance":"2025-10-21","end":"2027-04-30","codename":"Jod"},
"v24":{"start":"2025-05-06","lts":"2025-10-28","maintenance":"2026-10-20","end":"2028-04-30","codename":"Krypton"},
"v26":{"start":"2026-05-05","lts":"2026-10-28","maintenance":"2027-10-20","end":"2029-04-30","codename":"Lithium"},
"v27":{"alpha":"2026-10-28","start":"2027-04-22","lts":"2027-10-20","end":"2030-04-30","codename":""}}`

// nodeServe serves nodejs.org's two files (down: HTTP 500), counting reads.
func nodeServe(t *testing.T, down *atomic.Bool) (*http.Client, *atomic.Int32) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if down.Load() {
			http.Error(w, "down", 500)
			return
		}
		switch r.URL.Path {
		case "/dist/index.json":
			fmt.Fprint(w, nodeIndex)
		case "/schedule.json":
			fmt.Fprint(w, nodeSchedule)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	oldI, oldS, oldC := nodeIndexURL, nodeScheduleURL, cacheDir
	nodeIndexURL, nodeScheduleURL = srv.URL+"/dist/index.json", srv.URL+"/schedule.json"
	cacheDir = filepath.Join(t.TempDir(), "cache")
	t.Cleanup(func() { nodeIndexURL, nodeScheduleURL, cacheDir = oldI, oldS, oldC })
	return srv.Client(), &hits
}

func nodeNoProcs(t *testing.T, procs []hostenv.Process, known bool) {
	old := nodeProcs
	nodeProcs = func() ([]hostenv.Process, bool) { return procs, known }
	t.Cleanup(func() { nodeProcs = old })
}

func riskByKey(rs []Risk) map[string]Risk {
	m := map[string]Risk{}
	for _, r := range rs {
		m[r.Key] = r
	}
	return m
}

// A host with Node.js installed every way: the official tarball (22.20.0,
// lacking 2026-12-07's fixes), nvm's 20 (past its end of life, no headers:
// its folder's name), a current 24 under /opt, NodeSource's package, and
// Debian's own nodejs (the package scan's, left out here).
func TestNodeRisks(t *testing.T) {
	var down atomic.Bool
	hc, hits := nodeServe(t, &down)
	nodeNoProcs(t, []hostenv.Process{{PID: 9, Name: "node", Exe: "/srv/app/runtime/bin/node"}}, true)
	h := nodeHost{root: true, dirHost: dirHost{scriptHost{memHost: memHost{
		"/usr/local/bin/node":                                      "\x7fELF",
		"/usr/local/include/node/node_version.h":                   nodeHeader(22, 20, 0),
		"/home/ann/.nvm/versions/node/v20.19.0/bin/node":           "\x7fELF",
		"/opt/node-v24.24.0-linux-x64/bin/node":                    "\x7fELF",
		"/opt/node-v24.24.0-linux-x64/include/node/node_version.h": nodeHeader(24, 24, 0),
		"/usr/bin/node":                                "\x7fELF",
		"/usr/bin/nodejs":                              "\x7fELF",
		"/srv/app/runtime/bin/node":                    "\x7fELF",
		"/srv/app/runtime/include/node/node_version.h": "#define NODE_MAJOR_VERSION 26\n",
	}, cmds: map[string]hostenv.CmdResult{
		strings.Join(hostenv.DpkgSearchArgv("/usr/bin/node"), " "):   {Stdout: []byte("nodejs: /usr/bin/node\n")},
		strings.Join(hostenv.DpkgStatusArgv("nodejs"), " "):          {Stdout: []byte("installed 22.20.0-1nodesource1\n")},
		strings.Join(hostenv.DpkgSearchArgv("/usr/bin/nodejs"), " "): {Stdout: []byte("nodejs-debian: /usr/bin/nodejs\n")},
		strings.Join(hostenv.DpkgStatusArgv("nodejs-debian"), " "):   {Stdout: []byte("installed 18.19.0+dfsg-6~deb12u2\n")},
	}}}}
	withHost(t, h)
	rs := riskByKey(nodeRisks(context.Background(), hc))

	r, ok := rs["node@/usr/local/bin/node:outdated"]
	if !ok || r.Severity != "warning" || !strings.Contains(r.Summary, "Node.js 22.20.0 (/usr/local/bin/node, not from a package)") ||
		!strings.Contains(r.Summary, "22.24.0 (2026-12-07) is the newest with them") {
		t.Errorf("tarball: %+v", r)
	}
	r, ok = rs["node@/home/ann/.nvm/versions/node/v20.19.0/bin/node:eol"]
	if !ok || r.Severity != "warning" || !strings.Contains(r.Summary, "nvm; version from its folder's name") ||
		!strings.Contains(r.Summary, "Node.js 20 reached end of life on 2026-04-30") || !strings.Contains(r.Summary, "(22, 24, 26)") {
		t.Errorf("nvm 20: %+v", r)
	}
	if r, ok := rs["node@/usr/bin/node:outdated"]; !ok || !strings.Contains(r.Summary, "package nodejs 22.20.0-1nodesource1") {
		t.Errorf("NodeSource: %+v", r)
	}
	for k := range rs {
		if strings.Contains(k, "v24.24.0") || strings.Contains(k, "/usr/bin/nodejs") {
			t.Errorf("risk %s: a current 24, or Debian's own package", k)
		}
	}
	u := rs[uncheckedPrefix+"node:version"]
	if !strings.Contains(u.Summary, "/srv/app/runtime/bin/node (/srv/app/runtime/include/node/node_version.h does not define the version)") {
		t.Errorf("a running node with a broken header: %+v", u)
	}
	if _, ok := rs[uncheckedPrefix+"node:feed"]; ok {
		t.Error("today's data said stale")
	}
	// read once a day: the second patrol reads the copy kept, even offline
	down.Store(true)
	before := hits.Load()
	if rs := riskByKey(nodeRisks(context.Background(), hc)); hits.Load() != before || rs["node@/usr/local/bin/node:outdated"].Key == "" {
		t.Errorf("kept data not used: %d reads, %v", hits.Load()-before, rs)
	}
}

// nodejs.org unreachable and nothing kept: the built-in table, said.
func TestNodeRisksOffline(t *testing.T) {
	var down atomic.Bool
	down.Store(true)
	hc, _ := nodeServe(t, &down)
	nodeNoProcs(t, nil, true)
	withHost(t, nodeHost{root: true, dirHost: dirHost{scriptHost{memHost: memHost{
		"/usr/local/bin/node":                    "\x7fELF",
		"/usr/local/include/node/node_version.h": nodeHeader(22, 20, 0),
	}}}})
	rs := riskByKey(nodeRisks(context.Background(), hc))
	if rs["node@/usr/local/bin/node:outdated"].Key == "" {
		t.Errorf("no outdated risk from the built-in table: %v", rs)
	}
	f := rs[uncheckedPrefix+"node:feed"]
	if !strings.Contains(f.Summary, "judged by the data of "+nodeAsOf) || !strings.Contains(f.Summary, "nodejs.org could not be read: ") || !strings.Contains(f.Summary, "HTTP 500") {
		t.Errorf("feed: %+v", f)
	}
}

// Not root: other users' nvm folders are said not read; no node: nothing.
func TestNodeRisksUser(t *testing.T) {
	var down atomic.Bool
	hc, _ := nodeServe(t, &down)
	nodeNoProcs(t, nil, false)
	withHost(t, nodeHost{dirHost: dirHost{scriptHost{memHost: memHost{"/etc/hostname": "x"}}}})
	if rs := nodeRisks(context.Background(), hc); len(rs) != 0 {
		t.Errorf("no node found, process list unread: %+v, want none (a host with nothing read is told nothing)", rs)
	}
	withHost(t, nodeHost{dirHost: dirHost{scriptHost{memHost: memHost{
		"/usr/local/bin/node": "\x7fELF", "/usr/local/include/node/node_version.h": nodeHeader(26, 15, 0)}}}})
	u := riskByKey(nodeRisks(context.Background(), hc))[uncheckedPrefix+"node:version"]
	if !strings.Contains(u.Summary, "other users' nvm folders (not run as root)") || !strings.Contains(u.Summary, "the process list could not be read") {
		t.Errorf("user run: %+v", u)
	}
}

func TestNodeDataFrom(t *testing.T) {
	d, err := nodeDataFrom([]byte(nodeIndex), []byte(nodeSchedule))
	if err != nil {
		t.Fatal(err)
	}
	if d.Sec[22].V != [3]int{22, 24, 0} || d.Latest[26] != [3]int{26, 15, 0} || d.End[20] != "2026-04-30" || d.LTS[27] != "2027-10-20" {
		t.Errorf("%+v", d)
	}
	if _, ok := d.Latest[27]; ok {
		t.Error("a prerelease read as a release")
	}
	for _, c := range [][2]string{{`[]`, nodeSchedule}, {nodeIndex, `{}`}, {`<html>`, nodeSchedule}} {
		if _, err := nodeDataFrom([]byte(c[0]), []byte(c[1])); err == nil {
			t.Errorf("%.20q, %.20q: no error", c[0], c[1])
		}
	}
}

// Windows: a running node.exe named, not checked.
func TestNodeWindowsUnchecked(t *testing.T) {
	f := &hostenv.Facts{}
	f.Processes.Value = []hostenv.Process{{Name: "node.exe", Exe: `C:\Program Files\nodejs\node.exe`}, {Name: "node.exe", Exe: `C:\Program Files\nodejs\node.exe`}}
	rs := nodeWindowsUnchecked(f)
	if len(rs) != 1 || rs[0].Key != uncheckedPrefix+"node:windows" || !strings.Contains(rs[0].Summary, `(C:\Program Files\nodejs\node.exe)`) {
		t.Errorf("%+v", rs)
	}
	if nodeWindowsUnchecked(&hostenv.Facts{}) != nil {
		t.Error("no node.exe, a risk")
	}
}

// TestNodeLive runs in the oldlinux workflow's nodejs job, as root, on a
// host with node installed (SHENTU_LIVE_NODE: the versions installed, comma
// separated). The recording hides paths under /home, so nvm's installs are
// checked here, live: each found with its version, and each version a risk
// read against nodejs.org's data of today.
func TestNodeLive(t *testing.T) {
	want := os.Getenv("SHENTU_LIVE_NODE")
	if want == "" {
		t.Skip("set SHENTU_LIVE_NODE (the nodejs CI job)")
	}
	ins, unread := nodeInstalls(context.Background())
	var got []string
	for _, in := range ins {
		got = append(got, in.version)
		t.Logf("%s %s (%s)", in.bin, in.version, in.from)
	}
	slices.Sort(got)
	if w := strings.Split(want, ","); !slices.Equal(slices.Compact(got), w) || len(unread) > 0 {
		t.Errorf("found %q, unread %q; want %q", got, unread, w)
	}
	for _, r := range nodeRisks(context.Background(), &http.Client{Timeout: time.Minute}) {
		t.Logf("%s %s: %s", r.Key, r.Severity, r.Summary)
		if strings.HasPrefix(r.Key, uncheckedPrefix) {
			t.Errorf("unchecked: %s", r.Summary)
		}
	}
}
