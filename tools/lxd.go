package tools

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/nt-neil/shentu/hostenv"
)

// LXD's advisories of 2026-12-01 and 2026-12-18 (Canonical's announcement
// discourse.ubuntu.com/t/93377 and the GHSAs of canonical/lxd it links): the
// Critical ones and the High ones. Each GHSA gives its ranges by branch,
// ">= 4.0; >= 5.0; >= 5.21; >= 6.10", fixed in "4.0.18, 5.0.14, 5.21.12,
// 6.10.4": one lxdBranch per pair. Most need a user of LXD's API whom LXD
// restricts (a confined project, a restricted TLS client, a migration peer);
// root and the lxd group have full access to LXD anyway. Not in OSV, and the
// snap is not a distribution package: the package scan does not see them.
//
// Not listed: the Critical and High ones of 2026-11-26 and CVE-2026-141355
// of 2026-12-03. Each is fixed in every branch it affects at or below the
// versions advised here, so the same advice covers them. The Moderate ones
// are not listed either; most are fixed in 6.10 only.

// lxdBranch is one branch of an advisory: versions from start are fixed in
// fix.
type lxdBranch struct{ start, fix string }

type lxdCVE struct {
	id       string
	branches []lxdBranch
}

var (
	lxdAll4    = []lxdBranch{{"4.0", "4.0.18"}, {"5.0", "5.0.14"}, {"5.21", "5.21.12"}, {"6.10", "6.10.4"}}
	lxdFrom5   = []lxdBranch{{"5.0", "5.0.14"}, {"5.21", "5.21.12"}, {"6.10", "6.10.4"}}
	lxdFrom521 = []lxdBranch{{"5.21", "5.21.12"}, {"6.10", "6.10.4"}}
)

// lxdCVEs: Critical first, then High.
var lxdCVEs = []lxdCVE{
	{"CVE-2026-153033", lxdAll4}, {"CVE-2026-153034", lxdAll4}, {"CVE-2026-153050", lxdAll4}, {"CVE-2026-153051", lxdAll4},
	{"CVE-2026-153053", lxdAll4}, {"CVE-2026-153054", lxdAll4}, {"CVE-2026-153056", lxdAll4},
	{"CVE-2026-127164", lxdFrom5}, {"CVE-2026-153047", lxdFrom5},
	// 2026-12-01: fixed in lower versions.
	{"CVE-2026-127156", []lxdBranch{{"4.0", "4.0.16"}, {"5.0", "5.0.12"}, {"5.21", "5.21.10"}, {"6.10", "6.10.2"}}},
	// The GHSA's range is "<=5.21.9", but its subject is fine-grained
	// project users "on LXD 5.21", which older branches do not have.
	{"CVE-2026-140084", []lxdBranch{{"5.21", "5.21.10"}}},
	// High.
	{lxdLocalCVE, []lxdBranch{{"6.10", "6.10.2"}}},
	{"CVE-2026-140086", []lxdBranch{{"4.0", "4.0.16"}, {"5.0", "5.0.12"}, {"5.21", "5.21.10"}, {"6.10", "6.10.2"}}},
	{"CVE-2026-153052", lxdAll4}, {"CVE-2026-153055", lxdAll4}, {"CVE-2026-153049", lxdAll4}, {"CVE-2026-153057", lxdAll4},
	{"CVE-2026-153039", lxdAll4}, {"CVE-2026-127165", lxdAll4}, {"CVE-2026-153038", lxdAll4}, {"CVE-2026-153048", lxdAll4},
	{"CVE-2026-135364", lxdFrom5}, {"CVE-2026-153040", lxdFrom5},
	{"CVE-2026-135362", lxdFrom521}, {"CVE-2026-135366", lxdFrom521}, {"CVE-2026-135371", lxdFrom521},
	{"CVE-2026-153031", []lxdBranch{{"6.10", "6.10.4"}}},
}

// lxdLocalCVE needs no user of LXD at all: on Ubuntu, LXD runs pro as root
// with HOME=/tmp/ at each start, and Python loads code from there.
const lxdLocalCVE = "CVE-2026-140085"

// lxdOldest is the oldest branch the advisories cover; older ones (3.0)
// get no fixes, so whether they are affected cannot be told.
const lxdOldest = "4.0"

// lxdVer parses "5.21.3" or the snap's "5.21.3-c5ae129" into [major, minor,
// patch].
func lxdVer(v string) ([3]int, bool) {
	var out [3]int
	if i := strings.IndexAny(v, "-+~ "); i >= 0 {
		v = v[:i]
	}
	f := strings.Split(v, ".")
	if len(f) < 2 || len(f) > 3 {
		return out, false
	}
	for i, s := range f {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func lxdLess(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func mustLXDVer(s string) [3]int { v, _ := lxdVer(s); return v }

// lxdAffected says whether version v is affected by c: fix is the version
// of v's branch that fixes it, or "" when v's branch gets no fix (a
// feature release between two branches, as 5.5 or 6.5).
func lxdAffected(v [3]int, c lxdCVE) (affected bool, fix string) {
	i := -1
	for j, b := range c.branches {
		if !lxdLess(v, mustLXDVer(b.start)) {
			i = j
		}
	}
	if i < 0 {
		return false, "" // older than the advisory's first branch
	}
	b := c.branches[i]
	f := mustLXDVer(b.fix)
	if v[0] == f[0] && v[1] == f[1] || i == len(c.branches)-1 {
		// In the branch itself, or past the last one (6.11 has 6.10.4's
		// fixes).
		if lxdLess(v, f) {
			return true, b.fix
		}
		return false, ""
	}
	return true, "" // between two branches: no fix in its own
}

// lxdSnapYAML is where the installed snap states its version.
var lxdSnapYAML = "/snap/lxd/current/meta/snap.yaml"

// lxdUserSocket is lxd-user's socket: through it, LXD gives each user who
// can open it a confined project. The snap sets its group to the
// daemon.user.group option, "lxd" by default.
var lxdUserSocket = "/var/snap/lxd/common/lxd-user/unix.socket"

// lxdSocket is LXD's main socket: whoever can open it has full access to
// LXD. The snap sets its group to the daemon.group option, "lxd" by
// default; it may differ from lxd-user's.
var lxdSocket = "/var/snap/lxd/common/lxd/unix.socket"

// lxdSnapVersion is the snap's version ("" when the snap is not there);
// why is set when it is there, or may be, but could not be read.
func lxdSnapVersion(src hostenv.Source) (v, why string) {
	b, err := hostenv.ReadFileMax(src, lxdSnapYAML, 64<<10)
	if err != nil {
		switch _, serr := hostenv.Stat(src, "/snap/lxd"); {
		case serr == nil:
			return "", "the snap is installed, but " + lxdSnapYAML + " could not be read"
		case errors.Is(serr, fs.ErrNotExist) || errors.Is(serr, hostenv.ErrNotRecorded) || errors.Is(serr, hostenv.ErrNoStat):
			return "", ""
		}
		return "", "/snap/lxd could not be looked at"
	}
	for _, l := range strings.Split(string(b), "\n") {
		if val, ok := strings.CutPrefix(l, "version:"); ok {
			return strings.Trim(strings.TrimSpace(val), `"'`), ""
		}
	}
	return "", "the snap is installed, but " + lxdSnapYAML + " states no version"
}

// lxdAPIPorts are the ports LXD's API listens on beyond loopback; unknown
// says why that could not be told in full.
func lxdAPIPorts() (api []string, unknown string) {
	// Not ListeningPorts, an error when a table could not be read: what the
	// others show is judged.
	ports, partial, kernel, err := linuxPorts()
	if err != nil {
		return nil, "the listening sockets could not be read"
	}
	procs, _ := linux.Processes(hostSource(), nil)
	cmd := map[int]string{}
	for _, p := range procs.Value {
		if cmd[p.PID] = p.RawCmdline; cmd[p.PID] == "" { // read back from a fixture
			cmd[p.PID] = p.Cmdline
		}
	}
	api, unknown = lxdAPI(ports, cmd, kernel)
	if partial != "" {
		unknown = strings.TrimPrefix(unknown+"; the listening sockets could be read only in part, so LXD's API may be among the rest", "; ")
	}
	return api, unknown
}

// lxdAPI is lxdAPIPorts of these ports and command lines. A proxy device's
// process is lxd too, but as "lxd forkproxy" (lxd/device/proxy.go:332 of
// 5.21): its port is an instance's, not the API.
//
// LXD's other listeners are the same process, and their addresses are in its
// database, not read: metrics (9100 by default, a certificate of its own
// unless core.metrics_authentication is off), storage buckets (9000), DNS and
// BGP. Only 8443, the API's default port, is taken for the API; 53 and 179
// are not it; any other may be either, which is said, not judged.
func lxdAPI(ports []Port, cmd map[int]string, kernel bool) (api []string, unknown string) {
	unseen := false
	var other []string
	for _, p := range ports {
		if ip := net.ParseIP(p.Addr); !strings.HasPrefix(p.Proto, "tcp") || ip != nil && ip.IsLoopback() {
			continue
		}
		switch f := strings.Fields(cmd[p.PID]); {
		case p.PID == 0:
			unseen = unseen || !kernel
		case p.Process != "lxd":
		case len(f) == 0:
			unseen = true
		case len(f) > 1 && f[1] == "forkproxy":
		case p.Port == 53 || p.Port == 179: // DNS, BGP
		case p.Port == 8443:
			api = append(api, fmt.Sprintf("%s/%d", p.Proto, p.Port))
		default:
			other = append(other, fmt.Sprintf("%s/%d", p.Proto, p.Port))
		}
	}
	sort.Strings(api)
	if len(other) > 0 {
		sort.Strings(other)
		unknown = "LXD listens beyond 127.0.0.1 (" + strings.Join(dedupe(other), ", ") + "), which may be its API or another of its services (metrics, storage buckets, DNS, BGP); " +
			"lxc config get core.https_address and lxc config get cluster.https_address show where its API listens"
	}
	if unseen {
		if unknown != "" {
			unknown += "; "
		}
		unknown += "which program listens on some ports could not be read, so LXD's API may be among them (run this as root, with sudo, to see it)"
	}
	return dedupe(api), unknown
}

// groupMembers are the accounts in a group (by gid): its member list in
// /etc/group and those whose primary group it is in /etc/passwd. name is
// the group's name.
func groupMembers(src hostenv.Source, gid int) (name string, members []string, err error) {
	g, err := src.ReadFile("/etc/group")
	if err != nil {
		return "", nil, err
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(string(g), "\n") {
		f := strings.Split(l, ":")
		if len(f) == 4 && f[2] == strconv.Itoa(gid) {
			name = f[0]
			for _, m := range strings.Split(f[3], ",") {
				if m = strings.TrimSpace(m); m != "" && !seen[m] {
					seen[m] = true
					members = append(members, m)
				}
			}
		}
	}
	p, err := src.ReadFile("/etc/passwd")
	if err != nil {
		return "", nil, err
	}
	for _, l := range strings.Split(string(p), "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 4 && f[3] == strconv.Itoa(gid) && !seen[f[0]] {
			seen[f[0]] = true
			members = append(members, f[0])
		}
	}
	sort.Strings(members)
	return name, members, nil
}

// lxdRestricted says who LXD restricts here and so who the advisories need:
// the users lxd-user gives a confined project to, who are those that can
// open its socket but not LXD's main socket (that one is full access
// already), and remote clients when LXD's API listens beyond loopback
// (whether any of them is restricted is in LXD's database, not read).
// unknown says what could not be read; full, when there is no one, why the
// users of lxd-user's socket are not restricted.
func lxdRestricted(src hostenv.Source, api []string) (who []string, unknown, full string) {
	if len(api) > 0 {
		who = append(who, "LXD listens beyond 127.0.0.1 on its API's default port ("+strings.Join(api, ", ")+"), so remote clients may use it, restricted ones among them (their certificates are not read)")
	}
	st, err := hostenv.Stat(src, lxdUserSocket)
	if errors.Is(err, fs.ErrNotExist) {
		return who, "", "lxd-user's socket is not there"
	}
	if err != nil {
		return who, "lxd-user's socket " + lxdUserSocket + " could not be looked at", ""
	}
	if st.Mode.Perm()&0o006 != 0 {
		return append(who, "every local user can open "+lxdUserSocket+" and get a confined project"), "", ""
	}
	ms, err := hostenv.Stat(src, lxdSocket)
	switch {
	case st.GID == nil:
		return who, "the group of " + lxdUserSocket + " is unknown", ""
	case err != nil || ms.GID == nil:
		return who, "the group of LXD's main socket " + lxdSocket + " could not be read, so whether those who can open " + lxdUserSocket + " have full access anyway is unknown", ""
	}
	name, members, err := groupMembers(src, *st.GID)
	mname, mmembers, merr := groupMembers(src, *ms.GID)
	if err != nil || merr != nil {
		return who, "/etc/group or /etc/passwd could not be read, so who can open " + lxdUserSocket + " is unknown", ""
	}
	if name == "" {
		name = "gid " + strconv.Itoa(*st.GID)
	}
	if *ms.GID == *st.GID {
		return who, "", "lxd-user's socket has the group of LXD's main socket (" + name + "), whose members have full access to LXD anyway"
	}
	if mname == "" {
		mname = "gid " + strconv.Itoa(*ms.GID)
	}
	inMain := map[string]bool{"root": true}
	for _, m := range mmembers {
		inMain[m] = true
	}
	var restricted []string
	for _, m := range members {
		if !inMain[m] {
			restricted = append(restricted, m)
		}
	}
	if len(restricted) == 0 {
		return who, "", "the members of group " + name + ", which can open lxd-user's socket, can also open LXD's main socket (group " + mname + "), so they have full access to LXD anyway (accounts of a directory such as LDAP are not looked at)"
	}
	return append(who, fmt.Sprintf("the members of group %s not in group %s (%s) can open %s but not LXD's main socket, so they get a confined project", name, mname, strings.Join(restricted, ", "), lxdUserSocket)), "", ""
}

// lxdRisk is the risk of LXD's advisories for the snap installed here, as
// one line. apiPorts is lxdAPIPorts.
func lxdRisk(apiPorts func() (api []string, unknown string)) []Risk {
	src := hostSource()
	raw, why := lxdSnapVersion(src)
	const key = "lxd:snap"
	if raw == "" && why == "" {
		return nil
	}
	if why != "" {
		return []Risk{{uncheckedPrefix + key, "info", "LXD's version is unknown, so whether LXD's advisories of 2026-12 (Critical and High) affect it is unknown: " + why}}
	}
	v, ok := lxdVer(raw)
	if !ok {
		return []Risk{{uncheckedPrefix + key, "info", "LXD's snap states version " + raw + ", which this check cannot read, so whether LXD's advisories of 2026-12 affect it is unknown"}}
	}
	if lxdLess(v, mustLXDVer(lxdOldest)) {
		return []Risk{{uncheckedPrefix + key, "info", "LXD " + raw + " is on a branch that no longer gets fixes, so whether LXD's advisories of 2026-12 (Critical and High) affect it cannot be told: " +
			"move to a branch still supported (5.21 or 6.10, or 4.0 and 5.0 while they last)"}}
	}
	byFix := map[string][]string{}
	var noFix []string
	for _, c := range lxdCVEs {
		hit, fix := lxdAffected(v, c)
		switch {
		case !hit:
		case fix == "":
			noFix = append(noFix, c.id)
		default:
			byFix[fix] = append(byFix[fix], c.id)
		}
	}
	if len(byFix) == 0 && len(noFix) == 0 {
		return nil
	}
	var fixes []string
	for f := range byFix {
		fixes = append(fixes, f)
	}
	sort.Slice(fixes, func(i, j int) bool { return lxdLess(mustLXDVer(fixes[j]), mustLXDVer(fixes[i])) }) // newest first
	var parts []string
	for _, f := range fixes {
		parts = append(parts, strings.Join(byFix[f], ", ")+" (fixed in "+f+")")
	}
	var advice string
	if len(noFix) > 0 {
		parts = append(parts, strings.Join(noFix, ", ")+" (no fix in this release's branch)")
		to, ch := "5.21.12", "5.21/stable"
		if v[0] >= 6 {
			to, ch = "6.10.4", "6/stable"
		}
		advice = "this is a feature release between LXD's supported branches, which gets no fixes: move to a supported branch " +
			"(snap refresh lxd --channel=" + ch + ") and check that the version is " + to + " or later; if it is not, that channel has not received the fix yet"
	} else {
		advice = "run snap refresh lxd; if the version stays below " + fixes[0] + ", this snap's channel has not received the fix yet: wait for it, " +
			"or weigh moving to the branch's candidate channel yourself"
	}
	cves := strings.Join(parts, "; ")
	in := "LXD " + raw + " (snap) is in the range of " + cves
	// A restricted user makes it a warning; what any local account can use
	// asks for less, so it is one by itself.
	local := false
	if strings.Contains(cves, lxdLocalCVE) {
		in += ", and " + lxdLocalCVE + " needs only a local account (on Ubuntu, any local user may become root when LXD next starts)"
		_, osr := hostPlatform()
		local = osr["NAME"] == "" || osr["NAME"] == "Ubuntu" // LXD runs pro there only; unread is not "elsewhere"
	}
	api, apiUnknown := apiPorts()
	who, unknown, full := lxdRestricted(src, api)
	if apiUnknown != "" {
		unknown = strings.TrimPrefix(unknown+"; "+apiUnknown, "; ")
	}
	switch {
	case len(who) > 0:
		return []Risk{{key, "warning", in + ". Most of them let a user LXD restricts take over the host or other projects, and here " + strings.Join(who, "; ") + ". To fix, " + advice}}
	case unknown != "":
		k, sev := uncheckedPrefix+key, "info"
		if local {
			k, sev = key, "warning"
		}
		return []Risk{{k, sev, in + ", but whether LXD has users it restricts here, which most of them need, is unknown: " + unknown + ". To fix, " + advice}}
	}
	sev := "info"
	if local {
		sev = "warning"
	}
	return []Risk{{key, sev, in + ", but most of them need a user LXD restricts (a confined project, a restricted remote client), and none shows here: " +
		"LXD's API does not listen beyond 127.0.0.1, and " + full + ". To fix, " + advice}}
}
