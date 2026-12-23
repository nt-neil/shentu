package tools

import (
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// lxdHost is a memHost whose Stat gives set modes and groups.
type lxdHost struct {
	memHost
	st map[string]hostenv.FileStat
}

func (h lxdHost) Stat(p string) (hostenv.FileStat, error) {
	if s, ok := h.st[p]; ok {
		return s, nil
	}
	if _, ok := h.memHost[p]; ok {
		return hostenv.FileStat{Mode: 0o644}, nil
	}
	return hostenv.FileStat{}, os.ErrNotExist
}

func TestLXDAffected(t *testing.T) {
	byID := map[string]lxdCVE{}
	for _, c := range lxdCVEs {
		if byID[c.id].id != "" {
			t.Errorf("%s listed twice", c.id)
		}
		byID[c.id] = c
	}
	if len(lxdCVEs) != 27 {
		t.Errorf("%d CVEs, want 27 (11 Critical, 16 High)", len(lxdCVEs))
	}
	for _, c := range []struct {
		v, id    string
		affected bool
		fix      string
	}{
		{"5.21.11", "CVE-2026-153033", true, "5.21.12"},
		{"5.21.12", "CVE-2026-153033", false, ""},
		{"5.21.10", "CVE-2026-127156", false, ""}, // fixed earlier: per CVE
		{"5.21.9", "CVE-2026-127156", true, "5.21.10"},
		{"4.0.17", "CVE-2026-153033", true, "4.0.18"},
		{"4.0.17", "CVE-2026-127164", false, ""}, // from 5.0 only
		{"5.0.13", "CVE-2026-127164", true, "5.0.14"},
		{"5.5.0", "CVE-2026-153033", true, ""},  // between 5.0 and 5.21: no fix in its branch
		{"5.5.0", "CVE-2026-135362", false, ""}, // from 5.21 only
		{"6.5.0", "CVE-2026-153033", true, ""},
		{"6.5.0", "CVE-2026-153031", false, ""}, // from 6.10 only
		{"6.10.3", "CVE-2026-153031", true, "6.10.4"},
		{"6.11.0", "CVE-2026-153033", false, ""}, // past the last branch's fix
		{"6.10.4", "CVE-2026-153033", false, ""},
		{"5.21.9", "CVE-2026-140084", true, "5.21.10"},
		{"5.0.13", "CVE-2026-140084", false, ""}, // 5.21's fine-grained users only
		{"6.5.0", "CVE-2026-140084", false, ""},
		{"6.10.1", "CVE-2026-140085", true, "6.10.2"},
		{"6.10.2", "CVE-2026-140085", false, ""},
		{"5.21.9", "CVE-2026-140085", false, ""}, // from 6.10 only
		{"4.0.15", "CVE-2026-140086", true, "4.0.16"},
		{"5.0.11", "CVE-2026-140086", true, "5.0.12"},
		{"5.21.9", "CVE-2026-140086", true, "5.21.10"},
		{"5.21.10", "CVE-2026-140086", false, ""},
	} {
		v, _ := lxdVer(c.v)
		if hit, fix := lxdAffected(v, byID[c.id]); hit != c.affected || fix != c.fix {
			t.Errorf("%s %s: %v %q, want %v %q", c.v, c.id, hit, fix, c.affected, c.fix)
		}
	}
}

func TestLXDRisk(t *testing.T) {
	gid := func(n int) *int { return &n }
	files := func(version string) memHost {
		m := memHost{
			"/etc/group":  "root:x:0:\nlxd:x:118:ubuntu\nlxd-users:x:1001:alice,bob\nempty:x:1002:\nlxdadm:x:1004:ubuntu,alice\n",
			"/etc/passwd": "root:x:0:0::/root:/bin/bash\ncarol:x:1003:1001::/home/carol:/bin/bash\n",
		}
		if version != "" {
			m[lxdSnapYAML] = "name: lxd\nversion: " + version + "\nsummary: LXD\n"
		}
		return m
	}
	run := func(version string, st map[string]hostenv.FileStat, api []string) []Risk {
		withHost(t, lxdHost{files(version), st})
		return lxdRisk(func() ([]string, string) { return api, "" })
	}
	// lxd-user's socket, and the main one: the lxd group's unless main says otherwise
	sock := func(mode fs.FileMode, g int, main ...int) map[string]hostenv.FileStat {
		m := 118
		if len(main) > 0 {
			m = main[0]
		}
		st := map[string]hostenv.FileStat{lxdUserSocket: {Mode: fs.ModeSocket | mode, GID: gid(g)}}
		if m >= 0 {
			st[lxdSocket] = hostenv.FileStat{Mode: fs.ModeSocket | 0o660, GID: gid(m)}
		}
		return st
	}
	public := []string{"tcp6/8443"}

	if r := run("", nil, nil); len(r) != 0 {
		t.Errorf("no snap: %+v", r)
	}
	r := run("5.21.11-c5ae129", sock(0o660, 118), nil)
	if len(r) != 1 || r[0].Key != "lxd:snap" || r[0].Severity != "info" || !strings.Contains(r[0].Summary, "none shows here") ||
		!strings.Contains(r[0].Summary, "group of LXD's main socket (lxd), whose members have full access to LXD anyway") ||
		!strings.Contains(r[0].Summary, "CVE-2026-153033") || strings.Contains(r[0].Summary, "CVE-2026-127156") ||
		!strings.Contains(r[0].Summary, "fixed in 5.21.12") || !strings.Contains(r[0].Summary, "run snap refresh lxd; if the version stays below 5.21.12") ||
		strings.Contains(r[0].Summary, "stable") {
		t.Errorf("5.21.11, lxd-user socket the lxd group's: %+v", r)
	}
	r = run("5.21.9", sock(0o660, 1001), nil)
	if len(r) != 1 || r[0].Severity != "warning" || !strings.Contains(r[0].Summary, "group lxd-users not in group lxd (alice, bob, carol)") ||
		!strings.Contains(r[0].Summary, "CVE-2026-127156, CVE-2026-140084, CVE-2026-140086 (fixed in 5.21.10)") || !strings.Contains(r[0].Summary, "below 5.21.12") {
		t.Errorf("5.21.9, lxd-user for lxd-users: %+v", r)
	}
	if r := run("5.21.9", sock(0o660, 1002), nil); len(r) != 1 || r[0].Severity != "info" {
		t.Errorf("lxd-user for an empty group: %+v", r)
	}
	// The main socket given to another group (daemon.group), lxd-user's left to lxd: lxd's members are restricted.
	if r := run("5.21.9", sock(0o660, 118, 1004), nil); len(r) != 1 || r[0].Severity != "info" || !strings.Contains(r[0].Summary, "can also open LXD's main socket (group lxdadm)") {
		t.Errorf("lxd-user lxd, main lxdadm with ubuntu: %+v", r)
	}
	if r := run("5.21.9", sock(0o660, 1001, 1004), nil); len(r) != 1 || r[0].Severity != "warning" || !strings.Contains(r[0].Summary, "group lxd-users not in group lxdadm (bob, carol)") {
		t.Errorf("lxd-user lxd-users, main lxdadm with alice: %+v", r)
	}
	if r := run("5.21.9", sock(0o660, 118, 1002), nil); len(r) != 1 || r[0].Severity != "warning" || !strings.Contains(r[0].Summary, "group lxd not in group empty (ubuntu)") {
		t.Errorf("main socket to another group, lxd-user left to lxd: %+v", r)
	}
	// root is not counted; a primary group counts (carol's is lxd-users)
	if r := run("5.21.9", sock(0o660, 0, 1002), nil); len(r) != 1 || r[0].Severity != "info" {
		t.Errorf("lxd-user root's group: %+v", r)
	}
	if r := run("5.21.9", sock(0o660, 1001, -1), nil); len(r) != 1 || r[0].Key != uncheckedPrefix+"lxd:snap" || !strings.Contains(r[0].Summary, "main socket "+lxdSocket+" could not be read") {
		t.Errorf("main socket unread: %+v", r)
	}
	if r := run("5.21.9", sock(0o666, 118), nil); len(r) != 1 || r[0].Severity != "warning" || !strings.Contains(r[0].Summary, "every local user") {
		t.Errorf("lxd-user socket open to all: %+v", r)
	}
	if r := run("6.10.3", nil, public); len(r) != 1 || r[0].Severity != "warning" || !strings.Contains(r[0].Summary, "tcp6/8443") ||
		!strings.Contains(r[0].Summary, "CVE-2026-153031") {
		t.Errorf("6.10.3, API on the network: %+v", r)
	}
	// The one that needs only a local account is a warning by itself, but
	// not where it is known not to apply.
	onOS := func(version, osr string, api []string, unknown string) []Risk {
		f := files(version)
		if osr != "" {
			f["/etc/os-release"] = osr
		}
		withHost(t, lxdHost{f, nil})
		return lxdRisk(func() ([]string, string) { return api, unknown })
	}
	const ubuntu, debian = "NAME=\"Ubuntu\"\nID=ubuntu\n", "NAME=\"Debian GNU/Linux\"\nID=debian\n"
	for _, c := range []struct{ osr, unknown, key, sev string }{
		{ubuntu, "", "lxd:snap", "warning"},
		{ubuntu, "some ports", "lxd:snap", "warning"},
		{"", "", "lxd:snap", "warning"}, // which system it is could not be read
		{debian, "", "lxd:snap", "info"},
		{debian, "some ports", uncheckedPrefix + "lxd:snap", "info"},
	} {
		if r := onOS("6.10.1", c.osr, nil, c.unknown); len(r) != 1 || r[0].Key != c.key || r[0].Severity != c.sev ||
			!strings.Contains(r[0].Summary, "CVE-2026-140085 needs only a local account (on Ubuntu, any local user may become root when LXD next starts)") {
			t.Errorf("6.10.1 on %q, unknown %q: %+v", c.osr, c.unknown, r)
		}
	}
	if r := onOS("6.10.2", ubuntu, nil, ""); len(r) != 1 || r[0].Severity != "info" {
		t.Errorf("6.10.2, 140085 fixed: %+v", r)
	}
	if r := run("6.10.3", nil, nil); len(r) != 1 || strings.Contains(r[0].Summary, "140085") || !strings.Contains(r[0].Summary, "To fix, run snap refresh lxd") {
		t.Errorf("6.10.3: %+v", r)
	}
	if r := run("6.5.0", nil, nil); len(r) != 1 || !strings.Contains(r[0].Summary, "no fix in this release's branch") ||
		!strings.Contains(r[0].Summary, "--channel=6/stable") || !strings.Contains(r[0].Summary, "6.10.4 or later") {
		t.Errorf("6.5, between branches: %+v", r)
	}
	if r := run("5.5.0", nil, nil); len(r) != 1 || !strings.Contains(r[0].Summary, "--channel=5.21/stable") {
		t.Errorf("5.5, between branches: %+v", r)
	}
	if r := run("6.11.0", nil, public); len(r) != 0 {
		t.Errorf("6.11: %+v", r)
	}
	if r := run("3.0.4", nil, nil); len(r) != 1 || r[0].Key != uncheckedPrefix+"lxd:snap" || !strings.Contains(r[0].Summary, "no longer gets fixes") {
		t.Errorf("3.0: %+v", r)
	}
	withHost(t, lxdHost{memHost{}, map[string]hostenv.FileStat{"/snap/lxd": {Mode: fs.ModeDir | 0o755}}})
	if r := lxdRisk(nil); len(r) != 1 || r[0].Key != uncheckedPrefix+"lxd:snap" || !strings.Contains(r[0].Summary, "could not be read") {
		t.Errorf("snap there, snap.yaml unread: %+v", r)
	}

	// What cannot be read is not "none shows here".
	unseen := func() ([]string, string) { return nil, "some ports" }
	withHost(t, lxdHost{files("5.21.9"), sock(0o660, 118)})
	if r := lxdRisk(unseen); len(r) != 1 || r[0].Key != uncheckedPrefix+"lxd:snap" || !strings.Contains(r[0].Summary, "is unknown: some ports") {
		t.Errorf("listeners unseen: %+v", r)
	}
	noPasswd := files("5.21.9")
	delete(noPasswd, "/etc/passwd")
	withHost(t, lxdHost{noPasswd, sock(0o660, 1002)})
	if r := lxdRisk(func() ([]string, string) { return nil, "" }); len(r) != 1 || r[0].Key != uncheckedPrefix+"lxd:snap" || !strings.Contains(r[0].Summary, "/etc/passwd could not be read") {
		t.Errorf("/etc/passwd unread: %+v", r)
	}
	withHost(t, lxdDenied{lxdHost{files("5.21.9"), nil}})
	if r := lxdRisk(func() ([]string, string) { return nil, "" }); len(r) != 1 || r[0].Key != uncheckedPrefix+"lxd:snap" || !strings.Contains(r[0].Summary, "could not be looked at") {
		t.Errorf("lxd-user's socket unread: %+v", r)
	}
}

// lxdDenied is a host whose lxd-user socket this user may not look at.
type lxdDenied struct{ lxdHost }

func (h lxdDenied) Stat(p string) (hostenv.FileStat, error) {
	if p == lxdUserSocket {
		return hostenv.FileStat{}, &fs.PathError{Op: "stat", Path: p, Err: fs.ErrPermission}
	}
	return h.lxdHost.Stat(p)
}

func TestLXDAPI(t *testing.T) {
	ports := []Port{
		{Proto: "tcp6", Addr: "::", Port: 8443, PID: 10, Process: "lxd"}, {Proto: "tcp", Addr: "127.0.0.1", Port: 8444, PID: 10, Process: "lxd"},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 80, PID: 11, Process: "lxd"}, {Proto: "tcp", Addr: "0.0.0.0", Port: 22, PID: 12, Process: "sshd"},
	}
	cmd := map[int]string{10: "lxd --logfile /var/snap/lxd/common/lxd/logs/lxd.log --group lxd", 11: "/snap/lxd/35000/bin/lxd forkproxy -- 1 3 tcp:0.0.0.0:80", 12: "sshd: /usr/sbin/sshd -D"}
	if api, unknown := lxdAPI(ports, cmd, true); strings.Join(api, " ") != "tcp6/8443" || unknown != "" {
		t.Errorf("the API and a proxy device: %v %q", api, unknown)
	}
	if api, unknown := lxdAPI(ports[2:], cmd, true); len(api) != 0 || unknown != "" {
		t.Errorf("a proxy device only: %v %q", api, unknown)
	}
	// LXD's other services listen in the same process.
	lxd := func(ports ...int) (out []Port) {
		for _, n := range ports {
			out = append(out, Port{Proto: "tcp", Addr: "0.0.0.0", Port: n, PID: 10, Process: "lxd"})
		}
		return out
	}
	if api, unknown := lxdAPI(lxd(53, 179), cmd, true); len(api) != 0 || unknown != "" {
		t.Errorf("DNS and BGP: %v %q", api, unknown)
	}
	if api, unknown := lxdAPI(lxd(9100, 9000), cmd, true); len(api) != 0 || !strings.Contains(unknown, "(tcp/9000, tcp/9100), which may be its API or another of its services") ||
		!strings.Contains(unknown, "lxc config get core.https_address") {
		t.Errorf("metrics and buckets, or the API moved: %v %q", api, unknown)
	}
	if api, unknown := lxdAPI(lxd(8443, 9100), cmd, true); strings.Join(api, " ") != "tcp/8443" || !strings.Contains(unknown, "tcp/9100") {
		t.Errorf("the API and metrics: %v %q", api, unknown)
	}
	unowned := []Port{{Proto: "tcp", Addr: "0.0.0.0", Port: 8443}}
	if api, unknown := lxdAPI(unowned, nil, false); len(api) != 0 || !strings.Contains(unknown, "as root") {
		t.Errorf("without root: %v %q", api, unknown)
	}
	if _, unknown := lxdAPI(unowned, nil, true); unknown != "" {
		t.Errorf("the kernel's socket: %q", unknown)
	}
	if _, unknown := lxdAPI([]Port{{Proto: "udp", Addr: "0.0.0.0", Port: 53}, {Proto: "tcp", Addr: "127.0.0.1", Port: 8443}}, nil, false); unknown != "" {
		t.Errorf("nothing beyond loopback: %q", unknown)
	}
	if _, unknown := lxdAPI(ports[:1], nil, true); unknown == "" {
		t.Error("lxd's command line unread: nothing said")
	}
}

// lxdProcs is a Linux host with one listener, on 8443, whose process is not
// seen; root says whether this runs as root, exe is what reading the one
// process's executable gives.
type lxdProcs struct {
	memHost
	root bool
	exe  error
}

func (h lxdProcs) Info() hostenv.SourceInfo {
	return hostenv.SourceInfo{GOOS: "linux", Elevated: h.root}
}
func (h lxdProcs) ReadDir(p string) ([]string, error) {
	if p == "/proc" {
		return []string{"42"}, nil
	}
	return nil, os.ErrNotExist
}
func (h lxdProcs) Readlink(p string) (string, error) {
	if p == "/proc/42/exe" && h.exe == nil {
		return "/usr/sbin/sshd", nil
	}
	return "", h.exe
}

// A listener without a process is the kernel's only when this runs as root
// and read every process: else LXD's API may be behind it, which is said.
func TestLXDAPIPortsUnseen(t *testing.T) {
	const hdr = "  sl  local_address rem_address   st\n"
	files := memHost{
		"/proc/net/tcp":  hdr + "   0: 00000000:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 7 1\n",
		"/proc/net/tcp6": hdr, "/proc/net/udp": hdr, "/proc/net/udp6": hdr,
		"/proc/42/status": "Name:\tsshd\nPPid:\t1\nUid:\t0\t0\t0\t0\n", "/proc/42/cmdline": "/usr/sbin/sshd\x00-D\x00",
	}
	for _, c := range []struct {
		name string
		root bool
		exe  error
		said bool
	}{
		{"root, every process read", true, nil, false},
		{"root, a process not read", true, fs.ErrPermission, true},
		{"not root", false, nil, true},
	} {
		withHost(t, lxdProcs{files, c.root, c.exe})
		if ports, err := ListeningPorts(); err != nil || len(ports) != 1 || ports[0].Port != 8443 || ports[0].PID != 0 {
			t.Fatalf("%s: ports %+v, %v", c.name, ports, err)
		}
		if api, unknown := lxdAPIPorts(); len(api) != 0 || (unknown != "") != c.said {
			t.Errorf("%s: %v %q", c.name, api, unknown)
		}
	}
}
