package tools

import (
	"context"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// procOnlyHost is a Linux host with a /proc in a folder of the test's and no
// other file, run as root; the tables of /proc/net named in denied, and the
// one file of a process named in shut, refuse to be read.
type procOnlyHost struct {
	memHost
	proc   *hostenv.Live
	denied []string
	shut   string
}

func (h procOnlyHost) Info() hostenv.SourceInfo {
	return hostenv.SourceInfo{GOOS: "linux", Elevated: true}
}

func (h procOnlyHost) ReadFile(p string) ([]byte, error) {
	if !strings.HasPrefix(p, "/proc/") {
		return h.memHost.ReadFile(p)
	}
	if slices.Contains(h.denied, strings.TrimPrefix(p, "/proc/net/")) || p == h.shut {
		return nil, fs.ErrPermission
	}
	return h.proc.ReadFile(p)
}

func (h procOnlyHost) ReadDir(p string) ([]string, error) {
	if p == h.shut {
		return nil, fs.ErrPermission
	}
	if p == "/proc" || strings.HasPrefix(p, "/proc/") {
		return h.proc.ReadDir(p)
	}
	return h.memHost.ReadDir(p)
}

func (h procOnlyHost) Readlink(p string) (string, error) {
	if p == h.shut {
		return "", fs.ErrPermission
	}
	if strings.HasPrefix(p, "/proc/") {
		return h.proc.Readlink(p)
	}
	return h.memHost.Readlink(p)
}

// portChecksHost makes the /proc of a host with a VNC server (5901), gpt4free
// without a key (1337) and a third process that holds no socket, and returns
// the survey's lines about what listens, by key; a key said twice fails t.
func portChecksHost(t *testing.T) (write func(name, body string), lines func(denied []string, shut string) map[string]Risk) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	oldRun, oldRead, oldExists, oldApache := ngxRun, ngxRead, ngxExists, apacheVersion
	ngxRun = func(context.Context, []string) ([]byte, error) { return nil, os.ErrNotExist }
	ngxRead = func(string) ([]byte, error) { return nil, os.ErrNotExist }
	ngxExists = func(string) bool { return false }
	apacheVersion = func(context.Context) string { return "" }
	t.Cleanup(func() { ngxRun, ngxRead, ngxExists, apacheVersion = oldRun, oldRead, oldExists, oldApache })

	dir := t.TempDir()
	write = func(name, body string) {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	proc := func(pid, name, exe, inode string, args ...string) {
		write(pid+"/comm", name+"\n")
		write(pid+"/cmdline", strings.Join(args, "\x00")+"\x00")
		write(pid+"/status", "Name:\t"+name+"\nPPid:\t1\nUid:\t33\t33\t33\t33\n")
		write(pid+"/environ", "HOME=/\x00")
		os.MkdirAll(filepath.Join(dir, pid, "fd"), 0o755)
		os.Symlink("socket:["+inode+"]", filepath.Join(dir, pid, "fd", "3"))
		os.Symlink(exe, filepath.Join(dir, pid, "exe"))
	}
	proc("50", "Xvnc", "/usr/bin/Xvnc", "7", "/usr/bin/Xvnc", ":1")
	proc("51", "g4f", "/usr/bin/python3.12", "8", "/usr/bin/python3", "/usr/local/bin/g4f", "api")
	proc("52", "sleep", "/usr/bin/sleep", "1", "/usr/bin/sleep", "60")
	write("net/tcp", procTCPHeader+
		"   0: 00000000:170D 00000000:0000 0A 00000000:00000000 00:00000000 00000000   33        0 7 1\n"+
		"   1: 00000000:0539 00000000:0000 0A 00000000:00000000 00:00000000 00000000   33        0 8 1\n")
	for _, n := range []string{"tcp6", "udp", "udp6"} {
		write("net/"+n, procTCPHeader)
	}
	return write, func(denied []string, shut string) map[string]Risk {
		withHost(t, procOnlyHost{memHost{}, &hostenv.Live{Remap: map[string]string{"/proc": dir}}, denied, shut})
		m := map[string]Risk{}
		for _, r := range Survey(context.Background(), &Env{}).Risks {
			if strings.Contains(r.Key, "exposed:") || strings.Contains(r.Key, "services") {
				if _, twice := m[r.Key]; twice {
					t.Errorf("%s twice", r.Key)
				}
				m[r.Key] = r
			}
		}
		return m
	}
}

const procTCPHeader = "  sl  local_address rem_address   st\n"

// The checks of what listens (VNC, AI tools) with listening ports that can be
// read only in part, or not at all: what can be read is judged as usual, and
// what cannot is said by the survey's one line, not again by each check.
func TestSurveyPortChecksUnread(t *testing.T) {
	_, lines := portChecksHost(t)
	const vnc, ai, unread = "exposed:vnc:Xvnc", "exposed:noauth:gpt4free:0.0.0.0:1337", "services:unreadable"
	for name, c := range map[string]struct {
		denied []string
		want   []string
		says   string
	}{
		"all read":           {nil, []string{ai, vnc}, ""},
		"IPv6 denied":        {[]string{"tcp6", "udp6"}, []string{ai, vnc, unread}, "only in part"},
		"every table denied": {[]string{"tcp", "tcp6", "udp", "udp6"}, []string{unread}, "cannot tell the listening services"},
	} {
		got := lines(c.denied, "")
		if keys := slices.Sorted(maps.Keys(got)); !slices.Equal(keys, c.want) {
			t.Errorf("%s: %v, want %v", name, keys, c.want)
		}
		if r, ok := got[unread]; ok && (c.says == "" || !strings.Contains(r.Summary, c.says)) {
			t.Errorf("%s: %s", name, r.Summary)
		}
		if r, ok := got[vnc]; ok && (r.Severity != "warning" || !strings.Contains(r.Summary, "(tcp/5901)")) {
			t.Errorf("%s: %+v", name, r)
		}
		if r, ok := got[ai]; ok && (r.Severity != "warning" || !strings.Contains(r.Summary, "no key is seen")) {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// As root a listener without a process is the kernel's own (NFS, lockd), and
// nothing is said of it; but not when a process could not be read: the
// listener may be that one's, and the AI tools' check says that it did not
// look.
func TestSurveyPortOwnerUnread(t *testing.T) {
	write, lines := portChecksHost(t)
	write("net/tcp", procTCPHeader+"   0: 00000000:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000    0        0 9 1\n")
	if got := lines(nil, ""); len(got) != 0 {
		t.Errorf("every process read, the kernel's socket: %v", got)
	}
	for _, shut := range []string{"/proc/52/exe", "/proc/52/status", "/proc/52/fd"} {
		got := lines(nil, shut)
		r := got[uncheckedPrefix+"exposed:noauth"]
		if r.Severity != "info" || !strings.Contains(r.Summary, "(tcp/8000) was not checked") {
			t.Errorf("%s refused: %+v", shut, got)
		}
		if r := got["services:unreadable"]; len(got) != 2 || !strings.Contains(r.Summary, "on 1 port(s)") {
			t.Errorf("%s refused: %+v", shut, got)
		}
	}
}

// LXD's API is looked for in the tables that could be read: IPv6's refused do
// not hide it on IPv4, and where it is not seen that is said to be unknown.
func TestLXDAPIPortsInPart(t *testing.T) {
	write, lines := portChecksHost(t)
	write("52/comm", "lxd\n") // the process that has socket 1
	write("52/cmdline", "lxd\x00--logfile\x00/var/snap/lxd/common/lxd/logs/lxd.log\x00")
	write("52/status", "Name:\tlxd\nPPid:\t1\nUid:\t0\t0\t0\t0\n")
	ipv6, all := []string{"tcp6", "udp6"}, []string{"tcp", "tcp6", "udp", "udp6"}
	for _, c := range []struct {
		addr, api, unknown string
		denied             []string
	}{
		{"00000000", "tcp/8443", "", nil},
		{"00000000", "tcp/8443", "only in part", ipv6},
		{"0100007F", "", "", nil}, // 127.0.0.1
		{"0100007F", "", "only in part", ipv6},
		{"00000000", "", "could not be read", all},
	} {
		write("net/tcp", procTCPHeader+"   0: "+c.addr+":20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000    0        0 1 1\n")
		lines(c.denied, "") // makes it the host
		api, unknown := lxdAPIPorts()
		if strings.Join(api, " ") != c.api || (unknown == "") != (c.unknown == "") || !strings.Contains(unknown, c.unknown) {
			t.Errorf("%s, %v denied: %v %q, want %q %q", c.addr, c.denied, api, unknown, c.api, c.unknown)
		}
	}
}
