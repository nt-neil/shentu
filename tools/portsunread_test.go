package tools

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// procHost is a Linux host whose /proc is a folder of the test's.
type procHost struct {
	*hostenv.Live
	root bool
}

func (h procHost) Info() hostenv.SourceInfo {
	i := h.Live.Info()
	i.GOOS, i.Elevated = "linux", h.root
	return i
}

// shutHost is procHost with one file of its processes refused.
type shutHost struct {
	procHost
	file string
}

func (h shutHost) Readlink(p string) (string, error) {
	if strings.HasSuffix(p, h.file) {
		return "", fs.ErrPermission
	}
	return h.procHost.Readlink(p)
}

func (h shutHost) ReadDir(p string) ([]string, error) {
	if strings.HasSuffix(p, h.file) {
		return nil, fs.ErrPermission
	}
	return h.procHost.ReadDir(p)
}

func (h shutHost) ReadFile(p string) ([]byte, error) {
	if strings.HasSuffix(p, h.file) {
		return nil, fs.ErrPermission
	}
	return h.procHost.ReadFile(p)
}

// Listeners that cannot be read, wholly or in part, are said once in the
// survey, given to the listening_ports tool, and never become the patrol's
// baseline.
func TestPortsUnread(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs files that refuse to be read")
	}
	const hdr = "  sl  local_address rem_address   st\n"
	const mysql = "   0: 00000000:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   33        0 7 1\n"
	host := func(root, owned bool, tables map[string]string, denied ...string) {
		dir := t.TempDir()
		os.MkdirAll(filepath.Join(dir, "net"), 0o755)
		pid := filepath.Join(dir, "42")
		os.MkdirAll(filepath.Join(pid, "fd"), 0o755)
		os.WriteFile(filepath.Join(pid, "comm"), []byte("mysqld\n"), 0o644)
		os.WriteFile(filepath.Join(pid, "cmdline"), []byte("/usr/sbin/mysqld\x00"), 0o644)
		os.WriteFile(filepath.Join(pid, "status"), []byte("Name:\tmysqld\nPPid:\t1\nUid:\t33\t33\t33\t33\n"), 0o644)
		if owned {
			os.Symlink("socket:[7]", filepath.Join(pid, "fd", "3"))
		}
		for n, c := range tables {
			os.WriteFile(filepath.Join(dir, "net", n), []byte(c), 0o644)
		}
		for _, n := range denied {
			os.Chmod(filepath.Join(dir, "net", n), 0)
		}
		withHost(t, procHost{&hostenv.Live{Remap: map[string]string{"/proc": dir}}, root})
	}
	// what Survey judges; that it says unread is TestSiteProfileEmpty's
	survey := func() (exposed bool, unread string) {
		ports, unread := surveyPorts()
		for _, p := range ports {
			exposed = exposed || p.Process == "mysqld" && p.Addr == "0.0.0.0"
		}
		return exposed, unread
	}
	all := map[string]string{"tcp": hdr + mysql, "tcp6": hdr, "udp": hdr, "udp6": hdr}

	host(true, true, all)
	if exposed, unread := survey(); !exposed || unread != "" {
		t.Errorf("all read: exposed %v, unread %q", exposed, unread)
	}
	if ports, err := ListeningPorts(); err != nil || len(ports) != 1 {
		t.Errorf("all read: %v %v", ports, err)
	}

	// IPv6's tables denied: what IPv4's show is still judged.
	host(true, true, all, "tcp6", "udp6")
	if exposed, unread := survey(); !exposed || unread == "" || !strings.Contains(unread, "(tcp6, udp6)") || !strings.Contains(unread, "only in part") {
		t.Errorf("tcp6 and udp6 denied: exposed %v, unread %q", exposed, unread)
	}
	if ports, err := ListeningPorts(); err == nil {
		t.Errorf("tcp6 denied: a baseline of %v", ports)
	}
	out, err := listeningPorts.Run(context.Background(), &Env{}, nil)
	if m, ok := out.(map[string]any); err != nil || !ok || m["partial"] == "" || len(m["ports"].([]Port)) != 1 {
		t.Errorf("tcp6 denied, listening_ports: %v %v", out, err)
	}

	for name, tables := range map[string]map[string]string{"denied": all, "missing": nil} {
		host(true, true, tables)
		if name == "denied" {
			host(true, true, tables, "tcp", "tcp6", "udp", "udp6")
		}
		if exposed, unread := survey(); exposed || unread == "" || !strings.HasPrefix(unread, "cannot tell the listening services") {
			t.Errorf("tables %s: exposed %v, unread %q", name, exposed, unread)
		}
		if _, err := ListeningPorts(); err == nil {
			t.Errorf("tables %s: no error", name)
		}
		if out, err := listeningPorts.Run(context.Background(), &Env{}, nil); err == nil {
			t.Errorf("tables %s, listening_ports: %v, no error", name, out)
		}
	}

	// An owner not seen: without root it may be anyone's; as root it is the
	// kernel's.
	host(false, false, all)
	if exposed, unread := survey(); exposed || unread == "" || !strings.Contains(unread, "on 1 port(s)") || !strings.Contains(unread, "as root") {
		t.Errorf("owner not seen: exposed %v, unread %q", exposed, unread)
	}
	if _, err := ListeningPorts(); err != nil {
		t.Errorf("owner not seen: the ports are all there: %v", err)
	}
	host(true, false, all)
	if _, unread := survey(); unread != "" {
		t.Errorf("the kernel's socket: %q", unread)
	}
	// As root but with a process that could not be read (a limited service, an
	// LSM, hidepid): the owner may be that one.
	for file, owned := range map[string]bool{"/42/exe": false, "/42/status": false, "/42/fd": true, "/42/fd/3": true} {
		host(true, owned, all)
		withHost(t, shutHost{hostSource().(procHost), file})
		if _, unread := survey(); !strings.Contains(unread, "on 1 port(s)") {
			t.Errorf("as root, %s refused: %q", file, unread)
		}
		// the ports are all there: the patrol's baseline goes on with them
		if ports, err := ListeningPorts(); err != nil || len(ports) != 1 {
			t.Errorf("as root, %s refused: a baseline of %v, %v", file, ports, err)
		}
	}
}

type bsdHost struct {
	scriptHost
	goos string
}

func (h bsdHost) Info() hostenv.SourceInfo { return hostenv.SourceInfo{GOOS: h.goos, Elevated: true} }

// On FreeBSD and OpenBSD the ports are said not to be supported yet, once,
// under the report's own heading for that: not as a file that could not be
// read. An info line, it is never pushed.
func TestPortsNotYetBSD(t *testing.T) {
	for goos, name := range map[string]string{"freebsd": "FreeBSD", "openbsd": "OpenBSD"} {
		withHost(t, bsdHost{scriptHost{memHost: memHost{}}, goos})
		said := 0
		for _, r := range Survey(context.Background(), &Env{}).Risks {
			if r.Key == "services:unreadable" || strings.Contains(r.Summary, "/proc/net") {
				t.Errorf("%s: %+v", goos, r)
			}
			if r.Key == notYetPrefix+"services" {
				said++
				if !NotYet(r) || r.Severity != "info" || !strings.HasPrefix(r.Summary, "listening ports are not checked on "+name+" yet") {
					t.Errorf("%s: %+v", goos, r)
				}
			}
		}
		if said != 1 {
			t.Errorf("%s: said %d times", goos, said)
		}
		if _, err := ListeningPorts(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: the patrol's baseline: %v", goos, err)
		}
	}
}
