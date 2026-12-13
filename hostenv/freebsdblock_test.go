package hostenv

import (
	"context"
	"io/fs"
	"strings"
	"testing"
)

// lstatHost answers Lstat from st (F4 tests of the web logs' folders).
type lstatHost struct {
	*fakeHost
	st map[string]FileStat
}

func (h lstatHost) Lstat(p string) (FileStat, error) {
	if s, ok := h.st[p]; ok {
		return s, nil
	}
	return FileStat{}, &fs.PathError{Op: "lstat", Path: p, Err: fs.ErrNotExist}
}

func (h lstatHost) Stat(p string) (FileStat, error) { return h.Lstat(p) }

// F4: the default gateways (both families) and resolv.conf's nameservers;
// no IPv6 default route is none; a route that fails otherwise or names no
// gateway address, a nameserver not understood, or an unreadable
// resolv.conf is an error.
func TestFreeBSDGatewaysDNS(t *testing.T) {
	h := freebsdHost()
	h.cmds[argvKey(bsdRouteDefault4Argv)] = CmdResult{Stdout: []byte("   route to: default\ndestination: default\n       mask: default\n    gateway: 10.0.2.2\n        fib: 0\n  interface: em0\n")}
	h.cmds[argvKey(bsdRouteDefault6Argv)] = CmdResult{ExitCode: 255, Stderr: "route: route has not been found\n"} // as recorded (testdata/freebsd/noroute)
	h.files["/etc/resolv.conf"] = "# by dhclient\nsearch example.test\nnameserver 10.0.2.3\nnameserver fe80::1%em0\n"
	got, err := FreeBSDGatewaysDNS(context.Background(), h)
	if err != nil || !got["10.0.2.2"] || !got["10.0.2.3"] || !got["fe80::1"] || len(got) != 3 {
		t.Fatalf("%v %v", got, err)
	}
	for name, change := range map[string]func(*fakeHost){
		"route fails": func(h *fakeHost) {
			h.cmds[argvKey(bsdRouteDefault4Argv)] = CmdResult{ExitCode: 1, Stderr: "route: writing to routing socket: Operation not permitted\n"}
		},
		"nameserver garbled": func(h *fakeHost) { h.files["/etc/resolv.conf"] = "nameserver ten.0.2.3\n" },
		// S-445-1: a default route with no gateway address read is not skipped
		"no gateway line": func(h *fakeHost) {
			h.cmds[argvKey(bsdRouteDefault4Argv)] = CmdResult{Stdout: []byte("   route to: default\n  interface: tun0\n")}
		},
		"gateway not an address": func(h *fakeHost) {
			h.cmds[argvKey(bsdRouteDefault4Argv)] = CmdResult{Stdout: []byte("    gateway: tun0\n")}
		},
		"resolv.conf denied": func(h *fakeHost) { h.denied["/etc/resolv.conf"] = true },
	} {
		h := freebsdHost()
		h.cmds[argvKey(bsdRouteDefault4Argv)] = CmdResult{Stdout: []byte("    gateway: 10.0.2.2\n")}
		h.cmds[argvKey(bsdRouteDefault6Argv)] = CmdResult{ExitCode: 255, Stderr: "route: route has not been found\n"} // as recorded (testdata/freebsd/noroute)
		h.files["/etc/resolv.conf"] = "nameserver 10.0.2.3\n"
		change(h)
		got, err := FreeBSDGatewaysDNS(context.Background(), h)
		if err == nil {
			t.Errorf("%s: %v, no error", name, got)
		}
		// S-447-2: why, and what to do
		if strings.HasPrefix(name, "no gateway") || strings.HasPrefix(name, "gateway not") {
			if err == nil || !strings.Contains(err.Error(), "point-to-point link") || !strings.Contains(err.Error(), "by hand with pfctl") {
				t.Errorf("%s: %v", name, err)
			}
			if name == "no gateway line" && !strings.Contains(err.Error(), `(interface "tun0")`) {
				t.Errorf("%s: interface not named: %v", name, err)
			}
		}
	}
}

// F4: the remote end of every connected TCP socket on port 22, from
// sockstat -46c -P tcp read from the right; a line or an address not
// understood, or no header, is an error (a session must not be missed).
func TestFreeBSDSessionPeers(t *testing.T) {
	out := `USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS
root     sshd       901   4   tcp4   10.0.2.15:22          10.0.2.2:51234
ops      sshd       905   4   tcp6   [2001:db8::5]:22      [2001:db8::9]:40000
www      my daemon  910   5   tcp4   10.0.2.15:8080        198.51.100.7:5555
root     sshd       920   4   tcp6   fe80::5%em0:22        fe80::9%em0:40001
`
	h := freebsdHost()
	h.cmds[argvKey(sockstatConnArgv)] = CmdResult{Stdout: []byte(out)}
	got, err := FreeBSDSessionPeers(context.Background(), h, map[int]bool{22: true})
	if err != nil || len(got) != 3 || !got["10.0.2.2"] || !got["2001:db8::9"] || !got["fe80::9"] {
		t.Fatalf("%v %v", got, err)
	}
	for name, o := range map[string]string{
		"no header":   "root sshd 901 4 tcp4 10.0.2.15:22 10.0.2.2:51234\n",
		"short line":  "USER COMMAND PID FD PROTO LOCAL FOREIGN\nroot sshd 901 4\n",
		"bad address": "USER COMMAND PID FD PROTO LOCAL FOREIGN\nroot sshd 901 4 tcp4 10.0.2.15:22 *:*\n",
	} {
		h.cmds[argvKey(sockstatConnArgv)] = CmdResult{Stdout: []byte(o)}
		if got, err := FreeBSDSessionPeers(context.Background(), h, map[int]bool{22: true}); err == nil {
			t.Errorf("%s: %v, no error", name, got)
		}
	}
	h.cmds[argvKey(sockstatConnArgv)] = CmdResult{ExitCode: 1, Stderr: "sockstat: x"}
	if _, err := FreeBSDSessionPeers(context.Background(), h, map[int]bool{22: true}); err == nil {
		t.Error("sockstat failing: no error")
	}
}

// F4: sshd's failures in auth.log, unverified (anyone can write to it
// with logger); no auth.log is none, said so.
func TestFreeBSDAuthEvents(t *testing.T) {
	h := freebsdHost()
	h.files[FreeBSDAuthLog] = "Nov 12 02:10:01 bsd sshd[901]: Failed password for root from 203.0.113.9 port 50000 ssh2\n" +
		"Nov 12 02:10:03 bsd sshd[901]: Invalid user admin from 203.0.113.9 port 50001\n" +
		"Nov 12 02:11:00 bsd sshd[902]: Accepted publickey for ops from 10.0.2.2 port 50002 ssh2\n"
	got := FreeBSDCollector{}.AuthEvents(context.Background(), lstatHost{h, map[string]FileStat{FreeBSDAuthLog: {Mode: 0o600, ModTime: h.info.RecordedAt}}}, h.info.RecordedAt, nil)
	if got.Value.FailedBySrc["203.0.113.9"] != 2 || len(got.Value.FailedBySrc) != 1 || got.Status == StatusOK || got.Reason != ReasonUnverified && !strings.Contains(got.Detail, "unverified") {
		t.Errorf("%+v", got)
	}
	none := FreeBSDCollector{}.AuthEvents(context.Background(), freebsdHost(), h.info.RecordedAt, nil)
	if none.Status != StatusUnknown || !strings.Contains(none.Detail, "no auth log") {
		t.Errorf("no auth.log: %+v", none)
	}
}

// F4: the default nginx and Apache logs, listed only when there and in a
// folder tree of root's no one else can write, owner root, never verified.
func TestFreeBSDWebLogs(t *testing.T) {
	h := freebsdHost()
	h.files["/var/log/nginx/access.log"] = "x\n"
	h.files["/var/log/httpd-access.log"] = "x\n"
	h.files["/var/log/httpd-error.log"] = ""
	dir := FileStat{Mode: fs.ModeDir | 0o755}
	file := FileStat{Mode: 0o644}
	st := map[string]FileStat{"/": dir, "/var": dir, "/var/log": dir, "/var/log/nginx": dir,
		"/var/log/nginx/access.log": file, "/var/log/httpd-access.log": file, "/var/log/httpd-error.log": file}
	got := FreeBSDCollector{}.WebLogs(lstatHost{h, st})
	if got.Status != StatusOK || len(got.Value) != 3 {
		t.Fatalf("%+v", got)
	}
	for _, l := range got.Value {
		if l.OwnerUID == nil || *l.OwnerUID != 0 || !l.OwnerRoot || l.Verified || l.Reason != ReasonWebUserWritable || l.Config != "default (FreeBSD packages)" {
			t.Errorf("%+v", l)
		}
		if l.Path == "/var/log/httpd-access.log" && (l.Spec != apacheCLF || l.Server != "apache" || l.Kind != "access") {
			t.Errorf("apache access: %+v", l)
		}
	}
	for name, d := range map[string]FileStat{
		"nginx folder a user's":       {Mode: fs.ModeDir | 0o755, UID: 80},
		"nginx folder group-writable": {Mode: fs.ModeDir | 0o775},
		"nginx folder a link":         {Mode: fs.ModeSymlink | 0o777},
	} {
		st := map[string]FileStat{"/": dir, "/var": dir, "/var/log": dir, "/var/log/nginx": d, "/var/log/nginx/access.log": file}
		for _, l := range (FreeBSDCollector{}).WebLogs(lstatHost{h, st}).Value {
			if strings.HasPrefix(l.Path, "/var/log/nginx/") {
				t.Errorf("%s: %s listed", name, l.Path)
			}
		}
	}
	if r := JudgeLog(lstatHost{h, st}, "/var/log/httpd-access.log", WebAccounts{}); r.Verified || r.Reason != ReasonWebUserWritable {
		t.Errorf("JudgeLog: %+v", r)
	}
}
