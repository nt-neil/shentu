package hostenv

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The outputs below are OpenBSD 7.9's, recorded by openbsd.yml (run
// 47743884058); public addresses replaced by documentation ones and the
// TCP control blocks' kernel addresses shortened.
const (
	openbsdFstat = `USER     CMD          PID   FD  DEV      INUM        MODE    R/W    SZ|DV
root     fstat      76988 text  4,5   1840387       100555    r    22424
root     my daemon  71801    3* internet dgram udp *:4448
root     my daemon  57645    3* internet6 stream tcp 0xffff800000c0f140 *:4447
root     my daemon  42243    3* internet stream tcp 0xffff800000c0f420 *:4446
root     sshd-session 54669    7* internet stream tcp 0xffff800000c0e000 10.0.2.15:22 <-- 10.0.2.2:42768
_smtpd   smtpd      77152    8* internet6 stream tcp 0xffff800000c0ee60 [::1]:25
_smtpd   smtpd      77152    9* internet6 stream tcp 0xffff800000c0e2e0 [fe80::1%lo0]:25
_smtpd   smtpd      77152   10* internet stream tcp 0xffff800000c0e5c0 127.0.0.1:25
root     sshd        4264    6* internet stream tcp 0xffff800000c0eb80 *:22
root     sshd        4264    7* internet6 stream tcp 0xffff800000c0e8a0 *:22
_ntp     ntpd       15859    6* internet dgram udp 10.0.2.15:21509 <-> 198.51.100.7:123
_dhcp    dhcpleased 16925    4* internet dgram udp *:0
_dhcp    dhcpleased 16925   10* internet dgram udp 10.0.2.15:68
root     slaacd     83289    8* internet6 dgram udp *:0
root     slaacd     83289    9* unix dgram 0xffff800000c0a000
`
	openbsdNetstat4 = `Proto   Recv-Q Send-Q  Local Address          Foreign Address        TCP-State
tcp          0      0  *.4446                 *.*                    LISTEN
tcp          0      0  10.0.2.15.22           10.0.2.2.42768         ESTABLISHED
tcp          0      0  *.22                   *.*                    LISTEN
tcp          0      0  127.0.0.1.25           *.*                    LISTEN
Proto   Recv-Q Send-Q  Local Address          Foreign Address
udp          0      0  10.0.2.15.68           *.*
udp          0      0  *.4448                 *.*
`
	openbsdNetstat6 = `Proto   Recv-Q Send-Q  Local Address          Foreign Address        TCP-State
tcp6         0      0  ::1.25                 *.*                    LISTEN
tcp6         0      0  fe80::1%lo0.25         *.*                    LISTEN
tcp6         0      0  *.4447                 *.*                    LISTEN
tcp6         0      0  *.22                   *.*                    LISTEN
Proto   Recv-Q Send-Q  Local Address          Foreign Address
udp6         0      0  *.*                    *.*
`
)

func openbsdHost() *fakeHost {
	h := newFake(true)
	h.info.GOOS, h.info.GOARCH = "openbsd", "amd64"
	h.files["/etc/passwd"] = "root:*:0:0:Charlie &:/root:/bin/ksh\n_smtpd:*:95:95:SMTP Daemon:/var/empty:/sbin/nologin\nshentuprobe:*:1000:1000::/home/shentuprobe:/bin/ksh\n"
	h.files["/etc/group"] = "wheel:*:0:root\n"
	h.cmds[argvKey(openbsdSysctlArgv)] = CmdResult{Stdout: []byte("7.9\n6425522176\n0.76 0.18 0.06\n")}
	h.cmds[argvKey(pkgInfoArgv)] = CmdResult{Stdout: []byte("libb2-0.98.1v0\npy3-packaging-26.0\nquirks-7.194\nvmm-firmware-1.16.3p12\n")}
	h.cmds[argvKey(fstatArgv)] = CmdResult{Stdout: []byte(openbsdFstat)}
	h.cmds[argvKey(netstatInet4Argv)] = CmdResult{Stdout: []byte(openbsdNetstat4)}
	h.cmds[argvKey(netstatInet6Argv)] = CmdResult{Stdout: []byte(openbsdNetstat6)}
	h.cmds[argvKey(openbsdPsArgv)] = CmdResult{Stdout: []byte(`    1     0     0 root            00:22 init
 4264     1     0 root            00:15 sshd
77152 86597    95 _smtpd          00:15 smtpd
42243 19962     0 root            00:02 my daemon
57645 19962     0 root            00:02 my daemon
71801 19962     0 root            00:02 my daemon
16925 80458    77 _dhcp           00:20 dhcpleased
24561 19962  1000 shentupr        00:00 ksh
`)}
	h.cmds[argvKey(openbsdPsArgsArgv)] = CmdResult{Stdout: []byte(`    1 /sbin/init
 4264 sshd: /usr/sbin/sshd [listener] 0 of 10-100 startups (sshd)
77152 smtpd: lookup (smtpd)
42243 /tmp/my daemon -d -l 4446
`)}
	return h
}

func TestOpenBSDCollector(t *testing.T) {
	f := Collect(context.Background(), openbsdHost())
	if f.Collector.Name != "openbsd" {
		t.Fatalf("collector %q", f.Collector)
	}
	if p := f.Platform.Value; f.Platform.Status != StatusOK || p.Version != "7.9" || p.Family != "openbsd" || p.PrettyName != "OpenBSD 7.9" {
		t.Errorf("platform %+v", f.Platform)
	}
	if r := f.Resources.Value; r.MemTotalBytes != 6425522176 || r.Load1 != 0.76 {
		t.Errorf("resources %+v", f.Resources)
	}
	pk := f.Packages.Value
	if f.Packages.Status != StatusOK || len(pk.Items) != 4 || pk.Items[1].Name != "py3-packaging" || pk.Items[1].Version != "26.0" ||
		pk.Items[3].Name != "vmm-firmware" || pk.Items[3].Version != "1.16.3p12" || pk.Items[0].Version != "0.98.1v0" {
		t.Errorf("packages %+v", f.Packages)
	}
	want := []Listener{
		{Proto: "udp", Addr: "0.0.0.0", Port: 4448, PID: 71801, Process: "my daemon", UID: "0"},
		{Proto: "tcp6", Addr: "::", Port: 4447, PID: 57645, Process: "my daemon", UID: "0"},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 4446, PID: 42243, Process: "my daemon", UID: "0"},
		{Proto: "tcp6", Addr: "::1", Port: 25, PID: 77152, Process: "smtpd", UID: "95"},
		{Proto: "tcp6", Addr: "fe80::1%lo0", Port: 25, PID: 77152, Process: "smtpd", UID: "95"},
		{Proto: "tcp", Addr: "127.0.0.1", Port: 25, PID: 77152, Process: "smtpd", UID: "95"},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 22, PID: 4264, Process: "sshd", UID: "0"},
		{Proto: "tcp6", Addr: "::", Port: 22, PID: 4264, Process: "sshd", UID: "0"},
		{Proto: "udp", Addr: "10.0.2.15", Port: 68, PID: 16925, Process: "dhcpleased", UID: "77"},
	}
	got := f.Listeners.Value
	if f.Listeners.Status != StatusOK || len(got) != len(want) {
		t.Fatalf("listeners %+v", f.Listeners)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("listener %d: %+v, want %+v", i, got[i], want[i])
		}
	}
	if f.Processes.Status != StatusOK || len(f.Processes.Value) != 8 {
		t.Errorf("processes %+v", f.Processes)
	}
	if f.Patches.Reason != ReasonNotCollected || f.Firewall.Reason != ReasonNotCollected || f.Web.Reason != ReasonNotCollected {
		t.Errorf("later steps: %+v %+v %+v", f.Patches, f.Firewall, f.Web)
	}
}

// A command name may hold any word: a program named after fstat's own
// columns is listed with its port, and hides no other's.
func TestOpenBSDCommandNames(t *testing.T) {
	h := openbsdHost()
	h.cmds[argvKey(fstatArgv)] = CmdResult{Stdout: []byte(openbsdFstat +
		"mal      a 1 x internet  4300    3* internet dgram udp *:4100\n" +
		"mal      a 1 3* internet raw  4301    3* internet dgram udp *:4101\n" +
		"mal      internet dgram udp *:1  4302    3* internet6 dgram udp *:4102\n" +
		"mal      x internet  4303   wd /          52096  drwxr-xr-x     r      512\n")}
	got := OpenBSDCollector{}.Listeners(context.Background(), h, nil)
	if got.Status != StatusOK {
		t.Errorf("%s %q", got.Status, got.Detail)
	}
	for port, pid := range map[int]int{4100: 4300, 4101: 4301, 4102: 4302} {
		if !slices.ContainsFunc(got.Value, func(l Listener) bool { return l.Port == port && l.PID == pid }) {
			t.Errorf("no port %d of pid %d in %+v", port, pid, got.Value)
		}
	}
	if slices.ContainsFunc(got.Value, func(l Listener) bool { return l.Port == 1 }) {
		t.Errorf("a port only a command names: %+v", got.Value)
	}
}

// fstat fails closed: a socket line not understood is counted, never
// taken as no socket; no header is no answer.
func TestOpenBSDListenersFailClosed(t *testing.T) {
	for name, c := range map[string]struct {
		fstat  string
		status Status
	}{
		"no header":        {strings.SplitN(openbsdFstat, "\n", 2)[1], StatusUnknown},
		"empty":            {"", StatusUnknown},
		"no address":       {openbsdFstat + "root     odd        500    3* internet stream tcp 0xffff800000c0e000\n", StatusPartial},
		"no port":          {openbsdFstat + "root     odd        500    3* internet dgram udp 10.0.2.15\n", StatusPartial},
		"bad pid":          {openbsdFstat + "root     odd        x5    3* internet dgram udp *:53\n", StatusPartial},
		"unknown arrow":    {openbsdFstat + "root     odd        500    3* internet dgram udp *:53 => 10.0.2.2:53\n", StatusPartial},
		"v6 bare address":  {openbsdFstat + "root     odd        500    3* internet6 dgram udp ::1:53\n", StatusPartial},
		"tcp without pcb":  {openbsdFstat + "root     odd        500    3* internet stream tcp *:80\n", StatusPartial},
		"command missing":  {openbsdFstat + "root  500    3* internet dgram udp *:53\n", StatusPartial},
		"as recorded (ok)": {openbsdFstat, StatusOK},
	} {
		h := openbsdHost()
		h.cmds[argvKey(fstatArgv)] = CmdResult{Stdout: []byte(c.fstat)}
		if got := (OpenBSDCollector{}).Listeners(context.Background(), h, nil); got.Status != c.status {
			t.Errorf("%s: %s %s %q", name, got.Status, got.Reason, got.Detail)
		}
	}
	// fstat failing is unknown, not no listener.
	h := openbsdHost()
	h.cmds[argvKey(fstatArgv)] = CmdResult{ExitCode: 1}
	if got := (OpenBSDCollector{}).Listeners(context.Background(), h, nil); got.Status != StatusUnknown {
		t.Errorf("fstat failed: %+v", got)
	}
}

// netstat decides which TCP sockets listen: one bound and not listening
// is left out; a listening port no process holds is kept without one; and
// without netstat the TCP sockets are listed, partial.
func TestOpenBSDListenersNetstat(t *testing.T) {
	h := openbsdHost()
	h.cmds[argvKey(fstatArgv)] = CmdResult{Stdout: []byte(openbsdFstat + "root     client       600    3* internet stream tcp 0xffff800000c0d000 10.0.2.15:5000\n")}
	h.cmds[argvKey(netstatInet4Argv)] = CmdResult{Stdout: []byte(openbsdNetstat4 + "tcp          0      0  *.111                  *.*                    LISTEN\n")}
	got := (OpenBSDCollector{}).Listeners(context.Background(), h, nil)
	if got.Status != StatusOK {
		t.Fatalf("%+v", got)
	}
	n := 0
	for _, l := range got.Value {
		if l.Port == 5000 {
			t.Errorf("bound, not listening: %+v", l)
		}
		if l.Port == 111 {
			n++
			if l.PID != 0 || l.Proto != "tcp" || l.Addr != "0.0.0.0" {
				t.Errorf("held by no process: %+v", l)
			}
		}
	}
	if n != 1 {
		t.Errorf("port 111 listed %d times", n)
	}
	h.cmds[argvKey(netstatInet6Argv)] = CmdResult{ExitCode: 1}
	got = (OpenBSDCollector{}).Listeners(context.Background(), h, nil)
	if got.Status != StatusPartial || len(got.Value) != 10 {
		t.Errorf("without netstat: %s %q, %d listed", got.Status, got.Detail, len(got.Value))
	}
}

// A host with no package installed has none; pkg_info failing is unknown;
// a line not understood is counted.
func TestOpenBSDPackages(t *testing.T) {
	h := openbsdHost()
	h.cmds[argvKey(pkgInfoArgv)] = CmdResult{}
	if got := (OpenBSDCollector{}).Packages(context.Background(), h); got.Status != StatusOK || len(got.Value.Items) != 0 {
		t.Errorf("none installed: %+v", got)
	}
	h.cmds[argvKey(pkgInfoArgv)] = CmdResult{ExitCode: 1}
	if got := (OpenBSDCollector{}).Packages(context.Background(), h); got.Status != StatusUnknown {
		t.Errorf("failed: %+v", got)
	}
	h.cmds[argvKey(pkgInfoArgv)] = CmdResult{Stdout: []byte("xz-5.8.4\nnoversion\nvim-9.1.1-no_x11\n")}
	got := (OpenBSDCollector{}).Packages(context.Background(), h)
	if got.Status != StatusPartial || len(got.Value.Items) != 2 || got.Value.Items[1].Name != "vim" || got.Value.Items[1].Version != "9.1.1-no_x11" {
		t.Errorf("one not understood: %+v", got)
	}
}

// kern.osrelease not a release is not understood; no sysctl is a version
// unknown.
func TestOpenBSDPlatform(t *testing.T) {
	h := openbsdHost()
	if got := (OpenBSDCollector{}).Platform(h, []string{"OpenBSD"}); got.Status != StatusUnknown {
		t.Errorf("%+v", got)
	}
	if got := (OpenBSDCollector{}).Platform(h, nil); got.Status != StatusPartial {
		t.Errorf("%+v", got)
	}
}

// sshd's failed logins come from authlog (its lines as OpenBSD 7.9
// wrote them), unverified.
func TestOpenBSDAuthEvents(t *testing.T) {
	now := time.Now()
	ts := now.Add(-time.Hour).Format(time.Stamp)
	dir := t.TempDir()
	log := ts + " openbsd sshd-session[83554]: Accepted none for root from 10.0.2.2 port 42768 ssh2\n" +
		ts + " openbsd sshd[4242]: Failed password for invalid user nosuch from 203.0.113.9 port 50000 ssh2\n"
	if err := os.WriteFile(filepath.Join(dir, "authlog"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	src := &Live{Remap: map[string]string{"/var/log": dir}}
	got := (OpenBSDCollector{}).AuthEvents(context.Background(), src, now, nil)
	if got.Value.FailedBySrc["203.0.113.9"] != 1 || got.Reason != ReasonUnverified || !strings.Contains(got.Detail, "OpenBSD logs sshd through syslog") {
		t.Errorf("%s %s %q %v", got.Status, got.Reason, got.Detail, got.Value.FailedBySrc)
	}
}

// N-401-1: netstat answering (exit 0) with nothing understood must not make
// every TCP listener "bound, not listening": without its Proto header it
// is no answer, and fstat's TCP sockets are listed, partial; netstat
// naming no TCP socket in LISTEN while fstat holds bound ones is partial.
func TestOpenBSDListenersNetstatNotUnderstood(t *testing.T) {
	const tcpHeader = "Proto   Recv-Q Send-Q  Local Address          Foreign Address        TCP-State\n"
	for name, c := range map[string]struct{ v4, v6 string }{
		"both empty":        {"", ""},
		"v6 empty":          {openbsdNetstat4, ""},
		"no header":         {strings.SplitN(openbsdNetstat4, "\n", 2)[1], openbsdNetstat6},
		"other format":      {"Proto Local Foreign State\ntcp4 0.0.0.0:22 *:* LISTEN\n", "Proto Local Foreign State\n"},
		"header, no LISTEN": {tcpHeader, tcpHeader},
		// S-401-2: one family's answer names no LISTEN, the other's does
		"v4 header, no LISTEN": {tcpHeader, openbsdNetstat6},
		"v6 header, no LISTEN": {openbsdNetstat4, tcpHeader},
	} {
		h := openbsdHost()
		h.cmds[argvKey(netstatInet4Argv)] = CmdResult{Stdout: []byte(c.v4)}
		h.cmds[argvKey(netstatInet6Argv)] = CmdResult{Stdout: []byte(c.v6)}
		got := (OpenBSDCollector{}).Listeners(context.Background(), h, nil)
		ssh, ssh6 := false, false
		for _, l := range got.Value {
			ssh = ssh || (l.Port == 22 && l.Proto == "tcp")
			ssh6 = ssh6 || (l.Port == 22 && l.Proto == "tcp6")
		}
		if got.Status != StatusPartial || !ssh || !ssh6 {
			t.Errorf("%s: %s %q, sshd on 22 listed: IPv4 %v, IPv6 %v", name, got.Status, got.Detail, ssh, ssh6)
		}
		// S-403-2: both families without LISTEN are both named
		if name == "header, no LISTEN" && (!strings.Contains(got.Detail, "no tcp socket") || !strings.Contains(got.Detail, "no tcp6 socket")) {
			t.Errorf("%s: detail names one family only: %q", name, got.Detail)
		}
	}
}
