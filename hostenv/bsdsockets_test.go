package hostenv

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// sockstat and fstat cut a long program name short; the facts give ps's.
func TestBSDFactsNames(t *testing.T) {
	const ps = "  901     1     0 root       01:00 example-daemon\n"
	freebsd := freebsdHost()
	freebsd.cmds[argvKey(sockstatListenArgv)] = CmdResult{Stdout: []byte("USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS\nroot     example-da 901   6  udp4   *:7000                *:*\n")}
	freebsd.cmds[argvKey(freebsdPsArgv)] = CmdResult{Stdout: []byte(ps)}
	openbsd := openbsdHost()
	openbsd.cmds[argvKey(fstatArgv)] = CmdResult{Stdout: []byte("USER     CMD          PID   FD  DEV      INUM        MODE    R/W    SZ|DV\nroot     example-da   901    6* internet dgram udp *:7000\n")}
	openbsd.cmds[argvKey(openbsdPsArgv)] = CmdResult{Stdout: []byte(ps)}
	for _, h := range []*fakeHost{freebsd, openbsd} {
		l := Collect(context.Background(), h).Listeners.Value
		if len(l) == 0 || l[0].Port != 7000 || l[0].Process != "example-daemon" {
			t.Errorf("%s: %+v", h.info.GOOS, l)
		}
	}
}

const (
	freebsdSockstatHeader = "USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS\n"
	openbsdFstatHeader    = "USER     CMD          PID   FD  DEV      INUM        MODE    R/W    SZ|DV\n"
	openbsdNetstatHeader  = "Proto   Recv-Q Send-Q  Local Address          Foreign Address        TCP-State\n"
)

// bsdListeners are the listeners of a host whose tools say this (made up
// from the recorded lines).
func bsdListeners(goos, sockets, netstat6, ps string) Obs[[]Listener] {
	h := freebsdHost()
	h.cmds[argvKey(sockstatListenArgv)] = CmdResult{Stdout: []byte(freebsdSockstatHeader + sockets)}
	h.cmds[argvKey(freebsdPsArgv)] = CmdResult{Stdout: []byte(ps)}
	if goos == "openbsd" {
		h = openbsdHost()
		h.cmds[argvKey(fstatArgv)] = CmdResult{Stdout: []byte(openbsdFstatHeader + sockets)}
		h.cmds[argvKey(openbsdPsArgv)] = CmdResult{Stdout: []byte(ps)}
		h.cmds[argvKey(netstatInet4Argv)] = CmdResult{Stdout: []byte(openbsdNetstatHeader +
			"tcp          0      0  *.22                   *.*                    LISTEN\ntcp          0      0  *.6379                 *.*                    LISTEN\n")}
		h.cmds[argvKey(netstatInet6Argv)] = CmdResult{Stdout: []byte(openbsdNetstatHeader + netstat6)}
	}
	return Collect(context.Background(), h).Listeners
}

// A program's name may hold a line break: its port is listed all the same,
// and the list is said to be in part.
func TestBSDNameWithLineBreak(t *testing.T) {
	const ps = "  700     1  1000 user       01:00 x\n"
	for _, c := range []struct{ name, goos, sockets string }{
		{"FreeBSD, UDP", "freebsd", "user     a\nb        700   3   udp4   *:7000                *:*\n"},
		{"FreeBSD, TCP", "freebsd", "user     a\nb        700   3   tcp4   *:7000                *:*\n"},
		{"FreeBSD, at the end", "freebsd", "user     a\n        700   3   tcp4   *:7000                *:*\n"},
		{"FreeBSD, the header's word", "freebsd", "user     \nUSER     700   3   udp4   *:7000                *:*\n"},
		{"OpenBSD", "openbsd", "user     a\nb          700    3* internet dgram udp *:7000\n"},
		{"OpenBSD, at the end", "openbsd", "user     a\n          700    3* internet dgram udp *:7000\n"},
		{"OpenBSD, the header's words", "openbsd", "user     \nUSER CMD   700    3* internet dgram udp *:7000\n"},
	} {
		got := bsdListeners(c.goos, c.sockets, "", ps)
		if got.Status != StatusPartial || !slices.ContainsFunc(got.Value, func(l Listener) bool { return l.Port == 7000 }) {
			t.Errorf("%s: %s %q %+v", c.name, got.Status, got.Detail, got.Value)
		}
	}
}

// netstat cuts an IPv6 address after 16 characters; fstat has it whole.
func TestOpenBSDLongIPv6(t *testing.T) {
	const ps = "  901     1     0 root       01:00 redis-server\n"
	got := bsdListeners("openbsd", "root     redis-server  901    6* internet6 stream tcp 0xffff800000c0e000 [2001:db8:1234:5678::10]:6379\n",
		"tcp6         0      0  2001:db8:1234:56.6379  *.*                    LISTEN\n", ps)
	want := Listener{Proto: "tcp6", Addr: "2001:db8:1234:5678::10", Port: 6379, PID: 901, Process: "redis-server", UID: "0"}
	n := 0
	for _, l := range got.Value {
		if l.Proto == "tcp6" && l.Port == 6379 {
			n++
			if l != want {
				t.Errorf("%+v, want %+v", l, want)
			}
		}
	}
	if n != 1 || got.Status != StatusOK {
		t.Errorf("listed %d times: %s %q %+v", n, got.Status, got.Detail, got.Value)
	}

	// Two addresses netstat's could be: both are listed, whole.
	const two = "root     redis-server  901    6* internet6 stream tcp 0xffff800000c0e000 [2001:db8:1234:5678::10]:6379\n" +
		"root     redis-server  901    7* internet6 stream tcp 0xffff800000c0e100 [2001:db8:1234:5678::11]:6379\n"
	const cut = "tcp6         0      0  2001:db8:1234:56.6379  *.*                    LISTEN\n"
	got = bsdListeners("openbsd", two, cut, ps)
	var addrs []string
	for _, l := range got.Value {
		if l.Proto == "tcp6" && l.Port == 6379 {
			addrs = append(addrs, l.Addr)
		}
	}
	if got.Status != StatusOK || !slices.Equal(addrs, []string{"2001:db8:1234:5678::10", "2001:db8:1234:5678::11"}) {
		t.Errorf("two addresses: %s %q %v", got.Status, got.Detail, addrs)
	}

	// None of fstat's: listed as netstat has it, and said.
	got = bsdListeners("openbsd", "", cut, ps)
	if !slices.ContainsFunc(got.Value, func(l Listener) bool { return l.Addr == "2001:db8:1234:56" && l.Port == 6379 }) || got.Status != StatusPartial || !strings.Contains(got.Detail, "IPv6 addresses that may be cut short: 1") {
		t.Errorf("an address cut short: %s %q %+v", got.Status, got.Detail, got.Value)
	}
}

// A port is given to the program ps knows by that pid and name.
func TestBSDPortOwner(t *testing.T) {
	const ps = "    1     0     0 root       01:00 init\n  901     1     0 root       01:00 redis-server\n  700     1  1000 user       01:00 prog\n"
	redis := "root     redis-server  901    6* internet stream tcp 0xffff800000c0e000 *:6379\n"
	other := "user     prog          700    3* unix stream 0xffff800000c0a000 /tmp/a 1 3* internet stream tcp 0x1 *:6379\n"
	for name, sockets := range map[string]string{"first": other + redis, "last": redis + other} {
		var pids []int
		got := bsdListeners("openbsd", sockets, "", ps)
		for _, l := range got.Value {
			if l.Proto == "tcp" && l.Port == 6379 {
				pids = append(pids, l.PID)
			}
		}
		if !slices.Equal(pids, []int{901}) {
			t.Errorf("%s: port 6379 of pids %v: %+v", name, pids, got.Value)
		}
	}

	// two programs on one port are both there
	got := bsdListeners("openbsd", "root     init            1    3* internet stream tcp 0xffff800000c0e100 *:6379\n"+redis+redis, "", ps)
	var progs []string
	for _, l := range got.Value {
		if l.Port == 6379 {
			progs = append(progs, l.Process)
		}
	}
	if got.Status != StatusOK || !slices.Equal(progs, []string{"init", "redis-server"}) {
		t.Errorf("two programs: %s %q %v", got.Status, got.Detail, progs)
	}

	// a program ps knows by another name: the port, without it
	got = bsdListeners("openbsd", "user     other         700    3* internet dgram udp *:7000\n", "", ps)
	if i := slices.IndexFunc(got.Value, func(l Listener) bool { return l.Port == 7000 }); got.Status != StatusPartial || i < 0 || got.Value[i].PID != 0 || got.Value[i].UID != "" || got.Detail != "1 listening socket without a known program" {
		t.Errorf("another name: %s %q %+v", got.Status, got.Detail, got.Value)
	}

	// ps itself may name a pid twice, when a name holds a line break
	again := "  700     1  1000 user       01:00 a\n901 1 0 r 1 x\n"
	for name, list := range map[string]string{"first": again + ps, "last": ps + again} {
		got := bsdListeners("freebsd", "root     redis-serv 901   6   tcp4   *:6379                *:*\n", "", list)
		if len(got.Value) != 1 || got.Value[0].PID != 901 || got.Value[0].Process != "redis-server" {
			t.Errorf("ps names it twice, %s: %+v", name, got.Value)
		}
	}
}

// fstat ends a socket's line with its routing table when that is not the
// default one, and a relayed socket's with the one it goes to or comes
// from. A UDP socket that is relayed may have no peer: it listens.
func TestOpenBSDLineEnds(t *testing.T) {
	const ps = "  800     1     0 root       01:00 relayd\n"
	got := bsdListeners("openbsd", "root     relayd        800    3* internet stream tcp 0xffff800000c0e000 *:22\n"+
		"root     relayd        800    4* internet dgram udp *:7000 rtable 1\n"+
		"root     relayd        800    5* internet stream tcp 0xffff800000c0e100 *:7001 rtable 2\n"+
		"root     relayd        800    6* internet stream tcp 0xffff800000c0e200 192.0.2.1:22 <-- 192.0.2.2:4000 ==> 0xffff800000c0e300 192.0.2.1:4001 --> 192.0.2.3:22\n"+
		"root     relayd        800    7* internet stream tcp 0xffff800000c0e300 192.0.2.1:4001 --> 192.0.2.3:22 rtable 1 <== 0xffff800000c0e200 192.0.2.1:22 <-- 192.0.2.2:4000\n"+
		"root     relayd        800    8* internet dgram udp *:7002 ==> 0xffff800000c0e400 192.0.2.1:4001 <-> 192.0.2.3:53\n"+
		"root     relayd        800    9* internet dgram udp 192.0.2.1:4001 <-> 192.0.2.3:53 <== 0xffff800000c0e500 *:7002\n", "", ps)
	var ports []int
	for _, l := range got.Value {
		if l.PID == 800 {
			ports = append(ports, l.Port)
		}
	}
	if got.Status != StatusOK || !slices.Equal(ports, []int{22, 7000, 7001, 7002}) {
		t.Errorf("%s %q %v %+v", got.Status, got.Detail, ports, got.Value)
	}
}
