package hostenv

import (
	"context"
	"slices"
	"testing"
)

// O3c: the default gateways and nameservers as on FreeBSD (route's lines
// from OpenBSD 7.9's VM); OpenBSD's route saying a family has no default
// route is none, another failure an error.
func TestOpenBSDGatewaysDNS(t *testing.T) {
	h := openbsdHost()
	h.cmds[argvKey(bsdRouteDefault4Argv)] = CmdResult{Stdout: []byte("   route to: 0.0.0.0\ndestination: 0.0.0.0\n       mask: 0.0.0.0\n    gateway: 192.168.122.2\n  interface: vio0\n if address: 192.168.122.10\n   priority: 8 (static)\n      flags: <UP,GATEWAY,DONE,STATIC>\n      label: dhcpleased\n")}
	h.cmds[argvKey(bsdRouteDefault6Argv)] = CmdResult{ExitCode: 1, Stderr: "get net default: not in table\n"}
	h.files["/etc/resolv.conf"] = "nameserver 10.0.2.3\nlookup file bind\n"
	got, err := OpenBSDGatewaysDNS(context.Background(), h)
	if err != nil || !got["192.168.122.2"] || !got["10.0.2.3"] || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	h.cmds[argvKey(bsdRouteDefault6Argv)] = CmdResult{ExitCode: 1, Stderr: "route: writing to routing socket: Operation not permitted\n"}
	if got, err := OpenBSDGatewaysDNS(context.Background(), h); err == nil {
		t.Errorf("route failing otherwise: %v, no error", got)
	}
}

// O3c: the remote end of every connected TCP socket on port 22, from
// fstat -n -u root (root's processes: sshd's privileged one holds every
// session's socket; another user's free text is not read), IPv6 in full (netstat would cut it); listening sockets, UDP
// and other ports are not peers; a TCP line or an address not
// understood, no header, or fstat failing is an error.
func TestOpenBSDSessionPeers(t *testing.T) {
	out := `USER     CMD          PID   FD  DEV      INUM        MODE    R/W    SZ|DV
root     sshd-session 54669    7* internet stream tcp 0xffff800000c0e000 10.0.2.15:22 <-- 10.0.2.2:42768
ops      sshd-session 54700    7* internet6 stream tcp 0xffff800000c0e100 [2001:db8:1234:5678:9abc:def0:1234:5678]:22 <-- [2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff]:40000
root     sshd-session 54701    7* internet6 stream tcp 0xffff800000c0e200 [fe80::5%vio0]:22 <-- [fe80::9%vio0]:40001
www      my daemon  910    5* internet stream tcp 0xffff800000c0e300 10.0.2.15:8080 <-- 198.51.100.7:5555
mal      x internet stream tcp 0x1 10.0.2.15:22 <-- 192.0.2.66:1 internet 4300    3  4,5   1840388       100555    r    22424
mal      internet6 stream tcp 0x1 [::1]:22 <-- [::9]:1 4301    4* pipe 0xffff800000c0f000 state
mal      a internet stream tcp 4302    5* internet stream tcp 0xffff800000c0e400 10.0.2.15:22 <-- 10.0.2.9:40002
root     sshd        4264    6* internet stream tcp 0xffff800000c0eb80 *:22
root     sshd        4264    7* internet6 stream tcp 0xffff800000c0e8a0 *:22
_ntp     ntpd       15859    6* internet dgram udp 10.0.2.15:21509 <-> 198.51.100.7:123
root     fstat      76988 text  4,5   1840387       100555    r    22424
`
	h := openbsdHost()
	h.cmds[argvKey(fstatRootArgv)] = CmdResult{Stdout: []byte(out)}
	got, err := OpenBSDSessionPeers(context.Background(), h, map[int]bool{22: true})
	// a command named after a socket's words neither fails the read nor
	// makes a peer up: only the line's last fields are read
	if err != nil || len(got) != 4 || !got["10.0.2.2"] || !got["2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff"] || !got["fe80::9"] || !got["10.0.2.9"] {
		t.Fatalf("%v %v", got, err)
	}
	hdr := "USER     CMD          PID   FD  DEV      INUM        MODE    R/W    SZ|DV\n"
	for name, o := range map[string]string{
		"no header":      "root sshd-session 54669 7* internet stream tcp 0xffff800000c0e000 10.0.2.15:22 <-- 10.0.2.2:42768\n",
		"no arrow":       hdr + "root sshd-session 54669 7* internet stream tcp 0xffff800000c0e000 10.0.2.15:22 10.0.2.2:42768\n",
		"odd arrow":      hdr + "root sshd-session 54669 7* internet stream tcp 0xffff800000c0e000 10.0.2.15:22 ==> 10.0.2.2:42768\n",
		"bad address":    hdr + "root sshd-session 54669 7* internet stream tcp 0xffff800000c0e000 10.0.2.15:22 <-- 10.0.2.2\n",
		"v6 unbracketed": hdr + "root sshd-session 54669 7* internet6 stream tcp 0xffff800000c0e000 [2001:db8::5]:22 <-- 2001:db8::9:40000\n",
		// S-445-2: more fields after a socket's are neither form, not skipped
		"field after":           hdr + "root sshd-session 54669 7* internet stream tcp 0xffff800000c0e000 10.0.2.15:22 <-- 10.0.2.2:42768 x\n",
		"field after listening": hdr + "root sshd 4264 6* internet stream tcp 0xffff800000c0eb80 *:22 x\n",
	} {
		h := openbsdHost()
		h.cmds[argvKey(fstatRootArgv)] = CmdResult{Stdout: []byte(o)}
		if got, err := OpenBSDSessionPeers(context.Background(), h, map[int]bool{22: true}); err == nil {
			t.Errorf("%s: %v, no error", name, got)
		}
	}
	h.cmds[argvKey(fstatRootArgv)] = CmdResult{ExitCode: 1, Stderr: "fstat: x"}
	if _, err := OpenBSDSessionPeers(context.Background(), h, map[int]bool{22: true}); err == nil {
		t.Error("fstat failing: no error")
	}
}

// O3c: block_ip's readers may run on OpenBSD: a command not in the
// allowlist is refused there (the first VM run read no gateway so).
func TestOpenBSDBlockAllowlist(t *testing.T) {
	for _, want := range [][]string{bsdRouteDefault4Argv, bsdRouteDefault6Argv, fstatRootArgv} {
		if !slices.ContainsFunc(OpenBSDCollector{}.Allowlist(), func(a []string) bool { return slices.Equal(a, want) }) {
			t.Errorf("%q not in OpenBSD's allowlist", want)
		}
	}
}
