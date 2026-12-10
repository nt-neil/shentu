package hostenv

import (
	"context"
	"testing"
)

// O3c: the default gateways and nameservers as on FreeBSD; OpenBSD's route
// saying a family has no default route is none, another failure an error.
func TestOpenBSDGatewaysDNS(t *testing.T) {
	h := openbsdHost()
	h.cmds[argvKey(bsdRouteDefault4Argv)] = CmdResult{Stdout: []byte("   route to: default\ndestination: default\n       mask: default\n    gateway: 10.0.2.2\n  interface: vio0\n if address: 10.0.2.15\n   priority: 8 (static)\n")}
	h.cmds[argvKey(bsdRouteDefault6Argv)] = CmdResult{ExitCode: 1, Stderr: "route: writing to routing socket: No such process\n"}
	h.files["/etc/resolv.conf"] = "nameserver 10.0.2.3\nlookup file bind\n"
	got, err := OpenBSDGatewaysDNS(context.Background(), h)
	if err != nil || !got["10.0.2.2"] || !got["10.0.2.3"] || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	h.cmds[argvKey(bsdRouteDefault6Argv)] = CmdResult{ExitCode: 1, Stderr: "route: writing to routing socket: Operation not permitted\n"}
	if got, err := OpenBSDGatewaysDNS(context.Background(), h); err == nil {
		t.Errorf("route failing otherwise: %v, no error", got)
	}
}

// O3c: the remote end of every connected TCP socket on port 22, from
// netstat (both families); listening sockets and other ports are not
// peers; a TCP line or an address not understood, no header, or netstat
// failing is an error.
func TestOpenBSDSessionPeers(t *testing.T) {
	v4 := `Active Internet connections (including servers)
Proto   Recv-Q Send-Q  Local Address          Foreign Address        TCP-State
tcp          0      0  10.0.2.15.22           10.0.2.2.42768         ESTABLISHED
tcp          0      0  10.0.2.15.8080         198.51.100.7.5555      ESTABLISHED
tcp          0      0  *.22                   *.*                    LISTEN
Proto   Recv-Q Send-Q  Local Address          Foreign Address
udp          0      0  10.0.2.15.68           *.*
`
	v6 := `Active Internet connections (including servers)
Proto   Recv-Q Send-Q  Local Address          Foreign Address        TCP-State
tcp6         0      0  2001:db8::5.22         2001:db8::9.40000      ESTABLISHED
tcp6         0      0  fe80::5%vio0.22        fe80::9%vio0.40001     TIME_WAIT
tcp6         0      0  *.22                   *.*                    LISTEN
`
	h := openbsdHost()
	h.cmds[argvKey(netstatInet4Argv)] = CmdResult{Stdout: []byte(v4)}
	h.cmds[argvKey(netstatInet6Argv)] = CmdResult{Stdout: []byte(v6)}
	got, err := OpenBSDSessionPeers(context.Background(), h, map[int]bool{22: true})
	if err != nil || len(got) != 3 || !got["10.0.2.2"] || !got["2001:db8::9"] || !got["fe80::9"] {
		t.Fatalf("%v %v", got, err)
	}
	for name, o := range map[string]string{
		"no header":   "tcp 0 0 10.0.2.15.22 10.0.2.2.42768 ESTABLISHED\n",
		"short line":  "Proto Recv-Q Send-Q Local Foreign State\ntcp 0 0 10.0.2.15.22\n",
		"bad address": "Proto Recv-Q Send-Q Local Foreign State\ntcp 0 0 10.0.2.15.22 10.0.2.2 ESTABLISHED\n",
	} {
		h := openbsdHost()
		h.cmds[argvKey(netstatInet4Argv)] = CmdResult{Stdout: []byte(o)}
		h.cmds[argvKey(netstatInet6Argv)] = CmdResult{Stdout: []byte(v6)}
		if got, err := OpenBSDSessionPeers(context.Background(), h, map[int]bool{22: true}); err == nil {
			t.Errorf("%s: %v, no error", name, got)
		}
	}
	h.cmds[argvKey(netstatInet6Argv)] = CmdResult{ExitCode: 1, Stderr: "netstat: x"}
	if _, err := OpenBSDSessionPeers(context.Background(), h, map[int]bool{22: true}); err == nil {
		t.Error("netstat failing: no error")
	}
}
