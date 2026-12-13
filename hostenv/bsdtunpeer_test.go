package hostenv

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// S-447-2, option B: a default route out of a point-to-point tun link
// keeps the link's far end (ifconfig's "-->", of the route's family) and
// every host route through another interface's gateway address (a VPN
// client's route to its server); the rest can be blocked. What is not
// read or not understood is refused, as before.
func TestBSDGatewaysDNSTunPeer(t *testing.T) {
	noGw4 := "   route to: 0.0.0.0\ndestination: 0.0.0.0\n       mask: 0.0.0.0\n  interface: tun0\n      flags: <UP,DONE,STATIC>\n"
	noGw6 := "   route to: ::\ndestination: ::\n       mask: default\n  interface: tun0\n      flags: <UP,DONE,STATIC>\n"
	gw6 := "   route to: ::\ndestination: ::\n    gateway: fe80::1%em0\n  interface: em0\n"
	tun := "tun0: flags=1008051<UP,POINTOPOINT,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 1500\n\toptions=4080000<LINKSTATE,MEXTPG>\n\tinet 10.8.0.2 --> 10.8.0.1 netmask 0xff000000\n\tgroups: tun\n"
	tun6 := tun + "\tinet6 fd00:8::2 --> fd00:8::1 prefixlen 128\n"
	routes4 := "Routing tables\n\nInternet:\nDestination        Gateway            Flags     Nhop#    Mtu      Netif Expire\n" +
		"0.0.0.0/1          tun0               US            3   1500       tun0\n" +
		"10.0.2.0/24        link#1             U             1   1500        em0\n" +
		"10.8.0.1           link#3             UH            2   1500       tun0\n" +
		"127.0.0.1          link#2             UH            0  16384        lo0\n" +
		"198.51.100.20      10.8.0.1           UGHS          4   1500       tun0\n" +
		"203.0.113.9        10.0.2.2           UGHS          5   1500        em0\n" +
		"198.51.100.9/32    10.0.2.2           UGS           5   1500        em0\n" +
		"198.51.100.10      10.0.2.2           UGHS          5   1500        em0\n" +
		"198.51.100.12/31   10.0.2.2           UGS           5   1500        em0\n" +
		"203.0.113/24       10.0.2.2           UGS           5   1500        em0\n"
	routes6 := "Routing tables\n\nInternet6:\nDestination                       Gateway                       Flags     Nhop#    Mtu      Netif Expire\n" +
		"::1                               link#2                        UHS           1  16384        lo0\n" +
		"2001:db8:aaaa:bbbb:cccc:dddd:eeee:77 fe80::1%em0                UGHS          6   1500        em0\n" +
		"2001:db8:9::9/128                 fe80::1%em0                   UGS           6   1500        em0\n" +
		"2001:db8:8::/64                   fe80::1%em0                   UGS           6   1500        em0\n" +
		"fe80::%em0/64                     link#1                        U             5   1500        em0\n"
	host := func(r4, r6 string, ifc CmdResult, n4, n6 CmdResult) *fakeHost {
		h := freebsdHost()
		h.cmds[argvKey(bsdRouteDefault4Argv)] = CmdResult{Stdout: []byte(r4)}
		h.cmds[argvKey(bsdRouteDefault6Argv)] = CmdResult{Stdout: []byte(r6)}
		if r6 == "" {
			h.cmds[argvKey(bsdRouteDefault6Argv)] = CmdResult{ExitCode: 255, Stderr: "route: route has not been found\n"} // as recorded (testdata/freebsd/noroute)
		}
		h.cmds[argvKey([]string{"/sbin/ifconfig", "tun0"})] = ifc
		h.cmds[argvKey(freebsdRoutes4Argv)] = n4
		h.cmds[argvKey(freebsdRoutes6Argv)] = n6
		h.files["/etc/resolv.conf"] = "nameserver 10.0.2.3\n"
		return h
	}
	out := func(s string) CmdResult { return CmdResult{Stdout: []byte(s)} }

	got, err := FreeBSDGatewaysDNS(context.Background(), host(noGw4, gw6, out(tun), out(routes4), out(routes6)))
	// One address through a gateway: H, /32 or /128. Networks (/31, /24,
	// /64) are neither kept nor refused.
	want := map[string]bool{"10.8.0.1": true, "fe80::1": true, "203.0.113.9": true, "198.51.100.9": true, "198.51.100.10": true,
		"2001:db8:aaaa:bbbb:cccc:dddd:eeee:77": true, "2001:db8:9::9": true, "10.0.2.3": true}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("tun IPv4: %v %v, want %v", got, err, want)
	}
	got, err = FreeBSDGatewaysDNS(context.Background(), host(noGw4, noGw6, out(tun6), out(routes4), out(routes6)))
	if err != nil || !got["10.8.0.1"] || !got["fd00:8::1"] || got["198.51.100.20"] {
		t.Errorf("tun both families: %v %v", got, err)
	}

	many := routes4
	for i := range 65 {
		many += fmt.Sprintf("203.0.113.%d        10.0.2.2           UGHS          5   1500        em0\n", 100+i)
	}
	for _, c := range []struct {
		name, r6       string
		ifc, n4, n6    CmdResult
		iface, netstat string // the refusal: the interface named, or the table's
	}{
		{"ifconfig fails", gw6, CmdResult{ExitCode: 1, Stderr: "ifconfig: interface tun0 does not exist\n"}, out(routes4), out(routes6), "tun0", ""},
		{"no far end", gw6, out(strings.Replace(tun, " --> 10.8.0.1", "", 1)), out(routes4), out(routes6), "tun0", ""},
		{"not point-to-point", gw6, out(strings.Replace(tun, "POINTOPOINT,", "", 1)), out(routes4), out(routes6), "tun0", ""},
		{"ifconfig not understood", gw6, out("tun0 is up\n" + tun), out(routes4), out(routes6), "tun0", ""},
		{"far end not an address", gw6, out(strings.Replace(tun, "--> 10.8.0.1", "--> peer", 1)), out(routes4), out(routes6), "tun0", ""},
		{"IPv6 over tun, no IPv6 far end", noGw6, out(tun), out(routes4), out(routes6), "tun0", ""},
		{"netstat fails", gw6, out(tun), CmdResult{ExitCode: 1}, out(routes6), "", "-f inet"},
		{"IPv6 table fails", gw6, out(tun), out(routes4), CmdResult{ExitCode: 1}, "", "-f inet6"},
		{"no header", gw6, out(tun), out("203.0.113.9 10.0.2.2 UGHS em0\n"), out(routes6), "", "no routing table"},
		{"row cut short", gw6, out(tun), out(routes4 + "203.0.113.10        10.0.2.2\n"), out(routes6), "", "a route not understood"},
		{"host route to a name", gw6, out(tun), out(routes4 + "vpn.example        10.0.2.2           UGHS          5   1500        em0\n"), out(routes6), "", "not an address"},
		{"/32 not an address", gw6, out(tun), out(routes4 + "198.51.100/32      10.0.2.2           UGS           5   1500        em0\n"), out(routes6), "", "not an address"},
		{"prefix not a number", gw6, out(tun), out(routes4 + "198.51.100.9/x     10.0.2.2           UGS           5   1500        em0\n"), out(routes6), "", "a route not understood"},
		{"prefix too long", gw6, out(tun), out(routes4 + "198.51.100.9/33    10.0.2.2           UGS           5   1500        em0\n"), out(routes6), "", "a route not understood"},
		{"no prefix, no H", gw6, out(tun), out(routes4 + "198.51.100.9       10.0.2.2           UGS           5   1500        em0\n"), out(routes6), "", "a route not understood"},
		{"IPv6 /128 not an address", gw6, out(tun), out(routes4), out(routes6 + "2001:db8:9::zz/128  fe80::1%em0  UGS  6  1500  em0\n"), "", "not an address"},
		{"more than 64", gw6, out(tun), out(many), out(routes6), "", "more than 64"},
	} {
		got, err := FreeBSDGatewaysDNS(context.Background(), host(noGw4, c.r6, c.ifc, c.n4, c.n6))
		switch {
		case err == nil:
			t.Errorf("%s: %v, want refused", c.name, got)
		case c.iface != "" && !strings.Contains(err.Error(), `(interface "`+c.iface+`")`):
			t.Errorf("%s: %v, want the refusal naming %s", c.name, err, c.iface)
		case c.netstat != "" && (!strings.Contains(err.Error(), c.netstat) || !strings.Contains(err.Error(), "nothing is blocked")):
			t.Errorf("%s: %v, want %q", c.name, err, c.netstat)
		}
	}

	// An interface name not of the slot's shape is never run.
	for _, name := range []string{"TUN0", "tun0;id", "-a", "tun0123456789abcdef"} {
		r4 := strings.Replace(noGw4, "tun0", name, 1)
		h := host(r4, gw6, out(tun), out(routes4), out(routes6))
		h.cmds[argvKey([]string{"/sbin/ifconfig", name})] = out(strings.Replace(tun, "tun0", name, 1))
		if got, err := FreeBSDGatewaysDNS(context.Background(), h); err == nil || !strings.Contains(err.Error(), "point-to-point link") {
			t.Errorf("interface %q: %v %v, want refused", name, got, err)
		}
	}
	if (FreeBSDCollector{}).Allowlist() == nil {
		t.Fatal("no allowlist")
	}
	r, _ := NewRunner((FreeBSDCollector{}).Allowlist())
	for argv, want := range map[string]bool{"/sbin/ifconfig tun0": true, "/sbin/ifconfig -a": false, "/sbin/ifconfig TUN0": false, "/usr/bin/netstat -rnW -f inet6": true} {
		if r.Allowed(strings.Fields(argv)) != want {
			t.Errorf("allowed %q: want %v", argv, want)
		}
	}
}
