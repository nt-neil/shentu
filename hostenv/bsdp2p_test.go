package hostenv

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// S-447-2: the default route over a point-to-point link, as recorded in
// FreeBSD and OpenBSD VMs (testdata/*/p2p). Out of wg0 with no gateway
// line nothing is guessed: an error naming the interface. Out of tun0 with
// none, the link's far end (ifconfig's "-->") and the routes to one
// address the recorder added through the real gateway are kept:
// 192.0.2.77 (-host) and 198.51.100.9 as OpenVPN adds it (FreeBSD prints
// it UGHS, OpenBSD 198.51.100.9/32 UGS), not 203.0.113.0/24 beside them;
// and a long IPv6 one through ::1 (printed whole: no VM had an IPv6
// gateway); ifconfig not read is refused as before. With the link's far
// end as the gateway (as ppp(8) adds it) that address is kept.
func TestBSDGatewaysDNSPointToPoint(t *testing.T) {
	read := func(dir, f string) string {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, sys := range []struct {
		name string
		host func() *fakeHost
		get  func(context.Context, Source) (map[string]bool, error)
		n4   []string
		n6   []string
	}{
		{"freebsd", freebsdHost, FreeBSDGatewaysDNS, freebsdRoutes4Argv, freebsdRoutes6Argv},
		{"openbsd", openbsdHost, OpenBSDGatewaysDNS, openbsdRoutes4Argv, openbsdRoutes6Argv},
	} {
		for _, c := range []struct{ name, iface, peer string }{
			{"wg-iface", "wg0", ""},
			{"tun-iface", "", "10.8.0.1 192.0.2.77 198.51.100.9 2001:db8:aaaa:bbbb:cccc:dddd:eeee:77"},
			{"tun-peer", "", "10.8.0.1"},
		} {
			dir := filepath.Join("testdata", sys.name, "p2p", c.name)
			exit6, _ := strconv.Atoi(strings.TrimSpace(read(dir, "route6.exit")))
			h := sys.host()
			h.cmds[argvKey(bsdRouteDefault4Argv)] = CmdResult{Stdout: []byte(read(dir, "route4.out"))}
			h.cmds[argvKey(bsdRouteDefault6Argv)] = CmdResult{ExitCode: exit6, Stdout: []byte(read(dir, "route6.out")), Stderr: read(dir, "route6.err")}
			h.files["/etc/resolv.conf"] = "nameserver 10.0.2.3\n"
			h.cmds[argvKey([]string{"/sbin/ifconfig", "wg0"})] = CmdResult{Stdout: []byte(read(dir, "ifconfig.out"))}
			h.cmds[argvKey([]string{"/sbin/ifconfig", "tun0"})] = CmdResult{Stdout: []byte(read(dir, "ifconfig.out"))}
			h.cmds[argvKey(sys.n4)] = CmdResult{Stdout: []byte(read(dir, "netstat4.out"))}
			h.cmds[argvKey(sys.n6)] = CmdResult{Stdout: []byte(read(dir, "netstat6.out"))}
			got, err := sys.get(context.Background(), h)
			if c.peer != "" {
				want := map[string]bool{"10.0.2.3": true}
				for _, p := range strings.Fields(c.peer) {
					want[p] = true
				}
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("%s %s: %v %v, want %v kept", sys.name, c.name, got, err, want)
				}
				if c.name == "tun-iface" { // ifconfig not read: refused as before
					delete(h.cmds, argvKey([]string{"/sbin/ifconfig", "tun0"}))
					if _, err := sys.get(context.Background(), h); err == nil || !strings.Contains(err.Error(), `(interface "tun0")`) {
						t.Errorf("%s tun-iface, no ifconfig: %v, want refused", sys.name, err)
					}
				}
				continue
			}
			if err == nil || !strings.Contains(err.Error(), `(interface "`+c.iface+`")`) || !strings.Contains(err.Error(), "point-to-point link") {
				t.Errorf("%s %s: %v %v, want an error naming %s", sys.name, c.name, got, err, c.iface)
			}
		}
	}
}
