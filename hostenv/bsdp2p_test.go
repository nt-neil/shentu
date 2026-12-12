package hostenv

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// S-447-2: the default route over a point-to-point link, as recorded in
// FreeBSD and OpenBSD VMs (testdata/*/p2p). With no gateway line (out of
// wg0 or tun0) nothing is guessed: an error naming the interface. With the
// link's far end as the gateway (as ppp(8) adds it) that address is kept
// from being blocked.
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
	}{
		{"freebsd", freebsdHost, FreeBSDGatewaysDNS},
		{"openbsd", openbsdHost, OpenBSDGatewaysDNS},
	} {
		for _, c := range []struct{ name, iface, peer string }{
			{"wg-iface", "wg0", ""},
			{"tun-iface", "tun0", ""},
			{"tun-peer", "", "10.8.0.1"},
		} {
			dir := filepath.Join("testdata", sys.name, "p2p", c.name)
			exit6, _ := strconv.Atoi(strings.TrimSpace(read(dir, "route6.exit")))
			h := sys.host()
			h.cmds[argvKey(bsdRouteDefault4Argv)] = CmdResult{Stdout: []byte(read(dir, "route4.out"))}
			h.cmds[argvKey(bsdRouteDefault6Argv)] = CmdResult{ExitCode: exit6, Stdout: []byte(read(dir, "route6.out")), Stderr: read(dir, "route6.err")}
			h.files["/etc/resolv.conf"] = "nameserver 10.0.2.3\n"
			got, err := sys.get(context.Background(), h)
			if c.peer != "" {
				if err != nil || !got[c.peer] || !got["10.0.2.3"] || len(got) != 2 {
					t.Errorf("%s %s: %v %v, want the far end %s kept", sys.name, c.name, got, err, c.peer)
				}
				continue
			}
			if err == nil || !strings.Contains(err.Error(), `(interface "`+c.iface+`")`) || !strings.Contains(err.Error(), "point-to-point link") {
				t.Errorf("%s %s: %v %v, want an error naming %s", sys.name, c.name, got, err, c.iface)
			}
		}
	}
}
