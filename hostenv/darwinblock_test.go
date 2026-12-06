package hostenv

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

// macFail is fakeMac with commands that exit non-zero.
type macFail struct {
	fakeMac
	exit map[string]CmdResult
}

func (f macFail) Run(ctx context.Context, argv []string) (CmdResult, error) {
	if r, ok := f.exit[strings.Join(argv, " ")]; ok {
		return r, nil
	}
	return f.fakeMac.Run(ctx, argv)
}

// M3: block_ip on macOS never blocks the default gateways (IPv6's with its
// zone) or the DNS servers; a Mac with no IPv6 default route has none.
func TestDarwinGatewaysDNS(t *testing.T) {
	route4 := "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.0.2.1\n  interface: en0\n"
	route6 := "   route to: default\ndestination: default\n    gateway: fe80::1%en0\n  interface: en0\n"
	resolv := "#\n# macOS Notice\n#\nnameserver 192.0.2.53\nnameserver 2001:db8::53%en0\nsearch example\n"
	src := fakeMac{cmds: map[string]string{key(routeDefault4Argv): route4, key(routeDefault6Argv): route6}, files: map[string]string{"/etc/resolv.conf": resolv}}
	got, err := DarwinGatewaysDNS(context.Background(), src)
	want := map[string]bool{"192.0.2.1": true, "fe80::1": true, "192.0.2.53": true, "2001:db8::53": true}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%v %v", got, err)
	}
	none := macFail{fakeMac{cmds: map[string]string{key(routeDefault4Argv): route4}}, map[string]CmdResult{
		key(routeDefault6Argv): {ExitCode: 1, Stderr: "route: writing to routing socket: not in table"}}}
	if got, err := DarwinGatewaysDNS(context.Background(), none); err != nil || !reflect.DeepEqual(got, map[string]bool{"192.0.2.1": true}) {
		t.Errorf("no IPv6 route, no resolv.conf: %v %v", got, err)
	}
	bad := macFail{fakeMac{cmds: map[string]string{key(routeDefault6Argv): route6}}, map[string]CmdResult{key(routeDefault4Argv): {ExitCode: 69, Stderr: "route: sysctl: Operation not permitted"}}}
	if _, err := DarwinGatewaysDNS(context.Background(), bad); err == nil {
		t.Error("a route that could not be read passed")
	}
}

// The addresses with an established connection to SSH, Screen Sharing or
// Remote Management on this Mac, from netstat in both layouts (named
// process, macOS 15's pid columns); not those this Mac connected out to.
// netstat showing no socket (not root) or a line not understood is an
// error: the sessions are then not known.
func TestDarwinSessionPeers(t *testing.T) {
	head := "Active Internet connections (including servers)\nProto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs\n"
	tcp := head +
		"tcp4       0      0  *.22                   *.*                    LISTEN                 0            0  131072  131072          launchd:1      00100 00000006 0000000001 00000001 00000800      1      0 000000\n" +
		"tcp4       0      0  192.0.2.10.22          198.51.100.22.51234    ESTABLISHED         3476         6659  131072  131412     sshd-session:902  00102 00000008 0000000003 00000080 04000900      2      0 000001\n" +
		"tcp6       0      0  2001:db8::10.5900      2001:db8::59.50001     ESTABLISHED         3476         6659  131072  131412     screensharingd:77 00102 00000008 0000000004 00000080 04000900      2      0 000001\n" +
		"tcp4       0      0  192.0.2.10.3283        198.51.100.83.50002    ESTABLISHED         3476         6659  131072  131412        ARDAgent:78    00102 00000008 0000000005 00000080 04000900      2      0 000001\n" +
		"tcp4       0      0  192.0.2.10.51000       198.51.100.7.22        ESTABLISHED         3476         6659  131072  131412          ssh:903        00102 00000008 0000000006 00000080 04000900      2      0 000001\n" +
		"tcp4       0      0  192.0.2.10.22          198.51.100.99.51235    TIME_WAIT              0            0  131072  131412              -:0        00102 00000008 0000000007 00000080 04000900      2      0 000001\n"
	ports := map[int]bool{22: true, 5900: true, 3283: true}
	got, err := DarwinSessionPeers(context.Background(), fakeMac{cmds: map[string]string{key(netstatTCPArgv): tcp}}, ports)
	want := map[string]bool{"198.51.100.22": true, "2001:db8::59": true, "198.51.100.83": true}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("named layout: %v %v", got, err)
	}
	tcp15 := netstat15Head +
		"tcp4       0      0  192.0.2.10.22          198.51.100.23.51234    ESTABLISHED     3476         6659  131072  131412    902      0 00102 00000008 00000000000004ad 00000080 04000900      2      0 000001\n"
	if got, err := DarwinSessionPeers(context.Background(), fakeMac{cmds: map[string]string{key(netstatTCPArgv): tcp15}}, ports); err != nil || !reflect.DeepEqual(got, map[string]bool{"198.51.100.23": true}) {
		t.Errorf("macOS 15 layout: %v %v", got, err)
	}
	if _, err := DarwinSessionPeers(context.Background(), fakeMac{cmds: map[string]string{key(netstatTCPArgv): head}}, ports); err == nil {
		t.Error("no sockets at all passed")
	}
	if _, err := DarwinSessionPeers(context.Background(), fakeMac{cmds: map[string]string{key(netstatTCPArgv): tcp + "tcp4 garbled\n"}}, ports); err == nil {
		t.Error("a line not understood passed")
	}
}
