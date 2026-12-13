package hostenv

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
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
// zone) or a DNS server of any resolver, a VPN's scoped and split DNS
// included (S-384-3); a Mac with no IPv6 default route has none. A route
// or a resolver list that cannot be read is an error.
func TestDarwinGatewaysDNS(t *testing.T) {
	route4 := "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.0.2.1\n  interface: en0\n"
	route6 := "   route to: default\ndestination: default\n    gateway: fe80::1%en0\n  interface: en0\n"
	dns := "\nDNS configuration\n\nresolver #1\n  search domain[0] : example\n  nameserver[0] : 192.0.2.53\n  nameserver[1] : 2001:db8::53%en0\n  if_index : 6 (en0)\n  reach    : 0x00000002 (Reachable)\n\n" +
		"resolver #2\n  domain   : local\n  options  : mdns\n  timeout  : 5\n  order    : 300000\n\n" +
		"resolver #3\n  domain   : corp.example\n  nameserver[0] : 198.51.100.53\n  if_index : 12 (utun3)\n  flags    : Request A records\n\n" +
		"DNS configuration (for scoped queries)\n\nresolver #1\n  search domain[0] : corp.example\n  nameserver[0] : 198.51.100.54\n  if_index : 12 (utun3)\n  flags    : Scoped, Request A records\n"
	cmds := func(m map[string]string) map[string]string {
		out := map[string]string{key(routeDefault4Argv): route4, key(routeDefault6Argv): route6, key(scutilDNSArgv): dns}
		for k, v := range m {
			if v == "" {
				delete(out, k)
			} else {
				out[k] = v
			}
		}
		return out
	}
	got, err := DarwinGatewaysDNS(context.Background(), fakeMac{cmds: cmds(nil)})
	want := map[string]bool{"192.0.2.1": true, "fe80::1": true, "192.0.2.53": true, "2001:db8::53": true, "198.51.100.53": true, "198.51.100.54": true}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%v %v", got, err)
	}
	none := macFail{fakeMac{cmds: cmds(map[string]string{key(routeDefault6Argv): ""})}, map[string]CmdResult{
		key(routeDefault6Argv): {ExitCode: 1, Stderr: "route: writing to routing socket: not in table"}}}
	if got, err := DarwinGatewaysDNS(context.Background(), none); err != nil || got["fe80::1"] || !got["192.0.2.1"] {
		t.Errorf("no IPv6 route: %v %v", got, err)
	}
	for what, src := range map[string]Source{
		"route":              macFail{fakeMac{cmds: cmds(nil)}, map[string]CmdResult{key(routeDefault4Argv): {ExitCode: 69, Stderr: "route: sysctl: Operation not permitted"}}},
		"scutil fails":       macFail{fakeMac{cmds: cmds(nil)}, map[string]CmdResult{key(scutilDNSArgv): {ExitCode: 1}}},
		"scutil missing":     fakeMac{cmds: cmds(map[string]string{key(scutilDNSArgv): ""})},
		"no resolver":        fakeMac{cmds: cmds(map[string]string{key(scutilDNSArgv): "\nDNS configuration\n\n"})},
		"nameserver garbled": fakeMac{cmds: cmds(map[string]string{key(scutilDNSArgv): "resolver #1\n  nameserver[0] : not-an-address\n"})},
	} {
		if _, err := DarwinGatewaysDNS(context.Background(), src); err == nil {
			t.Errorf("%s: passed", what)
		}
	}
}

// A default route with no gateway address (a VPN's utun, as BSD's tun and
// wg) is refused as on FreeBSD and OpenBSD: its far side is not guessed,
// nothing is blocked. With a gateway, as before.
func TestDarwinGatewaysDNSNoGateway(t *testing.T) {
	gw4 := "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.0.2.1\n  interface: en0\n"
	utun4 := "   route to: default\ndestination: default\n       mask: default\n  interface: utun3\n      flags: <UP,DONE,STATIC,PRCLONING>\n"
	utun6 := "   route to: default\ndestination: default\n  interface: utun0\n      flags: <UP,DONE,STATIC>\n"
	link4 := "   route to: default\ndestination: default\n    gateway: link#12\n  interface: utun3\n"
	dns := "resolver #1\n  nameserver[0] : 192.0.2.53\n"
	gw6 := "   route to: default\ndestination: default\n    gateway: fe80::1%en0\n  interface: en0\n"
	for _, c := range []struct{ name, r4, r6, iface string }{
		{"utun IPv4", utun4, gw6, "utun3"},
		{"utun IPv6", gw4, utun6, "utun0"},
		{"link gateway", link4, gw6, "utun3"},
	} {
		src := fakeMac{cmds: map[string]string{key(routeDefault4Argv): c.r4, key(routeDefault6Argv): c.r6, key(scutilDNSArgv): dns}}
		got, err := DarwinGatewaysDNS(context.Background(), src)
		if err == nil || !strings.Contains(err.Error(), `(interface "`+c.iface+`")`) || !strings.Contains(err.Error(), "point-to-point link") {
			t.Errorf("%s: %v %v, want refused naming %s", c.name, got, err, c.iface)
		}
	}
	src := fakeMac{cmds: map[string]string{key(routeDefault4Argv): gw4, key(routeDefault6Argv): gw6, key(scutilDNSArgv): dns}}
	if got, err := DarwinGatewaysDNS(context.Background(), src); err != nil || !reflect.DeepEqual(got, map[string]bool{"192.0.2.1": true, "fe80::1": true, "192.0.2.53": true}) {
		t.Errorf("with gateways: %v %v", got, err)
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

// M4: on macOS the web logs are Homebrew's, at their default paths under
// both prefixes, listed only when there and never verified (Homebrew's
// tree is a user's); a log that cannot be looked at says why. JudgeLog
// gives a rotated file the same answer, whoever owns it.
func TestDarwinWebLogs(t *testing.T) {
	h := newFake(true)
	h.info.GOOS = "darwin"
	h.files["/opt/homebrew/var/log/nginx/access.log"] = "x\n"
	h.files["/opt/homebrew/var/log/nginx/error.log"] = ""
	h.files["/usr/local/var/log/httpd/access_log"] = ""
	h.files["/usr/local/var/log/httpd/error_log"] = ""
	got := DarwinCollector{}.WebLogs(h)
	if got.Status != StatusOK || len(got.Value) != 4 {
		t.Fatalf("%+v", got)
	}
	m := map[string]LogSource{}
	for _, l := range got.Value {
		m[l.Path] = l
		if l.OwnerUID == nil || *l.OwnerUID != -1 { // this fake cannot stat the prefix: its owner not told, nothing read
			t.Errorf("%s: owner %v", l.Path, l.OwnerUID)
		}
		if l.Verified || l.Config != "default (Homebrew)" {
			t.Errorf("%s: verified %v, config %q", l.Path, l.Verified, l.Config)
		}
	}
	if a := m["/opt/homebrew/var/log/nginx/access.log"]; a.Server != "nginx" || a.Kind != "access" || a.Spec != ngxCombined || a.Reason != ReasonWebUserWritable {
		t.Errorf("nginx access: %+v", a)
	}
	if a := m["/usr/local/var/log/httpd/access_log"]; a.Server != "apache" || a.Kind != "access" || a.Format != "common" || a.Spec != apacheCLF {
		t.Errorf("httpd access: %+v", a)
	}
	if r := JudgeLog(h, "/opt/homebrew/var/log/nginx/access.log.1", WebAccounts{}); r.Verified || r.Reason != ReasonWebUserWritable {
		t.Errorf("rotated: %+v", r)
	}
	if got := (DarwinCollector{}).WebLogs(fakeMac{}); got.Status != StatusOK || len(got.Value) != 0 {
		t.Errorf("no Homebrew: %+v", got)
	}
}

// The owner a Homebrew log must have is its folder's, looked at from /
// down without following a link: a link on the way, or a folder of
// root's, gives -1 (nothing read).
func TestDarwinLogOwner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("owners and links are Unix's")
	}
	base, err := filepath.EvalSymlinks(t.TempDir()) // macOS: /var is a link to /private/var
	if err != nil {
		t.Fatal(err)
	}
	logs := filepath.Join(base, "var", "log", "nginx")
	os.MkdirAll(logs, 0o755)
	os.Symlink(filepath.Join(base, "var"), filepath.Join(base, "swapped"))
	src := &Live{}
	want := os.Getuid()
	if want == 0 { // run as root (a distro job): the folder is root's
		want = -1
	}
	if got := darwinLogOwner(src, logs); got != want {
		t.Errorf("own folder: %d, want %d", got, want)
	}
	if got := darwinLogOwner(src, filepath.Join(base, "swapped", "log", "nginx")); got != -1 {
		t.Errorf("through a link: %d", got)
	}
	if got := darwinLogOwner(src, "/"); got != -1 { // root's
		t.Errorf("root's folder: %d", got)
	}
	if got := darwinLogOwner(src, filepath.Join(base, "absent")); got != -1 {
		t.Errorf("absent: %d", got)
	}
}

// No default route of a family: route prints "not in table" and exits 0
// as often as not, as on a GitHub macOS runner with no IPv6 route
// (testdata/darwin/route-noinet6). That family has no gateway to keep;
// neither family having one leaves the DNS servers. That line beside a
// route's gateway or interface is not understood: refused.
func TestDarwinGatewaysDNSNotInTable(t *testing.T) {
	dir := filepath.Join("testdata", "darwin", "route-noinet6")
	r4, err4 := os.ReadFile(filepath.Join(dir, "route4.out"))
	r6, err6 := os.ReadFile(filepath.Join(dir, "route6.err"))
	if err4 != nil || err6 != nil {
		t.Fatal(err4, err6)
	}
	notInTable := CmdResult{Stderr: string(r6)}
	dns := "resolver #1\n  nameserver[0] : 192.0.2.53\n"
	runner := macFail{fakeMac{cmds: map[string]string{key(routeDefault4Argv): string(r4), key(scutilDNSArgv): dns}}, map[string]CmdResult{key(routeDefault6Argv): notInTable}}
	if got, err := DarwinGatewaysDNS(context.Background(), runner); err != nil || !reflect.DeepEqual(got, map[string]bool{"192.168.64.1": true, "192.0.2.53": true}) {
		t.Errorf("runner, no IPv6 route: %v %v", got, err)
	}
	onStdout := CmdResult{Stdout: []byte(r6)}
	neither := macFail{fakeMac{cmds: map[string]string{key(scutilDNSArgv): dns}}, map[string]CmdResult{key(routeDefault4Argv): notInTable, key(routeDefault6Argv): onStdout}}
	if got, err := DarwinGatewaysDNS(context.Background(), neither); err != nil || !reflect.DeepEqual(got, map[string]bool{"192.0.2.53": true}) {
		t.Errorf("no default route at all: %v %v", got, err)
	}
	for what, r := range map[string]CmdResult{
		"and an interface": {Stdout: []byte("   route to: default\ndestination: default\n  interface: utun3\n"), Stderr: string(r6)},
		"and a gateway":    {Stdout: []byte("    gateway: 192.0.2.1\n  interface: en0\n" + string(r6))},
		"said otherwise":   {Stderr: "route: writing to routing socket: not in table (cached)\n"},
	} {
		src := macFail{fakeMac{cmds: map[string]string{key(routeDefault4Argv): string(r4), key(scutilDNSArgv): dns}}, map[string]CmdResult{key(routeDefault6Argv): r}}
		if got, err := DarwinGatewaysDNS(context.Background(), src); err == nil {
			t.Errorf("not in table %s: %v, want refused", what, got)
		}
	}
}
