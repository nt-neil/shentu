package hostenv

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// S-497-1: route's own "no default route of this family" line beside any
// other line that is not blank is not understood, on macOS (exit 0) and on
// FreeBSD and OpenBSD (exit not 0): refused, naming that line. Blank lines
// beside it change nothing; the recorded outputs pass as before.
func TestNoDefaultRouteOtherLines(t *testing.T) {
	read := func(p ...string) string {
		b, err := os.ReadFile(filepath.Join(p...))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	const warn = "route: warning: kernel table changed"
	type sys struct {
		name string
		run  func(r6 CmdResult) (map[string]bool, error)
		r6   CmdResult // as recorded
	}
	var systems []sys
	for _, b := range []struct {
		name string
		host func() *fakeHost
		get  func(context.Context, Source) (map[string]bool, error)
	}{{"freebsd", freebsdHost, FreeBSDGatewaysDNS}, {"openbsd", openbsdHost, OpenBSDGatewaysDNS}} {
		dir := filepath.Join("testdata", b.name, "p2p", "tun-peer")
		exit6, _ := strconv.Atoi(strings.TrimSpace(read(dir, "route6.exit")))
		systems = append(systems, sys{b.name, func(r6 CmdResult) (map[string]bool, error) {
			h := b.host()
			h.cmds[argvKey(bsdRouteDefault4Argv)] = CmdResult{Stdout: []byte(read(dir, "route4.out"))}
			h.cmds[argvKey(bsdRouteDefault6Argv)] = r6
			h.files["/etc/resolv.conf"] = "nameserver 10.0.2.3\n"
			return b.get(context.Background(), h)
		}, CmdResult{ExitCode: exit6, Stdout: []byte(read(dir, "route6.out")), Stderr: read(dir, "route6.err")}})
	}
	mdir := filepath.Join("testdata", "darwin", "route-noinet6")
	systems = append(systems, sys{"macos", func(r6 CmdResult) (map[string]bool, error) {
		src := macFail{fakeMac{cmds: map[string]string{key(routeDefault4Argv): read(mdir, "route4.out"), key(scutilDNSArgv): "resolver #1\n  nameserver[0] : 192.0.2.53\n"}}, map[string]CmdResult{key(routeDefault6Argv): r6}}
		return DarwinGatewaysDNS(context.Background(), src)
	}, CmdResult{Stderr: read(mdir, "route6.err")}})

	for _, s := range systems {
		if got, err := s.run(s.r6); err != nil || len(got) != 2 {
			t.Errorf("%s as recorded: %v %v", s.name, got, err)
		}
		blank := s.r6
		blank.Stderr, blank.Stdout = "\n  \n"+blank.Stderr+"\t\n", append([]byte(" \n"), blank.Stdout...)
		if got, err := s.run(blank); err != nil || len(got) != 2 {
			t.Errorf("%s with blank lines: %v %v", s.name, got, err)
		}
		for where, r := range map[string]CmdResult{
			"stderr": {ExitCode: s.r6.ExitCode, Stdout: s.r6.Stdout, Stderr: s.r6.Stderr + warn + "\n"},
			"stdout": {ExitCode: s.r6.ExitCode, Stdout: append([]byte(warn+"\n"), s.r6.Stdout...), Stderr: s.r6.Stderr},
		} {
			got, err := s.run(r)
			if err == nil || !strings.Contains(err.Error(), `printed "not in table" with other lines not understood ("`+warn+`")`) || !strings.Contains(err.Error(), "nothing is blocked") {
				t.Errorf("%s, a warning on %s: %v %v, want refused naming it", s.name, where, got, err)
			}
		}
	}
}

// S-501-1: on FreeBSD and OpenBSD only route's no-default-route line as
// recorded, the whole line, says a family has none: every recording of it
// (both families, an empty routing table and the main one, the p2p cases)
// passes; that line with more text before or after it, or FreeBSD printing
// OpenBSD's "not in table", is not understood: refused as route's exit.
// So is the line with an exit not recorded with it, or beside a route's
// (S-504-1, S-504-2).
func TestNoDefaultRouteWholeLine(t *testing.T) {
	read := func(p ...string) string {
		b, err := os.ReadFile(filepath.Join(p...))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	rec := func(dir, name string) CmdResult {
		exit, err := strconv.Atoi(strings.TrimSpace(read(dir, name+".exit")))
		if err != nil {
			t.Fatal(err)
		}
		return CmdResult{ExitCode: exit, Stdout: []byte(read(dir, name+".out")), Stderr: read(dir, name+".err")}
	}
	for _, b := range []struct {
		name, line string
		host       func() *fakeHost
		get        func(context.Context, Source) (map[string]bool, error)
		other      []string // lines not understood
	}{
		{"freebsd", "route: route has not been found", freebsdHost, FreeBSDGatewaysDNS, []string{
			"route: route has not been found (fib 1)", "x route: route has not been found", "route: writing to routing socket: not in table", "get net default: not in table"}},
		{"openbsd", "get net default: not in table", openbsdHost, OpenBSDGatewaysDNS, []string{
			"get net default: not in table (rdomain 1)", "x get net default: not in table", "route: route has not been found", "not in table"}},
	} {
		run := func(r4, r6 CmdResult) (map[string]bool, error) {
			h := b.host()
			h.cmds[argvKey(bsdRouteDefault4Argv)] = r4
			h.cmds[argvKey(bsdRouteDefault6Argv)] = r6
			h.files["/etc/resolv.conf"] = "nameserver 10.0.2.3\n"
			return b.get(context.Background(), h)
		}
		gw4 := CmdResult{Stdout: []byte(read("testdata", b.name, "p2p", "tun-peer", "route4.out"))}
		nr := filepath.Join("testdata", b.name, "noroute")
		var recorded []CmdResult
		for _, c := range []string{"tun-iface", "tun-peer", "wg-iface"} {
			recorded = append(recorded, rec(filepath.Join("testdata", b.name, "p2p", c), "route6"))
		}
		recorded = append(recorded, rec(nr, "route6"), rec(nr, "main6"), rec(nr, "route4"))
		for i, r := range recorded {
			if !strings.Contains(r.Stderr+string(r.Stdout), b.line) {
				t.Fatalf("%s recording %d does not hold %q", b.name, i, b.line)
			}
			if got, err := run(gw4, r); err != nil || len(got) != 2 {
				t.Errorf("%s recording %d as IPv6: %v %v", b.name, i, got, err)
			}
		}
		// no default route of either family, as recorded: no gateway kept
		if got, err := run(rec(nr, "route4"), rec(nr, "route6")); err != nil || len(got) != 1 || !got["10.0.2.3"] {
			t.Errorf("%s no default route at all: %v %v", b.name, got, err)
		}
		r6 := rec(nr, "route6")
		for _, l := range b.other {
			r := CmdResult{ExitCode: r6.ExitCode}
			if len(r6.Stdout) > 0 {
				r.Stdout = []byte(l + "\n")
			} else {
				r.Stderr = l + "\n"
			}
			want := "exited " + strconv.Itoa(r6.ExitCode)
			if got, err := run(gw4, r); err == nil || !strings.HasSuffix(err.Error(), want) {
				t.Errorf("%s %q: %v %v, want refused (%s)", b.name, l, got, err, want)
			}
		}
		// S-504-1: the line as recorded with an exit route is not recorded
		// with is not understood: refused as route's exit
		for _, exit := range []int{0, 2, 1 + 255 - r6.ExitCode} {
			r := r6
			r.ExitCode = exit
			want := "exited " + strconv.Itoa(exit)
			if got, err := run(gw4, r); err == nil || !strings.HasSuffix(err.Error(), want) {
				t.Errorf("%s no-route line, exit %d: %v %v, want refused (%s)", b.name, exit, got, err, want)
			}
		}
		// S-504-2: exit 0 with the line beside a route's (gateway and
		// interface, as recorded) is not understood either
		both := gw4
		both.Stdout = append([]byte(b.line+"\n"), gw4.Stdout...)
		if got, err := run(both, rec(nr, "route6")); err == nil || !strings.Contains(err.Error(), "printed both no route and a route") || !strings.Contains(err.Error(), "nothing is blocked") {
			t.Errorf("%s no-route line beside a route, exit 0: %v %v, want refused", b.name, got, err)
		}
	}
}
