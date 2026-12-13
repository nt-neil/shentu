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
