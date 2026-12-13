//go:build darwin

package tools

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestPfLive changes this Mac's pf and lo0: it runs on the GitHub macos
// runners only (macos.yml sets SHENTU_LIVE_FIREWALL=1 and runs it as root),
// never on anyone's own machine. The address is a documentation one
// (RFC 5737), added to lo0 and removed again; pf is left as it was found.
func TestPfLive(t *testing.T) {
	if os.Getenv("SHENTU_LIVE_FIREWALL") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Skip("changes this host's pf: GitHub macos runners only (SHENTU_LIVE_FIREWALL=1)")
	}
	if os.Geteuid() != 0 {
		t.Fatal("run as root (sudo)")
	}
	onBlockPlatform(t, "darwin")
	prevD := attackStateDir
	attackStateDir = t.TempDir() // shentu's record of its blocks (pfblocks.json)
	t.Cleanup(func() { attackStateDir = prevD })
	ctx := context.Background()
	run := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return string(out)
	}

	// pf off is refused, saying how to turn it on; turned on as setup does.
	wasOn, err := PFEnabled(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("pf on at the start: %v", wasOn)
	if !wasOn {
		if err := pfReady(ctx); codeOf(err) != BlockStateError || !strings.Contains(err.Error(), "sudo pfctl -E -f /etc/pf.conf") {
			t.Errorf("pf off: %v", err)
		}
		token, err := PFEnable(ctx, true) // as setup does for a pf that was off
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := PFRelease(ctx, token); err != nil {
				t.Error(err)
			}
		})
	}
	if err := pfReady(ctx); err != nil {
		t.Fatalf("pf on: %v", err)
	}

	// The self-lockout readers read this Mac: its gateway, and as root
	// netstat shows every socket (none established to 22 here is fine).
	for _, fam := range [][]string{{"get", "default"}, {"get", "-inet6", "default"}} { // what the gateways are read from, as this runner prints it
		b, err := exec.Command("/sbin/route", append([]string{"-n"}, fam...)...).CombinedOutput()
		t.Logf("route -n %s: %v\n%s", strings.Join(fam, " "), err, b)
	}
	infra, err := pfInfra()
	if err != nil || len(infra) == 0 {
		t.Errorf("gateways and DNS: %v %v", infra, err)
	}
	if _, err := pfPeers(); err != nil {
		t.Errorf("sessions: %v", err)
	}

	// A connection from 198.51.100.200 on lo0 to itself goes through until
	// that address is blocked, and again once it is unblocked.
	const addr = "198.51.100.200"
	run("/sbin/ifconfig", "lo0", "alias", addr+"/32")
	t.Cleanup(func() { exec.Command("/sbin/ifconfig", "lo0", "-alias", addr).Run() })
	ln, err := net.Listen("tcp4", addr+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	connects := func() bool {
		d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(addr)}}
		c, err := d.DialContext(ctx, "tcp4", ln.Addr().String())
		if err == nil {
			c.Close()
		}
		return err == nil
	}
	if !connects() {
		t.Fatal("no connection before the block")
	}
	t.Cleanup(func() { RemovePfBlocks(ctx) })
	ip := net.ParseIP(addr).To4()
	r, err := pfBlock(ctx, ip, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("blocked: %v", r)
	t.Logf("anchor rules:\n%s", run(pfctlPath, "-a", pfAnchor(), "-s", "rules"))
	if connects() {
		t.Error("connected while blocked")
	}
	if _, err := pfUnblock(ctx, ip); err != nil {
		t.Fatal(err)
	}
	if !connects() {
		t.Error("no connection after unblock")
	}

	// The patrol's sweep removes a block past its end.
	if _, err := pfBlock(ctx, ip, time.Minute); err != nil {
		t.Fatal(err)
	}
	if connects() {
		t.Error("connected while blocked again")
	}
	removed, err := SweepPfBlocks(ctx, time.Now().Add(2*time.Minute))
	if err != nil || len(removed) != 1 || removed[0] != addr {
		t.Errorf("sweep: %v %v", removed, err)
	}
	if in, err := pfShow(ctx, pfTable4); err != nil || in[addr] || !connects() {
		t.Errorf("after the sweep: table %v %v, connects %v", in, err, connects())
	}

	// Uninstall empties the anchor.
	if _, err := pfBlock(ctx, ip, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := RemovePfBlocks(ctx); err != nil {
		t.Fatal(err)
	}
	if out := run(pfctlPath, "-a", pfAnchor(), "-s", "rules"); strings.Contains(out, pfTable4) || !connects() {
		t.Errorf("after uninstall: rules %q", out)
	}
}
