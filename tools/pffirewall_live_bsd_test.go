//go:build freebsd || openbsd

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

// TestPfLiveFreeBSD changes this host's pf and lo0: it runs only in the
// throwaway FreeBSD VM of the freebsd workflow, after
// `shentu service install --pf` (SHENTU_LIVE_FIREWALL=1 and
// SHENTU_FREEBSD_VM=1, as root). The address is a documentation one (RFC
// 5737), added to lo0 and removed again.
func TestPfLiveFreeBSD(t *testing.T) {
	testPfLiveBSD(t, "freebsd", "SHENTU_FREEBSD_VM", []string{"lo0", "alias", pfLiveAddr + "/32"}, []string{"lo0", "-alias", pfLiveAddr})
}

// TestPfLiveOpenBSD is TestPfLiveFreeBSD in the openbsd workflow's VM (O3c,
// SHENTU_OPENBSD_VM=1), whose pf.conf the workflow loads without OpenBSD's
// "set skip on lo": pf filters nothing on lo0 otherwise.
func TestPfLiveOpenBSD(t *testing.T) {
	testPfLiveBSD(t, "openbsd", "SHENTU_OPENBSD_VM", []string{"lo0", "inet", pfLiveAddr + "/32", "alias"}, []string{"lo0", "inet", pfLiveAddr, "delete"})
}

const pfLiveAddr = "198.51.100.200"

func testPfLiveBSD(t *testing.T, goos, vmEnv string, alias, unalias []string) {
	if os.Getenv("SHENTU_LIVE_FIREWALL") != "1" || os.Getenv(vmEnv) != "1" {
		t.Skip("changes this host's pf: the " + goos + " workflow's VM only")
	}
	if os.Geteuid() != 0 {
		t.Fatal("run as root")
	}
	onBlockPlatform(t, goos)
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
	if pfAnchor() != "shentu" {
		t.Fatalf("anchor %s", pfAnchor())
	}
	if err := pfReady(ctx); err != nil {
		t.Fatalf("pf after service install --pf: %v", err)
	}

	// The self-lockout readers read this host: its gateway and DNS, and
	// the SSH session the workflow drives the VM through.
	infra, err := pfInfra()
	if err != nil || len(infra) == 0 {
		t.Errorf("gateways and DNS: %v %v", infra, err)
	}
	peers, err := pfPeers()
	if err != nil || len(peers) == 0 {
		t.Errorf("sessions: %v %v", peers, err)
	}
	t.Logf("gateways and DNS %v, SSH peers %v", infra, peers)

	// A connection from 198.51.100.200 on lo0 to itself goes through until
	// that address is blocked, and again once it is unblocked.
	const addr = pfLiveAddr
	run("/sbin/ifconfig", alias...)
	t.Cleanup(func() { exec.Command("/sbin/ifconfig", unalias...).Run() })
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
