//go:build linux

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

// PR A (old Linux): block_ip's nft commands, as written, against the nft of
// Debian 11 (0.9.8), Ubuntu 20.04 (0.9.3) and EL8 (1.0.4): the table, an element
// with a timeout in each set, read back, removed. Only in the oldlinux
// workflow's containers (NET_ADMIN, the runner's kernel), never on a
// machine of ours. With SHENTU_LIVE_FIREWALLD=1, it also says whether a
// firewalld reload leaves shentu's table (an observation for the design;
// it fails nothing).
func TestNFTLive(t *testing.T) {
	if os.Getenv("SHENTU_LIVE_NFT") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("changes nftables: the oldlinux workflow's containers only (SHENTU_LIVE_NFT=1)")
	}
	ctx := context.Background()
	list := func(set string) string {
		out, err := exec.Command(nftPath, "list", "set", "inet", nftTable, set).CombinedOutput()
		if err != nil {
			t.Fatalf("list %s: %v: %s", set, err, out)
		}
		return string(out)
	}
	t.Cleanup(func() { exec.Command(nftPath, "delete", "table", "inet", nftTable).Run() })
	if err := NFTCheck(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // made, then found
		if err := ensureTable(ctx); err != nil {
			t.Fatalf("ensureTable %d: %v", i, err)
		}
	}
	for _, s := range []string{"203.0.113.77", "2001:db8::77"} {
		ip := net.ParseIP(s)
		if err := nft(ctx, "add", "element", "inet", nftTable, setFor(ip), "{ "+ip.String()+" timeout 600s }"); err != nil {
			t.Fatalf("add %s: %v", s, err)
		}
		if got := list(setFor(ip)); !strings.Contains(got, s) || !strings.Contains(got, "timeout") {
			t.Errorf("%s not in %s with a timeout:\n%s", s, setFor(ip), got)
		}
		if err := nft(ctx, "delete", "element", "inet", nftTable, setFor(ip), "{ "+ip.String()+" }"); err != nil {
			t.Fatalf("delete %s: %v", s, err)
		}
		if got := list(setFor(ip)); strings.Contains(got, s) {
			t.Errorf("%s still in %s:\n%s", s, setFor(ip), got)
		}
	}
	if os.Getenv("SHENTU_LIVE_FIREWALLD") == "1" {
		if err := nft(ctx, "add", "element", "inet", nftTable, "block4", "{ 203.0.113.78 timeout 600s }"); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("firewall-cmd", "--reload").CombinedOutput()
		if err != nil {
			t.Logf("FIREWALLD: reload failed, not observed: %v: %s", err, out)
			return
		}
		if err := exec.Command(nftPath, "list", "table", "inet", nftTable).Run(); err != nil {
			t.Logf("FIREWALLD: a reload REMOVED shentu's table")
		} else if strings.Contains(list("block4"), "203.0.113.78") {
			t.Logf("FIREWALLD: a reload LEFT shentu's table and its blocks")
		} else {
			t.Logf("FIREWALLD: a reload left the table but EMPTIED block4")
		}
	}
}

// t1: a TCP connection made before the block is cut by nftBlock (ss -K),
// on the container's own ss and the runner's kernel: both ends see it end
// at once, ss lists none, connections_cut true. The peer is a documentation
// address put on lo of the container's own network namespace.
func TestNFTCutLive(t *testing.T) {
	if os.Getenv("SHENTU_LIVE_NFT") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("changes nftables and lo: the oldlinux workflow's containers only (SHENTU_LIVE_NFT=1)")
	}
	t.Cleanup(func() { exec.Command(nftPath, "delete", "table", "inet", nftTable).Run() })
	// IPv6 with two groups after "::", which ss reads as a port unless in
	// brackets (B-412-1)
	for _, c := range []struct{ peer, bits, listen, set string }{
		{"203.0.113.77", "/32", "127.0.0.1:0", "block4"},
		{"2001:db8::1234:5678", "/128", "[::1]:0", "block6"},
	} {
		t.Run(c.set, func(t *testing.T) { cutLive(t, c.peer, c.bits, c.listen, c.set) })
	}
}

// cutLive: a connection from peer (added to lo) to a listener on loopback,
// blocked: both ends see it cut at once, and it does not come back after
// the unblock.
func cutLive(t *testing.T, peer, bits, listen, set string) {
	if out, err := exec.Command("ip", "addr", "add", peer+bits, "dev", "lo").CombinedOutput(); err != nil {
		t.Fatalf("ip addr add: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("ip", "addr", "del", peer+bits, "dev", "lo").Run() })
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(peer)}}
	c, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c.Write([]byte("before\n"))
	buf := make([]byte, 64)
	if n, err := s.Read(buf); err != nil || string(buf[:n]) != "before\n" {
		t.Fatalf("before the block: %q %v", buf[:n], err)
	}
	r, err := nftBlock(context.Background(), net.ParseIP(peer), 600e9)
	if err != nil {
		t.Fatal(err)
	}
	m := r.(map[string]any)
	t.Logf("%v", m)
	s.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, serr := s.Read(buf)
	if m["connections_cut"] != true || serr == nil || os.IsTimeout(serr) {
		t.Errorf("not cut: %v; server read: %v", m, serr)
	}
	// unblocked, the old connection does not come back
	nft(context.Background(), "delete", "element", "inet", nftTable, set, "{ "+peer+" }")
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte("after\n"))
	if _, err := c.Read(buf); err == nil || os.IsTimeout(err) {
		t.Errorf("the connection goes on after the unblock: %v", err)
	}
}
