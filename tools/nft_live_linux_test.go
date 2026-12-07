//go:build linux

package tools

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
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
