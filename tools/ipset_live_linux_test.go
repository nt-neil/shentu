package tools

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Platform gap 1: block_ip where nftables is not installed, against the
// real ipset and iptables. They change the firewall: only in a network
// namespace of their own (SHENTU_LIVE_IPSET=1), the oldlinux workflow's
// ipset jobs (systemd-run with PrivateNetwork=yes, and the containers).
// SHENTU_LIVE_IPTABLES names the iptables binary (iptables-legacy,
// iptables-nft); ip6tables is the same name with ip6tables.
func liveIPSet(t *testing.T) {
	t.Helper()
	if os.Getenv("SHENTU_LIVE_IPSET") != "1" {
		t.Skip("changes ipset and iptables: the oldlinux workflow's ipset jobs only (SHENTU_LIVE_IPSET=1)")
	}
	onBlockPlatform(t, "linux")
	prevC, prevN, prev4, prev6 := NFTCheck, nftPath, iptablesPaths, ip6tablesPaths
	t.Cleanup(func() { NFTCheck, nftPath, iptablesPaths, ip6tablesPaths = prevC, prevN, prev4, prev6 })
	NFTCheck, nftPath = realNFTCheck, filepath.Join(t.TempDir(), "nft") // as where nftables is not installed
	if p := os.Getenv("SHENTU_LIVE_IPTABLES"); p != "" {
		iptablesPaths, ip6tablesPaths = []string{p}, []string{strings.Replace(p, "iptables", "ip6tables", 1)}
	}
}

// fwOut is a command's output, for what is left in the firewall.
func fwOut(bin string, args ...string) string {
	out, _ := exec.Command(bin, args...).CombinedOutput()
	return string(out)
}

func ipsetLiveCleanup() {
	for _, ipt := range []string{firstFile(iptablesPaths), firstFile(ip6tablesPaths)} {
		if ipt != "" {
			exec.Command(ipt, "-w", "-D", "INPUT", "-j", iptChain).Run()
			exec.Command(ipt, "-w", "-F", iptChain).Run()
			exec.Command(ipt, "-w", "-X", iptChain).Run()
		}
	}
	exec.Command(firstFile(ipsetPaths), "destroy", ipset4).Run()
	exec.Command(firstFile(ipsetPaths), "destroy", ipset6).Run()
}

// residue is what Shentu left in the firewall for this family.
func residue(v6 bool) string {
	ipt, set := firstFile(iptablesPaths), ipset4
	if v6 {
		ipt, set = firstFile(ip6tablesPaths), ipset6
	}
	var left []string
	if strings.Contains(fwOut(ipt, "-w", "-S"), iptChain) {
		left = append(left, filepath.Base(ipt)+" has "+iptChain)
	}
	if strings.Contains(fwOut(firstFile(ipsetPaths), "list", "-n"), set) {
		left = append(left, "ipset has "+set)
	}
	return strings.Join(left, ", ")
}

func TestIPSetLive(t *testing.T) {
	liveIPSet(t)
	t.Cleanup(ipsetLiveCleanup)
	ctx := context.Background()
	t.Logf("%s; CAP_NET_RAW %v", strings.TrimSpace(fwOut(firstFile(iptablesPaths), "-V")), hasNetRaw())
	a := net.ParseIP("203.0.113.79").To4()
	if os.Getenv("SHENTU_LIVE_IPSET_EXPECT") == "refused" {
		// The bot's limits without CAP_NET_RAW: refused, saying so, and
		// nothing left half made.
		_, err := ipsetBlock(ctx, a, 10*time.Minute)
		if codeOf(err) != BlockStateError || !strings.Contains(err.Error(), "CAP_NET_RAW") {
			t.Errorf("not refused as expected: %v", err)
		}
		t.Logf("refused: %v", err)
		if r := residue(false); r != "" {
			t.Errorf("left behind: %s", r)
		}
		return
	}
	if err := LinuxBlockCheck(); err != nil {
		t.Fatal(err)
	}
	r, err := ipsetBlock(ctx, a, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%v", r)
	if left, in, err := ipsetLeft(ctx, ipset4, a); err != nil || !in || left < 590 {
		t.Errorf("after block: %d %v %v", left, in, err)
	}
	if !strings.Contains(fwOut(firstFile(iptablesPaths), "-w", "-S", "INPUT"), "-A INPUT -j "+iptChain) {
		t.Errorf("no jump: %s", fwOut(firstFile(iptablesPaths), "-w", "-S"))
	}
	// Again for less: the longer one stays.
	if _, err := ipsetBlock(ctx, a, time.Minute); err != nil {
		t.Fatal(err)
	}
	if left, in, _ := ipsetLeft(ctx, ipset4, a); !in || left < 500 {
		t.Errorf("shortened to %d", left)
	}
	// The kernel ends a block by itself.
	b := net.ParseIP("203.0.113.80").To4()
	if _, err := ipsetBlock(ctx, b, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	time.Sleep(4 * time.Second)
	if _, in, _ := ipsetLeft(ctx, ipset4, b); in {
		t.Errorf("still in the set past its 2 s")
	}
	if _, err := unblockIP.Run(ctx, &Env{}, []byte(`{"ip":"203.0.113.79"}`)); err != nil {
		t.Fatal(err)
	}
	if _, in, _ := ipsetLeft(ctx, ipset4, a); in {
		t.Errorf("unblocked but still in the set")
	}
	// IPv6: blocked, or refused with nothing left half made (legacy
	// ip6tables under ProtectKernelModules may find no filter table).
	c := net.ParseIP("2001:db8::79")
	if _, err := ipsetBlock(ctx, c, 10*time.Minute); err != nil {
		t.Logf("IPv6 refused: %v", err)
		if r := residue(true); r != "" {
			t.Errorf("IPv6 left behind: %s", r)
		}
	} else if _, in, _ := ipsetLeft(ctx, ipset6, c); !in {
		t.Errorf("IPv6 not in %s", ipset6)
	}
}

// TestIPSetLivePeer blocks (SHENTU_LIVE_IPSET_OP=block, for
// SHENTU_LIVE_IPSET_TTL) or unblocks SHENTU_LIVE_IPSET_PEER and leaves the
// firewall so: the workflow then checks the peer's packets. With
// SHENTU_LIVE_IPSET_NORESTORE set, iptables-restore is taken for failing,
// so a jump not first is moved by number.
func TestIPSetLivePeer(t *testing.T) {
	liveIPSet(t)
	peer := os.Getenv("SHENTU_LIVE_IPSET_PEER")
	if peer == "" {
		t.Skip("SHENTU_LIVE_IPSET_PEER not set")
	}
	switch os.Getenv("SHENTU_LIVE_IPSET_OP") {
	case "block":
		ttl, err := time.ParseDuration(os.Getenv("SHENTU_LIVE_IPSET_TTL"))
		if err != nil {
			t.Fatal(err)
		}
		if os.Getenv("SHENTU_LIVE_IPSET_NORESTORE") != "" { // the move by number, on this machine's iptables
			defer func(r func(context.Context, string, string, ...string) ([]byte, error)) { fwRestore = r }(fwRestore)
			fwRestore = func(context.Context, string, string, ...string) ([]byte, error) {
				return []byte("refused by the test"), errors.New("exit status 1")
			}
		}
		r, err := ipsetBlock(context.Background(), net.ParseIP(peer).To4(), ttl)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%v", r)
	case "unblock":
		if _, err := unblockIP.Run(context.Background(), &Env{}, []byte(`{"ip":"`+peer+`"}`)); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("SHENTU_LIVE_IPSET_OP is block or unblock")
	}
}
