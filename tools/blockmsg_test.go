package tools

import (
	"context"
	"strings"
	"testing"
)

// M3: on macOS block_ip blocks with pf, and refuses, saying what to do,
// when it cannot: not root, pf off, or the main rules without the
// com.apple/* anchors its own anchor hangs from. It never names nftables.
func TestPFReady(t *testing.T) {
	onBlockPlatform(t, "darwin")
	prevC, prevR, prevE := PFCheck, runPfctl, pfEuid
	t.Cleanup(func() { PFCheck, runPfctl, pfEuid = prevC, prevR, prevE })
	PFCheck = realPFCheck
	info, rules := "Status: Enabled for 0 days 00:01:02", "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"
	runPfctl = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		switch strings.Join(args, " ") {
		case "-s info":
			return []byte(info), nil
		case "-s rules":
			return []byte(rules), nil
		}
		t.Fatalf("pfctl %v", args)
		return nil, nil
	}
	pfEuid = func() int { return 501 }
	if err := blockReady(); codeOf(err) != BlockUnsupported || !strings.Contains(err.Error(), "runs as root") {
		t.Errorf("not root: %v", err)
	}
	pfEuid = func() int { return 0 }
	if err := blockReady(); err != nil {
		t.Errorf("ready: %v", err)
	}
	info = "Status: Disabled for 0 days 00:00:00"
	if err := blockReady(); codeOf(err) != BlockStateError || !strings.Contains(err.Error(), "sudo pfctl -E -f /etc/pf.conf") || !strings.Contains(err.Error(), "shentu setup") {
		t.Errorf("pf off: %v", err)
	}
	info, rules = "Status: Enabled", "block drop in all\n"
	if err := blockReady(); codeOf(err) != BlockStateError || !strings.Contains(err.Error(), `anchor "com.apple/*"`) {
		t.Errorf("no com.apple anchors: %v", err)
	}
	for _, s := range []string{blockIP.Description} {
		if !strings.Contains(s, "on macOS pf") {
			t.Errorf("description: %s", s)
		}
	}
	onBlockPlatform(t, "netbsd")
	if err := blockUnsupported(); codeOf(err) != BlockUnsupported || !strings.Contains(err.Error(), "pf on macOS, FreeBSD and OpenBSD") {
		t.Errorf("elsewhere: %v", err)
	}
}
