package tools

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// PR A (old Linux): where /usr/sbin/nft is not (Ubuntu 20.04 ships without
// nftables), block_ip's preview and run and unblock_ip refuse before any
// check, naming the command that installs it; nft is never looked up on PATH.
func TestNFTMissing(t *testing.T) {
	onBlockPlatform(t, "linux")
	prevC, prevP := NFTCheck, nftPath
	t.Cleanup(func() { NFTCheck, nftPath = prevC, prevP })
	NFTCheck = realNFTCheck
	nftPath = filepath.Join(t.TempDir(), "nft")
	want := func(what string, err error) {
		t.Helper()
		if codeOf(err) != BlockUnsupported || !strings.Contains(err.Error(), "sudo apt install nftables") || !strings.Contains(err.Error(), "sudo dnf install nftables") {
			t.Errorf("%s: %v", what, err)
		}
	}
	args := json.RawMessage(`{"ip":"203.0.113.77","reason":"test"}`)
	_, err := blockIP.Preview(args)
	want("preview", err)
	_, err = blockIP.Run(context.Background(), &Env{}, args)
	want("block", err)
	un := json.RawMessage(`{"ip":"203.0.113.77"}`)
	_, err = unblockIP.Preview(un) // S-376-1: refused at the preview already
	want("unblock preview", err)
	_, err = unblockIP.Run(context.Background(), &Env{}, un)
	want("unblock", err)
	// N-376-1: elsewhere (NetBSD, say; OpenBSD blocks with pf since O3c) unblock_ip is not supported, as
	// block_ip, in its preview and its run, whatever nft there is.
	onBlockPlatform(t, "netbsd")
	for what, f := range map[string]func() error{
		"netbsd unblock preview": func() error { _, err := unblockIP.Preview(un); return err },
		"netbsd unblock":         func() error { _, err := unblockIP.Run(context.Background(), &Env{}, un); return err },
	} {
		if err := f(); codeOf(err) != BlockUnsupported || !strings.Contains(err.Error(), "not supported on netbsd") {
			t.Errorf("%s: %v", what, err)
		}
	}
	if prevP != "/usr/sbin/nft" {
		t.Errorf("nft is run as %s, not by its absolute path", prevP)
	}
}
