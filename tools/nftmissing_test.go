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
	_, err = unblockIP.Run(context.Background(), &Env{}, json.RawMessage(`{"ip":"203.0.113.77"}`))
	want("unblock", err)
	if prevP != "/usr/sbin/nft" {
		t.Errorf("nft is run as %s, not by its absolute path", prevP)
	}
}
