package tools

import (
	"strings"
	"testing"
)

// S-378-2: on macOS block_ip's refusal does not name nftables.
func TestBlockUnsupportedMacOS(t *testing.T) {
	onBlockPlatform(t, "darwin")
	err := blockUnsupported()
	if codeOf(err) != BlockUnsupported || strings.Contains(err.Error(), "nftables") || !strings.Contains(err.Error(), "not available on macOS") {
		t.Errorf("%v", err)
	}
	if !strings.Contains(blockIP.Description, "not available on macOS") {
		t.Error("description")
	}
}
