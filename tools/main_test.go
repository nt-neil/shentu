package tools

import (
	"os"
	"testing"
)

// TestMain runs block_ip as on Linux, whatever this machine is, and without
// reusing loginCheck's answers: the tests swap the log readers between
// checks of one address. Nor is the login index kept, which would read this
// host's journal. The platform, memo and index tests switch them back.
// Nor is this machine's global npm folder read (Homebrew's on a Mac): the
// npm tests set their own.
var realNFTCheck, realPFCheck func() error

func TestMain(m *testing.M) {
	HostGOOS = "linux"
	realNFTCheck = NFTCheck
	NFTCheck = func() error { return nil } // the tests stub nft; TestNFTMissing checks the real one
	realPFCheck = PFCheck
	PFCheck = func() error { return nil } // the tests stub pfctl; TestPFReady checks the real one
	loginMemoTTL = 0
	KeepLoginIndex = false
	npmGlobalSystem = nil
	os.Exit(m.Run())
}
