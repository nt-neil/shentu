package main

import (
	"slices"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// OpenBSD's nobody (32767) is the system's, not a person's: masked, the
// replay read user1 where the host had nobody (openbsd.yml, O1).
func TestHumanUsersOpenBSDNobody(t *testing.T) {
	f := &hostenv.Facts{}
	f.Platform.Value.OS = "openbsd"
	f.Accounts = hostenv.OK([]hostenv.Account{{Name: "root", UID: "0"}, {Name: "ops", UID: "1000"}, {Name: "nobody", UID: "32767"}})
	if got := humanUsers(f); !slices.Equal(got, []string{"ops"}) {
		t.Errorf("openbsd: %v", got)
	}
	f.Platform.Value.OS = "linux" // elsewhere 32767 is a person's uid
	if got := humanUsers(f); !slices.Equal(got, []string{"ops", "nobody"}) {
		t.Errorf("linux: %v", got)
	}
}
