package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Linux: interaction 3 and 4 write the bot unit's drop-in, which grants
// CAP_NET_ADMIN, and lower levels remove it.
func TestBotActionsLinux(t *testing.T) {
	prev := netAdminDropIn
	t.Cleanup(func() { netAdminDropIn = prev })
	netAdminDropIn = filepath.Join(t.TempDir(), "shentu-bot.service.d", "actions.conf")
	if err := botActions(true); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(netAdminDropIn); err != nil || len(b) == 0 {
		t.Fatalf("%q %v", b, err)
	}
	if err := botActions(false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(netAdminDropIn); !os.IsNotExist(err) {
		t.Errorf("left: %v", err)
	}
}
