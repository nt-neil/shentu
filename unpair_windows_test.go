package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A settings folder that someone other than an administrator owns or may
// change is not read, so nothing is certain: the pairing stays.
func TestUnpairUntrustedFolder(t *testing.T) {
	tmp := t.TempDir()
	dir, state := filepath.Join(tmp, "etc"), filepath.Join(tmp, "state")
	if err := os.Mkdir(dir, 0o700); err != nil { // the runner user's own
		t.Fatal(err)
	}
	t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
	os.WriteFile(filepath.Join(dir, "shentu.toml"), []byte("state_dir = '"+state+"'\n"), 0o600) // no channel: certain, if it were read
	if err := withBotState(state, func(s *botState) error { s.UserID, s.ChatID = 7, 7; return nil }); err != nil {
		t.Fatal(err)
	}
	kind, who, err := unpairNotTelegram(&Config{StateDir: state}, "patrol")
	if kind != "" || who != "" || err == nil || !strings.Contains(err.Error(), "refusing the configuration") {
		t.Errorf("kind %q, who %q, err %v", kind, who, err)
	}
	id := int64(-1)
	withBotState(state, func(s *botState) error { id = s.UserID; return nil })
	if id != 7 {
		t.Errorf("paired with %d, want 7", id)
	}
	if log := auditLines(t, state); len(log) != 0 {
		t.Errorf("audit: %+v", log)
	}
}
