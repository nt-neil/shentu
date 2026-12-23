package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The bot counts as off only when systemd says so: with no unit file it may
// still run (the file was deleted). Without systemd there is no service.
func TestDisableBotLinux(t *testing.T) {
	prev := systemdDir
	t.Cleanup(func() { systemdDir = prev })
	for _, c := range []struct {
		name, show string
		none, ok   bool
	}{
		{name: "not installed", show: "LoadState=not-found\nActiveState=inactive", ok: true},
		{name: "unit file deleted, still runs", show: "LoadState=not-found\nActiveState=active"},
		{name: "installed, not stopped", show: "LoadState=loaded\nActiveState=active"},
		{name: "no systemd", none: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			systemdDir = dir
			if c.none {
				systemdDir = filepath.Join(dir, "none")
			}
			script := "#!/bin/sh\n[ \"$1\" = show ] || { echo refused >&2; exit 1; }\ncat <<'E'\n" + c.show + "\nE\n"
			if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			err := disableBot(context.Background())
			if c.none {
				if err != errBotNoService {
					t.Errorf("got %v", err)
				}
			} else if (err == nil) != c.ok {
				t.Errorf("got %v, want off %v", err, c.ok)
			}
		})
	}
}
