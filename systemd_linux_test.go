package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	if b, err := os.ReadFile(netAdminDropIn); err != nil || !strings.Contains(string(b), "\nCapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_NET_ADMIN CAP_NET_RAW\n") {
		t.Fatalf("%q %v", b, err)
	}
	if err := botActions(false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(netAdminDropIn); !os.IsNotExist(err) {
		t.Errorf("left: %v", err)
	}
}

// Only where OpenRC runs the bot does a bot with nothing to do wait instead of
// ending: systemd does not start it again after it ended without an error.
func TestRespawnedLinux(t *testing.T) {
	if respawned != openrcHost() {
		t.Errorf("respawned %v, OpenRC %v", respawned, openrcHost())
	}
}

// Where no service manager runs the bot, the daily report names no command of
// one: whoever runs the bot stops it.
func TestDailyReportWithoutService(t *testing.T) {
	prev, prevComm := systemdMarker, pid1Comm
	t.Cleanup(func() { systemdMarker, pid1Comm = prev, prevComm })
	none := filepath.Join(t.TempDir(), "none")
	pid1Comm = none
	state := t.TempDir()
	os.WriteFile(filepath.Join(state, "bot.json"), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(state, botOffFile), []byte(time.Now().Format(time.RFC3339)), 0o600)
	for _, c := range []struct{ marker, want, not string }{
		{none, "If you run the bot yourself, stop it", "systemctl"},
		{state, "`sudo systemctl disable --now shentu-bot`", "yourself"},
	} {
		systemdMarker = c.marker
		if s := botUnpairedSection(&Config{StateDir: state}, time.Now()); !strings.Contains(s, c.want) || strings.Contains(s, c.not) {
			t.Errorf("%q", s)
		}
	}
}

// The bot counts as off only when systemd says so: with no unit file it may
// still run (the file was deleted). Without systemd there is no service.
func TestDisableBotLinux(t *testing.T) {
	prev, prevComm := systemdMarker, pid1Comm
	t.Cleanup(func() { systemdMarker, pid1Comm = prev, prevComm })
	pid1Comm = filepath.Join(t.TempDir(), "none")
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
			systemdMarker = dir
			if c.none {
				systemdMarker = filepath.Join(dir, "none")
			}
			script := "#!/bin/sh\n[ \"$1\" = show ] || { echo refused >&2; exit 1; }\ncat <<'E'\n" + c.show + "\nE\n"
			if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			if stop := botStopCmd(); (stop == "") != c.none || !c.none && !strings.Contains(stop, "systemctl disable --now shentu-bot") {
				t.Errorf("the command that stops it: %q", stop)
			}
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
