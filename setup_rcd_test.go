//go:build freebsd || openbsd

package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/tools"
)

// N-449-1: on FreeBSD and OpenBSD no step of shentu setup runs systemctl
// (nor Linux's Ollama installer): PATH holds a systemctl, sh and curl that
// record being run, and every service step of the setup is taken. What it
// says is told in both languages, never as a failure (S-449-1).
func TestRcdSetupNoSystemctl(t *testing.T) {
	bin, log := t.TempDir(), filepath.Join(t.TempDir(), "ran")
	for _, name := range []string{"systemctl", "sh", "curl"} {
		script := "#!/bin/sh\necho " + name + " \"$@\" >> " + log + "\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	prevCheck := tools.PFCheck
	t.Cleanup(func() { tools.PFCheck = prevCheck })
	ctx := context.Background()
	notes := map[string]error{}

	if patrolsOn(ctx) {
		t.Error("patrolsOn")
	}
	notes["patrols"] = enablePatrols(ctx, nil)
	if err := reloadPatrols(ctx); err != nil {
		t.Error(err)
	}
	if err := startOllama(ctx, bufio.NewReader(strings.NewReader("y\n")), true); err == nil || !strings.Contains(err.Error(), "not supported on") {
		t.Errorf("setup --local: %v", err)
	}
	tools.PFCheck = func() error { return errors.New("pf is off") }
	notes["actions, pf off"] = botActions(true)
	tools.PFCheck = func() error { return nil }
	if err := botActions(true); err != nil {
		t.Errorf("actions, pf ready: %v", err)
	}
	if err := botActions(false); err != nil {
		t.Errorf("actions off: %v", err)
	}
	if err := disableBot(ctx); err != nil {
		t.Error(err)
	}
	notes["bot off"] = botOffNote
	notes["restart"] = restartBot(ctx, nil)

	if b, err := os.ReadFile(log); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("commands run: %q", b)
	}
	want := map[string]string{"patrols": "service install`", "actions, pf off": "pf is off", "bot off": "service uninstall --bot", "restart": "service install --bot"}
	for k, err := range notes {
		var n platformNote
		if !errors.As(err, &n) || n.zh == "" || !strings.Contains(n.en, want[k]) || !strings.Contains(n.zh, want[k]) {
			t.Errorf("%s: %#v", k, err)
		}
		if strings.Contains(n.en+n.zh, "systemctl") || !strings.Contains(n.en, rcdShentu()) {
			t.Errorf("%s: %+v", k, n)
		}
	}
	for _, h := range []string{botRestartHint, botRunningHint} {
		if strings.Contains(h, "systemctl") || !strings.Contains(h, rcdShentu()+" service start --bot") {
			t.Errorf("hint %q", h)
		}
	}
	if _, err := os.Stat("/etc/systemd/system/shentu-bot.service.d"); err == nil {
		t.Error("a systemd drop-in folder is there")
	}
}
