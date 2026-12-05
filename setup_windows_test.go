//go:build windows

package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// setup's files on Windows: the folder made with the protected ACL, each
// file with only what it inherits from it (SYSTEM, Administrators, OWNER
// RIGHTS read), even over an older file anyone could change, and the
// configuration then trusted.
func TestSetupFilesProtected(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Shentu")
	t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
	t.Setenv("OPENAI_API_KEY", "") // read back from the env file below, then restored
	if err := prepareConfigDir(); err != nil {
		t.Fatal(err) // CI runs elevated, as setup must
	}
	if sids, protected := aceSIDs(t, dir); !protected || strings.Join(sids, ",") != "BA,OW,SY" {
		t.Errorf("folder: protected %v, %v", protected, sids)
	}
	// Files left by hand that Everyone may change.
	loose, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := loose.DACL()
	for _, n := range []string{"llm.toml", "setup.toml", "env"} {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte("# old\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
	}
	key := "sk-" + "ci-fake-" + strconv.Itoa(os.Getpid()) // made here, never stored
	if err := setEnv("OPENAI_API_KEY", key); err != nil {
		t.Fatal(err)
	}
	if err := writeLLM("https://api.openai.com/v1", "gpt-6-luna", "OPENAI_API_KEY"); err != nil {
		t.Fatal(err)
	}
	if err := writeSetup("English", true, ""); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"llm.toml", "setup.toml", "env"} {
		p := filepath.Join(dir, n)
		if sids, protected := aceSIDs(t, p); protected || strings.Join(sids, ",") != "BA,OW,SY" {
			t.Errorf("%s: protected %v, %v; want only what the folder gives", n, protected, sids)
		}
		if _, err := os.Stat(p + ".tmp"); err == nil {
			t.Errorf("%s.tmp left behind", n)
		}
	}
	if load, err := trustConfig(configPath()); !load || err != nil {
		t.Errorf("the configuration setup wrote is not trusted: %v %v", load, err)
	}
	cfg, err := loadConfig(configPath())
	if err != nil || cfg.LLM.Model != "gpt-6-luna" || cfg.apiKey() != key {
		t.Errorf("read back: %v model %q key set %v", err, cfg.LLM.Model, cfg.apiKey() == key)
	}
}

// The wizard's last step against the real service manager: the Shentu
// service installed and stopped by windows.yml (from %ProgramFiles%) is
// started, left running when it already is, and restarted; ShentuBot,
// not installed, is refused from this test binary's folder as service
// install refuses it. GitHub windows runners only.
func TestSetupServicesLive(t *testing.T) {
	if os.Getenv("SHENTU_LIVE_SETUP") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("starts the Shentu service: GitHub windows runners only (SHENTU_LIVE_SETUP=1)")
	}
	ctx := context.Background()
	cfg, err := loadConfig(configPath())
	if err != nil {
		t.Fatal(err)
	}
	if st, ok := serviceState(patrolSpec); !ok || st != svc.Stopped {
		t.Fatalf("expects the Shentu service installed and stopped: installed %v, state %v", ok, st)
	}
	running := func() bool {
		for i := 0; i < 40 && !patrolsOn(ctx); i++ {
			time.Sleep(250 * time.Millisecond)
		}
		return patrolsOn(ctx)
	}
	if err := enablePatrols(ctx, cfg); err != nil || !running() {
		t.Fatalf("turning patrols on: %v", err)
	}
	if err := enablePatrols(ctx, cfg); err != nil || !running() {
		t.Errorf("patrols already on: %v", err)
	}
	if err := startService(cfg, patrolSpec, true); err != nil || !running() {
		t.Errorf("restart: %v", err)
	}
	if _, ok := serviceState(botSpec); !ok {
		if err := restartBot(ctx, cfg); err == nil || !strings.Contains(err.Error(), "install from") {
			t.Errorf("the bot from a test binary: %v", err)
		}
		disableBot(ctx) // nothing to stop
	}
}
