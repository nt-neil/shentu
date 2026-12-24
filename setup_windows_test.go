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
	"golang.org/x/sys/windows/svc/mgr"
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
	t.Setenv("OPENAI_API_KEY", "")                        // setEnv sets it in this process: put back after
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
	// 1d: elevated, with Windows Firewall and Task Scheduler running, the
	// bot may act (canAct); not elevated it may not (privileged() false).
	if why := netAdminWhy(); why != "" || !hasNetAdmin() {
		t.Errorf("hasNetAdmin false on an elevated runner with MpsSvc and Schedule running: %s", why)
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
	// setup run again with the service running: restarted, so it reads the
	// settings just saved (N-373-2).
	_, before := svcStarted(t, patrolSpec)
	time.Sleep(time.Second)
	if err := reloadPatrols(ctx); err != nil || !running() {
		t.Errorf("reloadPatrols: %v", err)
	}
	if _, after := svcStarted(t, patrolSpec); !after.After(before) {
		t.Errorf("reloadPatrols left the service process started at %v (before %v)", after, before)
	}
	// Set to Manual, it is set to start with Windows again (S-373-1).
	setStartType(t, patrolSpec, mgr.StartManual)
	if err := enablePatrols(ctx, cfg); err != nil || startType(t, patrolSpec) != mgr.StartAutomatic {
		t.Errorf("after Manual: %v, start type %d", err, startType(t, patrolSpec))
	}
	// Restarted while it is still starting: waited for, not refused.
	if err := withService(patrolSpec, stopService); err != nil {
		t.Fatal(err)
	}
	if err := withService(patrolSpec, func(s *mgr.Service) error { return s.Start() }); err != nil {
		t.Fatal(err)
	}
	if err := startService(cfg, patrolSpec, true); err != nil || !running() {
		t.Errorf("restart while starting: %v", err)
	}
	// Another binary behind the service: refused, not passed over.
	var keep mgr.Config
	withService(patrolSpec, func(s *mgr.Service) error {
		c, err := s.Config()
		if err != nil {
			t.Fatal(err)
		}
		keep = c
		c.BinaryPathName = `"C:\Windows\System32\cmd.exe" /c exit`
		return s.UpdateConfig(c)
	})
	err = startService(cfg, patrolSpec, false)
	withService(patrolSpec, func(s *mgr.Service) error { return s.UpdateConfig(keep) })
	if err == nil || !strings.Contains(err.Error(), "uninstall it") {
		t.Errorf("another binary: %v", err)
	}
	if _, ok := serviceState(botSpec); !ok {
		if err := restartBot(ctx, cfg); err == nil || !strings.Contains(err.Error(), "install from") {
			t.Errorf("the bot from a test binary: %v", err)
		}
		disableBot(ctx) // nothing to stop
	}
}

// TestSetupBotDisableLive runs after windows.yml installed ShentuBot:
// notifications only sets it to Disabled, as systemctl disable does, and
// turning the bot on again sets it to start with Windows (S-373-2).
func TestSetupBotDisableLive(t *testing.T) {
	if os.Getenv("SHENTU_LIVE_SETUP") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("changes the ShentuBot service: GitHub windows runners only (SHENTU_LIVE_SETUP=1)")
	}
	if err := disableBot(context.Background()); err != nil {
		t.Error(err)
	}
	if st, ok := serviceState(botSpec); !ok || st != svc.Stopped || startType(t, botSpec) != mgr.StartDisabled {
		t.Errorf("after disableBot: installed %v, state %v, start type %d", ok, st, startType(t, botSpec))
	}
	if err := withService(botSpec, func(s *mgr.Service) error { return startAutomatic(s, botSpec) }); err != nil || startType(t, botSpec) != mgr.StartAutomatic {
		t.Errorf("turned on again: %v, start type %d", err, startType(t, botSpec))
	}
}

func startType(t *testing.T, sp svcSpec) uint32 {
	t.Helper()
	var st uint32
	if err := withService(sp, func(s *mgr.Service) error {
		c, err := s.Config()
		st = c.StartType
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return st
}

func setStartType(t *testing.T, sp svcSpec, st uint32) {
	t.Helper()
	if err := withService(sp, func(s *mgr.Service) error {
		c, err := s.Config()
		if err != nil {
			return err
		}
		c.StartType = st
		return s.UpdateConfig(c)
	}); err != nil {
		t.Fatal(err)
	}
}

// svcStarted is the running service's process and when it started.
func svcStarted(t *testing.T, sp svcSpec) (uint32, time.Time) {
	t.Helper()
	var pid uint32
	if err := withService(sp, func(s *mgr.Service) error {
		st, err := s.Query()
		pid = st.ProcessId
		return err
	}); err != nil || pid == 0 {
		t.Fatalf("%s: process %d: %v", sp.name, pid, err)
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	var c, e, k, u windows.Filetime
	if err := windows.GetProcessTimes(h, &c, &e, &k, &u); err != nil {
		t.Fatal(err)
	}
	return pid, time.Unix(0, c.Nanoseconds())
}
