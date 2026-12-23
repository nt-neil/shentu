package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// M1 (plan 743e09, 3): the LaunchDaemons are valid property lists that run
// the binary given, when the systemd units do, with root-only logs.
func TestLaunchPlists(t *testing.T) {
	dir := t.TempDir()
	exe := "/usr/local/shentu/bin/shentu & <x>"
	want := map[string][][2]string{
		patrolJobs[0].label: {{"ProgramArguments.1", "patrol"}, {"StartInterval", "1800"}},
		patrolJobs[1].label: {{"ProgramArguments.2", "--daily"}, {"StartCalendarInterval.Hour", "9"}, {"StartCalendarInterval.Minute", "0"}},
		botJobs[0].label:    {{"ProgramArguments.1", "bot"}, {"RunAtLoad", "true"}, {"KeepAlive.SuccessfulExit", "false"}, {"ThrottleInterval", "30"}},
	}
	for _, j := range append(append([]launchJob{}, patrolJobs...), botJobs...) {
		p := filepath.Join(dir, j.label+".plist")
		if err := os.WriteFile(p, j.plist(exe), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("plutil", "-lint", p).CombinedOutput(); err != nil {
			t.Fatalf("%s: %s", j.label, out)
		}
		get := func(k string) string {
			out, err := exec.Command("plutil", "-extract", k, "raw", "-o", "-", p).Output()
			if err != nil {
				return "<missing>"
			}
			return strings.TrimSpace(string(out))
		}
		rows := append(want[j.label], [2]string{"Label", j.label}, [2]string{"ProgramArguments.0", exe}, [2]string{"Umask", "63"},
			[2]string{"StandardOutPath", filepath.Join(launchLogDir, j.log)}, [2]string{"StandardErrorPath", filepath.Join(launchLogDir, j.log)})
		for _, r := range rows {
			if g := get(r[0]); g != r[1] {
				t.Errorf("%s %s = %q, want %q", j.label, r[0], g, r[1])
			}
		}
	}
}

// launchd runs the binary as root: one a user could replace is refused.
func TestTrustedBinary(t *testing.T) {
	if err := trustedBinary("/bin/ls"); err != nil {
		t.Errorf("/bin/ls: %v", err)
	}
	exe := filepath.Join(t.TempDir(), "shentu")
	os.WriteFile(exe, []byte("x"), 0o755)
	if err := trustedBinary(exe); err == nil || !strings.Contains(err.Error(), "not owned by root") {
		t.Errorf("a user's binary: %v", err)
	}
	if err := trustedBinary("/etc"); err == nil || !strings.Contains(err.Error(), "is a link") { // /etc -> private/etc
		t.Errorf("a link: %v", err)
	}
}

type fakeLaunchd struct {
	calls  []string
	loaded map[string]bool
}

func withLaunchd(t *testing.T, exe string) *fakeLaunchd {
	t.Helper()
	dir := t.TempDir()
	f := &fakeLaunchd{loaded: map[string]bool{}}
	prev := [3]string{launchDaemons, launchLogDir, newsyslogConf}
	prevExe, prevRoot, prevCtl, prevRm := serviceExe, serviceRoot, launchctl, pfRemoveBlocks
	t.Cleanup(func() {
		launchDaemons, launchLogDir, newsyslogConf = prev[0], prev[1], prev[2]
		serviceExe, serviceRoot, launchctl, pfRemoveBlocks = prevExe, prevRoot, prevCtl, prevRm
	})
	pfRemoveBlocks = func(context.Context) error { f.calls = append(f.calls, "pf remove blocks"); return nil }
	launchDaemons, launchLogDir, newsyslogConf = filepath.Join(dir, "LaunchDaemons"), filepath.Join(dir, "log"), filepath.Join(dir, "shentu.conf")
	os.Mkdir(launchDaemons, 0o755)
	serviceExe = func() (string, error) { return exe, nil }
	serviceRoot = func() bool { return true }
	launchctl = func(_ context.Context, args ...string) ([]byte, error) {
		f.calls = append(f.calls, strings.Join(args, " "))
		switch args[0] {
		case "print":
			if !f.loaded[args[1]] {
				return []byte("Could not find service"), &exec.ExitError{}
			}
			return []byte("\tstate = not running\n\tlast exit code = 0\n"), nil
		case "bootstrap":
			f.loaded["system/"+strings.TrimSuffix(filepath.Base(args[2]), ".plist")] = true
		case "bootout":
			delete(f.loaded, args[1])
		}
		return nil, nil
	}
	return f
}

// install writes root-readable plists and the newsyslog line and loads the
// jobs; status reads launchd; uninstall unloads and removes them, the
// newsyslog line only with the last job.
func TestServiceInstallUninstall(t *testing.T) {
	f := withLaunchd(t, "/bin/ls")
	ctx := context.Background()
	for _, args := range [][]string{{"install"}, {"install", "--bot"}} {
		if err := serviceCommand(ctx, nil, nil, args); err != nil {
			t.Fatal(args, err)
		}
	}
	for _, j := range append(append([]launchJob{}, patrolJobs...), botJobs...) {
		fi, err := os.Stat(plistPath(j))
		if err != nil || fi.Mode().Perm() != 0o644 || !f.loaded["system/"+j.label] {
			t.Errorf("%s: %v %v loaded %v", j.label, fi, err, f.loaded["system/"+j.label])
		}
	}
	if fi, err := os.Stat(launchLogDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("log folder: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(newsyslogConf); !strings.Contains(string(b), "/var/log/shentu/*.log") {
		t.Errorf("newsyslog: %q", b)
	}
	if !patrolsOn(ctx) {
		t.Error("patrolsOn after install")
	}
	if s := jobState(ctx, patrolJobs[0]); s != "loaded, state not running, last exit code 0" {
		t.Errorf("status: %q", s)
	}
	if err := serviceCommand(ctx, nil, nil, []string{"uninstall"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(newsyslogConf); err != nil {
		t.Errorf("newsyslog removed while the bot is installed: %v", err)
	}
	// An answer other than that the service is gone does not count as stopped.
	prev := launchctl
	launchctl = func(context.Context, ...string) ([]byte, error) {
		return []byte("Operation not permitted"), &exec.ExitError{}
	}
	if err := disableBot(ctx); err == nil {
		t.Error("said to be off, but launchd did not say so")
	}
	launchctl = prev
	if err := disableBot(ctx); err != nil {
		t.Error(err)
	}
	left, _ := filepath.Glob(filepath.Join(launchDaemons, "*"))
	if _, err := os.Stat(newsyslogConf); len(left) != 0 || err == nil || len(f.loaded) != 0 {
		t.Errorf("left: %v, newsyslog %v, loaded %v", left, err, f.loaded)
	}
	if s := jobState(ctx, botJobs[0]); s != "not installed" {
		t.Errorf("status after uninstall: %q", s)
	}
}

// A binary a user could replace is not installed, and nothing is written.
func TestServiceInstallRefusesUserBinary(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "shentu")
	os.WriteFile(exe, []byte("x"), 0o755)
	f := withLaunchd(t, exe)
	err := serviceCommand(context.Background(), nil, nil, []string{"install"})
	left, _ := filepath.Glob(filepath.Join(launchDaemons, "*"))
	if err == nil || !strings.Contains(err.Error(), "/usr/local/shentu/bin") || len(left) != 0 || len(f.calls) != 0 {
		t.Errorf("%v; written %v; launchctl %v", err, left, f.calls)
	}
	serviceRoot = func() bool { return false }
	if err := serviceCommand(context.Background(), nil, nil, []string{"install"}); err == nil || !strings.Contains(err.Error(), "sudo") {
		t.Errorf("not root: %v", err)
	}
}

// The configuration read by root must be root's alone (#373's rule).
func TestRootOnlyTree(t *testing.T) {
	me := os.Geteuid()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "shentu.toml"), nil, 0o644)
	os.WriteFile(filepath.Join(dir, "env"), nil, 0o600)
	if err := rootOnlyTree(dir, me); err != nil {
		t.Errorf("clean: %v", err)
	}
	if err := rootOnlyTree(dir, me+1); err == nil || !strings.Contains(err.Error(), "not owned by root") {
		t.Errorf("other owner: %v", err)
	}
	os.Chmod(filepath.Join(dir, "env"), 0o620)
	if err := rootOnlyTree(dir, me); err == nil || !strings.Contains(err.Error(), "group or others") {
		t.Errorf("group-writable: %v", err)
	}
	os.Chmod(filepath.Join(dir, "env"), 0o600)
	os.Symlink("/etc/passwd", filepath.Join(dir, "skills"))
	if err := rootOnlyTree(dir, me); err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("link: %v", err)
	}
	if os.Geteuid() != 0 {
		if load, err := trustConfig(filepath.Join(dir, "shentu.toml")); !load || err != nil {
			t.Errorf("not root: %v %v", load, err)
		}
	}
	c := &Config{}
	osDefaults(c)
	if c.StateDir != "/var/db/shentu" {
		t.Errorf("state dir %s", c.StateDir)
	}
}

// S-378-1: commands run with sudo on macOS name the binary by its full
// path, never through the link in /usr/local/bin a user may own.
func TestDarwinSudoFullPath(t *testing.T) {
	for _, s := range []string{asAdmin("shentu setup"), onServer("resume with: sudo shentu bot resume"), dt(true, "auto_nonotify"), botRestartHint, botRunningHint, serviceUsage} {
		if strings.Contains(s, "sudo shentu") || strings.Contains(s, "sudo") && !strings.Contains(s, "sudo /usr/local/shentu/bin/shentu") {
			t.Errorf("%q", s)
		}
	}
	if got := asAdmin("shentu budget"); got != "sudo /usr/local/shentu/bin/shentu budget" {
		t.Errorf("asAdmin: %q", got)
	}
}

// shentu detect's state-folder errors and the usage's sudo lines give the
// binary's full path on macOS, not "sudo shentu".
func TestDarwinSudoDetectAndUsage(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none")
	err := detectStateDir(missing, false)
	if err == nil || strings.Contains(err.Error(), "sudo shentu") || !strings.Contains(err.Error(), "sudo /usr/local/shentu/bin/shentu detect") {
		t.Errorf("missing folder: %v", err)
	}
	var out bytes.Buffer
	printUsage("help", &out, io.Discard)
	u := out.String()
	if strings.Contains(u, "sudo shentu") || !strings.Contains(u, "  sudo /usr/local/shentu/bin/shentu dispatch repair\n") ||
		!strings.Contains(u, "  sudo /usr/local/shentu/bin/shentu dispatch stats [--days 7] [--json]\n") {
		t.Errorf("usage:\n%s", u)
	}
}

// M3: setup turns pf on, now and at every start, only on an explicit yes
// (--yes takes the default, no). It takes a reference on pf (pfctl -E),
// loading /etc/pf.conf only when pf was off; at every start the job takes
// a new one and gives back the old; uninstall removes block_ip's blocks
// and the job and gives back shentu's reference, never turning pf off
// under a VPN or Internet Sharing (S-384-4).
func TestPfSetupAndUninstall(t *testing.T) {
	ctx := context.Background()
	for _, wasOn := range []bool{false, true} {
		f := withLaunchd(t, "/bin/ls")
		cfg := &Config{StateDir: t.TempDir()}
		var loads []bool
		var warn strings.Builder
		boot := "7E323635-D8DC-4B6F-A1F8-2694546BCEE1"
		withPf(t, &boot, &warn)
		var released []string
		pfEnabled = func(context.Context) (bool, error) { return wasOn || len(loads) > 0, nil }
		pfEnable = func(_ context.Context, conf bool) (string, error) {
			loads = append(loads, conf)
			return fmt.Sprintf("T%d", len(loads)), nil
		}
		pfRelease = func(_ context.Context, tok string) error { released = append(released, tok); return nil }
		pfReady = func() error { return nil }
		token := func() string {
			b, _ := os.ReadFile(filepath.Join(cfg.StateDir, pfToken))
			return strings.TrimSpace(string(b))
		}
		if n := firewallNote(ctx, &wiz{yes: true}, bufio.NewReader(strings.NewReader("y\n")), cfg); !strings.Contains(n, "setup again") {
			t.Errorf("--yes: %q", n)
		}
		if n := firewallNote(ctx, &wiz{}, bufio.NewReader(strings.NewReader("\n")), cfg); !strings.Contains(n, "setup again") {
			t.Errorf("default answer: %q", n)
		}
		if _, err := os.Lstat(plistPath(pfJob)); err == nil || len(loads) != 0 {
			t.Fatalf("pf touched without a yes: %v", loads)
		}
		if n := firewallNote(ctx, &wiz{}, bufio.NewReader(strings.NewReader("y\n")), cfg); !strings.Contains(n, "pf is on") {
			t.Errorf("yes: %q", n)
		}
		if len(loads) != 1 || loads[0] != !wasOn || token() != "T1 "+boot {
			t.Errorf("was on %v: pfctl -E with -f %v, token %q", wasOn, loads, token())
		}
		b, err := os.ReadFile(plistPath(pfJob))
		if err != nil || !strings.Contains(string(b), "<string>/bin/ls</string>\n\t\t<string>service</string>\n\t\t<string>pf-on</string>") ||
			!strings.Contains(string(b), "RunAtLoad") || !f.loaded["system/"+pfJob.label] {
			t.Errorf("pf daemon: %v\n%s", err, b)
		}
		if n := firewallNote(ctx, &wiz{}, bufio.NewReader(strings.NewReader("")), cfg); !strings.Contains(n, "every start") {
			t.Errorf("installed: %q", n)
		}
		// At a start: a new reference, then the old one given back; pf is
		// on by then, so /etc/pf.conf is not loaded over its rules.
		if err := serviceCommand(ctx, cfg, nil, []string{"pf-on"}); err != nil {
			t.Fatal(err)
		}
		if len(loads) != 2 || loads[1] || token() != "T2 "+boot || strings.Join(released, " ") != "T1" {
			t.Errorf("pf-on: -f %v, token %q, released %v", loads, token(), released)
		}
		if err := serviceCommand(ctx, cfg, nil, []string{"install"}); err != nil {
			t.Fatal(err)
		}
		if err := serviceCommand(ctx, cfg, nil, []string{"uninstall"}); err != nil {
			t.Fatal(err)
		}
		removed := false
		for _, c := range f.calls {
			removed = removed || c == "pf remove blocks"
		}
		left, _ := filepath.Glob(filepath.Join(launchDaemons, "*"))
		if !removed || len(left) != 0 || f.loaded["system/"+pfJob.label] || strings.Join(released, " ") != "T1 T2" || token() != "" || warn.Len() != 0 {
			t.Errorf("was on %v: blocks removed %v, left %v, released %v, token %q, warned %q", wasOn, removed, left, released, token(), warn.String())
		}
	}
}

// withPf stubs kern.boottime with *boot and uninstall's warnings with warn,
// and puts back pf's functions after the test.
func withPf(t *testing.T, boot *string, warn *strings.Builder) {
	prevE, prevN, prevX, prevR, prevB, prevW := pfEnabled, pfEnable, pfRelease, pfReady, pfBootTime, pfWarn
	t.Cleanup(func() {
		pfEnabled, pfEnable, pfRelease, pfReady, pfBootTime, pfWarn = prevE, prevN, prevX, prevR, prevB, prevW
	})
	pfBootTime = func() (string, error) { return *boot, nil }
	pfWarn = warn
}

// S-384-8: a token kept in an earlier start is never given back, at a
// start or at uninstall: pf's references are gone with a restart, and the
// number may be another program's. S-384-7: uninstall warns, saying how to
// turn pf off, when the job was installed but its token is missing; with
// no job, there is nothing to say.
func TestPfTokenRestart(t *testing.T) {
	ctx := context.Background()
	const bootA, bootB, bootC = "7E323635-D8DC-4B6F-A1F8-2694546BCEE1", "7E323635-D8DC-4B6F-A1F8-2694546BCEE2", "7E323635-D8DC-4B6F-A1F8-2694546BCEE3"
	withLaunchd(t, "/bin/ls")
	cfg := &Config{StateDir: t.TempDir()}
	var warn strings.Builder
	boot := bootA
	withPf(t, &boot, &warn)
	n := 0
	var released []string
	pfEnabled = func(context.Context) (bool, error) { return n > 0, nil }
	pfEnable = func(context.Context, bool) (string, error) { n++; return fmt.Sprintf("T%d", n), nil }
	pfRelease = func(_ context.Context, tok string) error { released = append(released, tok); return nil }
	pfReady = func() error { return nil }
	tp := filepath.Join(cfg.StateDir, pfToken)
	token := func() string { b, _ := os.ReadFile(tp); return strings.TrimSpace(string(b)) }
	uninstall := func() {
		t.Helper()
		warn.Reset()
		if err := uninstallPf(ctx, cfg); err != nil {
			t.Fatal(err)
		}
	}

	if r := firewallNote(ctx, &wiz{}, bufio.NewReader(strings.NewReader("y\n")), cfg); !strings.Contains(r, "pf is on") || token() != "T1 "+bootA {
		t.Fatalf("setup: %q, token %q", r, token())
	}
	boot = bootB // restarted: the job takes a new reference
	if err := serviceCommand(ctx, cfg, nil, []string{"pf-on"}); err != nil {
		t.Fatal(err)
	}
	if token() != "T2 "+bootB || len(released) != 0 {
		t.Errorf("pf-on after a restart: token %q, released %v", token(), released)
	}
	boot = bootC // restarted, and the job did not run
	uninstall()
	if len(released) != 0 || !strings.Contains(warn.String(), "before the last restart") || !strings.Contains(warn.String(), "sudo pfctl -d") || token() != "" {
		t.Errorf("uninstall after a restart: released %v, warned %q, token %q", released, warn.String(), token())
	}

	if r := firewallNote(ctx, &wiz{}, bufio.NewReader(strings.NewReader("y\n")), cfg); !strings.Contains(r, "pf is on") {
		t.Fatalf("setup again: %q", r)
	}
	os.Remove(tp)
	uninstall()
	if len(released) != 0 || !strings.Contains(warn.String(), "missing") || !strings.Contains(warn.String(), "sudo pfctl -d") {
		t.Errorf("token missing: released %v, warned %q", released, warn.String())
	}
	uninstall() // no job, no token: nothing to say
	if warn.Len() != 0 {
		t.Errorf("never set up: warned %q", warn.String())
	}

	// S-387-1: a record kept as kern.boottime (before S-386-2) is not
	// given back, and the warning says its format is older.
	if r := firewallNote(ctx, &wiz{}, bufio.NewReader(strings.NewReader("y\n")), cfg); !strings.Contains(r, "pf is on") {
		t.Fatalf("setup for the old format: %q", r)
	}
	os.WriteFile(tp, []byte("T9 1796341524.442779\n"), 0o600)
	uninstall()
	if len(released) != 0 || !strings.Contains(warn.String(), "older format") || strings.Contains(warn.String(), "restart") {
		t.Errorf("old format: released %v, warned %q", released, warn.String())
	}

	// S-386-1: this start cannot be told: not given back, and the warning
	// says why, not that pf restarted.
	if r := firewallNote(ctx, &wiz{}, bufio.NewReader(strings.NewReader("y\n")), cfg); !strings.Contains(r, "pf is on") {
		t.Fatalf("setup a third time: %q", r)
	}
	pfBootTime = func() (string, error) { return "", errors.New("kern.bootsessionuuid could not be read (EPERM)") }
	uninstall()
	if len(released) != 0 || !strings.Contains(warn.String(), "could not be told (kern.bootsessionuuid") || strings.Contains(warn.String(), "restart") || !strings.Contains(warn.String(), "sudo pfctl -d") {
		t.Errorf("start unknown: released %v, warned %q", released, warn.String())
	}
}

// S-386-2: a start is named by kern.bootsessionuuid, which a clock set
// does not move.
func TestPfBootTimeIsSession(t *testing.T) {
	a, err := pfBootTime()
	if err != nil || len(a) != 36 || strings.Count(a, "-") != 4 {
		t.Errorf("%q %v", a, err)
	}
}
