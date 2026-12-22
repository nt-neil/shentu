//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// withOpenRCFiles points what linuxInit, confine and OpenRC's service
// read and write at a temporary folder; the shentu account is this test's
// own user, so its state can be given to it.
func withOpenRCFiles(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	prev := []string{systemdMarker, openrcMarker, pid1Comm, openrcScript, openrcInitDir, passwdFile, selfStatus, serviceState}
	t.Cleanup(func() {
		systemdMarker, openrcMarker, pid1Comm, openrcScript, openrcInitDir, passwdFile, selfStatus, serviceState = prev[0], prev[1], prev[2], prev[3], prev[4], prev[5], prev[6], prev[7]
		hostenv.Confined = false
	})
	systemdMarker, openrcMarker, pid1Comm = filepath.Join(d, "systemd"), filepath.Join(d, "openrc"), filepath.Join(d, "comm")
	openrcInitDir = filepath.Join(d, "init.d")
	openrcScript = filepath.Join(openrcInitDir, "shentu-bot")
	passwdFile, selfStatus, serviceState = filepath.Join(d, "passwd"), filepath.Join(d, "status"), filepath.Join(d, "state")
	for _, p := range []string{openrcInitDir, serviceState} {
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	orcWrite(t, passwdFile, "root:x:0:0:root:/root:/bin/sh\nshentu:x:"+strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid())+":Shentu:/var/lib/shentu:/sbin/nologin\n")
	return d
}

func orcWrite(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// What runs the services: systemd where its marker is, OpenRC where PID 1
// is openrc-init or init with /run/openrc, else neither (SysV, runit, a
// container's sh): refused, never guessed.
func TestLinuxInit(t *testing.T) {
	d := withOpenRCFiles(t)
	if linuxInit() != initUnknown {
		t.Errorf("nothing: %v", linuxInit())
	}
	for _, c := range []struct {
		comm   string
		openrc bool
		want   initKind
	}{
		{"openrc-init", false, initOpenRC},
		{"init", true, initOpenRC},
		{"init", false, initUnknown},
		{"runit", true, initUnknown},
		{"sh", true, initUnknown},
	} {
		orcWrite(t, pid1Comm, c.comm+"\n")
		os.Remove(openrcMarker)
		if c.openrc {
			os.Mkdir(openrcMarker, 0o755)
		}
		if got := linuxInit(); got != c.want {
			t.Errorf("%s, /run/openrc %v: %v, want %v", c.comm, c.openrc, got, c.want)
		}
	}
	os.Mkdir(filepath.Join(d, "systemd"), 0o755)
	if linuxInit() != initSystemd {
		t.Error("systemd's marker")
	}
}

// The process shentu --confine ran checks itself: every line must hold,
// or nothing runs.
func TestConfinedCheck(t *testing.T) {
	withOpenRCFiles(t)
	u, g := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	keep := confineCaps(false)
	k := strconv.FormatUint(keep, 16)
	k = strings.Repeat("0", 16-len(k)) + k
	good := "Name:\tshentu\nUid:\t" + u + "\t" + u + "\t" + u + "\t" + u + "\nGid:\t" + g + "\t" + g + "\t" + g + "\t" + g +
		"\nGroups:\t\nCapInh:\t" + k + "\nCapPrm:\t" + k + "\nCapEff:\t" + k + "\nCapBnd:\t" + k + "\nCapAmb:\t" + k + "\nNoNewPrivs:\t1\n"
	orcWrite(t, selfStatus, good)
	if why := confinedCheck(keep); why != "" {
		t.Fatalf("good: %s", why)
	}
	t.Setenv(confinedEnv, strconv.FormatUint(keep, 16))
	if args, err := confineFirst([]string{"patrol"}); err != nil || len(args) != 1 || !hostenv.Confined {
		t.Errorf("confined: %v %v %v", args, err, hostenv.Confined)
	}
	hostenv.Confined = false
	for name, bad := range map[string]string{
		"bounding set full": strings.Replace(good, "CapBnd:\t"+k, "CapBnd:\t000001ffffffffff", 1),
		"no no_new_privs":   strings.Replace(good, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1),
		"root's saved uid":  strings.Replace(good, "Uid:\t"+u+"\t"+u+"\t"+u, "Uid:\t"+u+"\t"+u+"\t0", 1),
		"a group":           strings.Replace(good, "Groups:\t", "Groups:\t0", 1),
		"no ambient line":   strings.Replace(good, "CapAmb:\t"+k+"\n", "", 1),
		"more effective":    strings.Replace(good, "CapEff:\t"+k, "CapEff:\t0000000000083004", 1),
	} {
		orcWrite(t, selfStatus, bad)
		if why := confinedCheck(keep); why == "" {
			t.Errorf("%s: taken as confined", name)
		}
		if _, err := confineFirst([]string{"patrol"}); err == nil || hostenv.Confined {
			t.Errorf("%s: ran", name)
		}
	}
}

func TestLookupServiceUser(t *testing.T) {
	withOpenRCFiles(t)
	if uid, _, err := lookupServiceUser(); err != nil || uid != os.Getuid() {
		t.Errorf("%d %v", uid, err)
	}
	orcWrite(t, passwdFile, "shentu:x:0:0::/var/lib/shentu:/sbin/nologin\n")
	if _, _, err := lookupServiceUser(); err == nil {
		t.Error("uid 0 taken")
	}
	orcWrite(t, passwdFile, "root:x:0:0::/root:/bin/sh\n")
	if _, _, err := lookupServiceUser(); err == nil || !strings.Contains(err.Error(), "service install") {
		t.Errorf("missing: %v", err)
	}
}

// --confine's arguments: a command, never setup or service; not root
// is refused before anything; a command typed by a user who is not root
// runs as it is.
func TestConfineFirstArgs(t *testing.T) {
	withOpenRCFiles(t)
	t.Setenv(confinedEnv, "")
	if _, err := confineFirst([]string{"--confine"}); err == nil {
		t.Error("no command")
	}
	if _, err := confineFirst([]string{"--confine", "setup"}); err == nil || !strings.Contains(err.Error(), "run as root") {
		t.Errorf("setup: %v", err)
	}
	if os.Geteuid() == 0 {
		t.Skip("run as root: the rest is for a user who is not")
	}
	if args, err := confineFirst([]string{"patrol", "--daily"}); err != nil || strings.Join(args, " ") != "patrol --daily" {
		t.Errorf("typed: %v %v", args, err)
	}
	if _, err := confineFirst([]string{"--confine", "patrol"}); err == nil || !strings.Contains(err.Error(), "run as root") {
		t.Errorf("not root: %v", err)
	}
}

func TestServiceCommandInits(t *testing.T) {
	d := withOpenRCFiles(t)
	if err := serviceCommand(context.Background(), nil, nil, []string{"install"}); err != errNoInit {
		t.Errorf("neither: %v", err)
	}
	os.Mkdir(filepath.Join(d, "systemd"), 0o755)
	if err := serviceCommand(context.Background(), nil, nil, []string{"install"}); err == nil || !strings.Contains(err.Error(), "systemd runs") {
		t.Errorf("systemd: %v", err)
	}
}

// OpenRC's service with its commands faked: root's crontab gets the
// patrol's lines (shentu --confine) and loses them again with the
// firewall's chain and sets; the bot's script is written, added to the
// default runlevel and taken out again; cron is started and kept on.
func TestOpenRCService(t *testing.T) {
	withOpenRCFiles(t)
	orcWrite(t, pid1Comm, "openrc-init\n")
	orcWrite(t, filepath.Join(openrcInitDir, "crond"), "")
	crontab := "# min hour day month weekday command\n*/15 * * * * run-parts /etc/periodic/15min\n"
	var calls []string
	run := func(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
		line := filepath.Base(name) + " " + strings.Join(args, " ")
		calls = append(calls, line)
		switch line {
		case "crontab -l -u root":
			return []byte(crontab), nil
		case "crontab -u root -":
			crontab = stdin
		}
		return nil, nil
	}
	removed := 0
	prev := []any{obsdRun, openrcRun, openrcExePath, obsdServiceRoot, ipsetRemove}
	t.Cleanup(func() {
		obsdRun, openrcRun = prev[0].(func(context.Context, string, string, ...string) ([]byte, error)), prev[1].(func(context.Context, string, string, ...string) ([]byte, error))
		openrcExePath, obsdServiceRoot, ipsetRemove = prev[2].(func() (string, error)), prev[3].(func() bool), prev[4].(func(context.Context) (int, error))
	})
	obsdRun, openrcRun = run, run
	openrcExePath = func() (string, error) { return "/usr/local/bin/shentu", nil }
	obsdServiceRoot = func() bool { return true }
	ipsetRemove = func(context.Context) (int, error) { removed++; return 2, nil }
	ctx := context.Background()
	svc := func(args ...string) error { return serviceCommand(ctx, &Config{}, nil, args) }

	if err := svc("install"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(crontab, "'/usr/local/bin/shentu' --confine patrol 2>&1") || !strings.Contains(crontab, "--confine patrol --daily") || !strings.Contains(crontab, "run-parts /etc/periodic/15min") {
		t.Errorf("crontab:\n%s", crontab)
	}
	if !strings.Contains(strings.Join(calls, "\n"), "rc-update add crond default\nrc-service crond start") {
		t.Errorf("cron not kept on: %q", calls)
	}
	if !patrolsOn(ctx) {
		t.Error("patrolsOn")
	}
	if err := svc("install", "--bot"); err == nil || !strings.Contains(err.Error(), "no Telegram bot token") {
		t.Errorf("bot without a token: %v", err)
	}
	b, err := os.ReadFile(openrcScript)
	if err != nil || !strings.Contains(string(b), "supervisor=supervise-daemon") || !strings.Contains(string(b), `command_args="--confine bot"`) || !strings.Contains(string(b), "respawn_delay=30") {
		t.Errorf("script: %v\n%s", err, b)
	}
	if !strings.Contains(strings.Join(calls, "\n"), "rc-update add shentu-bot default") {
		t.Errorf("not in the runlevel: %q", calls)
	}
	if err := svc("uninstall", "--bot"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(openrcScript); err == nil || !strings.Contains(strings.Join(calls, "\n"), "rc-update del shentu-bot default") {
		t.Errorf("bot left: %v %q", err, calls)
	}
	if err := svc("uninstall"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(crontab, "shentu") || !strings.Contains(crontab, "run-parts /etc/periodic/15min") || removed != 1 {
		t.Errorf("uninstall: removed %d, crontab:\n%s", removed, crontab)
	}
	obsdServiceRoot = func() bool { return false }
	if err := svc("install"); err == nil {
		t.Error("not root")
	}
}

// The state folder is given to the account only while it is root's alone:
// one already the account's is left as it is (root never walks a tree the
// account could change under it), one of anyone else's is refused.
func TestEnsureServiceUserState(t *testing.T) {
	withOpenRCFiles(t)
	if err := ensureServiceUser(context.Background()); err != nil {
		t.Fatalf("the account's: %v", err)
	}
	if os.Geteuid() == 0 {
		t.Skip("run as root")
	}
	orcWrite(t, passwdFile, "shentu:x:"+strconv.Itoa(os.Getuid()+1)+":"+strconv.Itoa(os.Getgid()+1)+"::/var/lib/shentu:/sbin/nologin\n")
	if err := ensureServiceUser(context.Background()); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("another's: %v", err)
	}
}
