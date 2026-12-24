//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nt-neil/shentu/hostenv"
)

// withOpenRCFiles points what linuxInit, confine and OpenRC's service
// read and write at a temporary folder; the shentu account is this test's
// own user, so its state can be given to it.
func withOpenRCFiles(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	prev := []string{systemdMarker, openrcMarker, pid1Comm, openrcScript, openrcInitDir, passwdFile, selfStatus, serviceState, groupFile, shadowFile, xtablesLock}
	prevMax := systemIDMax
	t.Cleanup(func() {
		systemdMarker, openrcMarker, pid1Comm, openrcScript, openrcInitDir, passwdFile, selfStatus, serviceState = prev[0], prev[1], prev[2], prev[3], prev[4], prev[5], prev[6], prev[7]
		groupFile, shadowFile, xtablesLock, systemIDMax = prev[8], prev[9], prev[10], prevMax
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
	groupFile, shadowFile, xtablesLock = filepath.Join(d, "group"), filepath.Join(d, "shadow"), filepath.Join(d, "xtables.lock")
	orcWrite(t, groupFile, "root:x:0:\nshentu:x:"+strconv.Itoa(os.Getgid())+":\n")
	orcWrite(t, shadowFile, "root:*::0:::::\nshentu:!:19000:0:99999:7:::\n")
	systemIDMax = max(os.Getuid(), os.Getgid(), systemIDMax) // a test user's uid is a person's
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
	stop := func() ([]byte, error) { return nil, nil }
	run := func(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
		line := filepath.Base(name) + " " + strings.Join(args, " ")
		calls = append(calls, line)
		switch line {
		case "rc-service shentu-bot stop":
			return stop()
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
	if out := stdout(t, func() error { return svc("uninstall") }); !strings.Contains(out, "bot is still installed") || !strings.Contains(out, "service uninstall --bot") {
		t.Errorf("uninstall with the bot there does not say so: %q", out)
	}
	// Not stopped: said, off at the next boot, and the script stays for another try.
	stop = func() ([]byte, error) {
		return []byte(" * ERROR: shentu-bot failed to stop"), errors.New("exit status 1")
	}
	calls = nil
	if err := svc("uninstall", "--bot"); err == nil || !strings.Contains(err.Error(), "failed to stop") {
		t.Errorf("a bot that did not stop: %v", err)
	}
	if err := disableBot(context.Background()); err == nil || !strings.Contains(err.Error(), "failed to stop") {
		t.Errorf("setup does not learn that the bot did not stop: %v", err)
	}
	if c := botStopCmd(); !strings.Contains(c, "shentu service uninstall --bot") {
		t.Errorf("the command that stops the bot: %q", c)
	}
	if _, err := os.Lstat(openrcScript); err != nil || !slices.Contains(calls, "rc-update del shentu-bot default") {
		t.Errorf("a bot that did not stop: script %v, %q", err, calls)
	}
	// Installed again, the same: said, and not started, which OpenRC would
	// answer with 0 for the old one still there.
	withToken := &Config{}
	withToken.Bot.TelegramToken = "1:x"
	calls = nil
	if err := restartBot(ctx, withToken); err == nil || !strings.Contains(err.Error(), "failed to stop") || !errors.As(err, new(botNotStopped)) || slices.Contains(calls, "rc-service shentu-bot start") {
		t.Errorf("the old bot runs on: %v %q", err, calls)
	}
	stop = func() ([]byte, error) {
		return []byte(" * WARNING: shentu-bot is already stopped"), errors.New("exit status 1")
	}
	calls = nil
	if err := restartBot(ctx, withToken); err != nil || !slices.Contains(calls, "rc-service shentu-bot start") {
		t.Errorf("a stopped bot is not started: %v %q", err, calls)
	}
	if err := svc("uninstall", "--bot"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(openrcScript); err == nil || !strings.Contains(strings.Join(calls, "\n"), "rc-update del shentu-bot default") {
		t.Errorf("bot left: %v %q", err, calls)
	}
	if out := stdout(t, func() error { return svc("uninstall") }); strings.Contains(out, "bot is still installed") {
		t.Errorf("the bot is gone: %q", out)
	}
	if strings.Contains(crontab, "shentu") || !strings.Contains(crontab, "run-parts /etc/periodic/15min") || removed != 2 {
		t.Errorf("uninstall: removed %d, crontab:\n%s", removed, crontab)
	}
	// Another state_dir: refused, nothing installed.
	for _, args := range [][]string{{"install"}, {"install", "--bot"}} {
		if err := serviceCommand(ctx, &Config{StateDir: "/srv/shentu"}, nil, args); err == nil || !strings.Contains(err.Error(), "state_dir is /srv/shentu") {
			t.Errorf("%v with another state_dir: %v", args, err)
		}
	}
	if err := enablePatrols(ctx, &Config{StateDir: "/srv/shentu"}); err == nil {
		t.Error("setup with another state_dir")
	}
	if _, err := os.Lstat(openrcScript); err == nil || strings.Contains(crontab, "shentu") {
		t.Error("installed with another state_dir")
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
	orcWrite(t, groupFile, "shentu:x:"+strconv.Itoa(os.Getgid()+1)+":\n")
	systemIDMax = max(os.Getuid(), os.Getgid()) + 1
	if err := ensureServiceUser(context.Background()); err == nil || !strings.Contains(err.Error(), "neither root's alone") {
		t.Errorf("another's: %v", err)
	}
	// A link in its place: refused, nothing done through it.
	real := serviceState + "-moved"
	if err := os.Rename(serviceState, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, serviceState); err != nil {
		t.Fatal(err)
	}
	if err := ensureServiceUser(context.Background()); err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Errorf("a link: %v", err)
	}
}

// What to do is said as commands, in order, for what is installed here.
func TestStateSteps(t *testing.T) {
	withOpenRCFiles(t)
	cmds := func(s string) string {
		var out []string
		for _, l := range strings.Split(s, "\n") {
			if c, ok := strings.CutPrefix(l, "    "); ok {
				out = append(out, c)
			}
		}
		return strings.Join(out, "; ")
	}
	d := serviceState
	want := "rc-service crond stop; while pidof shentu > /dev/null; do sleep 1; done; chown -h root:root " + d + "; chmod 700 " + d + "; shentu service install"
	s := stateSteps(101, 0o700)
	if got := cmds(s); got != want {
		t.Errorf("no bot:\n%s\n%s", got, want)
	}
	if !strings.Contains(s, "uid 101") || !strings.Contains(s, "schedule of your own") || !strings.Contains(s, "first close any shentu open in another window") {
		t.Errorf("%s", s)
	}
	orcWrite(t, openrcScript, "")
	orcWrite(t, filepath.Join(openrcInitDir, "cronie"), "")
	want = "rc-service shentu-bot stop; " + strings.Replace(want, "crond", "cronie", 1) + "; shentu service start --bot"
	if got := cmds(stateSteps(101, 0o700)); got != want {
		t.Errorf("with the bot, cronie:\n%s\n%s", got, want)
	}
}

// An account named shentu that a person or another service may use is not
// taken for the services.
func TestServiceAccountCheck(t *testing.T) {
	withOpenRCFiles(t)
	systemIDMax = 999
	good := [3]string{"shentu:x:101:102:Shentu:/var/lib/shentu:/sbin/nologin\n", "shentu:x:102:\n", "shentu:!:19000:0:99999:7:::\n"}
	for _, c := range []struct {
		name, passwd, group, shadow, want string
		uid, gid                          int
	}{
		{"made by service install", good[0], good[1], good[2], "", 101, 102},
		{"busybox's locked password", good[0], good[1], "shentu:*:19000::::::\n", "", 101, 102},
		{"a person's uid", "shentu:x:1001:102::/home/shentu:/sbin/nologin\n", good[1], good[2], "not a system account", 1001, 102},
		{"a login shell", "shentu:x:101:102::/home/shentu:/bin/sh\n", good[1], good[2], "can log in", 101, 102},
		{"no shell named: /bin/sh", "shentu:x:101:102::/home/shentu:\n", good[1], good[2], "can log in", 101, 102},
		{"another account's uid", good[0] + "www:x:101:103::/:/sbin/nologin\n", good[1], good[2], "www has the same uid", 101, 102},
		{"another group", good[0], "docker:x:102:\n", good[2], "its group is docker", 101, 102},
		{"no such group", good[0], "root:x:0:\n", good[2], "is not in", 101, 102},
		{"a password", good[0], good[1], "shentu:$6$x:19000:0:99999:7:::\n", "password is not locked", 101, 102},
		{"an empty password", good[0], good[1], "shentu::19000:0:99999:7:::\n", "password is not locked", 101, 102},
		{"not in shadow", good[0], good[1], "root:*:::::::\n", "is not in", 101, 102},
	} {
		orcWrite(t, passwdFile, c.passwd)
		orcWrite(t, groupFile, c.group)
		orcWrite(t, shadowFile, c.shadow)
		err := serviceAccountCheck(c.uid, c.gid)
		if (c.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

func TestServiceStateName(t *testing.T) {
	for n, want := range map[string]bool{
		"log.jsonl": true, "state.json.tmp": true, "surface.json.123.tmp": true, "attacks.json.bad-17": true, "alas-0a.xml.gz": true,
		"codecalls-0a.walk": true, "reports": true, "tmp": true, "bot.json": true, "bot-off-at": true,
		"notes.txt": false, "log.jsonl.old": false, "state.jsonx": false, ".ssh": false, "tmpx": false,
	} {
		if serviceStateName(n) != want {
			t.Errorf("%s: %v", n, !want)
		}
	}
}

// Where the state folder is the services' account's, what setup writes
// there is written by a process of that account, never by setup itself;
// where it is not, by setup.
func TestSetupWritesAsService(t *testing.T) {
	withOpenRCFiles(t)
	var ran []string
	var in []byte
	prev := runAsService
	t.Cleanup(func() { runAsService = prev })
	runAsService = func(_ context.Context, stdin io.Reader, stdout io.Writer, args ...string) error {
		ran = append(ran, strings.Join(args, " "))
		switch args[0] {
		case "bot":
			if args[1] == "pair-confirmed" {
				in, _ = io.ReadAll(stdin)
			}
			if args[1] == "unpair-setup" {
				io.WriteString(stdout, "\"@a (id 7)\"\n")
			}
		case "survey":
			io.WriteString(stdout, `{"risks":[{"severity":"high","key":"k","summary":"from the account"}]}`)
		}
		return nil
	}
	if os.Geteuid() == 0 {
		t.Skip("run as root: the folder is root's")
	}
	ctx, cfg := context.Background(), &Config{StateDir: serviceState}
	if servicesOwn(serviceState) {
		t.Fatal("no OpenRC here")
	}
	if err := setupPair(ctx, cfg, confirmedPair{Chat: 7, Who: "@a"}); err != nil || len(ran) != 0 {
		t.Fatalf("root's folder: %v %q", err, ran)
	}
	if _, err := os.Lstat(filepath.Join(serviceState, "bot.json")); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(serviceState, "bot.json"))
	os.Remove(filepath.Join(serviceState, "bot.lock"))
	os.Remove(filepath.Join(serviceState, "log.jsonl"))

	orcWrite(t, pid1Comm, "openrc-init\n")
	if err := setupPair(ctx, cfg, confirmedPair{Chat: 7, Who: "@a"}); err != nil || !bytes.Contains(in, []byte(`"chat":7`)) {
		t.Errorf("pair: %v %s", err, in)
	}
	if err := setupTOTP(ctx, cfg, nil); err != nil {
		t.Error(err)
	}
	if who, err := setupUnpair(ctx, cfg); err != nil || who != "" {
		t.Errorf("unpair where no bot ran: %q %v", who, err)
	}
	bot := filepath.Join(serviceState, "bot.json")
	const was = `{"user_id":7}`
	orcWrite(t, bot, was)
	if who, err := setupUnpair(ctx, cfg); err != nil || who != "@a (id 7)" {
		t.Errorf("unpair: %q %v", who, err)
	}
	if b, _ := os.ReadFile(bot); string(b) != was {
		t.Errorf("setup wrote bot.json itself: %s", b)
	}
	os.Remove(bot)
	p, err := setupSurvey(ctx, cfg, nil)
	if err != nil || len(p.Risks) != 1 || p.Risks[0].Summary != "from the account" {
		t.Errorf("survey: %+v %v", p, err)
	}
	if err := setupReport(ctx, cfg, nil); err != nil {
		t.Error(err)
	}
	if got := strings.Join(ran, ", "); got != "bot pair-confirmed, bot totp, bot unpair-setup, survey, patrol --daily" {
		t.Errorf("ran %q", got)
	}
	if es, _ := os.ReadDir(serviceState); len(es) != 0 {
		t.Errorf("setup wrote %v itself", es)
	}
	runAsService = func(context.Context, io.Reader, io.Writer, ...string) error { return errors.New("exit status 1") }
	if _, err := setupSurvey(ctx, cfg, nil); err == nil {
		t.Error("a failed survey was taken")
	}
	// The account could not unpair: said, and setup does not do it as root instead.
	orcWrite(t, bot, was)
	if _, err := setupUnpair(ctx, cfg); err == nil {
		t.Error("an account that was not unpaired is not said")
	}
	if b, _ := os.ReadFile(bot); string(b) != was {
		t.Errorf("setup wrote bot.json itself: %s", b)
	}
	if es, _ := os.ReadDir(serviceState); len(es) != 1 {
		t.Errorf("setup wrote %v itself", es)
	}
}

// `shentu bot unpair` typed by root, the command said where the account
// could not unpair, first gives the account Shentu's files root owns. No
// other command does; and what could not be given does not stop it.
func TestRepairForUnpair(t *testing.T) {
	withOpenRCFiles(t)
	if os.Geteuid() == 0 {
		t.Skip("run as root: it would become the account")
	}
	t.Setenv(confinedEnv, "")
	orcWrite(t, pid1Comm, "openrc-init\n")
	prevID, prevGive, prevRun := geteuid, giveFiles, openrcRun
	t.Cleanup(func() { geteuid, giveFiles, openrcRun = prevID, prevGive, prevRun })
	geteuid = func() int { return 0 }
	openrcRun = func(_ context.Context, _, name string, args ...string) ([]byte, error) {
		t.Errorf("ran %s %q", name, args)
		return nil, nil
	}
	n := 0
	var giveErr error
	giveFiles = func(dir string, known func(string) bool, from, uid, gid int) ([]string, error) {
		n++
		if dir != serviceState || from != 0 || uid != os.Getuid() || gid != os.Getgid() || !known("bot.lock") || known("mine.txt") {
			t.Errorf("gave %s from %d to %d:%d", dir, from, uid, gid)
		}
		return []string{"bot.lock"}, giveErr
	}
	// run says whether the command went on to become the account: this
	// process is not root, so confineExec refuses there.
	run := func(args ...string) (given int, out string) {
		t.Helper()
		n = 0
		out = stdoutOf(t, func() {
			if _, err := confineFirst(args); err == nil || !strings.Contains(err.Error(), "is run as root") {
				t.Errorf("%q did not go on as the account: %v", args, err)
			}
		})
		return n, out
	}
	if k, out := run("bot", "unpair"); k != 1 || !strings.Contains(out, "Repaired "+serviceState) || !strings.Contains(out, "bot.lock") {
		t.Errorf("bot unpair: given %d times, said %q", k, out)
	}
	for _, args := range [][]string{{"--confine", "bot", "unpair"}, {"bot", "unpair-setup"}, {"bot"}, {"bot", "status"}, {"bot", "unpair", "x"}, {"patrol"}} {
		if k, _ := run(args...); k != 0 {
			t.Errorf("%q gave files", args)
		}
	}
	giveErr = errors.New("no space left")
	if k, _ := run("bot", "unpair"); k != 1 {
		t.Errorf("given %d times", k)
	}
	giveErr = nil
	// An account Shentu would not make its own is given nothing.
	orcWrite(t, passwdFile, "shentu:x:"+strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid())+"::/var/lib/shentu:/bin/sh\n")
	if k, _ := run("bot", "unpair"); k != 0 {
		t.Error("files given to an account that can log in")
	}
}

// The process of the services' account unpairs: bot.json stays that
// account's and closed to others, and says no account.
func TestUnpairAsService(t *testing.T) {
	withOpenRCFiles(t)
	orcWrite(t, pid1Comm, "openrc-init\n")
	if os.Geteuid() == 0 {
		t.Skip("run as root: the folder is root's")
	}
	cfg := &Config{StateDir: serviceState}
	if err := withBotState(serviceState, func(s *botState) error {
		s.UserID, s.ChatID, s.UserName, s.TOTPSecret = 7, 7, "@a", "x"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	prev := runAsService
	t.Cleanup(func() { runAsService = prev })
	hostenv.Confined = true // as that process is
	runAsService = func(ctx context.Context, _ io.Reader, stdout io.Writer, args ...string) error {
		out := stdoutOf(t, func() {
			if err := botCommand(ctx, cfg, nil, args[1:]); err != nil {
				t.Error(err)
			}
		})
		io.WriteString(stdout, out)
		return nil
	}
	if who, err := setupUnpair(context.Background(), cfg); err != nil || who != "@a (id 7)" {
		t.Errorf("whose pairing it was: %q %v", who, err)
	}
	uid, _, err := lookupServiceUser()
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(serviceState, "bot.json"))
	if err != nil || fi.Mode() != 0o600 || int(fi.Sys().(*syscall.Stat_t).Uid) != uid {
		t.Errorf("bot.json: %v %v, want the services' account's, 0600", fi, err)
	}
	var st botState
	withBotState(serviceState, func(s *botState) error { st = *s; return nil })
	if st.UserID != 0 || st.ChatID != 0 || st.TOTPSecret != "" {
		t.Errorf("still paired with %d in chat %d, code app kept %v", st.UserID, st.ChatID, st.TOTPSecret != "")
	}
}

// iptables-legacy's lock file is there before the account is taken on: made
// when it is not, never through a link.
func TestMakeXtablesLock(t *testing.T) {
	d := withOpenRCFiles(t)
	makeXtablesLock()
	if fi, err := os.Lstat(xtablesLock); err != nil || fi.Mode() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	makeXtablesLock() // there already
	xtablesLock = filepath.Join(d, "linked.lock")
	if err := os.Symlink(filepath.Join(d, "made"), xtablesLock); err != nil {
		t.Fatal(err)
	}
	makeXtablesLock()
	if _, err := os.Lstat(filepath.Join(d, "made")); err == nil {
		t.Error("made through a link")
	}
}

// Root where the folder is the services': it does not write there, reads
// log.jsonl only when it is a regular file, and types no command as
// itself, also after the shentu account was deleted (the owner is a bare
// uid then).
func TestRootAtServices(t *testing.T) {
	withOpenRCFiles(t)
	if os.Geteuid() == 0 {
		t.Skip("run as root: the folder is root's")
	}
	t.Setenv(confinedEnv, "")
	prev := geteuid
	t.Cleanup(func() { geteuid = prev })
	geteuid = func() int { return 0 }
	var logged []string
	prevLog := toSyslog
	t.Cleanup(func() { toSyslog = prevLog })
	toSyslog = func(s string) { logged = append(logged, s) }
	if err := ensureStateDir(serviceState); err != nil || rootAtServices(serviceState) {
		t.Fatalf("not an OpenRC host: %v", err)
	}
	orcWrite(t, pid1Comm, "openrc-init\n")
	refused := func(when string) {
		t.Helper()
		if err := ensureStateDir(serviceState); err == nil || !strings.Contains(err.Error(), "not root's") {
			t.Errorf("%s: %v", when, err)
		}
		if err := withBotState(serviceState, func(*botState) error { return nil }); err == nil {
			t.Errorf("%s: bot.json written", when)
		}
		if _, err := confineFirst([]string{"patrol"}); err == nil {
			t.Errorf("%s: patrol ran as root", when)
		}
		if args, err := confineFirst([]string{"budget"}); err != nil || len(args) != 1 {
			t.Errorf("%s: budget: %v %v", when, args, err)
		}
	}
	refused("the account's")
	orcWrite(t, passwdFile, "root:x:0:0:root:/root:/bin/sh\n")
	refused("the account deleted")
	if len(logged) != 1 || !strings.Contains(logged[0], "did not run") || !strings.Contains(logged[0], "schedule of your own") {
		t.Errorf("the patrol of a schedule of one's own did not say so in the system log: %q", logged)
	}
	// A state_dir elsewhere is not the services', whoever owns it.
	other := t.TempDir()
	if err := ensureStateDir(other); err != nil || rootAtServices(other) {
		t.Errorf("a state_dir elsewhere: %v", err)
	}
	// The services' folder by another path is.
	alias := filepath.Join(other, "alias")
	if err := os.Symlink(serviceState, alias); err != nil {
		t.Fatal(err)
	}
	if !rootAtServices(alias) {
		t.Error("a link to the services' folder")
	}
	if es, _ := os.ReadDir(serviceState); len(es) != 0 {
		t.Errorf("root wrote %v", es)
	}
	if rootAtServices(filepath.Join(serviceState, "none")) {
		t.Error("no folder yet")
	}

	log := filepath.Join(serviceState, "log.jsonl")
	if err := syscall.Mkfifo(log, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, _, err := monthUsageStrict(serviceState, time.Now())
		usageSummary(serviceState, time.Now())
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO for log.jsonl was read as no use")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("budget waits on a FIFO")
	}
	// budget says it is not known, and why: not 0 used, 100%.
	cfg := &Config{StateDir: serviceState}
	cfg.Budget.MonthlyTokens = 1000
	for _, zh := range []bool{false, true} {
		if l := budgetLine(cfg, time.Now(), zh); !strings.Contains(l, "not a regular file") || strings.Contains(l, "100%") || strings.Contains(l, "0 /") {
			t.Errorf("%q", l)
		}
	}
}

func TestQuotedNames(t *testing.T) {
	if got := quotedNames([]string{"log.jsonl", "reports/a\x1b]0;x\a", "c"}, 2); got != `"log.jsonl", "reports/a\x1b]0;x\a", and 1 more` {
		t.Errorf("%s", got)
	}
}
