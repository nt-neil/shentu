//go:build darwin || freebsd || openbsd

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The system's lines of root's crontab on OpenBSD 7.9 (probe run
// 48430702633), part of them: Shentu's blocks go after, and out again.
const obsdRootCrontab = "#\nSHELL=/bin/sh\nPATH=/bin:/sbin:/usr/bin:/usr/sbin\nHOME=/var/log\n#\n" +
	"0\t*\t*\t*\t*\t/usr/bin/newsyslog\n30\t1\t*\t*\t*\t/bin/sh /etc/daily\n"

// obsdHost fakes crontab(1) and rcctl(8): root's crontab in memory, the
// commands run recorded.
type obsdHost struct {
	crontab string
	ran     []string
	fail    map[string]bool // a command (name and args) that fails
}

func obsdFake(t *testing.T, h *obsdHost) {
	t.Helper()
	old, oldExe, oldRoot, oldRun, oldTok, oldPf := obsdRcScript, obsdServiceExe, obsdServiceRoot, obsdRun, obsdHasToken, obsdPfState
	obsdHasToken = func(*Config) bool { return true }
	obsdPfState = filepath.Join(t.TempDir(), "shentu-pf.json") // none: pf not installed
	obsdRcScript = filepath.Join(t.TempDir(), "shentu_bot")
	obsdServiceExe = func() (string, error) { return "/bin/ls", nil } // root's alone
	obsdServiceRoot = func() bool { return true }
	obsdRun = func(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
		c := strings.Join(append([]string{name}, args...), " ")
		h.ran = append(h.ran, c)
		if h.fail[c] {
			return []byte("failed"), errors.New("exit status 1")
		}
		switch c {
		case "/usr/bin/crontab -l -u root":
			return []byte(h.crontab), nil
		case "/usr/bin/crontab -u root -":
			h.crontab = stdin
		}
		return nil, nil
	}
	t.Cleanup(func() {
		obsdRcScript, obsdServiceExe, obsdServiceRoot, obsdRun, obsdHasToken, obsdPfState = old, oldExe, oldRoot, oldRun, oldTok, oldPf
	})
}

// O3a: install puts the patrol's and the bot's lines in root's crontab
// between Shentu's markers and the bot's script in rc.d (rcctl enables and
// starts it); uninstall leaves the crontab byte for byte as it was.
func TestOpenBSDServiceInstallUninstall(t *testing.T) {
	h := &obsdHost{crontab: obsdRootCrontab}
	obsdFake(t, h)
	ctx := context.Background()
	for _, args := range [][]string{{"install"}, {"install", "--bot"}, {"install"}} { // a second install replaces, never adds
		if err := obsdService(ctx, nil, args); err != nil {
			t.Fatal(args, err)
		}
	}
	if !strings.HasPrefix(h.crontab, obsdRootCrontab) || strings.Count(h.crontab, "/bin/ls' patrol --daily") != 1 {
		t.Errorf("crontab:\n%s", h.crontab)
	}
	for _, want := range []string{
		"# BEGIN shentu patrol (shentu service install)\n*/30\t*\t*\t*\t*\t'/bin/ls' patrol 2>&1 | /usr/bin/logger -p daemon.info -t shentu_patrol\n" +
			"0\t9\t*\t*\t*\t'/bin/ls' patrol --daily 2>&1 | /usr/bin/logger -p daemon.info -t shentu_daily\n# END shentu patrol\n",
		"# BEGIN shentu bot (shentu service install)\n*/5\t*\t*\t*\t*\t/usr/sbin/rcctl check shentu_bot >/dev/null 2>&1 || /usr/sbin/rcctl start shentu_bot 2>&1 | /usr/bin/logger -p daemon.info -t shentu_bot\n# END shentu bot\n",
	} {
		if !strings.Contains(h.crontab, want) {
			t.Errorf("crontab lacks\n%s\nin\n%s", want, h.crontab)
		}
	}
	rc, err := os.ReadFile(obsdRcScript)
	if err != nil || !strings.Contains(string(rc), "daemon='/bin/ls'\ndaemon_flags=\"bot\"\ndaemon_logger=\"daemon.info\"\n\n. /etc/rc.d/rc.subr\n\nrc_bg=YES\n") {
		t.Errorf("rc.d script %v:\n%s", err, rc)
	}
	if fi, _ := os.Lstat(obsdRcScript); fi == nil || fi.Mode().Perm() != 0o555 {
		t.Errorf("rc.d script mode %v", fi)
	}
	if got := strings.Join(h.ran, "\n"); !strings.Contains(got, "/usr/sbin/rcctl enable shentu_bot\n/usr/sbin/rcctl stop shentu_bot\n") ||
		!strings.Contains(got, "/usr/bin/crontab -u root -\n/usr/sbin/rcctl start shentu_bot") {
		t.Errorf("ran:\n%s", got)
	}

	// stop takes cron's bot lines out (they would start it again); start
	// puts them back
	h.ran = nil
	if err := obsdService(ctx, nil, []string{"stop", "--bot"}); err != nil || strings.Contains(h.crontab, blockBegin("bot")) {
		t.Errorf("stop: %v\n%s", err, h.crontab)
	}
	if got := strings.Join(h.ran, "\n"); !strings.HasSuffix(got, "/usr/bin/crontab -u root -\n/usr/sbin/rcctl stop shentu_bot") { // S-442-1
		t.Errorf("stop ran:\n%s", got)
	}
	if err := obsdService(ctx, nil, []string{"start", "--bot"}); err != nil || !strings.Contains(h.crontab, blockBegin("bot")) {
		t.Errorf("start: %v\n%s", err, h.crontab)
	}

	h.ran = nil
	for _, args := range [][]string{{"uninstall", "--bot"}, {"uninstall"}, {"uninstall"}} {
		if err := obsdService(ctx, nil, args); err != nil {
			t.Fatal(args, err)
		}
	}
	if h.crontab != obsdRootCrontab {
		t.Errorf("crontab not as it was:\n%q", h.crontab)
	}
	if _, err := os.Lstat(obsdRcScript); err == nil {
		t.Error("rc.d script left")
	}
	// the bot's crontab lines go before rcctl stops it, or they would start it again
	if got := strings.Join(h.ran, "\n"); !strings.Contains(got, "/usr/bin/crontab -u root -\n/usr/sbin/rcctl stop shentu_bot\n/usr/sbin/rcctl disable shentu_bot") {
		t.Errorf("uninstall ran:\n%s", got)
	}
}

// Fail closed: Shentu's markers out of order, twice or half there are
// refused and the crontab left alone; crontab -l failing is said, and is
// never taken as an empty crontab (except "no crontab for root").
func TestOpenBSDServiceCrontabRefused(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct{ name, crontab, want string }{
		{"begin only", obsdRootCrontab + blockBegin("patrol") + "\n* * * * * x\n", "out of order or only one"},
		{"end only", obsdRootCrontab + blockEnd("patrol") + "\n", "out of order or only one"},
		{"end before begin", obsdRootCrontab + blockEnd("patrol") + "\n" + blockBegin("patrol") + "\n", "out of order"},
		{"twice", obsdRootCrontab + strings.Repeat(blockBegin("patrol")+"\n"+blockEnd("patrol")+"\n", 2), "where they do not belong"},
		// N-442-1: the marker's words not as a whole line
		{"in a comment", obsdRootCrontab + "0\t1\t*\t*\t*\ta # " + blockBegin("patrol") + "\n0\t2\t*\t*\t*\tkeep\n" + blockEnd("patrol") + "\n0\t3\t*\t*\t*\tz\n", "where they do not belong"},
		{"after spaces", obsdRootCrontab + "  " + blockBegin("patrol") + "\nx\n  " + blockEnd("patrol") + "\n", "where they do not belong"},
		{"no final newline", obsdRootCrontab + blockBegin("patrol") + "\nx\n" + blockEnd("patrol"), "where they do not belong"},
	} {
		h := &obsdHost{crontab: c.crontab}
		obsdFake(t, h)
		if err := obsdService(ctx, nil, []string{"uninstall"}); err == nil || !strings.Contains(err.Error(), c.want) || h.crontab != c.crontab {
			t.Errorf("%s: %v, crontab changed: %v", c.name, err, h.crontab != c.crontab)
		}
	}
	h := &obsdHost{crontab: obsdRootCrontab, fail: map[string]bool{"/usr/bin/crontab -l -u root": true}}
	obsdFake(t, h)
	if err := obsdService(ctx, nil, []string{"install"}); err == nil || !strings.Contains(err.Error(), "crontab -l -u root") {
		t.Errorf("crontab -l failing: %v", err)
	}
	for _, r := range h.ran {
		if r == "/usr/bin/crontab -u root -" {
			t.Error("wrote root's crontab after failing to read it")
		}
	}
	// no crontab at all is an empty one
	h = &obsdHost{}
	obsdFake(t, h)
	obsdRun = func(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
		c := strings.Join(append([]string{name}, args...), " ")
		if c == "/usr/bin/crontab -l -u root" { // obsdExec puts standard error in the error
			return nil, errors.New("exit status 1 crontab: no crontab for root")
		}
		if c == "/usr/bin/crontab -u root -" {
			h.crontab = stdin
		}
		return nil, nil
	}
	if err := obsdService(ctx, nil, []string{"install"}); err != nil || !strings.HasPrefix(h.crontab, blockBegin("patrol")+"\n") {
		t.Errorf("no crontab: %v\n%s", err, h.crontab)
	}
}

// A crontab without a final newline gets one before Shentu's block; the
// block out, the newline stays (crontab -l always ends with one).
func TestWithBlock(t *testing.T) {
	got, err := withBlock("a\nb", "patrol", "x\n")
	if err != nil || got != "a\nb\n"+blockBegin("patrol")+"\nx\n"+blockEnd("patrol")+"\n" {
		t.Errorf("%v %q", err, got)
	}
	if back, err := withBlock(got, "patrol", ""); err != nil || back != "a\nb\n" {
		t.Errorf("%v %q", err, back)
	}
	// another block stays where it is
	two, _ := withBlock(got, "bot", "y\n")
	if back, _ := withBlock(two, "patrol", ""); back != "a\nb\n"+blockBegin("bot")+"\ny\n"+blockEnd("bot")+"\n" {
		t.Errorf("%q", back)
	}
}

// N-442-2: with no Telegram token, install --bot and start --bot neither
// put cron's lines in nor start the bot, and say how to start it.
func TestOpenBSDServiceNoToken(t *testing.T) {
	h := &obsdHost{crontab: obsdRootCrontab}
	obsdFake(t, h)
	obsdHasToken = func(*Config) bool { return false }
	ctx := context.Background()
	for _, args := range [][]string{{"install", "--bot"}, {"start", "--bot"}} {
		err := obsdService(ctx, nil, args)
		if err == nil || !strings.Contains(err.Error(), "service start --bot") || h.crontab != obsdRootCrontab {
			t.Errorf("%v: %v\n%s", args, err, h.crontab)
		}
	}
	for _, r := range h.ran {
		if r == "/usr/sbin/rcctl start shentu_bot" {
			t.Error("started with no token")
		}
	}
}

// S-442-3: the bot's cron lines that cannot be taken out stop uninstall
// there: the script and rc.conf stay, so the lines do not fail every 5
// minutes.
func TestOpenBSDServiceUninstallBotStops(t *testing.T) {
	h := &obsdHost{crontab: obsdRootCrontab}
	obsdFake(t, h)
	ctx := context.Background()
	if err := obsdService(ctx, nil, []string{"install", "--bot"}); err != nil {
		t.Fatal(err)
	}
	h.crontab += "  " + blockEnd("bot") + "\n" // spoiled by hand
	h.ran = nil
	if err := obsdService(ctx, nil, []string{"uninstall", "--bot"}); err == nil {
		t.Error("uninstall went on")
	}
	if _, err := os.Lstat(obsdRcScript); err != nil {
		t.Error("script removed:", err)
	}
	if len(h.ran) != 1 {
		t.Errorf("ran %v", h.ran)
	}
}

// S-442-2: what a command prints on its standard error is not read as its
// output (crontab -l's warnings never go back into root's crontab).
func TestOBSDExecStdoutOnly(t *testing.T) {
	out, err := obsdExec(context.Background(), "", "/bin/sh", "-c", "echo line; echo warning >&2")
	if err != nil || string(out) != "line\n" {
		t.Errorf("%v %q", err, out)
	}
	_, err = obsdExec(context.Background(), "", "/bin/sh", "-c", "echo no crontab for root >&2; exit 1")
	if err == nil || !strings.Contains(err.Error(), "no crontab for root") {
		t.Errorf("%v", err)
	}
}

// A bot that does not start keeps its crontab lines (cron tries again) and
// says where its output is.
func TestOpenBSDServiceBotNotStarted(t *testing.T) {
	h := &obsdHost{crontab: obsdRootCrontab, fail: map[string]bool{"/usr/sbin/rcctl start shentu_bot": true}}
	obsdFake(t, h)
	err := obsdService(context.Background(), nil, []string{"install", "--bot"})
	if err == nil || !strings.Contains(err.Error(), "/var/log/daemon") || !strings.Contains(h.crontab, blockBegin("bot")) {
		t.Errorf("%v\n%s", err, h.crontab)
	}
}

// Not root: nothing runs.
func TestOpenBSDServiceNeedsRoot(t *testing.T) {
	h := &obsdHost{crontab: obsdRootCrontab}
	obsdFake(t, h)
	obsdServiceRoot = func() bool { return false }
	if err := obsdService(context.Background(), nil, []string{"install"}); err == nil || len(h.ran) != 0 {
		t.Errorf("%v ran %v", err, h.ran)
	}
}
