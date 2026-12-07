package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// bsdFiles points the service's files at a temporary folder and records
// the commands it runs.
func bsdFiles(t *testing.T) (dir string, ran *[]string) {
	t.Helper()
	dir = t.TempDir()
	old := []string{bsdCronFile, bsdRcScript, bsdLogDir, bsdNewsyslog}
	bsdCronFile = filepath.Join(dir, "etc/cron.d/shentu")
	bsdRcScript = filepath.Join(dir, "etc/rc.d/shentu_bot")
	bsdLogDir = filepath.Join(dir, "log/shentu")
	bsdNewsyslog = filepath.Join(dir, "etc/newsyslog.conf.d/shentu.conf")
	oldExe, oldRoot, oldRun := bsdServiceExe, bsdServiceRoot, bsdRun
	bsdServiceExe = func() (string, error) { return "/bin/ls", nil } // root's alone
	bsdServiceRoot = func() bool { return true }
	var calls []string
	bsdRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		return nil, nil
	}
	t.Cleanup(func() {
		bsdCronFile, bsdRcScript, bsdLogDir, bsdNewsyslog = old[0], old[1], old[2], old[3]
		bsdServiceExe, bsdServiceRoot, bsdRun = oldExe, oldRoot, oldRun
	})
	return dir, &calls
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// F3: install writes cron's file, the rc.d script and newsyslog's file,
// root-only logs; rc.conf only through sysrc; uninstall leaves nothing
// but the logs.
func TestFreeBSDServiceInstallUninstall(t *testing.T) {
	dir, ran := bsdFiles(t)
	ctx := context.Background()
	if err := serviceCommand(ctx, nil, nil, []string{"install"}); err != nil {
		t.Fatal(err)
	}
	cron, _ := os.ReadFile(bsdCronFile)
	for _, want := range []string{"*/30\t*\t*\t*\t*\troot\tumask 077; exec '/bin/ls' patrol >> '" + bsdLogDir + "/patrol.log' 2>&1",
		"0\t9\t*\t*\t*\troot\tumask 077; exec '/bin/ls' patrol --daily >> '" + bsdLogDir + "/daily.log' 2>&1"} {
		if !strings.Contains(string(cron), want+"\n") {
			t.Errorf("cron.d file lacks %q:\n%s", want, cron)
		}
	}
	if m := mode(t, bsdCronFile); m != 0o644 {
		t.Errorf("cron.d file mode %v", m)
	}
	if m := mode(t, bsdLogDir); m != 0o700 {
		t.Errorf("log folder mode %v", m)
	}
	if err := serviceCommand(ctx, nil, nil, []string{"install", "--bot"}); err != nil {
		t.Fatal(err)
	}
	rc, _ := os.ReadFile(bsdRcScript)
	if !strings.Contains(string(rc), `command_args="-f -H -r -R 30 -P ${pidfile} -m 3 -o '`+bsdLogDir+`/bot.log' '/bin/ls' bot"`) || !strings.Contains(string(rc), "umask 077\n") {
		t.Errorf("rc.d script:\n%s", rc)
	}
	if m := mode(t, bsdRcScript); m != 0o555 {
		t.Errorf("rc.d script mode %v", m)
	}
	if got := strings.Join(*ran, "|"); got != "/usr/sbin/sysrc shentu_bot_enable=YES|/usr/sbin/service shentu_bot stop|/usr/sbin/service shentu_bot start" {
		t.Errorf("install --bot ran %q", got)
	}
	*ran = nil
	if err := serviceCommand(ctx, nil, nil, []string{"uninstall", "--bot"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*ran, "|"); got != "/usr/sbin/service shentu_bot onestop|/usr/sbin/sysrc -ix shentu_bot_enable" {
		t.Errorf("uninstall --bot ran %q", got)
	}
	if _, err := os.Lstat(bsdNewsyslog); err != nil {
		t.Errorf("newsyslog file gone while the patrol is installed: %v", err)
	}
	if err := serviceCommand(ctx, nil, nil, []string{"uninstall"}); err != nil {
		t.Fatal(err)
	}
	var left []string
	filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && p != dir {
			left = append(left, strings.TrimPrefix(p, dir+"/"))
		}
		return nil
	})
	if strings.Join(left, " ") != "etc log log/shentu" { // logs stay, as on macOS; etc (the test's /usr/local/etc) is not one of the three
		t.Errorf("left after uninstall: %v", left)
	}
}

// A binary a user could replace is refused: cron and rc.d run it as root.
func TestFreeBSDServiceUntrustedBinary(t *testing.T) {
	_, ran := bsdFiles(t)
	exe := filepath.Join(t.TempDir(), "shentu")
	os.WriteFile(exe, []byte("x"), 0o777)
	bsdServiceExe = func() (string, error) { return exe, nil }
	for _, args := range [][]string{{"install"}, {"install", "--bot"}} {
		if err := serviceCommand(context.Background(), nil, nil, args); err == nil || !strings.Contains(err.Error(), "as root") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if _, err := os.Lstat(bsdCronFile); err == nil || len(*ran) > 0 {
		t.Errorf("installed anyway: %v", *ran)
	}
}

// Not root: refused before anything is written.
func TestFreeBSDServiceNeedsRoot(t *testing.T) {
	bsdFiles(t)
	bsdServiceRoot = func() bool { return false }
	if err := serviceCommand(context.Background(), nil, nil, []string{"install"}); err == nil || !strings.Contains(err.Error(), "as root") {
		t.Errorf("not root: %v", err)
	}
	if _, err := os.Lstat(bsdCronFile); err == nil {
		t.Errorf("installed anyway")
	}
}

// S-393-2: a folder that was there before install, empty, stays after
// uninstall; only those install made go.
func TestFreeBSDServiceKeepsFoldersThatWere(t *testing.T) {
	dir, _ := bsdFiles(t)
	ctx := context.Background()
	for _, d := range []string{"etc/cron.d", "etc/rc.d"} { // newsyslog.conf.d missing
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"install"}, {"install", "--bot"}, {"uninstall", "--bot"}, {"uninstall"}} {
		if err := serviceCommand(ctx, nil, nil, args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	var left []string
	filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && p != dir {
			left = append(left, strings.TrimPrefix(p, dir+"/"))
		}
		return nil
	})
	if got := strings.Join(left, " "); got != "etc etc/cron.d etc/rc.d log log/shentu" {
		t.Errorf("left after uninstall: %s", got)
	}
}

// S-393-4: .made-folders names only the three folders under
// /usr/local/etc; any other line in it is not removed.
func TestFreeBSDServiceMadeFoldersAllowlist(t *testing.T) {
	dir, _ := bsdFiles(t)
	ctx := context.Background()
	if err := serviceCommand(ctx, nil, nil, []string{"install"}); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(bsdMadeDirs())
	if err := os.WriteFile(bsdMadeDirs(), append(b, []byte(other+"\n"+filepath.Join(dir, "etc")+"\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := serviceCommand(ctx, nil, nil, []string{"uninstall"}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{other, filepath.Join(dir, "etc")} {
		if _, err := os.Lstat(d); err != nil {
			t.Errorf("%s removed: %v", d, err)
		}
	}
	if _, err := os.Lstat(filepath.Dir(bsdCronFile)); err == nil {
		t.Errorf("cron.d, made by install, left")
	}
}
