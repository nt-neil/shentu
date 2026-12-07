package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nt-neil/shentu/tools"
)

// On FreeBSD cron runs the patrol every 30 minutes and the daily report at
// 09:00, and rc.d runs the bot under daemon(8), restarted 30 seconds after
// it ends; -f points daemon's own output at /dev/null, so it holds no
// caller's pipe open, and -H reopens bot.log on the SIGHUP newsyslog sends
// after rotating it (without -H daemon ignores SIGHUP and goes on writing
// the old file, renamed and then removed). Everything goes in /usr/local/etc, the place for software not
// in the base system; of the system's settings only /etc/rc.conf changes
// (shentu_bot_enable, written and removed with sysrc).

const freebsdShentu = "/usr/local/shentu/bin/shentu"

// Where the service's files go; tests point them elsewhere.
var (
	bsdCronFile    = "/usr/local/etc/cron.d/shentu"
	bsdRcScript    = "/usr/local/etc/rc.d/shentu_bot"
	bsdLogDir      = "/var/log/shentu"
	bsdNewsyslog   = "/usr/local/etc/newsyslog.conf.d/shentu.conf"
	bsdServiceExe  = os.Executable
	bsdServiceRoot = privileged
	bsdRun         = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		// A child that keeps the output open (daemon(8) without -f) must
		// not hang install: the pipe is closed 10 seconds after it exits.
		cmd.WaitDelay = 10 * time.Second
		return cmd.CombinedOutput()
	}
)

const bsdServiceUsage = "usage: sudo " + freebsdShentu + " service install|uninstall|start|stop|status [--bot|--pf]"

func serviceCommand(ctx context.Context, _ *Config, _ *tools.Env, args []string) error {
	bot, pf := false, false
	if len(args) == 2 && args[1] == "--bot" {
		bot, args = true, args[:1]
	} else if len(args) == 2 && args[1] == "--pf" && (args[0] == "install" || args[0] == "uninstall" || args[0] == "status") {
		pf, args = true, args[:1]
	}
	if len(args) != 1 {
		return errors.New(bsdServiceUsage)
	}
	if args[0] == "status" && pf {
		fmt.Println(bsdPfStatus())
		return nil
	}
	if args[0] == "status" {
		fmt.Println(bsdStatus(ctx, bot))
		return nil
	}
	if !bsdServiceRoot() {
		return errors.New("shentu service " + args[0] + " changes cron and rc.d; run it as root")
	}
	switch {
	case args[0] == "install" && pf:
		return installBSDPf(ctx)
	case args[0] == "uninstall" && pf:
		return uninstallBSDPf(ctx)
	case args[0] == "install" && bot:
		return installBSDBot(ctx)
	case args[0] == "install":
		return installBSDPatrol()
	case args[0] == "uninstall" && bot:
		return uninstallBSDBot(ctx)
	case args[0] == "uninstall":
		return uninstallBSDPatrol(ctx)
	case (args[0] == "start" || args[0] == "stop") && bot:
		if _, err := os.Lstat(bsdRcScript); err != nil {
			return errors.New("the bot is not installed: " + freebsdShentu + " service install --bot")
		}
		if out, err := bsdRun(ctx, "/usr/sbin/service", "shentu_bot", args[0]); err != nil {
			return fmt.Errorf("service shentu_bot %s: %v %s", args[0], err, strings.TrimSpace(string(out)))
		}
		return nil
	case args[0] == "start" || args[0] == "stop":
		return errors.New("cron runs the patrol while it is installed: " + freebsdShentu + " service install|uninstall")
	}
	return errors.New(bsdServiceUsage)
}

// bsdExe is the binary cron and rc.d will run as root: it and every folder
// above it must be root's alone.
func bsdExe() (string, error) {
	exe, err := bsdServiceExe()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return "", err
	}
	if err := trustedBinary(exe); err != nil {
		return "", fmt.Errorf("cron and rc.d would run %s as root, but %v; put Shentu in %s (root's alone) and run that one", exe, err, filepath.Dir(freebsdShentu))
	}
	return exe, nil
}

// shQuote quotes s for sh.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// bsdCronText is the cron.d file: root runs the patrol and the daily
// report, writing root-only logs.
func bsdCronText(exe string) string {
	run := func(args, log string) string {
		return "umask 077; exec " + shQuote(exe) + " " + args + " >> " + shQuote(filepath.Join(bsdLogDir, log)) + " 2>&1"
	}
	return "# Shentu's patrol and daily report (shentu service install)\n" +
		"*/30\t*\t*\t*\t*\troot\t" + run("patrol", "patrol.log") + "\n" +
		"0\t9\t*\t*\t*\troot\t" + run("patrol --daily", "daily.log") + "\n"
}

// bsdRcText is the rc.d script: daemon(8) runs the bot and starts it again
// 30 seconds after it ends; its output goes to a root-only log.
func bsdRcText(exe string) string {
	return `#!/bin/sh
# Shentu's Telegram bot (shentu service install --bot)

# PROVIDE: shentu_bot
# REQUIRE: LOGIN NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name=shentu_bot
rcvar=shentu_bot_enable
load_rc_config $name
: ${shentu_bot_enable:="NO"}

pidfile=/var/run/shentu_bot.pid
procname=/usr/sbin/daemon
command=/usr/sbin/daemon
command_args="-f -H -r -R 30 -P ${pidfile} -m 3 -o ` + shQuote(filepath.Join(bsdLogDir, "bot.log")) + ` ` + shQuote(exe) + ` bot"
umask 077

run_rc_command "$1"
`
}

// bsdNewsyslogText rotates the logs at 1 MB, five kept, compressed; the
// bot's daemon(8), started with -H, reopens its log on SIGHUP.
const bsdNewsyslogText = "# Shentu's logs (shentu service install)\n" +
	"/var/log/shentu/patrol.log\troot:wheel\t600\t5\t1024\t*\tNJ\n" +
	"/var/log/shentu/daily.log\troot:wheel\t600\t5\t1024\t*\tNJ\n" +
	"/var/log/shentu/bot.log\troot:wheel\t600\t5\t1024\t*\tJ\t/var/run/shentu_bot.pid\t1\n"

// bsdPrepare makes the root-only log folder and the newsyslog file.
func bsdPrepare() error {
	if err := bsdLogFolder(); err != nil {
		return err
	}
	return writeBSDFile(bsdNewsyslog, []byte(bsdNewsyslogText), 0o644)
}

// bsdLogFolder makes the root-only log folder, which also keeps the
// service's notes (.made-folders, .pf-state).
func bsdLogFolder() error {
	if err := os.MkdirAll(bsdLogDir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(bsdLogDir); err != nil || !fi.IsDir() {
		return fmt.Errorf("refusing %s: a link or not a folder", bsdLogDir)
	}
	return os.Chmod(bsdLogDir, 0o700)
}

// bsdMadeDirs lists, one per line, the folders install made because they
// were missing; uninstall removes only those, and only when empty. It is
// kept with the logs, which stay.
func bsdMadeDirs() string { return filepath.Join(bsdLogDir, ".made-folders") }

// bsdOwnDirs are the only folders install may make and uninstall may
// remove: the three under /usr/local/etc holding its files. A line naming
// any other folder is ignored (S-393-4): the list sits beside the logs,
// root's alone, but it is no authority on what else to delete.
func bsdOwnDirs() []string {
	return []string{filepath.Dir(bsdCronFile), filepath.Dir(bsdRcScript), filepath.Dir(bsdNewsyslog)}
}

func readMadeDirs() []string {
	b, _ := os.ReadFile(bsdMadeDirs())
	return slices.DeleteFunc(strings.Fields(string(b)), func(d string) bool { return !slices.Contains(bsdOwnDirs(), d) })
}

func writeMadeDirs(dirs []string) error {
	if len(dirs) == 0 {
		if err := os.Remove(bsdMadeDirs()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeRootFile(bsdMadeDirs(), []byte(strings.Join(dirs, "\n")+"\n"))
}

// writeBSDFile writes p (root's, mode), making its folder if missing and
// noting each folder made.
func writeBSDFile(p string, b []byte, mode os.FileMode) error {
	var missing []string
	if d := filepath.Dir(p); slices.Contains(bsdOwnDirs(), d) {
		if _, err := os.Lstat(d); err != nil {
			missing = append(missing, d)
		}
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	if len(missing) > 0 {
		made := readMadeDirs()
		for _, d := range missing {
			if !slices.Contains(made, d) {
				made = append(made, d)
			}
		}
		if err := writeMadeDirs(made); err != nil {
			return err
		}
	}
	if err := writeRootFile(p, b); err != nil {
		return err
	}
	return os.Chmod(p, mode)
}

func installBSDPatrol() error {
	exe, err := bsdExe()
	if err != nil {
		return err
	}
	if err := bsdPrepare(); err != nil {
		return err
	}
	return writeBSDFile(bsdCronFile, []byte(bsdCronText(exe)), 0o644) // cron reads it within a minute
}

func installBSDBot(ctx context.Context) error {
	exe, err := bsdExe()
	if err != nil {
		return err
	}
	if err := bsdPrepare(); err != nil {
		return err
	}
	if err := writeBSDFile(bsdRcScript, []byte(bsdRcText(exe)), 0o555); err != nil {
		return err
	}
	if out, err := bsdRun(ctx, "/usr/sbin/sysrc", "shentu_bot_enable=YES"); err != nil {
		return fmt.Errorf("sysrc: %v %s", err, strings.TrimSpace(string(out)))
	}
	bsdRun(ctx, "/usr/sbin/service", "shentu_bot", "stop") // a reinstall runs the binary now in place
	if out, err := bsdRun(ctx, "/usr/sbin/service", "shentu_bot", "start"); err != nil {
		return fmt.Errorf("service shentu_bot start: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func uninstallBSDPatrol(ctx context.Context) error {
	// The patrol ends blocks past their end: without it pf's would stay,
	// so pf goes back as it was too.
	// Its failing does not keep the patrol: cron goes all the same, and
	// the error is told at the end (N-396-2).
	pfErr := uninstallBSDPf(ctx)
	if err := removeBSDFile(bsdCronFile); err != nil {
		return errors.Join(pfErr, err)
	}
	return errors.Join(pfErr, bsdCleanup())
}

func uninstallBSDBot(ctx context.Context) error {
	if _, err := os.Lstat(bsdRcScript); err == nil {
		bsdRun(ctx, "/usr/sbin/service", "shentu_bot", "onestop")
	}
	if out, err := bsdRun(ctx, "/usr/sbin/sysrc", "-ix", "shentu_bot_enable"); err != nil {
		return fmt.Errorf("sysrc -x: %v %s", err, strings.TrimSpace(string(out)))
	}
	if err := removeBSDFile(bsdRcScript); err != nil {
		return err
	}
	return bsdCleanup()
}

// removeBSDFile removes p, and its folders install made, when left empty;
// a folder that was there before install stays (S-393-2). Logs, state and
// settings stay.
func removeBSDFile(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	made := readMadeDirs()
	if d := filepath.Dir(p); slices.Contains(made, d) && os.Remove(d) == nil { // only an empty folder goes
		made = slices.DeleteFunc(made, func(x string) bool { return x == d })
	}
	return writeMadeDirs(made)
}

// bsdCleanup removes the newsyslog file with the last of Shentu's jobs.
func bsdCleanup() error {
	for _, p := range []string{bsdCronFile, bsdRcScript} {
		if _, err := os.Lstat(p); err == nil {
			return nil
		}
	}
	return removeBSDFile(bsdNewsyslog)
}

func bsdStatus(ctx context.Context, bot bool) string {
	if !bot {
		if _, err := os.Lstat(bsdCronFile); err != nil {
			return "patrol: not installed"
		}
		return "patrol: installed (" + bsdCronFile + ": every 30 minutes, daily report at 09:00)"
	}
	if _, err := os.Lstat(bsdRcScript); err != nil {
		return "bot: not installed"
	}
	out, _ := bsdRun(ctx, "/usr/sbin/service", "shentu_bot", "status")
	return "bot: installed, " + strings.TrimSpace(string(out))
}
