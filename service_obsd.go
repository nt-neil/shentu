//go:build darwin || freebsd || openbsd

// OpenBSD's service (service_openbsd.go runs it); built on macOS and
// FreeBSD too, so its tests run there.

package main

import (
	"bytes"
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
)

// On OpenBSD (O3a) root's crontab runs the patrol every 30 minutes and the
// daily report at 09:00, and rc.d runs the bot (/etc/rc.d/shentu_bot,
// enabled and started with rcctl). OpenBSD has no cron.d: Shentu's lines
// sit in root's crontab between marker lines that are its alone, and
// uninstall takes out only those, leaving the crontab as it was (the
// system's own lines are there: newsyslog, daily, weekly, monthly). The
// output goes to syslog's daemon facility (/var/log/daemon, root:wheel 640,
// turned over by the system's newsyslog), as rc.subr's daemon_logger does
// for the bot: no log file or newsyslog line of Shentu's own. rc.d does not
// start again a bot that ends, so the bot's own crontab lines do, within 5
// minutes; so the bot is stopped with shentu service stop --bot, which takes
// those lines out first (rcctl stop alone is undone within 5 minutes), and
// with no Telegram token set those lines are not put in at all. Formats taken from OpenBSD 7.8 and 7.9 VMs (.agent-team probes
// bsd-openbsd-o3a, run 48430702633).

const openbsdShentu = "/usr/local/shentu/bin/shentu"

// Where the service's files are and what it runs; tests replace them.
var (
	obsdRcScript    = "/etc/rc.d/shentu_bot"
	obsdServiceExe  = os.Executable
	obsdServiceRoot = privileged
	obsdHasToken    = func(cfg *Config) bool { return cfg != nil && botToken(cfg) != "" }
	obsdRun         = obsdExec
)

// obsdExec runs name and returns its standard output alone: what crontab
// -l prints on its standard error is never read as part of root's crontab
// (S-442-2); it goes in the error when name fails.
func obsdExec(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.Output()
	if err != nil {
		err = fmt.Errorf("%v %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, err
}

const obsdServiceUsage = "usage: doas " + openbsdShentu + " service install|uninstall|start|stop|status [--bot]\n       doas " + openbsdShentu + " service install|uninstall|status --pf"

// obsdService is shentu service on OpenBSD.
func obsdService(ctx context.Context, cfg *Config, args []string) error {
	bot, pf := false, false
	if len(args) == 2 && args[1] == "--bot" {
		bot, args = true, args[:1]
	} else if len(args) == 2 && args[1] == "--pf" {
		pf, args = true, args[:1]
	}
	if len(args) != 1 {
		return errors.New(obsdServiceUsage)
	}
	if args[0] == "status" && pf {
		fmt.Println(obsdPfStatus())
		return nil
	}
	if args[0] == "status" {
		fmt.Println(obsdStatus(ctx, bot))
		return nil
	}
	if !obsdServiceRoot() && pf {
		return errors.New("shentu service " + args[0] + " --pf changes /etc/pf.conf and pf's rules; run it as root")
	}
	if !obsdServiceRoot() {
		return errors.New("shentu service " + args[0] + " changes root's crontab and rc.d; run it as root")
	}
	switch {
	case args[0] == "install" && pf:
		return installOBSDPf(ctx)
	case args[0] == "uninstall" && pf:
		return uninstallOBSDPf(ctx)
	case pf:
		return errors.New(obsdServiceUsage)
	case args[0] == "install" && bot:
		return installOBSDBot(ctx, cfg)
	case args[0] == "install":
		return installOBSDPatrol(ctx)
	case args[0] == "uninstall" && bot:
		return uninstallOBSDBot(ctx)
	case args[0] == "uninstall": // the patrol ends pf's blocks: they go with it
		return errors.Join(obsdSetBlock(ctx, "patrol", ""), uninstallOBSDPf(ctx))
	case (args[0] == "start" || args[0] == "stop") && bot:
		if _, err := os.Lstat(obsdRcScript); err != nil {
			return errors.New("the bot is not installed: " + openbsdShentu + " service install --bot")
		}
		if args[0] == "stop" { // cron's lines go first, or they would start it again
			if err := obsdSetBlock(ctx, "bot", ""); err != nil {
				return err
			}
			return obsdRcctl(ctx, "stop", "shentu_bot")
		}
		return obsdStartBot(ctx, cfg)
	case args[0] == "start" || args[0] == "stop":
		return errors.New("cron runs the patrol while it is installed: " + openbsdShentu + " service install|uninstall")
	}
	return errors.New(obsdServiceUsage)
}

// obsdExe is the binary cron and rc.d will run as root: it and every
// folder above it must be root's alone.
func obsdExe() (string, error) {
	exe, err := obsdServiceExe()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return "", err
	}
	if err := trustedBinary(exe); err != nil {
		return "", fmt.Errorf("cron and rc.d would run %s as root, but %v; put Shentu in %s (root's alone) and run that one", exe, err, filepath.Dir(openbsdShentu))
	}
	return exe, nil
}

func obsdRcctl(ctx context.Context, args ...string) error {
	if out, err := obsdRun(ctx, "", "/usr/sbin/rcctl", args...); err != nil {
		return fmt.Errorf("rcctl %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// obsdLog is a crontab command's output sent to syslog, as the bot's is.
func obsdLog(cmd, tag string) string {
	return cmd + " 2>&1 | /usr/bin/logger -p daemon.info -t " + tag
}

// obsdPatrolLines are the patrol's crontab lines: root's crontab has no
// user column.
func obsdPatrolLines(exe string) string {
	return "*/30\t*\t*\t*\t*\t" + obsdLog(shQuote(exe)+" patrol", "shentu_patrol") + "\n" +
		"0\t9\t*\t*\t*\t" + obsdLog(shQuote(exe)+" patrol --daily", "shentu_daily") + "\n"
}

// obsdBotLines start the bot again within 5 minutes when it is enabled
// and has ended: rc.d does not.
const obsdBotLines = "*/5\t*\t*\t*\t*\t/usr/sbin/rcctl check shentu_bot >/dev/null 2>&1 || /usr/sbin/rcctl start shentu_bot 2>&1 | /usr/bin/logger -p daemon.info -t shentu_bot\n"

// obsdRcText is the rc.d script: rc.subr runs the bot in the background
// and pipes its output to syslog (daemon_logger).
func obsdRcText(exe string) string {
	return `#!/bin/ksh
# Shentu's Telegram bot (shentu service install --bot)

daemon=` + shQuote(exe) + `
daemon_flags="bot"
daemon_logger="daemon.info"

. /etc/rc.d/rc.subr

rc_bg=YES
rc_reload=NO

rc_cmd $1
`
}

func blockBegin(name string) string { return "# BEGIN shentu " + name + " (shentu service install)" }
func blockEnd(name string) string   { return "# END shentu " + name }

// withBlock is text with Shentu's block name holding lines ("" takes the
// block out): the rest of text is left as it is, byte for byte. A marker
// is a whole line, newline included, and nothing else (N-442-1): the
// marker's words anywhere else (in a comment, after spaces, with no
// newline), a block begun and not ended, or found twice, are refused, not
// guessed at.
func withBlock(text, name, lines string) (string, error) {
	begin, end := blockBegin(name)+"\n", blockEnd(name)+"\n"
	ls := strings.SplitAfter(text, "\n")
	bi, ei := -1, -1
	for k, l := range ls {
		switch {
		case l == begin && bi < 0:
			bi = k
		case l == end && ei < 0:
			ei = k
		case strings.Contains(l, blockBegin(name)) || strings.Contains(l, blockEnd(name)):
			return "", fmt.Errorf("root's crontab has Shentu's %s marker words where they do not belong (%q): fix it by hand with crontab -e", name, strings.TrimRight(l, "\n"))
		}
	}
	if (bi < 0) != (ei < 0) || ei < bi {
		return "", fmt.Errorf("root's crontab has Shentu's %s marker lines out of order or only one of them: fix it by hand with crontab -e", name)
	}
	if bi >= 0 {
		text = strings.Join(ls[:bi], "") + strings.Join(ls[ei+1:], "")
	}
	if lines == "" {
		return text, nil
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return text + begin + lines + end, nil
}

// obsdCrontab is root's crontab now.
func obsdCrontab(ctx context.Context) (string, error) {
	out, err := obsdRun(ctx, "", "/usr/bin/crontab", "-l", "-u", "root")
	if err != nil {
		if strings.Contains(err.Error(), "no crontab for root") {
			return "", nil
		}
		return "", fmt.Errorf("crontab -l -u root: %v", err)
	}
	return string(out), nil
}

// obsdSetBlock writes Shentu's block name in root's crontab ("" takes it
// out); crontab(1) installs it, and cron reads it then.
func obsdSetBlock(ctx context.Context, name, lines string) error {
	cur, err := obsdCrontab(ctx)
	if err != nil {
		return err
	}
	next, err := withBlock(cur, name, lines)
	if err != nil || next == cur {
		return err
	}
	if out, err := obsdRun(ctx, next, "/usr/bin/crontab", "-u", "root", "-"); err != nil {
		return fmt.Errorf("crontab -u root -: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installOBSDPatrol(ctx context.Context) error {
	exe, err := obsdExe()
	if err != nil {
		return err
	}
	return obsdSetBlock(ctx, "patrol", obsdPatrolLines(exe))
}

// noTokenError: the bot is not started, nor are cron's lines put in, until a
// Telegram token is set (N-442-2).
func noTokenError() error {
	return errors.New("the bot is not started: no Telegram bot token in " + defaultConfigPath() +
		"; set one ([bot] telegram_token), then run doas " + openbsdShentu + " service start --bot")
}

func installOBSDBot(ctx context.Context, cfg *Config) error {
	exe, err := obsdExe()
	if err != nil {
		return err
	}
	if err := writeRootFile(obsdRcScript, []byte(obsdRcText(exe))); err != nil {
		return err
	}
	if err := os.Chmod(obsdRcScript, 0o555); err != nil {
		return err
	}
	if err := obsdRcctl(ctx, "enable", "shentu_bot"); err != nil {
		return err
	}
	obsdRun(ctx, "", "/usr/sbin/rcctl", "stop", "shentu_bot") // a reinstall runs the binary now in place
	return obsdStartBot(ctx, cfg)
}

// obsdStartBot puts the bot's crontab lines in, then starts it; with no
// Telegram token, neither. A bot that does not start is said, and cron
// tries again every 5 minutes.
func obsdStartBot(ctx context.Context, cfg *Config) error {
	if !obsdHasToken(cfg) {
		return noTokenError()
	}
	if err := obsdSetBlock(ctx, "bot", obsdBotLines); err != nil {
		return err
	}
	if err := obsdRcctl(ctx, "start", "shentu_bot"); err != nil {
		return fmt.Errorf("%v; its output is in /var/log/daemon, and cron tries again every 5 minutes", err)
	}
	return nil
}

// uninstallOBSDBot takes the crontab lines out first, so they do not start
// the bot again, then stops and disables it and removes its script. Lines
// that cannot be taken out stop it there: without the script they would
// fail every 5 minutes (S-442-3).
func uninstallOBSDBot(ctx context.Context) error {
	if err := obsdSetBlock(ctx, "bot", ""); err != nil {
		return err
	}
	var errs []error
	if _, err := os.Lstat(obsdRcScript); err == nil {
		obsdRun(ctx, "", "/usr/sbin/rcctl", "stop", "shentu_bot")
		errs = append(errs, obsdRcctl(ctx, "disable", "shentu_bot"))
	}
	if err := os.Remove(obsdRcScript); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func obsdStatus(ctx context.Context, bot bool) string {
	if !bot {
		cur, err := obsdCrontab(ctx)
		switch {
		case err != nil:
			return "patrol: cannot tell (" + err.Error() + ")"
		case !slices.Contains(strings.SplitAfter(cur, "\n"), blockBegin("patrol")+"\n"):
			return "patrol: not installed"
		}
		return "patrol: installed (root's crontab: every 30 minutes, daily report at 09:00; output in /var/log/daemon)"
	}
	if _, err := os.Lstat(obsdRcScript); err != nil {
		return "bot: not installed"
	}
	out, _ := obsdRun(ctx, "", "/usr/sbin/rcctl", "check", "shentu_bot")
	return "bot: installed, " + strings.TrimSpace(string(out)) + " (output in /var/log/daemon; stop it with " + openbsdShentu + " service stop --bot: rcctl stop alone is undone within 5 minutes)"
}
