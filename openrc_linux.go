//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/nt-neil/shentu/internal/osutil"
	"github.com/nt-neil/shentu/tools"
)

// Linux where OpenRC, not systemd, runs the services (Alpine, Gentoo,
// Artix): root's crontab runs the patrol every 30 minutes and the daily
// report at 09:00, between marker lines that are Shentu's alone (as on
// OpenBSD: withBlock), and /etc/init.d/shentu-bot runs the bot under
// supervise-daemon, which starts it again 30 seconds after it ends (as
// systemd's RestartSec=30). Both run `shentu --confine …` as root, which
// becomes the shentu account (confine_linux.go). Their output goes to
// syslog. Other inits (SysV, runit) are refused, not guessed at.

type initKind int

const (
	initUnknown initKind = iota
	initSystemd
	initOpenRC
)

// What linuxInit reads, and the files service install writes; tests
// replace them.
var (
	systemdMarker = "/run/systemd/system"
	openrcMarker  = "/run/openrc"
	pid1Comm      = "/proc/1/comm"
	openrcInitDir = "/etc/init.d"
	openrcScript  = "/etc/init.d/shentu-bot"
	openrcRun     = obsdExec
	openrcExePath = trustedExe
	ipsetRemove   = tools.IPSetRemove
	groupFile     = "/etc/group"
	shadowFile    = "/etc/shadow"
	systemIDMax   = 999 // login.defs' SYS_UID_MAX and SYS_GID_MAX
)

// linuxInit is what runs the services: systemd where its marker folder is
// (as sd_booted), OpenRC where PID 1 is openrc-init, or init with
// /run/openrc there (busybox or SysV init starting OpenRC, as Alpine's
// does).
func linuxInit() initKind {
	if fi, err := os.Stat(systemdMarker); err == nil && fi.IsDir() {
		return initSystemd
	}
	b, _ := os.ReadFile(pid1Comm)
	comm := strings.TrimSpace(string(b))
	if comm == "openrc-init" {
		return initOpenRC
	}
	if fi, err := os.Stat(openrcMarker); err == nil && fi.IsDir() && comm == "init" {
		return initOpenRC
	}
	return initUnknown
}

func openrcHost() bool { return linuxInit() == initOpenRC }

// errNoInit: neither systemd nor OpenRC runs here.
var errNoInit = errors.New("this system runs neither systemd nor OpenRC (SysV init and runit are not supported yet), so Shentu's services cannot be installed here: have your own scheduler run /usr/local/bin/shentu patrol every 30 minutes and /usr/local/bin/shentu patrol --daily once a day, as root")

const openrcUsage = "usage: sudo shentu service install|uninstall|start|stop|status [--bot]"

// serviceCommand is shentu service on Linux: OpenRC's.
func serviceCommand(ctx context.Context, cfg *Config, _ *tools.Env, args []string) error {
	switch linuxInit() {
	case initSystemd:
		return errors.New("on this host systemd runs Shentu's services: `sudo shentu setup` turns them on (shentu-patrol.timer, shentu-daily.timer, shentu-bot); shentu service is for hosts with OpenRC")
	case initUnknown:
		return errNoInit
	}
	bot := len(args) == 2 && args[1] == "--bot"
	if bot {
		args = args[:1]
	}
	if len(args) != 1 {
		return errors.New(openrcUsage)
	}
	if args[0] == "status" {
		fmt.Println(openrcStatus(ctx, bot))
		return nil
	}
	if !obsdServiceRoot() {
		return errors.New("shentu service " + args[0] + " changes root's crontab and OpenRC's services; run it as root")
	}
	switch {
	case args[0] == "install" && bot:
		return installOpenRCBot(ctx, cfg)
	case args[0] == "install":
		return installOpenRCPatrol(ctx, cfg)
	case args[0] == "uninstall" && bot:
		return uninstallOpenRCBot(ctx)
	case args[0] == "uninstall":
		return uninstallOpenRCPatrol(ctx)
	case args[0] == "start" && bot:
		return openrcStartBot(ctx, cfg)
	case args[0] == "stop" && bot:
		if _, err := os.Lstat(openrcScript); err != nil {
			return errors.New("the bot is not installed: sudo shentu service install --bot")
		}
		return openrcCmd(ctx, "/sbin/rc-service", "shentu-bot", "stop")
	case args[0] == "start" || args[0] == "stop":
		return errors.New("cron runs the patrol while it is installed: sudo shentu service install|uninstall")
	}
	return errors.New(openrcUsage)
}

func openrcCmd(ctx context.Context, name string, args ...string) error {
	if out, err := openrcRun(ctx, "", name, args...); err != nil {
		return fmt.Errorf("%s %s: %v %s", filepath.Base(name), strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// trustedExe is the binary cron and OpenRC will run as root: it and
// every folder above it must be root's alone.
func trustedExe() (string, error) {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return "", err
	}
	if err := trustedBinary(exe); err != nil {
		return "", fmt.Errorf("cron and OpenRC would run %s as root, but %v; install Shentu with install.sh (/usr/local/bin/shentu) and run that one", exe, err)
	}
	return exe, nil
}

// openrcPatrolLines are the patrol's lines in root's crontab.
func openrcPatrolLines(exe string) string {
	log := func(tag string) string { return " 2>&1 | /usr/bin/logger -p daemon.info -t " + tag }
	return "*/30\t*\t*\t*\t*\t" + shQuote(exe) + " --confine patrol" + log("shentu-patrol") + "\n" +
		"0\t9\t*\t*\t*\t" + shQuote(exe) + " --confine patrol --daily" + log("shentu-daily") + "\n"
}

// openrcScriptText is /etc/init.d/shentu-bot.
func openrcScriptText(exe string) string {
	return `#!/sbin/openrc-run
# Shentu's Telegram bot (shentu service install --bot). It starts as root
# and becomes the shentu account (shentu --confine).

description="Shentu Telegram bot (answers the paired user only)"
supervisor=supervise-daemon
command=` + shQuote(exe) + `
command_args="--confine bot"
respawn_delay=30
respawn_max=0
output_logger="/usr/bin/logger -p daemon.info -t shentu-bot"
error_logger="/usr/bin/logger -p daemon.err -t shentu-bot"

depend() {
	use net dns logger
	after firewall
}
`
}

// serviceAccountCheck refuses a shentu account that is not one made for
// Shentu's services: one a person or another service may use (someone else's
// from before Shentu, say) could write Shentu's state, or run what it
// starts. It must be a system account of its own group, with no other
// account sharing its uid, no login shell and no password.
func serviceAccountCheck(uid, gid int) error {
	no := func(why string) error {
		return fmt.Errorf("there is a %s account here already that is not one Shentu can use: %s. Nothing was changed; if nothing else uses it, remove it (deluser %s, or userdel %s) and run this again: Shentu makes its own", serviceUser, why, serviceUser, serviceUser)
	}
	if uid > systemIDMax || gid > systemIDMax {
		return no(fmt.Sprintf("it is not a system account (uid %d, gid %d; system accounts are at most %d)", uid, gid, systemIDMax))
	}
	b, err := os.ReadFile(passwdFile)
	if err != nil {
		return err
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 7 {
			continue
		}
		if f[0] != serviceUser {
			if f[2] == strconv.Itoa(uid) {
				return no("the account " + f[0] + " has the same uid")
			}
			continue
		}
		if sh := path.Base(f[6]); sh != "nologin" && sh != "false" {
			return no(fmt.Sprintf("it can log in (shell %q)", f[6]))
		}
	}
	if b, err = os.ReadFile(groupFile); err != nil {
		return err
	}
	own := false
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) >= 3 && f[2] == strconv.Itoa(gid) {
			if f[0] != serviceUser {
				return no("its group is " + f[0])
			}
			own = true
		}
	}
	if !own {
		return no(fmt.Sprintf("its group (gid %d) is not in %s", gid, groupFile))
	}
	if b, err = os.ReadFile(shadowFile); err != nil {
		return err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) >= 2 && f[0] == serviceUser {
			if !strings.HasPrefix(f[1], "!") && !strings.HasPrefix(f[1], "*") {
				return no("its password is not locked")
			}
			return nil
		}
	}
	return no("it is not in " + shadowFile)
}

// serviceStateDir refuses a state_dir that is not the services' own
// folder: they write as the shentu account, and the folder set may be one
// other programs use, which root must not give away.
func serviceStateDir(cfg *Config) error {
	if cfg == nil || cfg.StateDir == "" || filepath.Clean(cfg.StateDir) == serviceState {
		return nil
	}
	return fmt.Errorf("state_dir is %s in the configuration, and where OpenRC runs them Shentu's services keep their state only in %s (as the %s account): nothing was installed. Remove the state_dir line (move the files there yourself if you need them) and run this again", cfg.StateDir, serviceState, serviceUser)
}

// serviceStateNames are what Shentu writes in its state folder, a file's
// unfinished copy (<name>.tmp, <name>.*.tmp) and kept bad copy
// (<name>.bad-*) aside; serviceStatePrefixes are the names that vary.
var (
	serviceStateNames = []string{
		"state.json", "bot.json", "bot.lock", botOffFile, "log.jsonl", "budget.json", reservationsFile, reservationsLock,
		"attacks.json", "attacks.lock", "baselines.json", "logcursor.json", surfaceFile, surfaceNoticeFile, detectLastFile,
		autoIncidentFile, autoIncidentLock, "loginindex.json", "blockrate.json", "blockrate.lock", "codeindex.json", "audit.lock",
		reportsDir, dispatchDir, "cache", "tmp",
	}
	serviceStatePrefixes = []string{"alas-", ".alas-", "codecalls-", ".codecalls-", ".codeindex-"}
)

// quotedNames lists the first max names, quoted: the account chose them,
// and a control character in one must not reach root's terminal.
func quotedNames(names []string, max int) string {
	var q []string
	for i, n := range names {
		if i == max {
			q = append(q, fmt.Sprintf("and %d more", len(names)-max))
			break
		}
		q = append(q, strconv.Quote(n))
	}
	return strings.Join(q, ", ")
}

func serviceStateName(name string) bool {
	for _, p := range serviceStatePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	for _, n := range serviceStateNames {
		if rest, ok := strings.CutPrefix(name, n); ok && (rest == "" || strings.HasPrefix(rest, ".") && strings.HasSuffix(rest, ".tmp") || strings.HasPrefix(rest, ".bad-")) {
			return true
		}
	}
	return false
}

// ensureServiceUser makes the shentu account (no login, home
// /var/lib/shentu) if it is not there, and gives it /var/lib/shentu: the
// services and the commands typed as root then all write there as it
// (confineFirst). While the folder is still root's alone (0700) everything
// in it is given at once. Once it is the account's, only files of
// Shentu's that root owns are, as an earlier version's setup left them
// there (the services cannot write those): by osutil.GiveFiles, which the
// account cannot turn on another file by a link or a swapped folder. A
// folder owned by anyone else is refused.
func ensureServiceUser(ctx context.Context) error {
	if _, _, err := lookupServiceUser(); err != nil {
		if _, statErr := os.Stat(passwdFile); statErr != nil {
			return statErr
		}
		var mk [][]string
		if p, err := exec.LookPath("useradd"); err == nil {
			mk = [][]string{{p, "--system", "--user-group", "--home-dir", "/var/lib/shentu", "--no-create-home", "--shell", "/sbin/nologin", serviceUser}}
		} else {
			mk = [][]string{
				{"/usr/sbin/addgroup", "-S", serviceUser},
				{"/usr/sbin/adduser", "-S", "-D", "-H", "-h", "/var/lib/shentu", "-s", "/sbin/nologin", "-G", serviceUser, serviceUser},
			}
		}
		for _, c := range mk {
			if err := openrcCmd(ctx, c[0], c[1:]...); err != nil {
				return fmt.Errorf("making the %s account: %v", serviceUser, err)
			}
		}
	}
	uid, gid, err := lookupServiceUser()
	if err != nil {
		return err
	}
	if err := serviceAccountCheck(uid, gid); err != nil {
		return err
	}
	if err := os.Mkdir(serviceState, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := os.Lstat(serviceState)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !ok || !fi.IsDir():
		return stateProblem()
	case int(st.Uid) == uid:
		return repairState(uid, gid)
	case st.Uid != 0 || fi.Mode().Perm()&0o077 != 0:
		return errors.New(stateSteps(st.Uid, fi.Mode().Perm()))
	}
	// Root's alone (0700): nobody can come into it, but a folder in it may
	// be another account's (an earlier shentu's), with a process of its
	// still there. So by descriptor here too, whoever owns what is in it,
	// and the top folder last: until then nothing given can be reached.
	if _, err := osutil.GiveFiles(serviceState, nil, -1, uid, gid); err != nil {
		return err
	}
	return os.Lchown(serviceState, uid, gid)
}

// giveFiles is osutil.GiveFiles; tests replace it.
var giveFiles = osutil.GiveFiles

// repairState gives the shentu account the files of Shentu's that root owns
// in its folder, and says which.
func repairState(uid, gid int) error {
	given, err := giveFiles(serviceState, serviceStateName, 0, uid, gid)
	if len(given) > 0 {
		fmt.Printf("Repaired %s: %d file(s) or folder(s) root owned are the %s account's now (%s).\n", serviceState, len(given), serviceUser, quotedNames(given, 10))
	}
	return err
}

// openrcCronName is cron's service here, "" for none.
func openrcCronName() string {
	for _, name := range []string{"crond", "cronie", "dcron", "fcron"} {
		if _, err := os.Stat(filepath.Join(openrcInitDir, name)); err == nil {
			return name
		}
	}
	return ""
}

// openrcCron starts cron and keeps it on: busybox's crond on Alpine,
// whose service is crond; other distributions name theirs cronie or
// dcron, and are told.
func openrcCron(ctx context.Context) error {
	if name := openrcCronName(); name != "" {
		if err := openrcCmd(ctx, "/sbin/rc-update", "add", name, "default"); err != nil {
			return err
		}
		return openrcCmd(ctx, "/sbin/rc-service", name, "start")
	}
	return errors.New("no cron service was found (/etc/init.d/crond, cronie, dcron or fcron), and cron runs the patrol: install one, then run sudo shentu service install again")
}

func installOpenRCPatrol(ctx context.Context, cfg *Config) error {
	if err := serviceStateDir(cfg); err != nil {
		return err
	}
	exe, err := openrcExePath()
	if err != nil {
		return err
	}
	if err := ensureServiceUser(ctx); err != nil {
		return err
	}
	if err := obsdSetBlock(ctx, "patrol", openrcPatrolLines(exe)); err != nil {
		return err
	}
	return openrcCron(ctx)
}

// uninstallOpenRCPatrol takes Shentu's lines out of root's crontab, and
// what block_ip made with ipset: the blocks still in place end now, and
// are counted. The shentu account and /var/lib/shentu stay, and so does the
// bot, which is said: it may block again.
func uninstallOpenRCPatrol(ctx context.Context) error {
	err := obsdSetBlock(ctx, "patrol", "")
	n, ferr := ipsetRemove(ctx)
	if ferr != nil {
		ferr = fmt.Errorf("the firewall: %w", ferr)
	} else {
		fmt.Printf("Shentu's ipset firewall chain and sets, where there were any, are removed: %d block(s) still in place ended now.\n", n)
	}
	if _, lerr := os.Lstat(openrcScript); lerr == nil {
		fmt.Println("The Telegram bot is still installed: at interaction 3 or 4 it can block addresses again, which makes the chain and sets again. To remove it too: sudo shentu service uninstall --bot, then sudo shentu service uninstall once more.")
	}
	return errors.Join(err, ferr)
}

// noBotToken: the bot is not started until a Telegram token is set.
func noBotToken() error {
	return errors.New("the bot is not started: no Telegram bot token in " + defaultConfigPath() + "; set one ([bot] telegram_token, or sudo shentu setup), then run sudo shentu service start --bot")
}

func installOpenRCBot(ctx context.Context, cfg *Config) error {
	if err := serviceStateDir(cfg); err != nil {
		return err
	}
	exe, err := openrcExePath()
	if err != nil {
		return err
	}
	if err := ensureServiceUser(ctx); err != nil {
		return err
	}
	if err := writeRootFile(openrcScript, []byte(openrcScriptText(exe))); err != nil {
		return err
	}
	if err := os.Chmod(openrcScript, 0o755); err != nil {
		return err
	}
	if err := openrcCmd(ctx, "/sbin/rc-update", "add", "shentu-bot", "default"); err != nil {
		return err
	}
	// A reinstall runs the binary and the levels now in place. OpenRC's start
	// answers 0 for a service still started, so a failed stop ends it here.
	if err := openrcStopBot(ctx); err != nil {
		return botNotStopped{err}
	}
	return openrcStartBot(ctx, cfg)
}

// openrcStopBot stops the bot; one already stopped is no error.
func openrcStopBot(ctx context.Context) error {
	err := openrcCmd(ctx, "/sbin/rc-service", "shentu-bot", "stop")
	if err != nil && strings.Contains(err.Error(), "is already stopped") {
		return nil
	}
	return err
}

func openrcStartBot(ctx context.Context, cfg *Config) error {
	if _, err := os.Lstat(openrcScript); err != nil {
		return errors.New("the bot is not installed: sudo shentu service install --bot")
	}
	if cfg == nil || botToken(cfg) == "" {
		return noBotToken()
	}
	if err := openrcCmd(ctx, "/sbin/rc-service", "shentu-bot", "start"); err != nil {
		return fmt.Errorf("%v; its output is in the system log (tag shentu-bot)", err)
	}
	return nil
}

// uninstallOpenRCBot stops the bot, keeps it off and removes its script. The
// script stays when the bot could not be stopped: OpenRC stops it by that
// script, so this can be run again.
func uninstallOpenRCBot(ctx context.Context) error {
	var errs []error
	if _, err := os.Lstat(openrcScript); err == nil {
		stopErr := openrcStopBot(ctx)
		if err := openrcCmd(ctx, "/sbin/rc-update", "del", "shentu-bot", "default"); err != nil && !strings.Contains(err.Error(), "not in the runlevel") {
			errs = append(errs, err)
		}
		if stopErr != nil {
			return errors.Join(append([]error{stopErr}, errs...)...)
		}
	}
	if err := os.Remove(openrcScript); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func openrcStatus(ctx context.Context, bot bool) string {
	if !bot {
		cur, err := obsdCrontab(ctx)
		switch {
		case err != nil:
			return "patrol: cannot tell (" + err.Error() + ")"
		case !slices.Contains(strings.SplitAfter(cur, "\n"), blockBegin("patrol")+"\n"):
			return "patrol: not installed"
		}
		return "patrol: installed (root's crontab: every 30 minutes, daily report at 09:00, as the shentu account; output in the system log)"
	}
	if _, err := os.Lstat(openrcScript); err != nil {
		return "bot: not installed"
	}
	out, _ := openrcRun(ctx, "", "/sbin/rc-service", "shentu-bot", "status")
	return "bot: installed, " + strings.TrimSpace(string(out)) + " (as the shentu account; output in the system log)"
}
