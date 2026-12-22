//go:build linux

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
	"syscall"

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
		return installOpenRCPatrol(ctx)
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

// ensureServiceUser makes the shentu account (no login, home
// /var/lib/shentu) if it is not there, and gives it /var/lib/shentu: the
// services and the commands typed as root then all write there as it
// (confineFirst). Everything in the folder is given to it once, while the
// folder is still root's alone (0700): once it is the account's, root
// never walks it again, since the account could then swap a folder for a
// link, or link a root's file in, in the middle of the walk, and have
// root hand it that file. A folder owned by anyone else is refused.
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
		return fmt.Errorf("%s is not a folder", serviceState)
	case int(st.Uid) == uid:
		return nil // the account's already: never walked again
	case st.Uid != 0 || fi.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%s is owned by uid %d with mode %v, not root's alone (0700) nor the %s account's: refused; fix it by hand", serviceState, st.Uid, fi.Mode().Perm(), serviceUser)
	}
	// Root's alone (0700): nobody else can reach into it. Folders and files
	// with one link are listed first, then given from the last listed up:
	// children before their folder, the top folder last, so the account
	// cannot reach into the tree until every change in it is made (a
	// folder given first would let it swap what is below for a link while
	// root still walks). Links and anything else are left.
	var give []string
	err = filepath.WalkDir(serviceState, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && (fi.IsDir() || fi.Mode().IsRegular() && st.Nlink == 1) {
			give = append(give, p)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i := len(give) - 1; i >= 0; i-- {
		if err := os.Lchown(give[i], uid, gid); err != nil {
			return err
		}
	}
	return nil
}

// openrcCron starts cron and keeps it on: busybox's crond on Alpine,
// whose service is crond; other distributions name theirs cronie or
// dcron, and are told.
func openrcCron(ctx context.Context) error {
	for _, name := range []string{"crond", "cronie", "dcron", "fcron"} {
		if _, err := os.Stat(filepath.Join(openrcInitDir, name)); err != nil {
			continue
		}
		if err := openrcCmd(ctx, "/sbin/rc-update", "add", name, "default"); err != nil {
			return err
		}
		return openrcCmd(ctx, "/sbin/rc-service", name, "start")
	}
	return errors.New("no cron service was found (/etc/init.d/crond, cronie, dcron or fcron), and cron runs the patrol: install one, then run sudo shentu service install again")
}

func installOpenRCPatrol(ctx context.Context) error {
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
// are counted. The shentu account and /var/lib/shentu stay.
func uninstallOpenRCPatrol(ctx context.Context) error {
	err := obsdSetBlock(ctx, "patrol", "")
	n, ferr := ipsetRemove(ctx)
	if ferr != nil {
		ferr = fmt.Errorf("the firewall: %w", ferr)
	} else {
		fmt.Printf("Shentu's ipset firewall chain and sets, where there were any, are removed: %d block(s) still in place ended now.\n", n)
	}
	return errors.Join(err, ferr)
}

// noBotToken: the bot is not started until a Telegram token is set.
func noBotToken() error {
	return errors.New("the bot is not started: no Telegram bot token in " + defaultConfigPath() + "; set one ([bot] telegram_token, or sudo shentu setup), then run sudo shentu service start --bot")
}

func installOpenRCBot(ctx context.Context, cfg *Config) error {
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
	openrcRun(ctx, "", "/sbin/rc-service", "shentu-bot", "stop") // a reinstall runs the binary now in place
	return openrcStartBot(ctx, cfg)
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

func uninstallOpenRCBot(ctx context.Context) error {
	var errs []error
	if _, err := os.Lstat(openrcScript); err == nil {
		openrcRun(ctx, "", "/sbin/rc-service", "shentu-bot", "stop")
		if err := openrcCmd(ctx, "/sbin/rc-update", "del", "shentu-bot", "default"); err != nil && !strings.Contains(err.Error(), "not in the runlevel") {
			errs = append(errs, err)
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
