//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/syslog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/nt-neil/shentu/hostenv"
)

// `shentu --confine <command>`, where OpenRC runs Shentu's services (no
// systemd to confine them): as root, Shentu takes every capability it
// does not need out of its bounding set, keeps the ones it needs across
// becoming the shentu account (ambient), turns no_new_privs on, sets TMPDIR
// to its own folder, then runs itself again. The new process reads
// /proc/self/status back and runs only if all of it holds. What it keeps
// is what the systemd units allow: CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE;
// the bot, and the commands typed at the host, also CAP_NET_ADMIN and
// CAP_NET_RAW at [bot] interaction 3 or 4 (block_ip). As the shentu
// account it cannot write root's files (/etc, /proc/sys), only its own
// /var/lib/shentu. Not done here, unlike systemd: RestrictAddressFamilies.

const (
	serviceUser = "shentu"
	confinedEnv = "SHENTU_CONFINED"

	capDacReadSearch = 2
	capNetAdmin      = 12
	capNetRaw        = 13
	capSysPtrace     = 19

	prCapbsetDrop   = 24
	prSetKeepcaps   = 8
	prSetNoNewPrivs = 38
	prCapAmbient    = 47
	prCapAmbRaise   = 2
)

// Where confine reads; tests replace them.
var (
	passwdFile   = "/etc/passwd"
	capLastFile  = "/proc/sys/kernel/cap_last_cap"
	selfStatus   = "/proc/self/status"
	serviceState = "/var/lib/shentu"
	xtablesLock  = "/run/xtables.lock"
)

// confineCaps is the set a command keeps: the patrol's, or with block_ip's.
func confineCaps(netAdmin bool) uint64 {
	c := uint64(1)<<capDacReadSearch | 1<<capSysPtrace
	if netAdmin {
		c |= 1<<capNetAdmin | 1<<capNetRaw
	}
	return c
}

// lookupServiceUser is the shentu account's uid and gid, from /etc/passwd.
func lookupServiceUser() (uid, gid int, err error) {
	b, err := os.ReadFile(passwdFile)
	if err != nil {
		return 0, 0, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 4 || f[0] != serviceUser {
			continue
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil || uid == 0 || gid == 0 {
			return 0, 0, fmt.Errorf("the %s account in %s is not one Shentu can run as (uid %s, gid %s)", serviceUser, passwdFile, f[2], f[3])
		}
		return uid, gid, nil
	}
	return 0, 0, fmt.Errorf("there is no %s account (%s): run sudo shentu service install", serviceUser, passwdFile)
}

func allThreads(trap, a1, a2, a3 uintptr) error {
	if _, _, e := syscall.AllThreadsSyscall(trap, a1, a2, a3); e != 0 {
		return e
	}
	return nil
}

func prctl(op, a, b uintptr) error { return allThreads(syscall.SYS_PRCTL, op, a, b) }

// confineExec becomes the shentu account keeping keep, then runs this
// binary again with args. It returns only when a step failed: nothing is
// run then.
func confineExec(keep uint64, args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("shentu --confine is run as root (by cron or OpenRC); it then becomes the shentu account")
	}
	uid, gid, err := lookupServiceUser()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if keep&(1<<capNetAdmin) != 0 {
		makeXtablesLock()
	}
	b, err := os.ReadFile(capLastFile)
	if err != nil {
		return err
	}
	last, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || last < capSysPtrace || last > 63 {
		return fmt.Errorf("%s says %q", capLastFile, strings.TrimSpace(string(b)))
	}
	step := func(what string, err error) error {
		if err != nil {
			return fmt.Errorf("confining Shentu (%s): %w; nothing was run", what, err)
		}
		return nil
	}
	for c := 0; c <= last; c++ {
		if keep&(1<<c) == 0 {
			if err := step("dropping capability "+strconv.Itoa(c), prctl(prCapbsetDrop, uintptr(c), 0)); err != nil {
				return err
			}
		}
	}
	if err := step("keepcaps", prctl(prSetKeepcaps, 1, 0)); err != nil {
		return err
	}
	if err := step("groups", syscall.Setgroups(nil)); err != nil {
		return err
	}
	if err := step("gid", syscall.Setresgid(gid, gid, gid)); err != nil {
		return err
	}
	if err := step("uid", syscall.Setresuid(uid, uid, uid)); err != nil {
		return err
	}
	hdr := struct{ version, pid uint32 }{0x20080522, 0} // _LINUX_CAPABILITY_VERSION_3
	data := [2]struct{ effective, permitted, inheritable uint32 }{
		{uint32(keep), uint32(keep), uint32(keep)},
		{uint32(keep >> 32), uint32(keep >> 32), uint32(keep >> 32)},
	}
	if err := step("capset", allThreads(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0)); err != nil {
		return err
	}
	for c := 0; c <= last; c++ {
		if keep&(1<<c) != 0 {
			if err := step("ambient "+strconv.Itoa(c), prctl(prCapAmbient, prCapAmbRaise, uintptr(c))); err != nil {
				return err
			}
		}
	}
	if err := step("no_new_privs", prctl(prSetNoNewPrivs, 1, 0)); err != nil {
		return err
	}
	env := []string{confinedEnv + "=" + strconv.FormatUint(keep, 16), "TMPDIR=" + filepath.Join(serviceState, "tmp"), "HOME=" + serviceState}
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		if k != confinedEnv && k != "TMPDIR" && k != "HOME" && k != "XDG_CACHE_HOME" && k != "USER" && k != "LOGNAME" {
			env = append(env, e)
		}
	}
	return step("exec", syscall.Exec(exe, append([]string{exe}, args...), env))
}

// makeXtablesLock makes iptables' lock file as root does by running
// iptables once: legacy iptables makes it when it is not there (none is
// after a start until root ran it), which the shentu account may not do in
// /run; one that is there it can open. /run is root's alone.
func makeXtablesLock() {
	f, err := os.OpenFile(xtablesLock, os.O_RDONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "shentu: warning: %v: blocking an address may fail with iptables-legacy\n", err)
		return
	}
	f.Close()
}

// confinedCheck reads /proc/self/status back in the process confineExec
// ran: the shentu account's ids and no other group, keep as the effective,
// permitted, bounding and ambient sets, no_new_privs. "" when it all
// holds, else what does not.
func confinedCheck(keep uint64) string {
	uid, gid, err := lookupServiceUser()
	if err != nil {
		return err.Error()
	}
	b, err := os.ReadFile(selfStatus)
	if err != nil {
		return err.Error()
	}
	want := map[string]string{
		"Uid:":        fmt.Sprintf("%d %d %d %d", uid, uid, uid, uid),
		"Gid:":        fmt.Sprintf("%d %d %d %d", gid, gid, gid, gid),
		"Groups:":     "",
		"CapEff:":     fmt.Sprintf("%016x", keep),
		"CapPrm:":     fmt.Sprintf("%016x", keep),
		"CapBnd:":     fmt.Sprintf("%016x", keep),
		"CapAmb:":     fmt.Sprintf("%016x", keep),
		"NoNewPrivs:": "1",
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, "\t")
		if w, there := want[k]; ok && there {
			if got := strings.Join(strings.Fields(v), " "); got != w {
				return fmt.Sprintf("%s is %q, not %q", strings.TrimSuffix(k, ":"), got, w)
			}
			delete(want, k)
		}
	}
	for k := range want {
		return strings.TrimSuffix(k, ":") + " is not in " + selfStatus
	}
	return ""
}

// confineFirst runs before anything else: `shentu --confine <command>`
// becomes the shentu account and runs <command>; a process confineExec
// ran checks it holds; a command typed as root on a host whose services
// run as the shentu account runs as that account too, so the state it
// writes stays the services'. Setup, service and budget stay root: they
// write /etc/shentu, crontab and OpenRC's files, and what setup writes in
// the state folder it has runAsService write.
func confineFirst(args []string) ([]string, error) {
	if v := os.Getenv(confinedEnv); v != "" {
		keep, err := strconv.ParseUint(v, 16, 64)
		if err != nil {
			return nil, fmt.Errorf("%s=%q", confinedEnv, v)
		}
		if why := confinedCheck(keep); why != "" {
			return nil, errors.New("Shentu is not confined as it should be (" + why + "): nothing was run")
		}
		// Its TMPDIR, made here, as the account: root makes nothing in a
		// folder that is the account's.
		if err := os.Mkdir(filepath.Join(serviceState, "tmp"), 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("the %s account cannot write its state: %w; nothing was run (sudo shentu service install repairs it)", serviceUser, err)
		}
		hostenv.Confined = true
		return args, nil
	}
	explicit := len(args) > 0 && args[0] == "--confine"
	if explicit {
		args = args[1:]
		if len(args) == 0 {
			return nil, errors.New("usage: shentu --confine <command> [arguments]")
		}
	} else if len(args) == 0 || !rootAtServices(serviceState) {
		return args, nil
	}
	switch args[0] {
	case "setup", "service", "budget", "version", "--version", "help", "--help", "-h":
		if explicit {
			return nil, errors.New("shentu --confine " + args[0] + ": this command is run as root")
		}
		return args, nil
	}
	if geteuid() == 0 {
		if err := stateProblem(); err != nil {
			if !explicit && args[0] == "patrol" { // a schedule of the administrator's own, whose output may go nowhere
				toSyslog("shentu patrol did not run: " + err.Error())
			}
			return nil, err
		}
		if !explicit && slices.Equal(args, []string{"bot", "unpair"}) {
			repairForUnpair()
		}
	}
	return nil, confineExec(confineCaps(args[0] != "patrol" && botBlocks()), args)
}

// repairForUnpair gives the account back what it cannot write before
// `shentu bot unpair`, the command said where the account could not unpair.
// Only the files: no schedule is changed and no bot started. If that fails
// it is said, and the account unpairs if it can.
func repairForUnpair() {
	uid, gid, err := lookupServiceUser()
	if err == nil {
		err = serviceAccountCheck(uid, gid)
	}
	if err == nil {
		err = repairState(uid, gid)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "shentu: could not repair the files in %s: %v\nshentu: still trying to unpair the Telegram account.\n", serviceState, err)
	}
}

// servicesOwn: OpenRC runs the services here, and dir is their folder
// (serviceState, by whatever path) and not root's: the shentu account's,
// as service install makes it. The owner alone is asked, not whether that
// account is still there: with it deleted, the folder is no more root's to
// write in than before (its uid may be another's by now). A link in its
// place is not root's either: root does not write through it. A state_dir
// elsewhere is never the services' (serviceStateDir), so whoever owns it,
// it is used as before.
func servicesOwn(dir string) bool {
	if !openrcHost() {
		return false
	}
	if filepath.Clean(dir) != serviceState {
		a, err := os.Stat(dir)
		if err != nil {
			return false
		}
		b, err := os.Stat(serviceState)
		if err != nil || !os.SameFile(a, b) {
			return false
		}
	}
	fi, err := os.Lstat(serviceState)
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return !ok || st.Uid != 0 || fi.Mode()&os.ModeSymlink != 0
}

// stateProblem is why the services cannot keep their state in
// serviceState, with what to do; nil when it is the shentu account's.
func stateProblem() error {
	fi, err := os.Lstat(serviceState)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("there is no %s; nothing was run: sudo shentu service install makes it", serviceState)
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a link; nothing was run: Shentu keeps its state only in a real folder there, and root does not write through a link. Stop Shentu (its bot, and cron while a patrol may start), put the folder itself back in the link's place, and run sudo shentu service install", serviceState)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() {
		return fmt.Errorf("%s is not a folder", serviceState)
	}
	uid, _, uerr := lookupServiceUser()
	switch {
	case uerr == nil && int(st.Uid) == uid:
		return nil
	case st.Uid == 0:
		return fmt.Errorf("%s is root's, not the %s account's; nothing was run: sudo shentu service install gives it to that account", serviceState, serviceUser)
	}
	return errors.New(stateSteps(st.Uid, fi.Mode().Perm()))
}

// stateSteps says how to give the folder, some other account's or open to
// one, back to the services. Each command is a line of its own indented by
// four spaces (CI runs them as they are printed). Everything of Shentu's
// is stopped first, so nothing is still at work in the folder when service
// install gives it, whole, to the account there is now.
func stateSteps(owner uint32, perm os.FileMode) string {
	cron := openrcCronName()
	if cron == "" {
		cron = "crond"
	}
	var cmds []string
	_, err := os.Lstat(openrcScript)
	bot := err == nil
	if bot {
		cmds = append(cmds, "rc-service shentu-bot stop")
	}
	cmds = append(cmds, "rc-service "+cron+" stop",
		"while pidof shentu > /dev/null; do sleep 1; done", // not pgrep -x: busybox 1.36's misses what was started by its full path
		"chown -h root:root "+serviceState,
		"chmod 700 "+serviceState,
		"shentu service install")
	if bot {
		cmds = append(cmds, "shentu service start --bot")
	}
	return fmt.Sprintf("%s belongs to uid %d (mode %v), which is neither root's alone (0700) nor the %s account Shentu's services run as (that account may have been deleted or made again): nothing was run. To repair it, first close any shentu open in another window (the steps wait until none is running), then run these as root, in this order:\n    %s\nIf you run the patrol as root from a schedule of your own, without Shentu's services, run \"rc-service %s start\" in place of \"shentu service install\".",
		serviceState, owner, perm, serviceUser, strings.Join(cmds, "\n    "), cron)
}

// toSyslog writes msg to the system log, a line at a time (the services'
// own output is sent there by their crontab lines).
var toSyslog = func(msg string) {
	w, err := syslog.New(syslog.LOG_ERR|syslog.LOG_DAEMON, "shentu")
	if err != nil {
		return // it is on stderr too
	}
	defer w.Close()
	for _, l := range strings.Split(msg, "\n") {
		w.Err(l)
	}
}

// geteuid is os.Geteuid; tests replace it.
var geteuid = os.Geteuid

// rootAtServices: this process is root, and dir is the services'.
func rootAtServices(dir string) bool { return geteuid() == 0 && servicesOwn(dir) }

// runAsService runs this binary's command args as the shentu account
// (shentu --confine), for what setup writes in that account's folder.
var runAsService = func(ctx context.Context, stdin io.Reader, stdout io.Writer, args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, exe, append([]string{"--confine"}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, os.Stderr
	return cmd.Run()
}

// botBlocks: [bot] interaction is 3 or 4, so block_ip may change the
// firewall; a configuration that cannot be read gives the patrol's set.
var botBlocks = func() bool {
	cfg, err := loadConfig(configPath())
	return err == nil && cfg.Bot.Interaction >= 3
}
