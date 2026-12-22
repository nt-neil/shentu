//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	state := serviceState
	tmp := filepath.Join(state, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	// The state folder may be the account's: tmp is opened as a folder,
	// never through a link, and that opened folder is given, so nothing
	// the account swaps in for the name meanwhile can be.
	fd, err := syscall.Open(tmp, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%s is not a folder: %v", tmp, err)
	}
	err = syscall.Fchown(fd, uid, gid)
	syscall.Close(fd)
	if err != nil {
		return err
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
	env := []string{confinedEnv + "=" + strconv.FormatUint(keep, 16), "TMPDIR=" + tmp, "HOME=" + state}
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		if k != confinedEnv && k != "TMPDIR" && k != "HOME" && k != "USER" && k != "LOGNAME" {
			env = append(env, e)
		}
	}
	return step("exec", syscall.Exec(exe, append([]string{exe}, args...), env))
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
// writes stays the services' (only setup, service and version stay root).
func confineFirst(args []string) ([]string, error) {
	if v := os.Getenv(confinedEnv); v != "" {
		keep, err := strconv.ParseUint(v, 16, 64)
		if err != nil {
			return nil, fmt.Errorf("%s=%q", confinedEnv, v)
		}
		if why := confinedCheck(keep); why != "" {
			return nil, errors.New("Shentu is not confined as it should be (" + why + "): nothing was run")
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
	} else if os.Geteuid() != 0 || len(args) == 0 || !openrcHost() || !stateIsServices() {
		return args, nil
	}
	switch args[0] {
	case "setup", "service", "version", "--version", "help", "--help", "-h":
		if explicit {
			return nil, errors.New("shentu --confine " + args[0] + ": this command is run as root")
		}
		return args, nil
	}
	return nil, confineExec(confineCaps(args[0] != "patrol" && botBlocks()), args)
}

// stateIsServices: /var/lib/shentu is the shentu account's, as service
// install makes it where OpenRC runs the services.
func stateIsServices() bool {
	fi, err := os.Lstat(serviceState)
	if err != nil || !fi.IsDir() {
		return false
	}
	uid, _, err := lookupServiceUser()
	st, ok := fi.Sys().(*syscall.Stat_t)
	return err == nil && ok && int(st.Uid) == uid
}

// botBlocks: [bot] interaction is 3 or 4, so block_ip may change the
// firewall; a configuration that cannot be read gives the patrol's set.
var botBlocks = func() bool {
	cfg, err := loadConfig(configPath())
	return err == nil && cfg.Bot.Interaction >= 3
}
