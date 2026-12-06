package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/nt-neil/shentu/tools"
)

// On macOS launchd runs Shentu, as systemd does on Linux: the patrol every
// 30 minutes and the daily report at 09:00 (two jobs, one service, as the
// Windows service does both), and the bot, each a LaunchDaemon run as root.

// launchJob is one LaunchDaemon.
type launchJob struct {
	label string   // also the plist's name in /Library/LaunchDaemons
	args  []string // after the binary
	log   string   // in launchLogDir
	when  string   // the plist keys that say when it runs
	prog  string   // the program, when not Shentu's binary
}

const labelPrefix = "com.github.nt-neil.shentu."

var (
	patrolJobs = []launchJob{
		{labelPrefix + "patrol", []string{"patrol"}, "patrol.log",
			"\t<key>StartInterval</key>\n\t<integer>1800</integer>\n\t<key>ProcessType</key>\n\t<string>Background</string>\n", ""},
		{labelPrefix + "daily", []string{"patrol", "--daily"}, "daily.log",
			"\t<key>StartCalendarInterval</key>\n\t<dict>\n\t\t<key>Hour</key>\n\t\t<integer>9</integer>\n\t\t<key>Minute</key>\n\t\t<integer>0</integer>\n\t</dict>\n\t<key>ProcessType</key>\n\t<string>Background</string>\n", ""},
	}
	// The bot is started at load and again 30 seconds after it fails, as
	// shentu-bot.service is (Restart=on-failure, RestartSec=30).
	botJobs = []launchJob{
		{labelPrefix + "bot", []string{"bot"}, "bot.log",
			"\t<key>RunAtLoad</key>\n\t<true/>\n\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n\t<key>ThrottleInterval</key>\n\t<integer>30</integer>\n", ""},
	}
)

// Where the service's files go; tests point them elsewhere.
var (
	launchDaemons = "/Library/LaunchDaemons"
	launchLogDir  = "/var/log/shentu"
	newsyslogConf = "/etc/newsyslog.d/shentu.conf"
	serviceExe    = os.Executable
	serviceRoot   = privileged
	launchctl     = func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "/bin/launchctl", args...).CombinedOutput()
	}
)

// newsyslog keeps the logs small: rotated at 1 MB, five kept, compressed.
const newsyslogLine = "# Shentu's launchd logs (shentu service install)\n" +
	"/var/log/shentu/*.log\troot:wheel\t600\t5\t1024\t*\tGNJ\n"

const serviceUsage = "usage: sudo " + darwinShentu + " service install|uninstall|start|stop|status [--bot]"

func serviceCommand(ctx context.Context, cfg *Config, _ *tools.Env, args []string) error {
	jobs := patrolJobs
	if len(args) == 2 && args[1] == "--bot" {
		jobs, args = botJobs, args[:1]
	}
	if len(args) != 1 {
		return errors.New(serviceUsage)
	}
	if args[0] == "status" {
		for _, j := range jobs {
			fmt.Printf("%s: %s\n", j.label, jobState(ctx, j))
		}
		return nil
	}
	if !serviceRoot() {
		return errors.New("shentu service " + args[0] + " changes launchd's daemons; run it with sudo")
	}
	switch args[0] {
	case "install":
		return installJobs(ctx, jobs)
	case "pf-on": // pfJob, at every start (pfboot_darwin.go)
		return pfOn(ctx, cfg)
	case "uninstall":
		if jobs[0].label == patrolJobs[0].label { // block_ip's blocks and pf go with the patrol
			if err := uninstallPf(ctx, cfg); err != nil {
				return err
			}
		}
		return uninstallJobs(ctx, jobs)
	case "start":
		for _, j := range jobs {
			if _, err := os.Lstat(plistPath(j)); err != nil {
				return fmt.Errorf("%s is not installed: sudo "+darwinShentu+" service install%s", j.label, botFlag(jobs))
			}
			if err := loadJob(ctx, j); err != nil {
				return err
			}
		}
		return nil
	case "stop":
		for _, j := range jobs {
			bootout(ctx, j)
		}
		return nil
	}
	return errors.New(serviceUsage)
}

func botFlag(jobs []launchJob) string {
	if jobs[0].label == botJobs[0].label {
		return " --bot"
	}
	return ""
}

func plistPath(j launchJob) string { return filepath.Join(launchDaemons, j.label+".plist") }

// plist is the job's property list, running exe.
func (j launchJob) plist(exe string) []byte {
	var b bytes.Buffer
	esc := func(s string) string {
		var e bytes.Buffer
		xml.EscapeText(&e, []byte(s))
		return e.String()
	}
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n")
	fmt.Fprintf(&b, "\t<key>Label</key>\n\t<string>%s</string>\n", j.label)
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	if j.prog != "" {
		exe = j.prog
	}
	for _, a := range append([]string{exe}, j.args...) {
		fmt.Fprintf(&b, "\t\t<string>%s</string>\n", esc(a))
	}
	b.WriteString("\t</array>\n")
	b.WriteString(j.when)
	// Files it creates are root's alone (umask 077); so are its logs.
	log := esc(filepath.Join(launchLogDir, j.log))
	fmt.Fprintf(&b, "\t<key>Umask</key>\n\t<integer>63</integer>\n\t<key>StandardOutPath</key>\n\t<string>%s</string>\n\t<key>StandardErrorPath</key>\n\t<string>%s</string>\n", log, log)
	b.WriteString("</dict>\n</plist>\n")
	return b.Bytes()
}

// trustedBinary: launchd runs exe as root, so exe and every folder above it
// must be root's alone (owner root, no write for group or others), or the
// user who could replace it would run code as root. Homebrew's
// /usr/local/bin on Intel Macs is a user's: install.sh puts Shentu in
// /usr/local/shentu/bin instead.
func trustedBinary(exe string) error {
	for p := exe; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("%s is a link", p)
		case !ok || st.Uid != 0:
			return fmt.Errorf("%s is not owned by root", p)
		case fi.Mode().Perm()&0o022 != 0:
			return fmt.Errorf("%s may be written by its group or others (mode %v)", p, fi.Mode().Perm())
		}
		if p == "/" || p == filepath.Dir(p) {
			return nil
		}
	}
}

// installJobs writes the jobs' plists (root's, 0644, as launchd requires)
// and (re)loads them, so a reinstall runs the binary and settings now in
// place.
func installJobs(ctx context.Context, jobs []launchJob) error {
	exe, err := serviceExe()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return err
	}
	if err := trustedBinary(exe); err != nil {
		return fmt.Errorf("launchd would run %s as root, but %v; install Shentu with install.sh (it puts it in /usr/local/shentu/bin) and run that one", exe, err)
	}
	if err := os.MkdirAll(launchLogDir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(launchLogDir); err != nil || !fi.IsDir() {
		return fmt.Errorf("refusing %s: a link or not a folder", launchLogDir)
	}
	if err := os.Chmod(launchLogDir, 0o700); err != nil {
		return err
	}
	if err := writeRootFile(newsyslogConf, []byte(newsyslogLine)); err != nil {
		return err
	}
	for _, j := range jobs {
		if err := writeRootFile(plistPath(j), j.plist(exe)); err != nil {
			return err
		}
		bootout(ctx, j)
		if err := loadJob(ctx, j); err != nil {
			return err
		}
	}
	return nil
}

// writeRootFile replaces p with b, mode 0644, by a rename in its folder.
func writeRootFile(p string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(p), ".shentu-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// loadJob loads j into launchd's system domain if it is not, and enables it.
func loadJob(ctx context.Context, j launchJob) error {
	launchctl(ctx, "enable", "system/"+j.label)
	if _, err := launchctl(ctx, "print", "system/"+j.label); err == nil {
		return nil
	}
	if out, err := launchctl(ctx, "bootstrap", "system", plistPath(j)); err != nil {
		return fmt.Errorf("launchctl bootstrap %s: %v %s", j.label, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// bootout unloads j (it stays installed: loaded again at boot or by start).
func bootout(ctx context.Context, j launchJob) {
	launchctl(ctx, "bootout", "system/"+j.label)
}

// uninstallJobs unloads the jobs and removes their plists; the newsyslog
// line goes with the last of Shentu's jobs. Logs, state and settings stay.
func uninstallJobs(ctx context.Context, jobs []launchJob) error {
	for _, j := range jobs {
		bootout(ctx, j)
		if err := os.Remove(plistPath(j)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if left, _ := filepath.Glob(filepath.Join(launchDaemons, labelPrefix+"*.plist")); len(left) == 0 {
		if err := os.Remove(newsyslogConf); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// jobState says whether j is installed and loaded, and how it last ended.
func jobState(ctx context.Context, j launchJob) string {
	if _, err := os.Lstat(plistPath(j)); err != nil {
		return "not installed"
	}
	out, err := launchctl(ctx, "print", "system/"+j.label)
	if err != nil {
		return "installed, not loaded (sudo " + darwinShentu + " service start" + botFlag([]launchJob{j}) + ")"
	}
	var parts []string
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(l)
		for _, k := range []string{"state = ", "last exit code = "} {
			if v, ok := strings.CutPrefix(l, k); ok {
				parts = append(parts, strings.TrimSuffix(k, " = ")+" "+v)
			}
		}
	}
	if len(parts) == 0 {
		return "loaded"
	}
	return "loaded, " + strings.Join(parts, ", ")
}
