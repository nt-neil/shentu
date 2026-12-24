package tools

// Site survey: what this server is, before judging what is unusual on it. Like a
// guard who walks the premises first: services and who can reach them, web and app
// stacks, databases, firewall, SSH settings, containers, cron and login accounts.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nt-neil/shentu/hostenv"
)

var siteProfile = Tool{
	Name:        "site_profile",
	Description: "Surveys the server: OS, running services and whether they listen on all interfaces, web servers, app stacks, databases, firewall, effective SSH settings, containers, cron files and login accounts, plus the risks that follow from them (e.g. a database reachable from the network). Use it first to understand the environment.",
	Params:      schema(`{"type":"object","properties":{}}`),
	Run: func(ctx context.Context, env *Env, args json.RawMessage) (any, error) {
		return Survey(ctx, env), nil
	},
}

// Service is one program that listens on the network.
type Service struct {
	Name   string   `json:"name"`
	Role   string   `json:"role"`
	Ports  []string `json:"ports"`
	Public bool     `json:"public"` // listens on a non-loopback address
}

// Risk is a finding that follows from the configuration itself.
type Risk struct {
	Key      string `json:"key"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
}

// uncheckedRisks are the risks that say a check could not tell (a file it
// needs could not be read): reports list them apart, every time, and never
// push them as alerts.
var uncheckedRisks = map[string]bool{"ssh:unreadable": true, "accounts:unreadable": true, "services:unreadable": true}

// uncheckedPrefix marks a risk from a check that could not tell (Windows
// survey, see surveyFromFacts).
const uncheckedPrefix = "unchecked:"

// Unchecked reports whether r says a check could not tell.
func Unchecked(r Risk) bool {
	return uncheckedRisks[r.Key] || strings.HasPrefix(r.Key, uncheckedPrefix)
}

// notYetPrefix marks an unchecked risk for a part this release does not
// check yet (not a permission missing): reports list it under its own
// heading.
const notYetPrefix = uncheckedPrefix + "notyet:"

// NotYet reports whether r is a part this release does not check yet.
func NotYet(r Risk) bool { return strings.HasPrefix(r.Key, notYetPrefix) }

// SiteProfile is the survey result. It is stored by patrol as the baseline.
type SiteProfile struct {
	// Cooling: for a risk key, what else the patrol's cooldown compares
	// (the rules a risk joins in one): changed, the risk is pushed again.
	Cooling       map[string]string `json:"-"`
	Time          time.Time         `json:"time"`
	OS            string            `json:"os"`
	Kernel        string            `json:"kernel"`
	Services      []Service         `json:"services"`
	Stacks        []string          `json:"app_stacks,omitempty"`
	Lockfiles     []string          `json:"lock_files,omitempty"`
	Firewall      string            `json:"firewall"`
	SSH           map[string]string `json:"ssh"`
	SSHHash       string            `json:"ssh_config_hash"`
	Containers    []string          `json:"containers,omitempty"`
	CronFiles     []string          `json:"cron_files"`
	LoginAccounts []string          `json:"login_accounts"`
	Risks         []Risk            `json:"risks,omitempty"`
}

var roles = map[string]string{
	"nginx": "web server", "apache2": "web server", "httpd": "web server", "caddy": "web server", "lighttpd": "web server",
	"mysqld": "database (MySQL)", "mariadbd": "database (MariaDB)", "postgres": "database (PostgreSQL)",
	"mongod": "database (MongoDB)", "redis-server": "cache (Redis)", "memcached": "cache (Memcached)",
	"node": "app (Node.js)", "python3": "app (Python)", "python": "app (Python)", "gunicorn": "app (Python)",
	"uwsgi": "app (Python)", "java": "app (Java)", "ruby": "app (Ruby)", "puma": "app (Ruby)",
	"dockerd": "containers (Docker)", "docker-proxy": "containers (Docker)", "containerd": "containers",
	"sshd": "SSH", "named": "DNS", "unbound": "DNS", "systemd-resolve": "DNS (local)", "master": "mail",
	"exim4": "mail", "sendmail": "mail", "vsftpd": "FTP", "proftpd": "FTP", "smbd": "file sharing (SMB)",
	"ollama": "local LLM", "chronyd": "time", "rpcbind": "RPC", "avahi-daemon": "mDNS",
	"systemd-network": "network (DHCP)", "dhclient": "network (DHCP)", "NetworkManager": "network",
}

// riskyIfPublic are services that should rarely be reachable from other machines.
var riskyIfPublic = map[string]bool{"mysqld": true, "mariadbd": true, "postgres": true, "mongod": true,
	"redis-server": true, "memcached": true, "rpcbind": true, "smbd": true}

// apacheWindowsUnchecked says what Windows does not check yet: an Apache
// there (C:\Apache24, XAMPP) is not evaluated for CVE-2026-119618, so it is
// said whenever Apache shows on the host (winApacheSeen) rather than
// skipped quietly.
var apacheWindowsUnchecked = Risk{notYetPrefix + "apache:windows", "info",
	"Apache on Windows (C:\\Apache24, XAMPP and the like) is not checked yet: if it runs here, CVE-2026-119618 (HTTP/2) is not evaluated; check its version and whether it serves HTTP/2 by hand"}

// Survey builds the profile. It only reads; nothing is changed.
func Survey(ctx context.Context, env *Env) SiteProfile {
	if onWindows() {
		f := windowsFacts(ctx)
		p := surveyFromFacts(f, env)
		p.Risks = append(p.Risks, phpRisks(ctx)...)
		p.Risks = append(p.Risks, nodeWindowsUnchecked(f)...)
		if winApacheSeen(f) {
			p.Risks = append(p.Risks, apacheWindowsUnchecked)
		}
		return p
	}
	p := SiteProfile{Time: time.Now().UTC(), Firewall: firewall(ctx)}
	plat, _ := hostPlatform()
	p.OS, p.Kernel = plat.PrettyName, plat.Kernel

	by := map[string]*Service{}
	ports, portsUnread := surveyPorts()
	if portsUnread != "" {
		// Not an empty, quiet-looking host (N-177-1): said once, for every
		// check of what listens, in the survey and in the patrol's "not
		// checked".
		p.Risks = append(p.Risks, Risk{"services:unreadable", "info", portsUnread})
	}
	for _, pt := range ports {
		name := pt.Process
		if name == "" {
			name = "unknown"
		}
		if strings.HasPrefix(name, "php-fpm") {
			name = "php-fpm"
		}
		s := by[name]
		if s == nil {
			role := roles[name]
			if name == "php-fpm" {
				role = "app (PHP)"
			}
			if role == "" {
				role = "other"
			}
			s = &Service{Name: name, Role: role}
			by[name] = s
		}
		s.Ports = append(s.Ports, fmt.Sprintf("%s/%d", pt.Proto, pt.Port))
		if ip := net.ParseIP(pt.Addr); ip != nil && !ip.IsLoopback() {
			s.Public = true
		}
	}
	cmds, kernel := cmdlines()
	p.Risks = append(p.Risks, vncRisks(ports, cmds, p.Firewall)...)
	p.Risks = append(p.Risks, aiNoAuthRisks(ports, cmds, procEnviron, kernel, p.Firewall)...)
	for _, s := range by {
		sort.Strings(s.Ports)
		s.Ports = dedupe(s.Ports)
		p.Services = append(p.Services, *s)
		if s.Public && riskyIfPublic[s.Name] {
			p.Risks = append(p.Risks, Risk{"exposed:" + s.Name, "critical",
				fmt.Sprintf("%s (%s) listens on all interfaces (%s); bind it to 127.0.0.1 or firewall it", s.Name, s.Role, strings.Join(s.Ports, ", "))})
		}
	}
	sort.Slice(p.Services, func(i, j int) bool { return p.Services[i].Name < p.Services[j].Name })

	stacks := map[string]bool{}
	for _, l := range FindLockfiles(env.AppPaths) {
		stacks[l.Ecosystem] = true
		if len(p.Lockfiles) < 20 {
			p.Lockfiles = append(p.Lockfiles, l.Path)
		}
	}
	for s := range stacks {
		p.Stacks = append(p.Stacks, s)
	}
	sort.Strings(p.Stacks)

	var unread []string
	p.SSH, p.SSHHash, unread = sshdSettings()
	p.Risks = append(p.Risks, sshRisks(p.SSH, unread)...)
	p.Risks = append(p.Risks, apacheH2Risk(ctx, apacheConfGlob)...)
	p.Risks = append(p.Risks, nginxRisks(ctx)...)
	p.Risks = append(p.Risks, webminRisk()...)
	p.Risks = append(p.Risks, lxdRisk(lxdAPIPorts)...)
	if p.Firewall == "none detected" && hasPublic(p.Services) {
		what := "no host firewall detected (nftables, ufw, firewalld); fine only if a cloud firewall covers this server"
		if HostGOOS == "darwin" {
			what = "no host firewall detected (the application firewall and pf are off); fine only if another firewall covers this Mac"
		} else if onBSD() { // OpenBSD: see hostenv.BSDFirewall
			what = "no host firewall detected (pf is off); fine only if a cloud firewall covers this server"
		}
		p.Risks = append(p.Risks, Risk{"firewall:none", "info", what})
	}
	p.Risks = append(p.Risks, hostRisksTail(ctx, hostSource())...)
	p.Risks = append(p.Risks, nodeRisks(ctx, env.HTTP)...)

	// Through the host source like every other read (S-173r3-1: os.Stat read
	// the machine running the survey, not the host it surveys, in a replay).
	src := hostSource()
	for _, sock := range []string{"/run/docker.sock", "/var/run/docker.sock"} {
		if st, err := hostenv.Stat(src, sock); err == nil {
			p.Containers = append(p.Containers, "docker")
			if st.Mode.Perm()&0o002 != 0 {
				p.Risks = append(p.Risks, Risk{"docker:socket", "critical", sock + " is writable by every user, which gives them root"})
			}
			break
		}
	}
	if _, err := hostenv.Stat(src, "/run/podman"); err == nil {
		p.Containers = append(p.Containers, "podman")
	}
	p.CronFiles = cronFiles()
	acc := AccountsAudit()
	p.LoginAccounts = acc.LoginAccounts
	if slices.Contains(acc.NotRead, "accounts") { // not an empty, clean-looking list (N-180-1)
		p.Risks = append(p.Risks, Risk{"accounts:unreadable", "info", "cannot tell the login accounts in full: " + Cut(acc.Note, 200)})
	}
	sudo := hostenv.SudoNopasswd(src)
	p.Risks = append(p.Risks, sudoRisks(sudo, sshPasswordLogin(linux.SSHD(src, sshdConfig).Value, plat.Family))...)
	p.Cooling = sudoCooling(sudo)
	p.Risks = append(p.Risks, rebootRisks(hostenv.Reboot(src, plat.Family, plat.Kernel))...)
	return p
}

// surveyPorts are the listening ports the survey judges, and what to say
// when they are not all of them ("" when they are): the tables that could
// be read are still judged.
func surveyPorts() (ports []Port, unread string) {
	if onMac() || onWindows() {
		ports, err := ListeningPorts()
		if err != nil {
			return nil, "cannot tell the listening services, so what is open to the network and new listening ports are not checked: " + Cut(err.Error(), 200)
		}
		return ports, ""
	}
	ports, partial, kernel, err := linuxPorts()
	if err != nil {
		return nil, "cannot tell the listening services, so what is open to the network and new listening ports are not checked: " + Cut(err.Error(), 200)
	}
	var said []string
	if partial != "" {
		if onBSD() && bsdBaseline(ports) {
			said = append(said, "cannot tell all the listening services, so what is open to the network and new listening ports are checked only in part: "+Cut(partial, 200))
		} else {
			said = append(said, "cannot tell all the listening services, so what is open to the network is checked only in part, and new listening ports are not checked: "+Cut(partial, 200))
		}
	}
	unowned := 0
	for _, p := range ports {
		if ip := net.ParseIP(p.Addr); p.PID == 0 && !kernel && !(ip != nil && ip.IsLoopback()) {
			unowned++
		}
	}
	if unowned > 0 {
		said = append(said, fmt.Sprintf("cannot tell which programs listen on %d port(s) open beyond 127.0.0.1, so whether a database or another service that should not be open is among them is not checked: "+
			"if this did not run as root (sudo), run it so to see them", unowned))
	}
	return ports, strings.Join(said, "; ")
}

// hostRisksTail are the survey's PHP risks and containerd's store not
// checked yet: a function of its own so a test can call it without
// surveying the machine it runs on (S-244-4: a lost call would drop
// containerd from the daily report with no test failing).
func hostRisksTail(ctx context.Context, src hostenv.Source) []Risk {
	return append(phpRisks(ctx), ContainerdNotYet(src)...)
}

// cmdlines reads the processes once and looks their command lines up.
// kernel says that a listener without a process is the kernel's own (NFS,
// lockd): only so when this runs as root and could read every process. On
// macOS netstat gives every socket's owner, root or not.
func cmdlines() (look func(pid int) string, kernel bool) {
	if onMac() {
		by := serverCmdlines(macProcList(context.Background()).Value)
		return func(pid int) string { return by[pid] }, true
	}
	src := hostSource()
	var procs hostenv.Obs[[]hostenv.Process]
	if onBSD() {
		procs = hostenv.BSDProcesses(context.Background(), src)
	} else {
		procs, _ = linux.Processes(src, nil)
	}
	by := serverCmdlines(procs.Value)
	return func(pid int) string { return by[pid] }, src.Info().Elevated && len(procs.Value) > 0 && procs.Status == hostenv.StatusOK
}

// serverCmdlines is each process's command line; a worker Python's
// multiprocessing started (uvicorn's --workers and --reload, which hold the
// listening socket too) has the one of the process that started it, or none,
// which reads as not seen, when that is gone (its parent is then init or a
// service manager) or could not be read.
func serverCmdlines(procs []hostenv.Process) map[int]string {
	by, parent := map[int]string{}, map[int]int{}
	for _, pr := range procs {
		c := pr.RawCmdline
		if c == "" { // read back from a fixture
			c = pr.Cmdline
		}
		by[pr.PID] = c
		if strings.Contains(c, "from multiprocessing.spawn import spawn_main") {
			parent[pr.PID] = pr.PPID
		}
	}
	for pid, pp := range parent {
		for range len(parent) { // a worker's own worker
			up, ok := parent[pp]
			if !ok {
				break
			}
			pp = up
		}
		by[pid] = ""
		if f := strings.Fields(by[pp]); len(f) > 0 && parent[pp] == 0 && isPython(f[0]) {
			by[pid] = by[pp]
		}
	}
	return by
}

// procEnviron is a process's environment, for checks that look whether a
// variable is set; it is never output. Only Linux has the file: elsewhere
// this is an error, and whether a variable is set is said to be unknown.
func procEnviron(pid int) ([]byte, error) {
	return hostenv.ReadFileMax(hostSource(), fmt.Sprintf("/proc/%d/environ", pid), 256<<10)
}

func hasPublic(s []Service) bool {
	for _, x := range s {
		if x.Public {
			return true
		}
	}
	return false
}

func dedupe(s []string) []string {
	var out []string
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

func firewall(ctx context.Context) string {
	src := hostSource()
	if onBSD() {
		return hostenv.BSDFirewall(ctx, src)
	}
	procs, _ := linux.Processes(src, nil)
	return linux.Firewall(ctx, src, procs.Value).Value.Extra["summary"]
}

// nftablesRoot is "/" except in tests.
var nftablesRoot = "/"

// nftablesAtBoot describes the nftables rules loaded at boot, read from the config files, which needs no privilege.
func nftablesAtBoot() string {
	src := hostSource()
	if nftablesRoot != "/" {
		live, _ := hostenv.NewLive(nil)
		live.Remap = map[string]string{"/": nftablesRoot}
		src = live
	}
	return linux.NftablesAtBoot(src)
}

// sshdConfig is the sshd configuration read; relative Include paths are under its folder.
var sshdConfig = "/etc/ssh/sshd_config"

// sshRisks are the risks of the sshd settings. A setting a file that could not
// be read may have set ("unknown") is not judged: it is reported as unknown.
func sshRisks(ssh map[string]string, unread []string) []Risk {
	var out []Risk
	pw := hostenv.SSHPasswordLogin(ssh)
	if pw == "yes" {
		out = append(out, Risk{"ssh:password", "warning", "SSH accepts passwords (" + hostenv.SSHPasswordWhy(ssh) + "); key-only login stops brute force"})
	}
	if ssh["permitrootlogin"] == "yes" {
		out = append(out, Risk{"ssh:root", "warning", "SSH allows root to log in with a password (PermitRootLogin yes)"})
	}
	if pw == "unknown" || ssh["permitrootlogin"] == "unknown" {
		why := "; check that the files are there and readable"
		if slices.ContainsFunc(unread, func(u string) bool { return strings.HasSuffix(u, "(permission denied)") }) {
			why = "; run Shentu as root, as sshd reads them"
		}
		out = append(out, Risk{"ssh:unreadable", "info", "cannot tell the SSH settings (PasswordAuthentication, PermitRootLogin): " +
			strings.Join(unread, ", ") + " could not be read" + why})
	}
	return out
}

// sshdFields splits one sshd_config line into its keyword and arguments, as sshd does
// (hostenv.SplitSSHDLine: "Key=Value", "Key = Value", quoted arguments).
func sshdFields(line string) []string {
	k, args := hostenv.SplitSSHDLine(line)
	if k == "" {
		return nil
	}
	return append([]string{k}, args...)
}

// sshdSettings returns the effective global sshd settings that matter for security,
// read by hostenv's LinuxCollector.SSHD: Include is followed in place and the first
// value wins, as in sshd; a Match block in the main file ends the global part, one in
// an included file ends only that file. A file or Include folder that cannot be read
// (sshd reads it as root) leaves every setting not set before it "unknown"; unread
// lists them, with Includes nested more than 4 deep and files past 256.
func sshdSettings() (map[string]string, string, []string) {
	o := linux.SSHD(hostSource(), sshdConfig)
	return o.Value.Settings, o.Value.Hash, o.Value.Unread
}

func cronFiles() []string { return linux.CronFiles(hostSource()) }

var safeName = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

// Brief is a short text version of the profile for the model's system prompt.
func (p SiteProfile) Brief() string {
	var b strings.Builder
	fmt.Fprintf(&b, "OS: %s, kernel %s. Firewall: %s.\n", p.OS, p.Kernel, p.Firewall)
	// Process names can be chosen by anyone who runs a program, so only names from the
	// known roles table reach the prompt; the rest are counted.
	b.WriteString("Services:")
	other := 0
	for _, s := range p.Services {
		if _, known := roles[s.Name]; !known && s.Name != "php-fpm" {
			other++
			continue
		}
		where := "local only"
		if s.Public {
			where = "network"
		}
		fmt.Fprintf(&b, " %s (%s, %s);", s.Name, s.Role, where)
	}
	if other > 0 {
		fmt.Fprintf(&b, " %d other service(s), see site_profile;", other)
	}
	if len(p.Stacks) > 0 {
		fmt.Fprintf(&b, "\nApp stacks: %s.", strings.Join(p.Stacks, ", "))
	}
	fmt.Fprintf(&b, "\nSSH: port %s, PermitRootLogin %s, PasswordAuthentication %s.", p.SSH["port"], p.SSH["permitrootlogin"], p.SSH["passwordauthentication"])
	if len(p.Containers) > 0 {
		fmt.Fprintf(&b, "\nContainers: %s.", strings.Join(p.Containers, ", "))
	}
	var accounts []string
	for _, a := range p.LoginAccounts {
		if safeName.MatchString(a) {
			accounts = append(accounts, a)
		}
	}
	fmt.Fprintf(&b, "\nLogin accounts: %s.", strings.Join(accounts, ", "))
	return b.String()
}

// Drift compares a new survey with the stored baseline.
func Drift(old, now SiteProfile) []Risk {
	var out []Risk
	if old.Time.IsZero() {
		return nil
	}
	if old.SSHHash != "" && now.SSHHash != old.SSHHash {
		out = append(out, Risk{"drift:ssh:" + now.SSHHash, "warning", "SSH server configuration changed since the last survey"})
	}
	for _, a := range diff(now.LoginAccounts, old.LoginAccounts) {
		out = append(out, Risk{"drift:account:" + a, "warning", "new login account since the last survey: " + a})
	}
	for _, f := range diff(now.CronFiles, old.CronFiles) {
		what := "new cron file"
		if onWindows() {
			what = "new autostart entry (run key, service, scheduled task, startup folder or WMI subscription)"
		}
		out = append(out, Risk{"drift:cron:" + f, "warning", what + " since the last survey: " + f})
	}
	return out // new services already show up as new listening ports
}

func diff(now, old []string) []string {
	seen := map[string]bool{}
	for _, v := range old {
		seen[v] = true
	}
	var out []string
	for _, v := range now {
		if !seen[v] {
			out = append(out, v)
		}
	}
	return out
}

// winApacheSeen: Apache shows on this Windows host: an httpd.exe process or
// service, C:\Apache24\conf\httpd.conf, or C:\xampp\apache. A path whose
// being there could not be told counts as seen.
func winApacheSeen(f *hostenv.Facts) bool {
	if f != nil {
		for _, p := range f.Processes.Value {
			if strings.EqualFold(p.Name, "httpd.exe") || strings.EqualFold(winBase(p.Exe), "httpd.exe") {
				return true
			}
		}
	}
	for _, b := range phpWinServiceBins() {
		if strings.EqualFold(winBase(winServiceExe(b)), "httpd.exe") {
			return true
		}
	}
	for _, p := range []string{`C:\Apache24\conf\httpd.conf`, `C:\xampp\apache`} {
		r, err := phpWinLocal(p)
		if err == nil {
			_, err = hostenv.Lstat(hostSource(), r)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return false
}
