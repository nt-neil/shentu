package hostenv

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// OpenBSDCollector reads an OpenBSD host (BSD O1, plan 743e09): platform,
// resources, packages, accounts, processes, listeners, sshd and sshd's
// failed logins. Every format here was read from OpenBSD 7.9 and 7.8 VMs
// first (openbsd.yml); what a later step reads (syspatch, rc.d services,
// pf, web logs) is said not collected yet.
type OpenBSDCollector struct{}

func (OpenBSDCollector) Name() string { return "openbsd" }

var (
	openbsdSysctlArgv = []string{"/sbin/sysctl", "-n", "kern.osrelease", "hw.physmem", "vm.loadavg"}
	fstatArgv         = []string{"/usr/bin/fstat", "-n"}
	netstatInet4Argv  = []string{"/usr/bin/netstat", "-an", "-f", "inet"}
	netstatInet6Argv  = []string{"/usr/bin/netstat", "-an", "-f", "inet6"}
	pkgInfoArgv       = []string{"/usr/sbin/pkg_info", "-q"}
	// OpenBSD's ps reads one -o each as FreeBSD's does (and "pid=,ppid="
	// the same way); one argv for both.
	openbsdPsArgv     = freebsdPsArgv
	openbsdPsArgsArgv = freebsdPsArgsArgv
)

// OpenBSDAuthLog is where OpenBSD's syslog writes sshd's logins (auth.info
// in /etc/syslog.conf); root and wheel only (0640).
const OpenBSDAuthLog = "/var/log/authlog"

var reOpenBSDRelease = regexp.MustCompile(`^\d+\.\d+$`)

func (OpenBSDCollector) Allowlist() [][]string {
	return [][]string{openbsdSysctlArgv, fstatArgv, netstatInet4Argv, netstatInet6Argv, pkgInfoArgv, openbsdPsArgv, openbsdPsArgsArgv,
		syspatchListArgv, syspatchCheckArgv, pkgUpdateArgv, kernOSVersionArgv,
		bsdRouteDefault4Argv, bsdRouteDefault6Argv, fstatRootArgv, bsdIfconfigArgv, openbsdRoutes4Argv, openbsdRoutes6Argv, pfInfoArgv} // O3c, S-447-2: block_ip's lockout guards
}

func (c OpenBSDCollector) Collect(ctx context.Context, src Source) *Facts {
	info := src.Info()
	f := NewFacts(c.Name(), CollectorVersion, info.RecordedAt)
	f.Privilege = OK(Privilege{Elevated: info.Elevated})
	var sysctl []string
	if r, err := RunUnmasked(ctx, src, openbsdSysctlArgv); err == nil && r.ExitCode == 0 {
		sysctl = strings.Split(strings.TrimSpace(string(r.Stdout)), "\n")
	}
	f.Platform = c.Platform(src, sysctl)
	f.Resources = macResources(sysctl) // a byte count, then the load averages (no braces on OpenBSD)
	f.Packages = c.Packages(ctx, src)
	names, accounts := LinuxCollector{}.Accounts(src) // /etc/passwd and /etc/group as on Linux
	f.Accounts = accounts
	f.Processes, f.Listeners = BSDSockets(ctx, src, names)
	f.RemoteAccess.SSH = sshdWith(src, SSHDConfigPath, OpenBSDSSHDDefaults())
	f.SSHKeys = Unknown[[]AuthorizedKeyFile](f.Accounts.Reason, "accounts unknown")
	if f.Accounts.Known() {
		var login []Account
		for _, a := range f.Accounts.Value {
			if a.CanLogin || a.UID == "0" {
				login = append(login, a)
			}
		}
		f.SSHKeys = LinuxCollector{}.SSHKeyFiles(src, login)
	}
	later := func(what string) string { return what + " on OpenBSD not collected yet" }
	f.Patches = Unknown[[]Patch](ReasonNotCollected, later("base system patches"))
	f.Services = Unknown[[]Service](ReasonNotCollected, later("rc.d services"))
	f.Persistence = Unknown[[]PersistenceItem](ReasonNotCollected, later("persistence"))
	f.Firewall = Unknown[Firewall](ReasonNotCollected, later("pf"))
	f.Protections = Unknown[Protections](ReasonNotCollected, later("protections"))
	f.Antimalware = NotApplicable[Antimalware]()
	f.RemoteAccess.RDP = NotApplicable[RDPConfig]()
	f.RemoteAccess.WinRM = NotApplicable[WinRMConfig]()
	f.RemoteAccess.SMB = Unknown[SMBConfig](ReasonNotCollected, later("file sharing"))
	f.AuthEvents = c.AuthEvents(ctx, src, info.RecordedAt, nil)
	f.Web = Unknown[Web](ReasonNotCollected, later("web servers"))
	return f
}

// Platform reads kern.osrelease (7.9). The errata installed (syspatch)
// are package_vulns' (OpenBSDSyspatch).
func (OpenBSDCollector) Platform(src Source, sysctl []string) Obs[Platform] {
	p := Platform{OS: "openbsd", Family: "openbsd", Distro: "openbsd", Arch: src.Info().GOARCH, PrettyName: "OpenBSD"}
	if len(sysctl) == 0 {
		return Obs[Platform]{Status: StatusPartial, Reason: ReasonCommandFailed, Detail: "OpenBSD version unknown", Value: p}
	}
	rel := strings.TrimSpace(sysctl[0])
	if !reOpenBSDRelease.MatchString(rel) {
		return Obs[Platform]{Status: StatusUnknown, Reason: ReasonParse, Detail: "kern.osrelease not understood", Value: p}
	}
	p.Version, p.Build, p.Kernel = rel, rel, rel
	p.PrettyName += " " + rel
	return OK(p)
}

// Packages reads pkg_info -q: one installed package a line, its name then
// its version from the first "-" before a digit (py3-packaging-26.0,
// vmm-firmware-1.16.3p12). A host may have none installed.
func (OpenBSDCollector) Packages(ctx context.Context, src Source) Obs[PackageSet] {
	r, err := RunUnmasked(ctx, src, pkgInfoArgv)
	if err != nil || r.ExitCode != 0 {
		return unknownFrom[PackageSet]("pkg_info", cmdErr(err, r))
	}
	set := PackageSet{Manager: "pkg_info", Items: []Package{}}
	bad := 0
	for _, l := range strings.Split(string(r.Stdout), "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		n, v, ok := splitOpenBSDPkg(l)
		if !ok {
			bad++
			continue
		}
		set.Items = append(set.Items, Package{Name: n, Version: v, Source: "pkg_info"})
	}
	if bad > 0 {
		return Partial(set, ReasonParse, strconv.Itoa(bad)+" pkg_info lines not understood")
	}
	return OK(set)
}

// splitOpenBSDPkg splits "stem-version[-flavor]" at the first "-" before a
// digit.
func splitOpenBSDPkg(s string) (name, version string, ok bool) {
	if strings.ContainsAny(s, " \t:/") {
		return "", "", false
	}
	for i := 1; i+1 < len(s); i++ {
		if s[i] == '-' && s[i+1] >= '0' && s[i+1] <= '9' {
			return s[:i], s[i+1:], true
		}
	}
	return "", "", false
}

// Listeners reads fstat -n's internet sockets:
//
//	USER     CMD          PID   FD  DEV      INUM        MODE    R/W    SZ|DV
//	root     my daemon  42243    3* internet stream tcp 0xffff800000c0f420 *:4446
//	_ntp     ntpd       15859    6* internet dgram udp 192.168.122.10:21509 <-> 162.159.200.123:123
//
// read from the last "internet" a socket's type follows: a command name may
// hold spaces and any word, "internet" too, and nothing after a socket's own
// is the user's to choose. The columns do not keep their width. fstat cannot tell a TCP socket in LISTEN from
// one bound and never listened on: netstat -an, which says LISTEN but not
// whose, decides, and a listening port no process holds is kept without
// one. A UDP socket bound to a port and connected to no peer listens.
// A socket line not understood is counted, never taken as nothing there.
func (OpenBSDCollector) Listeners(ctx context.Context, src Source, names map[string]string) Obs[[]Listener] {
	r, err := RunUnmasked(ctx, src, fstatArgv)
	if err != nil || r.ExitCode != 0 {
		return unknownFrom[[]Listener]("fstat", cmdErr(err, r))
	}
	uids := map[string]string{}
	for uid, n := range names {
		uids[n] = uid
	}
	listen, lwhy, lerr := netstatListen(ctx, src)
	var socks []Listener // bound, unconnected sockets, in fstat's order
	bad, header := 0, false
	for _, l := range strings.Split(string(r.Stdout), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		if f[0] == "USER" && len(f) > 2 && f[1] == "CMD" {
			header = true
			continue
		}
		at := -1
		for i := len(f) - 2; i >= 0; i-- {
			if (f[i] == "internet" || f[i] == "internet6") && fstatSockType(f[i+1]) {
				at = i
				break
			}
		}
		if at < 0 {
			continue // files, pipes, unix and route sockets
		}
		li, ok := fstatSocket(f, at)
		if !ok {
			bad++
			continue
		}
		if li.Port == 0 || li.Proto == "" { // unbound, or connected to a peer
			continue
		}
		li.UID = uids[f[0]]
		socks = append(socks, li)
	}
	if !header { // fstat always prints its header
		return Unknown[[]Listener](ReasonParse, "fstat's answer not understood (no header)")
	}
	// N-401-1: netstat naming no TCP socket in LISTEN while fstat holds
	// bound ones is not taken as nothing listening; S-401-2: judged for
	// IPv4 and IPv6 apart, as each is its own netstat answer.
	if lerr == nil {
		var none []string // S-403-2: every family missing its LISTEN, named
		for _, p := range []string{"tcp", "tcp6"} {
			listed := false
			for k := range listen {
				if strings.HasPrefix(k, p+" ") {
					listed = true
					break
				}
			}
			if !listed && slices.ContainsFunc(socks, func(l Listener) bool { return l.Proto == p }) {
				none = append(none, "netstat lists no "+p+" socket in LISTEN")
			}
		}
		if len(none) > 0 {
			lwhy, lerr = ReasonParse, errors.New(strings.Join(none, "; "))
		}
	}
	out := []Listener{}
	held := map[string]bool{}
	for _, li := range socks {
		k := li.Proto + " " + li.Addr + " " + strconv.Itoa(li.Port)
		if strings.HasPrefix(li.Proto, "tcp") {
			if lerr == nil && !listen[k] {
				continue // bound, not listening
			}
			if held[k] { // one listening socket, held by more processes
				continue
			}
			held[k] = true
		}
		out = append(out, li)
	}
	if lerr == nil {
		keys := make([]string, 0, len(listen))
		for k := range listen {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if !held[k] {
				f := strings.Fields(k)
				port, _ := strconv.Atoi(f[2])
				out = append(out, Listener{Proto: f[0], Addr: f[1], Port: port})
			}
		}
	}
	badLines := strconv.Itoa(bad) + " fstat socket lines not understood"
	switch {
	case lerr != nil:
		why := NetstatUnread + " (" + lerr.Error() + "): TCP sockets bound but not listening may be listed"
		if bad > 0 {
			why += "; " + badLines
		}
		return Partial(out, lwhy, why)
	case bad > 0:
		return Partial(out, ReasonParse, badLines)
	}
	return OK(out)
}

// NetstatUnread begins the detail of OpenBSD listeners that may hold sockets
// not listening: netstat, which tells them apart, was not read.
const NetstatUnread = "netstat not read"

// fstatSockType is one of the socket types fstat prints (its stypename, or
// "?" and the number).
func fstatSockType(w string) bool {
	switch w {
	case "stream", "dgram", "raw", "rdm", "seqpak", "unused":
		return true
	}
	return strings.HasPrefix(w, "?")
}

// fstatSocket reads one fstat socket line from its "internet" word at:
// the PID and command before it, then the type, protocol, the TCP
// control block's address (TCP only), the local address and, for a
// connected socket, an arrow and the peer. A connected socket comes back
// with no protocol.
func fstatSocket(f []string, at int) (Listener, bool) {
	var li Listener
	if at < 4 {
		return li, false
	}
	pid, err := strconv.Atoi(f[at-2])
	if err != nil || pid <= 0 || strings.TrimSuffix(f[at-1], "*") == "" {
		return li, false
	}
	li.PID, li.Process = pid, strings.Join(f[1:at-2], " ")
	rest := f[at+1:]
	if len(rest) < 3 {
		return li, false
	}
	v6 := f[at] == "internet6"
	switch {
	case rest[0] == "stream" && rest[1] == "tcp":
		li.Proto = "tcp"
		if len(rest) < 4 || !strings.HasPrefix(rest[2], "0x") {
			return li, false
		}
		rest = rest[3:]
	case rest[0] == "dgram" && rest[1] == "udp":
		li.Proto = "udp"
		rest = rest[2:]
	default:
		return Listener{}, true // raw and other sockets: not a listener
	}
	if v6 {
		li.Proto += "6"
	}
	addr, port, ok := splitHostPort(rest[0], v6)
	if !ok {
		return li, false
	}
	li.Addr, li.Port = addr, port
	switch len(rest) {
	case 1:
	case 3:
		if rest[1] != "<--" && rest[1] != "-->" && rest[1] != "<->" {
			return li, false
		}
		li.Proto = "" // connected
	default:
		return li, false
	}
	return li, true
}

// splitHostPort reads fstat's "*:22", "127.0.0.1:25", "[::1]:25" and
// "[fe80::1%lo0]:25"; "*" is any address of the family.
func splitHostPort(s string, v6 bool) (string, int, bool) {
	i := strings.LastIndex(s, ":")
	if i <= 0 {
		return "", 0, false
	}
	port, err := strconv.Atoi(s[i+1:])
	if err != nil || port < 0 || port > 65535 {
		return "", 0, false
	}
	h := s[:i]
	if strings.HasPrefix(h, "[") != strings.HasSuffix(h, "]") || (v6 && h != "*" && !strings.HasPrefix(h, "[")) {
		return "", 0, false
	}
	h = strings.Trim(h, "[]")
	if h == "*" {
		h = map[bool]string{true: "::", false: "0.0.0.0"}[v6]
	}
	if h == "" {
		return "", 0, false
	}
	return h, port, true
}

// netstatListen reads netstat -an's TCP sockets in LISTEN, for IPv4 and
// IPv6, as "tcp 0.0.0.0 22" and "tcp6 :: 22" (netstat writes "*.22",
// "127.0.0.1.25", "fe80::1%lo0.25"). An answer without the TCP table's
// header ("Proto ... Local Address ... TCP-State") is not understood
// (N-401-1), and why comes back with the error.
func netstatListen(ctx context.Context, src Source) (map[string]bool, Reason, error) {
	out := map[string]bool{}
	for _, argv := range [][]string{netstatInet4Argv, netstatInet6Argv} {
		r, err := RunUnmasked(ctx, src, argv)
		if err != nil || r.ExitCode != 0 {
			err = cmdErr(err, r)
			return nil, Classify(err), err
		}
		header := false
		for _, l := range strings.Split(string(r.Stdout), "\n") {
			if strings.HasPrefix(l, "Proto") && strings.Contains(l, "Local Address") && strings.HasSuffix(strings.TrimSpace(l), "TCP-State") {
				header = true
				continue
			}
			f := strings.Fields(l)
			if len(f) < 6 || f[len(f)-1] != "LISTEN" || (f[0] != "tcp" && f[0] != "tcp6") {
				continue
			}
			i := strings.LastIndex(f[3], ".")
			port, err := strconv.Atoi(f[3][i+1:])
			if i <= 0 || err != nil {
				return nil, ReasonParse, errors.New("netstat address not understood: " + f[3])
			}
			h := f[3][:i]
			if h == "*" {
				h = map[bool]string{true: "::", false: "0.0.0.0"}[f[0] == "tcp6"]
			}
			out[f[0]+" "+h+" "+strconv.Itoa(port)] = true
		}
		if !header {
			return nil, ReasonParse, errors.New(strings.Join(argv[1:], " ") + ": no TCP table header")
		}
	}
	return out, "", nil
}

// AuthEvents counts the last 24 hours of sshd's failed logins by source
// from authlog, unverified: syslog takes a line from anyone (logger).
func (c OpenBSDCollector) AuthEvents(ctx context.Context, src Source, at time.Time, logPaths []string) Obs[AuthEvents] {
	if logPaths == nil {
		logPaths = []string{OpenBSDAuthLog}
	}
	since := at.Add(-24 * time.Hour)
	var aggs []*SSHLogins
	source, verified, err := c.ScanAuthLogs(ctx, src, logPaths, since, func() func(string) {
		a := NewSSHLogins(since, at, "")
		aggs = append(aggs, a)
		return a.Add
	})
	return authEventsFrom(aggs, source, verified, err)
}

// errNoOpenBSDJournal: sshd's logins are in syslog's text files only.
var errNoOpenBSDJournal = errors.New("OpenBSD has no journal")

const openbsdAuthWhy = "OpenBSD logs sshd through syslog"

// ScanAuthLogs streams the text auth logs among logPaths changed since
// since to a consumer from sink, newsyslog's last turned-over file first
// (authlog.0.gz, gunzipped) when it was written in the window, as Linux
// reads auth.log.1: newsyslog keeps the old file's mtime, its last line
// (OpenBSD 7.9 and 7.8 VMs, .agent-team probes bsd-openbsd-o2c). An older
// one (authlog.1.gz) in the window too, after turnovers forced or by size,
// is not read: the counts are then partial.
func (OpenBSDCollector) ScanAuthLogs(ctx context.Context, src Source, logPaths []string, since time.Time, sink func() func(line string)) (source string, verified bool, err error) {
	files := authLogFiles(src, logPaths, since)
	var older, unread []string
	var uerr error
	for _, p := range logPaths {
		if !strings.Contains(p, "auth") {
			continue
		}
		// a turned-over file that cannot even be looked at (a link loop,
		// no access to the folder) is said unread, never skipped (S-408-1)
		st, err := Stat(src, p+".0.gz")
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			unread = append(unread, p+".0.gz ("+string(Classify(err))+")")
			uerr = cmp.Or(uerr, err)
		}
		if err == nil && !st.ModTime.Before(since) {
			files = append([]string{p + ".0.gz"}, files...)
			st, err := Stat(src, p+".1.gz")
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				unread = append(unread, p+".1.gz ("+string(Classify(err))+")")
				uerr = cmp.Or(uerr, err)
			}
			if err == nil && !st.ModTime.Before(since) {
				older = append(older, p+".1.gz")
			}
		}
	}
	if len(files) == 0 && len(unread) > 0 {
		return "none (" + openbsdAuthWhy + "; " + strings.Join(unread, ",") + " unreadable)", false, uerr
	}
	if len(files) == 0 {
		return "none (no auth log readable; " + openbsdAuthWhy + ")", false, fmt.Errorf("%w: no auth log changed in the window", fs.ErrNotExist)
	}
	source, verified, err = scanAuthText(src, files, since, sink, errNoOpenBSDJournal, openbsdAuthWhy)
	if len(older) > 0 {
		source += "; not read: " + strings.Join(older, ",") + " (turned over earlier, also in the window)"
		if err == nil {
			err = fmt.Errorf("%w: %s also in the window, not read", ErrTruncated, strings.Join(older, ","))
		}
	}
	if len(unread) > 0 {
		source += "; unreadable: " + strings.Join(unread, ",")
		if err == nil {
			err = fmt.Errorf("%w: %s unreadable", ErrTruncated, strings.Join(unread, ","))
		}
	}
	return source, verified, err
}

// OpenBSDSSHDDefaults are OpenSSH's own, as sshd -T with an empty file
// said on OpenBSD 7.9 and 7.8 (openbsd.yml): root by key only, passwords
// yes. OpenBSD's sshd has no UsePAM, and with PasswordAuthentication no
// its keyboard-interactive asked for no password (measured: refused
// without a prompt), so UsePAM stays no.
func OpenBSDSSHDDefaults() map[string]string { return SSHDDefaults() }
