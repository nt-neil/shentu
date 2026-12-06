package hostenv

import (
	"context"
	"strconv"
	"strings"
)

// FreeBSDCollector reads a FreeBSD host (BSD F1, plan 743e09): platform,
// resources, packages, accounts, processes, listeners and sshd. What a
// later step reads (patches, services, firewall, sign-ins) is said not
// collected yet.
type FreeBSDCollector struct{}

func (FreeBSDCollector) Name() string { return "freebsd" }

var (
	freebsdVersionArgv = []string{"/bin/freebsd-version", "-ku"}
	freebsdSysctlArgv  = []string{"/sbin/sysctl", "-n", "kern.osrelease", "hw.physmem", "vm.loadavg"}
	sockstatListenArgv = []string{"/usr/bin/sockstat", "-46l"}
	pkgQueryArgv       = []string{"/usr/local/sbin/pkg", "query", "%n %v"}
	// FreeBSD's ps takes "pid=,ppid=" as pid headed "ppid=": one -o each.
	freebsdPsArgv     = []string{"/bin/ps", "-axww", "-o", "pid=", "-o", "ppid=", "-o", "uid=", "-o", "user=", "-o", "etime=", "-o", "comm="}
	freebsdPsArgsArgv = []string{"/bin/ps", "-axww", "-o", "pid=", "-o", "args="}
)

// FreeBSDPkg is pkg itself; /usr/sbin/pkg is only the bootstrap, which
// offers to fetch pkg and is never run.
const FreeBSDPkg = "/usr/local/sbin/pkg"

func (FreeBSDCollector) Allowlist() [][]string {
	return [][]string{freebsdVersionArgv, freebsdSysctlArgv, sockstatListenArgv, pkgQueryArgv, freebsdPsArgv, freebsdPsArgsArgv, pkgAuditArgv}
}

func (c FreeBSDCollector) Collect(ctx context.Context, src Source) *Facts {
	info := src.Info()
	f := NewFacts(c.Name(), CollectorVersion, info.RecordedAt)
	f.Privilege = OK(Privilege{Elevated: info.Elevated})
	var sysctl []string
	if r, err := RunUnmasked(ctx, src, freebsdSysctlArgv); err == nil && r.ExitCode == 0 {
		sysctl = strings.Split(strings.TrimSpace(string(r.Stdout)), "\n")
	}
	f.Platform = c.Platform(ctx, src, sysctl)
	f.Resources = macResources(sysctl) // same sysctl shape: a byte count, then "{ 1 5 15 }"
	f.Packages = c.Packages(ctx, src)
	names, accounts := LinuxCollector{}.Accounts(src) // /etc/passwd and /etc/group as on Linux
	f.Accounts = accounts
	f.Processes = bsdProcesses(ctx, src, info.RecordedAt, freebsdPsArgv, freebsdPsArgsArgv)
	f.Listeners = c.Listeners(ctx, src, names)
	if f.Processes.Known() { // full process names: sockstat cuts them short
		byPID := map[int]string{}
		for _, p := range f.Processes.Value {
			byPID[p.PID] = p.Name
		}
		for i, l := range f.Listeners.Value {
			if n := byPID[l.PID]; n != "" {
				f.Listeners.Value[i].Process = n
			}
		}
	}
	f.RemoteAccess.SSH = LinuxCollector{}.SSHD(src, SSHDConfigPath)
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
	later := func(what string) string { return what + " on FreeBSD not collected yet" }
	f.Patches = Unknown[[]Patch](ReasonNotCollected, later("base system patches"))
	f.Services = Unknown[[]Service](ReasonNotCollected, later("rc.d services"))
	f.Persistence = Unknown[[]PersistenceItem](ReasonNotCollected, later("persistence"))
	f.Firewall = Unknown[Firewall](ReasonNotCollected, later("pf"))
	f.Protections = Unknown[Protections](ReasonNotCollected, later("protections"))
	f.Antimalware = NotApplicable[Antimalware]()
	f.RemoteAccess.RDP = NotApplicable[RDPConfig]()
	f.RemoteAccess.WinRM = NotApplicable[WinRMConfig]()
	f.RemoteAccess.SMB = Unknown[SMBConfig](ReasonNotCollected, later("file sharing"))
	f.AuthEvents = Unknown[AuthEvents](ReasonNotCollected, later("sign-in events"))
	f.Web = Unknown[Web](ReasonNotCollected, later("web servers"))
	return f
}

// Platform reads freebsd-version -ku: the kernel's version, then the
// userland's, which names the release (14.3-RELEASE-p2).
func (FreeBSDCollector) Platform(ctx context.Context, src Source, sysctl []string) Obs[Platform] {
	p := Platform{OS: "freebsd", Family: "freebsd", Distro: "freebsd", Arch: src.Info().GOARCH, PrettyName: "FreeBSD"}
	if len(sysctl) > 0 {
		p.Kernel = MaskSecrets(strings.TrimSpace(sysctl[0]))
	}
	r, err := RunUnmasked(ctx, src, freebsdVersionArgv)
	if err != nil || r.ExitCode != 0 {
		return Obs[Platform]{Status: StatusPartial, Reason: Classify(cmdErr(err, r)), Detail: "FreeBSD version unknown", Value: p}
	}
	lines := strings.Fields(string(r.Stdout))
	if len(lines) == 0 {
		return Obs[Platform]{Status: StatusPartial, Reason: ReasonParse, Detail: "freebsd-version printed nothing", Value: p}
	}
	p.Build = MaskSecrets(lines[len(lines)-1]) // userland, e.g. 14.3-RELEASE-p2
	p.Version, _, _ = strings.Cut(p.Build, "-")
	p.PrettyName += " " + p.Build
	return OK(p)
}

// Packages lists pkg's installed packages. A host without pkg (only the
// bootstrap in /usr/sbin) has none installed from packages.
func (FreeBSDCollector) Packages(ctx context.Context, src Source) Obs[PackageSet] {
	set := PackageSet{Manager: "pkg"}
	if !exists(src, FreeBSDPkg) {
		return Unknown[PackageSet](ReasonNotInstalled, "pkg is not installed")
	}
	r, err := RunUnmasked(ctx, src, pkgQueryArgv)
	if err != nil || r.ExitCode != 0 {
		return unknownFrom[PackageSet]("pkg query", cmdErr(err, r))
	}
	for _, l := range strings.Split(string(r.Stdout), "\n") {
		n, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if ok && n != "" && v != "" {
			set.Items = append(set.Items, Package{Name: n, Version: v, Source: "pkg"})
		}
	}
	return OK(set)
}

// Listeners reads sockstat -46l:
//
//	USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS   FOREIGN ADDRESS
//	root     sshd       812   4   tcp6   *:22            *:*
//
// read from the right, as a command name may hold spaces. names maps uid
// to account name; the socket's owner is given by uid.
func (FreeBSDCollector) Listeners(ctx context.Context, src Source, names map[string]string) Obs[[]Listener] {
	r, err := RunUnmasked(ctx, src, sockstatListenArgv)
	if err != nil || r.ExitCode != 0 {
		return unknownFrom[[]Listener]("sockstat", cmdErr(err, r))
	}
	uids := map[string]string{}
	for uid, n := range names {
		uids[n] = uid
	}
	out := []Listener{}
	bad := 0
	for _, l := range strings.Split(string(r.Stdout), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || f[0] == "USER" {
			continue
		}
		if len(f) < 7 {
			bad++
			continue
		}
		n := len(f)
		proto, local := f[n-3], f[n-2]
		switch proto {
		case "tcp4", "udp4":
			proto = proto[:3]
		case "tcp6", "udp6":
		case "tcp46", "udp46":
			proto = proto[:3] + "6"
		default:
			continue // sctp, divert
		}
		i := strings.LastIndex(local, ":")
		port, perr := strconv.Atoi(local[i+1:])
		if i < 0 || perr != nil {
			bad++
			continue
		}
		addr := strings.Trim(local[:i], "[]")
		if addr == "*" {
			addr = map[bool]string{true: "::", false: "0.0.0.0"}[strings.HasSuffix(proto, "6")]
		}
		li := Listener{Proto: proto, Addr: addr, Port: port, UID: uids[f[0]]}
		if pid, err := strconv.Atoi(f[n-5]); err == nil && f[0] != "?" {
			li.PID, li.Process = pid, strings.Join(f[1:n-5], " ")
		}
		out = append(out, li)
	}
	if bad > 0 {
		return Partial(out, ReasonParse, strconv.Itoa(bad)+" sockstat lines not understood")
	}
	return OK(out)
}
