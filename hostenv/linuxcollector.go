package hostenv

// The Linux collector. The file name avoids the _linux suffix on purpose:
// it only talks to a Source, so it builds and replays everywhere.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// LinuxCollector gathers hostfacts on Linux from /proc, /etc and the package
// database. It runs read-only commands only (dpkg-query, or rpm twice).
type LinuxCollector struct{}

func (LinuxCollector) Name() string { return "linux" }

var (
	dpkgArgv = []string{"/usr/bin/dpkg-query", "-W", "-f", DpkgQueryFormat}
	rpmArgv  = []string{"/usr/bin/rpm", "-qa", "--qf", RpmQueryFormat}
	// rpmSourceArgv reads each package's source rpm (RpmSourceFormat).
	rpmSourceArgv = []string{"/usr/bin/rpm", "-qa", "--qf", RpmSourceFormat}
	// rpmModuleArgv reads each package's module stream (RpmModuleFormat; RHEL).
	rpmModuleArgv = []string{"/usr/bin/rpm", "-qa", "--qf", RpmModuleFormat}
)

func init() {
	registerBig(rpmSourceArgv, 16<<20, MaxTimeout)
	registerBig(rpmModuleArgv, 16<<20, MaxTimeout)
	for _, a := range dpkgBuiltUsingArgvs() {
		registerBig(a, 0, MaxTimeout)
	}
}

func (LinuxCollector) Allowlist() [][]string {
	l := append([][]string{dpkgArgv, rpmArgv, rpmSourceArgv, rpmModuleArgv, rpmVendorArgv, rpmQalArgv, nftListArgv, iptablesArgv, iptablesSbin, journalArgv, journalBinArgv, journalSockArgv, journalSockBinArgv, journalSSHDArgv, journalSSHDBinArgv, journalSSHDSockArgv, journalSSHDSockBinArgv}, append(journalUnitArgvs(), sshJournalArgvs()...)...)
	l = append(l, dpkgBuiltUsingArgvs()...)
	return append(l, webPackageArgvs()...)
}

// DpkgBuiltUsingFormat is the -f of the Built-Using query: a signed
// package's Built-Using names the source package and version it signs
// (grub-efi-amd64-signed: "grub2 (= 2.06-13+deb12u2)").
const DpkgBuiltUsingFormat = "${Package}\t${Built-Using}\n"

// maxBuiltUsingNames is how many packages one Built-Using query names; more
// are asked in further queries of up to as many.
const maxBuiltUsingNames = 16

// DpkgBuiltUsingArgv asks dpkg for the Built-Using of the packages named,
// each its own argument (no shell).
func DpkgBuiltUsingArgv(names []string) []string {
	return append([]string{dpkgQueryPath, "-W", "-f", DpkgBuiltUsingFormat}, names...)
}

// dpkgBuiltUsingArgvs allow the Built-Using query of 1 to maxBuiltUsingNames
// package names (SlotPkg: a package name, never an option).
func dpkgBuiltUsingArgvs() [][]string {
	var l [][]string
	for n := 1; n <= maxBuiltUsingNames; n++ {
		l = append(l, DpkgBuiltUsingArgv(slices.Repeat([]string{SlotPkg}, n)))
	}
	return l
}

// The package queries of the web server checks (tools: nginx's and
// Apache's versions and nginx's changelog), each an exact argv, so they
// run through the host source like every other read: a replay or another
// host's survey is never answered by the machine running it.
var (
	NginxPackages = []string{"nginx", "nginx-core", "nginx-full", "nginx-light", "nginx-extras", "openresty"}
	NginxRPMs     = []string{"nginx", "openresty"}
	dpkgStatusFmt = "${db:Status-Status} ${Version}"
	rpmVersionFmt = "%{EPOCHNUM}:%{VERSION}-%{RELEASE}"
	dpkgQueryPath = "/usr/bin/dpkg-query"
	rpmPath       = "/usr/bin/rpm"
	apacheDpkgPkg = "apache2"
	apacheRPMPkg  = "httpd"
)

// DpkgStatusArgv asks dpkg for pkg's status and version.
func DpkgStatusArgv(pkg string) []string {
	return []string{dpkgQueryPath, "-W", "-f", dpkgStatusFmt, pkg}
}

// DpkgVersionArgv asks dpkg for pkg's version (Apache).
func DpkgVersionArgv(pkg string) []string {
	return []string{dpkgQueryPath, "-W", "-f", "${Version}", pkg}
}

// RPMVersionArgv asks rpm for pkg's epoch, version and release.
func RPMVersionArgv(pkg string) []string { return []string{rpmPath, "-q", "--qf", rpmVersionFmt, pkg} }

// RPMChangelogArgv asks rpm for pkg's changelog.
func RPMChangelogArgv(pkg string) []string { return []string{rpmPath, "-q", "--changelog", pkg} }

// The PHP check's queries (tools), about a binary found on the host or the
// package holding it: which package owns the file, and that package's
// status, owner and changelog. The file and the package are slots
// (SlotPath, SlotPkg), never options.
var rpmOwnerFmt = "%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{VENDOR}\n"

// DpkgSearchArgv asks dpkg which package holds the file p.
func DpkgSearchArgv(p string) []string { return []string{dpkgQueryPath, "-S", p} }

// RPMOwnerArgv asks rpm which package holds the file p, with its epoch,
// version, release and vendor.
func RPMOwnerArgv(p string) []string { return []string{rpmPath, "-qf", "--qf", rpmOwnerFmt, p} }

func phpPackageArgvs() [][]string {
	return [][]string{DpkgSearchArgv(SlotPath), DpkgStatusArgv(SlotPkg), RPMOwnerArgv(SlotPath), RPMChangelogArgv(SlotPkg)}
}

// ApacheVersionArgvs are Apache's version queries, dpkg's then rpm's.
func ApacheVersionArgvs() [][]string {
	return [][]string{DpkgVersionArgv(apacheDpkgPkg), RPMVersionArgv(apacheRPMPkg)}
}

// A package's changelog can be long, and rpm waits for a locked database:
// as for the full rpm list, more room and time than the defaults, so the
// backport evidence is not lost to a cut (S-175-1). Read limits for the
// binary are the reader's (64 MiB, tools).
func init() {
	for _, p := range NginxRPMs {
		registerBig(RPMChangelogArgv(p), 16<<20, MaxTimeout)
		registerBig(RPMVersionArgv(p), 0, MaxTimeout)
	}
	registerBig(RPMVersionArgv(apacheRPMPkg), 0, MaxTimeout)
	registerBig(RPMChangelogArgv(SlotPkg), 16<<20, MaxTimeout)
	registerBig(RPMOwnerArgv(SlotPath), 0, MaxTimeout)
}

func webPackageArgvs() [][]string {
	var l [][]string
	for _, p := range NginxPackages {
		l = append(l, DpkgStatusArgv(p))
	}
	for _, p := range NginxRPMs {
		l = append(l, RPMVersionArgv(p), RPMChangelogArgv(p))
	}
	l = append(l, ApacheVersionArgvs()...)
	return append(l, phpPackageArgvs()...)
}

func (c LinuxCollector) Collect(ctx context.Context, src Source) *Facts {
	info := src.Info()
	f := NewFacts(c.Name(), CollectorVersion, info.RecordedAt)
	f.Privilege = OK(Privilege{Elevated: info.Elevated})
	f.Resources = c.Resources(src)

	var osr map[string]string
	f.Platform, osr = c.Platform(src)
	var apkOwned map[string]bool // which OpenRC scripts apk installed (Alpine)
	f.Packages, apkOwned = c.packages(ctx, src, osr)
	pw, accounts := c.Accounts(src)
	f.Accounts = accounts
	procs, sockOwner := c.Processes(src, pw)
	f.Processes = procs
	f.Listeners = c.Listeners(src, sockOwner)
	if procs.Known() { // name each listener's process, so checks need no join
		names := map[int]string{}
		for _, p := range procs.Value {
			names[p.PID] = p.Name
		}
		for i := range f.Listeners.Value {
			f.Listeners.Value[i].Process = names[f.Listeners.Value[i].PID]
		}
	}
	f.RemoteAccess.SSH = c.ssh(src)
	f.Firewall = c.Firewall(ctx, src, procs.Value)
	f.AuthEvents = c.AuthEvents(ctx, src, info.RecordedAt, nil)
	f.Web = c.Web(src)
	f.SSHKeys = Unknown[[]AuthorizedKeyFile](accounts.Reason, "accounts unknown")
	if accounts.Known() {
		f.SSHKeys = c.SSHKeyFiles(src, accounts.Value)
	}
	f.Persistence = c.persistence(ctx, src, f.SSHKeys)
	if IsOpenRC(src) {
		svcs, items := c.OpenRCServices(src, apkOwned)
		f.Services = svcs
		if f.Persistence.Known() {
			f.Persistence.Value = append(f.Persistence.Value, items...)
			if apkOwned == nil && osr != nil && LinuxFamily(osr["ID"], osr["ID_LIKE"]) == "alpine" {
				// Without apk's database a script no package installed looks like any other: say so.
				if f.Persistence.Status == StatusOK {
					f.Persistence.Status, f.Persistence.Reason = StatusPartial, f.Packages.Reason
				}
				f.Persistence.Detail = strings.TrimPrefix(f.Persistence.Detail+"; which OpenRC scripts a package installed is unknown (apk database: "+f.Packages.Detail+")", "; ")
			}
			if svcs.Status != StatusOK { // what OpenRC could not read is missing from persistence too
				if f.Persistence.Status == StatusOK {
					f.Persistence.Status, f.Persistence.Reason = StatusPartial, svcs.Reason
				}
				f.Persistence.Detail = strings.TrimPrefix(f.Persistence.Detail+"; OpenRC "+svcs.Detail, "; ")
			}
		}
	}

	f.Patches = NotApplicable[[]Patch]() // Linux patches are package versions
	f.RemoteAccess.RDP = NotApplicable[RDPConfig]()
	f.RemoteAccess.WinRM = NotApplicable[WinRMConfig]()
	f.RemoteAccess.SMB = Unknown[SMBConfig](ReasonNotCollected, "samba not collected yet")
	f.Antimalware = NotApplicable[Antimalware]() // no built-in AV on Linux; ClamAV et al. come later as packages
	// Services, Firewall, AuthEvents and Web stay not_collected until the
	// tools/ logic moves here (Phase 1c, after v0.2.5 reaches main).
	return f
}

// Platform gathers the platform fact on its own, and returns the parsed
// os-release (nil when unreadable) for callers that need other keys.
func (LinuxCollector) Platform(src Source) (Obs[Platform], map[string]string) {
	p := Platform{OS: "linux", Arch: src.Info().GOARCH}
	b, err := src.ReadFile("/etc/os-release")
	if errors.Is(err, fs.ErrNotExist) {
		b, err = src.ReadFile("/usr/lib/os-release")
	}
	var osr map[string]string
	if err == nil {
		osr = ParseOSRelease(b)
		p.Distro, p.Version, p.PrettyName = osr["ID"], osr["VERSION_ID"], osr["PRETTY_NAME"]
		p.Family = LinuxFamily(osr["ID"], osr["ID_LIKE"])
	}
	if k, kerr := src.ReadFile("/proc/sys/kernel/osrelease"); kerr == nil {
		p.Kernel = strings.TrimSpace(string(k))
	}
	p.InContainer = inContainer(src)
	if err != nil {
		return Obs[Platform]{Status: StatusPartial, Reason: Classify(err), Detail: "os-release: " + err.Error(), Value: p}, nil
	}
	return OK(p), osr
}

func inContainer(src Source) bool {
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := src.ReadFile(marker); err == nil {
			return true
		}
	}
	b, err := src.ReadFile("/proc/1/cgroup")
	if err != nil {
		return false
	}
	s := string(b)
	return strings.Contains(s, "docker") || strings.Contains(s, "kubepods") || strings.Contains(s, "containerd") || strings.Contains(s, "/lxc/")
}

// Packages lists installed packages with the distribution's own tool:
// dpkg-query, rpm -qa, or the apk database. osr is the parsed os-release.
func (c LinuxCollector) Packages(ctx context.Context, src Source, osr map[string]string) Obs[PackageSet] {
	set, _ := c.packages(ctx, src, osr)
	return set
}

// maxHalfListed is how many packages not fully installed the partial
// detail names; the rest are counted.
const maxHalfListed = 20

// packages is Packages, and on Alpine which OpenRC scripts apk installed
// (nil: unknown), from the same single pass over apk's database.
func (LinuxCollector) packages(ctx context.Context, src Source, osr map[string]string) (Obs[PackageSet], map[string]bool) {
	if osr == nil {
		return Unknown[PackageSet](ReasonNotCollected, "no os-release, distribution unknown"), nil
	}
	var apkOwned map[string]bool
	feed := PatchFeedFor(osr)
	extrasErr, extrasReason := "", Reason("")
	if feed.Kind == "alas" && feed.Release == "2" {
		b, err := src.ReadFile(AL2ExtrasRepo)
		switch {
		case err == nil:
			feed.Repos = ParseAL2Extras(b)
		case !missing(err): // the topics' packages would go unchecked without a word
			extrasReason = Classify(err)
			extrasErr = AL2ExtrasRepo + " (" + string(extrasReason) + "): amazon-linux-extras topics not checked"
		}
	}
	if feed.Kind == "elsa" {
		feed.Repos, feed.NoSource = OracleRepos(src, feed.Release)
	}
	set := PackageSet{Ecosystem: OSVEcosystem(osr)}
	if feed.Kind != "" {
		set.Feed = &feed
	}
	var items []Package
	var half []string // dpkg: not fully installed
	var err error
	var res CmdResult
	switch LinuxFamily(osr["ID"], osr["ID_LIKE"]) {
	case "debian":
		set.Manager = "dpkg"
		if res, err = RunUnmasked(ctx, src, dpkgArgv); err == nil && res.ExitCode == 0 {
			items, set.NotChecked, half = ParseDpkgQueryStates(res.Stdout)
			if BuiltUsingAsked(set.Ecosystem) {
				set.BuiltUsingUnread = dpkgBuiltUsing(ctx, src, items)
			}
			// Not checked and not fully installed first: a list cut short
			// for its length keeps them, the configuration-only ones after.
			sort.SliceStable(set.NotChecked, func(i, j int) bool {
				return !strings.HasSuffix(set.NotChecked[i], "(config-files)") && strings.HasSuffix(set.NotChecked[j], "(config-files)")
			})
		}
	case "rhel", "suse":
		set.Manager = "rpm"
		if res, err = RunUnmasked(ctx, src, rpmArgv); err == nil && res.ExitCode == 0 {
			if why := RpmQFFailed(res); why != "" {
				return Unknown[PackageSet](ReasonCommandFailed, MaskSecrets(why)), nil
			}
			items = ParseRpmQA(res.Stdout)
			set.SrcRPMUnread = rpmSources(ctx, src, items)
			// RHEL 7 has no module streams (its rpm 4.11 no MODULARITYLABEL tag),
			// nor has RHEL 10.
			if osr["ID"] == "rhel" && !feed.NoModuleStreams() || osr["ID"] == "ol" && !strings.HasPrefix(osr["VERSION_ID"], "7") {
				set.ModulesUnread = rpmModules(ctx, src, items)
			}
		}
	case "alpine":
		set.Manager = "apk"
		var owned map[string]bool
		if items, owned, err = ScanApkDB(src, isOpenRCScript); err == nil {
			apkOwned = owned
		}
	default:
		return Unknown[PackageSet](ReasonUnsupported, "package manager for "+osr["ID"]+" not supported yet"), nil
	}
	switch {
	case err != nil:
		return unknownFrom[PackageSet](set.Manager, err), nil
	case res.ExitCode != 0:
		return Unknown[PackageSet](ReasonCommandFailed, fmt.Sprintf("%s exit %d: %s", set.Manager, res.ExitCode, MaskSecrets(firstLine(res.Stderr)))), nil
	}
	switch set.Manager {
	case "dpkg":
		set.ThirdParty, set.OriginNotes = aptOrigins(src, items)
	case "rpm":
		set.OriginNotes = rpmOrigins(ctx, src, items, osr["ID"])
	case "apk":
		set.ThirdParty, set.OriginNotes = apkThirdParty(src)
	}
	// dpkg's and rpm's output is parsed as written; what is kept is masked
	// (N-293-1), after the origins were judged on it.
	for i := range items {
		p := &items[i]
		p.Name, p.Source, p.SrcRPM, p.Version, p.Arch = MaskSecrets(p.Name), MaskSecrets(p.Source), MaskSecrets(p.SrcRPM), MaskSecrets(p.Version), MaskSecrets(p.Arch)
		p.SrcRPMVR, p.Module, p.BuiltUsing = MaskSecrets(p.SrcRPMVR), MaskSecrets(p.Module), MaskSecrets(p.BuiltUsing)
		p.BuiltUsingWhy = MaskSecrets(p.BuiltUsingWhy)
		p.Origin = MaskSecrets(p.Origin)
	}
	for i := range set.NotChecked {
		set.NotChecked[i] = MaskSecrets(set.NotChecked[i])
	}
	for i := range half { // named in the fact's detail
		half[i] = MaskSecrets(half[i])
	}
	set.Items = items
	if set.Feed != nil {
		DropAbsentSLEProducts(set.Feed, src, items)
	}
	if extrasErr != "" {
		return Partial(set, extrasReason, "not fully read: "+extrasErr), apkOwned
	}
	// A package not fully installed (unpacked, half-installed...) may be
	// mid-upgrade: the list is partial. One with only its configuration left
	// (config-files) has nothing to run; it is listed in NotChecked only.
	if len(half) > 0 {
		listed, more := half, ""
		if len(listed) > maxHalfListed {
			listed, more = listed[:maxHalfListed], fmt.Sprintf(", and %d more", len(half)-maxHalfListed)
		}
		return Partial(set, ReasonNotInstalled, fmt.Sprintf("%d package(s) not fully installed: %s%s", len(half), strings.Join(listed, ", "), more)), apkOwned
	}
	return OK(set), apkOwned
}

// rpmSources sets each item's SrcRPM and SrcRPMVR where its source differs
// from its name, and says why some or none were read ("" when all were).
func rpmSources(ctx context.Context, src Source, items []Package) string {
	res, err := RunUnmasked(ctx, src, rpmSourceArgv)
	switch {
	case err != nil:
		return "rpm: " + MaskSecrets(err.Error())
	case res.ExitCode != 0:
		return fmt.Sprintf("rpm exit %d: %s", res.ExitCode, MaskSecrets(firstLine(res.Stderr)))
	case RpmQFFailed(res) != "":
		return MaskSecrets(RpmQFFailed(res))
	}
	srcs, bad := ParseRpmSources(res.Stdout)
	for i := range items {
		s := srcs[items[i].Name+"\t"+items[i].Arch]
		if s.Src != items[i].Name {
			items[i].SrcRPM = s.Src
		}
		items[i].SrcRPMVR = s.SrcVR
	}
	if len(bad) > 0 {
		listed, more := bad, ""
		if len(listed) > maxHalfListed {
			listed, more = listed[:maxHalfListed], fmt.Sprintf(", and %d more", len(bad)-maxHalfListed)
		}
		return MaskSecrets(fmt.Sprintf("the source rpm of %d package(s) is not name-version-release.src.rpm: %s%s", len(bad), strings.Join(listed, ", "), more))
	}
	return ""
}

// srcName is a dpkg package's source: Source, or its own name when they
// are one (dpkg's list leaves Source empty then).
func srcName(p Package) string {
	if p.Source != "" {
		return p.Source
	}
	return p.Name
}

// SignedSource reports whether a Debian source package is a signing one
// (grub-efi-amd64-signed, shim-signed, fwupd-amd64-signed), whose images'
// Built-Using names the source they sign. The kernel's (linux-signed-*) is
// told apart by its version (tools).
func SignedSource(src string) bool {
	return strings.HasSuffix(src, "-signed") && !strings.HasPrefix(src, "linux-signed-")
}

// BuiltUsingAsked reports whether the Built-Using of signed packages is
// read for a host of the OSV ecosystem: Debian's, the one tools looks the
// signed packages up by it for (S-478-2: one condition, not the ID's).
// Ubuntu's signed packages are not (yet).
func BuiltUsingAsked(eco string) bool {
	return strings.HasPrefix(eco, "Debian:")
}

// dpkgBuiltUsing sets the Built-Using of the items of a signing source
// (Debian), read in as few queries as allowed, with only the names the
// package list gave; and says why some or none were read ("" when all
// were, or there were none to read).
func dpkgBuiltUsing(ctx context.Context, src Source, items []Package) string {
	var names []string
	for _, p := range items {
		if SignedSource(srcName(p)) && !slices.Contains(names, p.Name) {
			names = append(names, p.Name)
		}
	}
	got := map[string]string{}
	lines := map[string]map[string]bool{} // name -> its Built-Using lines (multiarch: one per architecture)
	whyOf := map[string]string{}          // name -> why not read (N-483-1: each its own)
	var why []string
	for chunk := range slices.Chunk(names, maxBuiltUsingNames) {
		res, err := RunUnmasked(ctx, src, DpkgBuiltUsingArgv(chunk))
		failed := ""
		switch {
		case err != nil:
			failed = "dpkg-query: " + MaskSecrets(err.Error())
		case res.ExitCode != 0:
			failed = fmt.Sprintf("dpkg-query exit %d: %s", res.ExitCode, MaskSecrets(firstLine(res.Stderr)))
		}
		if failed != "" { // the query's names, and only them
			why = append(why, failed)
			for _, n := range chunk {
				whyOf[n] = failed
			}
			continue
		}
		for _, l := range strings.Split(string(res.Stdout), "\n") {
			if name, bu, ok := strings.Cut(l, "\t"); ok && slices.Contains(chunk, name) {
				bu = strings.TrimSpace(bu)
				if lines[name] == nil {
					lines[name] = map[string]bool{}
				}
				lines[name][bu] = true
				got[name] = bu
			}
		}
		for _, n := range chunk {
			switch k := len(lines[n]); {
			case k == 0:
				whyOf[n] = "dpkg gave no line for it"
			case k > 1: // S-478-1: lines that differ tell no one source
				delete(got, n)
				whyOf[n] = fmt.Sprintf("dpkg gave %d different Built-Using lines", k)
			}
			if w, ok := whyOf[n]; ok {
				why = append(why, n+": "+w)
			}
		}
	}
	for i := range items {
		if !SignedSource(srcName(items[i])) {
			continue
		}
		if bu, ok := got[items[i].Name]; ok {
			items[i].BuiltUsing, items[i].BuiltUsingRead = bu, true
		} else {
			items[i].BuiltUsingWhy = whyOf[items[i].Name]
		}
	}
	return strings.Join(why, "; ")
}

// rpmModules sets each item's Module (RHEL), and says why some or none
// were read ("" when all were).
func rpmModules(ctx context.Context, src Source, items []Package) string {
	res, err := RunUnmasked(ctx, src, rpmModuleArgv)
	switch {
	case err != nil:
		return "rpm: " + MaskSecrets(err.Error())
	case res.ExitCode != 0:
		return fmt.Sprintf("rpm exit %d: %s", res.ExitCode, MaskSecrets(firstLine(res.Stderr)))
	case RpmQFFailed(res) != "":
		return MaskSecrets(RpmQFFailed(res))
	}
	mods, bad := ParseRpmModules(res.Stdout)
	for i := range items {
		items[i].Module = mods[items[i].Name+"\t"+items[i].Arch]
	}
	if len(bad) > 0 {
		listed, more := bad, ""
		if len(listed) > maxHalfListed {
			listed, more = listed[:maxHalfListed], fmt.Sprintf(", and %d more", len(bad)-maxHalfListed)
		}
		return MaskSecrets(fmt.Sprintf("the module label of %d package(s) is not name:stream:version:context: %s%s", len(bad), strings.Join(listed, ", "), more))
	}
	return ""
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// Accounts reads /etc/passwd and /etc/group. names maps uid to the first
// account with it, so a backdoor that reuses UID 0 is not shown as the
// owner of root's processes and files.
func (LinuxCollector) Accounts(src Source) (names map[string]string, accounts Obs[[]Account]) {
	b, err := src.ReadFile("/etc/passwd")
	if err != nil {
		return nil, unknownFrom[[]Account]("/etc/passwd", err)
	}
	admins := map[string]bool{}
	gb, gerr := src.ReadFile("/etc/group")
	if gerr == nil {
		groups := ParseGroup(gb)
		for _, g := range AdminGroups {
			for _, u := range groups[g] {
				admins[u] = true
			}
		}
	}
	names = map[string]string{}
	var out []Account
	for _, e := range ParsePasswd(b) {
		if _, dup := names[e.UID]; !dup {
			names[e.UID] = e.Name
		}
		out = append(out, Account{Name: e.Name, UID: e.UID, Home: e.Home, Shell: e.Shell,
			CanLogin: CanLoginShell(e.Shell), IsAdmin: e.UID == "0" || admins[e.Name]})
	}
	if gerr != nil {
		return names, Partial(out, Classify(gerr), "/etc/group unreadable: admin group members unknown")
	}
	return names, OK(out)
}

func numeric(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}

// Processes walks /proc once and also returns socket inode -> pid for
// Listeners, so the walk is not repeated. users maps uid to name (nil: none).
func (LinuxCollector) Processes(src Source, users map[string]string) (Obs[[]Process], map[string]int) {
	owners := map[string]int{}
	names, err := src.ReadDir("/proc")
	if err != nil {
		return unknownFrom[[]Process]("/proc", err), owners
	}
	var out []Process
	hidden, shut := 0, 0 // shut: a process whose status or open files are refused, its executable not
	for _, n := range names {
		if !numeric(n) {
			continue
		}
		pid, _ := strconv.Atoi(n)
		dir := "/proc/" + n
		sb, err := src.ReadFile(dir + "/status")
		if err != nil {
			if errors.Is(err, fs.ErrPermission) { // hidepid=1
				shut++
			}
			continue // exited while we looked
		}
		st := ParseProcStatus(sb)
		p := Process{PID: pid, PPID: st.PPID, Name: st.Name, UID: st.UID, User: users[st.UID]}
		if cb, err := src.ReadFile(dir + "/comm"); err == nil {
			p.Name = strings.TrimSpace(string(cb)) // raw, as ps shows it; status escapes some bytes
		}
		if cb, err := src.ReadFile(dir + "/cmdline"); err == nil {
			p.Cmdline, p.RawCmdline = ParseCmdline(cb), ParseRawCmdline(cb)
		}
		if st, err := Stat(src, dir); err == nil {
			p.Started = st.ModTime.Format(time.RFC3339)
		}
		if sb, err := src.ReadFile(dir + "/stat"); err == nil {
			p.StartTicks, _ = ParseProcStartTicks(sb)
		}
		// refused: err is a refusal, and not of a process that ended while we
		// looked (the kernel can give EACCES then too, not only ENOENT, ESRCH).
		refused := func(err error) bool {
			if !errors.Is(err, fs.ErrPermission) {
				return false
			}
			_, err = src.ReadFile(dir + "/status")
			return err == nil || errors.Is(err, fs.ErrPermission)
		}
		exe, err := src.Readlink(dir + "/exe")
		exeShut := refused(err)
		switch {
		case err == nil:
			p.ExeKnown, p.ExeExists = true, true
			if t, ok := strings.CutSuffix(exe, " (deleted)"); ok {
				exe, p.ExeExists = t, false
			}
			p.Exe, p.InTemp = exe, InTempDir(exe)
		case exeShut:
			hidden++
		}
		// ENOENT on exe is a kernel thread: nothing to know.
		fds, fdErr := src.ReadDir(dir + "/fd")
		for _, fd := range fds {
			t, err := src.Readlink(dir + "/fd/" + fd)
			if err != nil {
				if errors.Is(err, fs.ErrPermission) {
					fdErr = err
				}
			} else if strings.HasPrefix(t, "socket:[") {
				owners[strings.TrimSuffix(strings.TrimPrefix(t, "socket:["), "]")] = pid
			}
		}
		if !exeShut && refused(fdErr) {
			shut++
		}
		out = append(out, p)
	}
	if hidden > 0 { // even as root: hidepid, an LSM or a rootkit can hide them
		return Partial(out, ReasonPermission, fmt.Sprintf("%d processes' executables unreadable", hidden)), owners
	}
	if shut > 0 { // root without CAP_DAC_READ_SEARCH, or hidepid
		return Partial(out, ReasonPermission, fmt.Sprintf("%d processes' status or open files unreadable", shut)), owners
	}
	return OK(out), owners
}

// ProcNetUnread starts the Detail of Listeners' partial fact when a table
// of /proc/net was not read in full: listeners are missing from it, where
// the other partial fact only lacks their owners.
const ProcNetUnread = "/proc/net not fully read"

// Listeners reads /proc/net/{tcp,tcp6,udp,udp6}: TCP sockets in LISTEN and
// bound UDP sockets, one per proto/address/port, in table order. owners
// maps socket inode to pid (from Processes).
func (LinuxCollector) Listeners(src Source, owners map[string]int) Obs[[]Listener] {
	var out []Listener
	var firstErr error
	var bad []string // tables not read in full
	read, unowned := 0, 0
	seen := map[string]bool{}
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		rows := 0
		err := ScanProcNet(src, proto, func(e ProcNetEntry) {
			rows++
			if !e.IsListening(proto) {
				return
			}
			l := Listener{Proto: proto, Addr: e.LocalIP.String(), Port: e.LocalPort, UID: e.UID}
			if pid, ok := owners[e.Inode]; ok {
				l.PID = pid
			} else if e.Inode != "0" {
				unowned++
			}
			// SO_REUSEPORT gives one row per socket: collapse rows of the
			// same owner, but keep a second process (or user) on the same
			// port visible, which is how a port gets hijacked.
			key := fmt.Sprintf("%s/%s/%d/%d/%s", proto, l.Addr, l.Port, l.PID, l.UID)
			if seen[key] {
				return
			}
			seen[key] = true
			out = append(out, l)
		})
		switch {
		case err == nil:
			read++
		case errors.Is(err, fs.ErrNotExist) && strings.HasSuffix(proto, "6"): // no IPv6 is fine
		default:
			if rows > 0 { // the rows before the error count; the fact is partial
				read++
			}
			if bad = append(bad, proto); firstErr == nil || errors.Is(firstErr, fs.ErrNotExist) {
				firstErr = err
			}
		}
	}
	switch {
	case read == 0 && !errors.Is(firstErr, fs.ErrNotExist):
		return unknownFrom[[]Listener]("/proc/net", firstErr)
	case read == 0:
		return Unknown[[]Listener](ReasonNotInstalled, "/proc/net tables missing")
	case firstErr != nil:
		return Partial(out, Classify(firstErr), ProcNetUnread+" ("+strings.Join(bad, ", ")+"): "+firstErr.Error())
	case unowned > 0 && !src.Info().Elevated:
		return Partial(out, ReasonPermission, fmt.Sprintf("owner of %d sockets not visible without root", unowned))
		// As root an ownerless socket belongs to the kernel (NFS, WireGuard):
		// PID stays 0, which checks read as "kernel", not as hidden.
	}
	return OK(out)
}

// SSHDConfigPath is where sshd reads its configuration.
const SSHDConfigPath = "/etc/ssh/sshd_config"

func (c LinuxCollector) ssh(src Source) Obs[SSHConfig] {
	if _, err := src.ReadFile(SSHDConfigPath); errors.Is(err, fs.ErrNotExist) {
		if names, derr := src.ReadDir("/usr/sbin"); derr == nil && !contains(names, "sshd") {
			return NotApplicable[SSHConfig]()
		}
	}
	return c.SSHD(src, SSHDConfigPath)
}

// SSHD reads the effective global sshd settings that matter for security,
// following Include in place (relative to the main file's folder, sorted
// as sshd's glob is); the first value wins, as in sshd. A Match block in
// the main file ends the global part; one in an included file ends only
// that file, as sshd restores the Match state after each Include. An
// Include nested more than 4 deep is listed in Unread. A file or Include folder that cannot be read leaves
// every setting not set before it "unknown", and is listed in Unread as
// "path (why)". The hash covers every byte read, to notice any change.
func (LinuxCollector) SSHD(src Source, config string) Obs[SSHConfig] {
	return sshdWith(src, config, SSHDDefaults())
}

// sshdWith is SSHD with the platform's built-in defaults.
func sshdWith(src Source, config string, defaults map[string]string) Obs[SSHConfig] {
	cfg := SSHConfig{ConfigPath: config, Settings: defaults}
	got := map[string]bool{}
	matchSeen, matchUnknown := false, false
	type fileBlock struct {
		file string
		SSHDMatchBlock
	}
	var matchBlocks []fileBlock
	h := sha256.New()
	reason := Reason("")
	unknown := func(p string, err error) {
		if reason == "" || Classify(err) == ReasonPermission {
			reason = Classify(err)
		}
		cfg.Unread = append(cfg.Unread, p+" ("+whyUnread(err)+")")
		matchUnknown = true // what was not read may hold a Match
		for k := range cfg.Settings {
			if !got[k] {
				cfg.Settings[k], got[k] = "unknown", true
			}
		}
	}
	files := 0                              // read, at most maxSSHDFiles (as on Windows)
	var read func(p string, depth int) bool // false: stopped at the main file's Match
	read = func(p string, depth int) bool {
		if depth > 4 {
			unknown(p, errors.New("Include nested more than 4 deep"))
			return true
		}
		if files++; files > maxSSHDFiles {
			unknown(p, fmt.Errorf("more than %d sshd config files", maxSSHDFiles))
			return true
		}
		b, err := src.ReadFile(p)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				unknown(p, err)
			} else if depth == 0 {
				// No main file: no sshd, or one configured elsewhere
				// (openSUSE's /usr/etc/ssh): nothing to say of Match (N-303-1).
				matchUnknown = true
			}
			return true
		}
		h.Write(b)
		dirs, sawMatch := ParseSSHDConfig(b)
		matchSeen = matchSeen || sawMatch
		if sawMatch {
			for _, m := range SSHDMatchBlocks(b) {
				matchBlocks = append(matchBlocks, fileBlock{p, m})
			}
		}
		for _, d := range dirs {
			if d.Key == "include" {
				pat := d.Value
				if strings.ContainsAny(pat, "%~") { // a token sshd expands: which files is not known here
					matchUnknown = true
					cfg.MatchUnread = append(cfg.MatchUnread, p+": Include "+pat)
				}
				if !strings.HasPrefix(pat, "/") {
					pat = path.Join(path.Dir(config), pat)
				}
				// A folder that cannot be listed hides what it holds.
				if _, err := src.ReadDir(path.Dir(pat)); err != nil && !errors.Is(err, fs.ErrNotExist) {
					unknown(path.Dir(pat), err)
				}
				for _, inc := range Glob(src, pat) {
					if !read(inc, depth+1) {
						return false
					}
				}
				continue
			}
			if _, want := cfg.Settings[d.Key]; want && !got[d.Key] {
				cfg.Settings[d.Key], got[d.Key] = d.Value, true
				cfg.Set = append(cfg.Set, d.Key)
			}
		}
		return !sawMatch || depth > 0 // an included file's Match ends that file only
	}
	read(config, 0)
	cfg.Hash = hex.EncodeToString(h.Sum(nil))[:16]
	switch {
	case matchSeen:
		cfg.Match = "yes"
	case matchUnknown:
		cfg.Match = "unknown"
	default:
		cfg.Match = "none"
	}
	if matchSeen {
		blocks := make([]SSHDMatchBlock, len(matchBlocks))
		for i, m := range matchBlocks {
			blocks[i] = m.SSHDMatchBlock
			for _, d := range m.Dirs {
				if d.Key == "include" {
					cfg.MatchUnread = append(cfg.MatchUnread, m.file+": "+m.Line+": Include "+d.Value)
				}
			}
		}
		cfg.MatchPassword = matchPassword(cfg.Settings, blocks, matchUnknown)
	}
	sort.Strings(cfg.Set)
	if len(cfg.Unread) > 0 {
		return Partial(cfg, reason, "some sshd config files unreadable; their settings are \"unknown\"")
	}
	return OK(cfg)
}

// matchPassword judges each Match block by SSHPasswordLogin, a setting the
// block does not set being the global one (UsePAM cannot be set in a
// Match block). sshd applies a block's first value of a keyword.
func matchPassword(global map[string]string, blocks []SSHDMatchBlock, unknown bool) string {
	out := "no"
	if unknown {
		out = "unknown"
	}
	for _, b := range blocks {
		s := map[string]string{"usepam": global["usepam"]}
		for _, k := range []string{"passwordauthentication", "kbdinteractiveauthentication"} {
			s[k] = global[k]
			for _, d := range b.Dirs {
				if d.Key == k {
					s[k] = d.Value
					break
				}
			}
		}
		for _, d := range b.Dirs {
			if d.Key == "include" { // what it sets in this block is not read here
				s["passwordauthentication"] = "unknown"
			}
		}
		switch SSHPasswordLogin(s) {
		case "yes":
			return "yes"
		case "unknown":
			out = "unknown"
		}
	}
	return out
}

// maxSSHDFiles caps the sshd config files read through Include.
const maxSSHDFiles = 256

// whyUnread is the short reason a path could not be read: "permission
// denied", the system's own words ("is a directory"), or the error.
func whyUnread(err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return "permission denied"
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// exists reports whether p is there (an unreadable file still is).
func exists(src Source, p string) bool {
	_, err := Stat(src, p)
	if err == nil {
		return true
	}
	if !errors.Is(err, ErrNoStat) && !errors.Is(err, ErrNotRecorded) {
		return !errors.Is(err, fs.ErrNotExist)
	}
	if _, derr := src.ReadDir(p); derr == nil {
		return true
	}
	_, rerr := src.ReadFile(p)
	return !errors.Is(rerr, fs.ErrNotExist) && !errors.Is(rerr, ErrNotRecorded)
}

// Glob expands an absolute pattern through src, as filepath.Glob does
// (every component may hold *, ? or [...]); the result is sorted.
func Glob(src Source, pattern string) []string {
	paths := []string{"/"}
	for _, part := range strings.Split(strings.Trim(path.Clean(pattern), "/"), "/") {
		var next []string
		for _, d := range paths {
			if !strings.ContainsAny(part, "*?[\\") {
				next = append(next, path.Join(d, part))
				continue
			}
			names, _ := src.ReadDir(d)
			for _, n := range names {
				if ok, _ := path.Match(part, n); ok {
					next = append(next, path.Join(d, n))
				}
			}
		}
		paths = next
	}
	var out []string
	for _, p := range paths {
		// A dangling link matches too, as with filepath.Glob: its reader
		// says why it could not be read, rather than nothing at all.
		if _, lerr := src.Readlink(p); lerr == nil || exists(src, p) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// MaxPersistenceItems caps one category so a huge crontab cannot flood facts.
const MaxPersistenceItems = 500

func (c LinuxCollector) persistence(ctx context.Context, src Source, keys Obs[[]AuthorizedKeyFile]) Obs[[]PersistenceItem] {
	var out []PersistenceItem
	var denied []string
	// note records every failure except "does not exist": a truncated,
	// unreadable or odd file is a place we could not fully look.
	note := func(p string, err error) {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			denied = append(denied, p+" ("+string(Classify(err))+")")
		}
	}
	perKind := map[string]int{}
	dropped := 0
	add := func(it PersistenceItem) {
		if perKind[it.Kind] >= MaxPersistenceItems {
			dropped++
			return
		}
		perKind[it.Kind]++
		out = append(out, it)
	}
	// read returns what could be read; a truncated file is still parsed.
	read := func(p string) ([]byte, bool) {
		b, err := src.ReadFile(p)
		note(p, err)
		return b, err == nil || errors.Is(err, ErrTruncated)
	}
	cronFile := func(p string) {
		b, ok := read(p)
		if !ok {
			return
		}
		for _, cmd := range ParseCron(b) {
			add(PersistenceItem{Kind: "cron", Location: p, Command: MaskSecrets(cmd)})
		}
	}
	cronDir := func(dir string, skip ...string) {
		names, err := src.ReadDir(dir)
		if err != nil {
			note(dir, err)
			return
		}
		for _, n := range names {
			if !contains(skip, n) && !strings.HasPrefix(n, ".") {
				cronFile(dir + "/" + n)
			}
		}
	}
	cronFile("/etc/crontab")
	cronDir("/etc/cron.d")
	cronDir("/var/spool/cron", "crontabs", "atjobs", "atspool", "lastrun")
	cronDir("/var/spool/cron/crontabs")
	cronDir("/etc/crontabs") // busybox crond (Alpine)
	for _, it := range PeriodicScripts(src, note) {
		add(it)
	}

	if b, ok := read("/etc/ld.so.preload"); ok {
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				add(PersistenceItem{Kind: "ld_preload", Location: "/etc/ld.so.preload", Command: l})
			}
		}
	}

	if b, ok := read("/etc/rc.local"); ok {
		for _, l := range ParseCron(b) { // same shape: non-comment lines
			if !strings.HasPrefix(l, "exit") {
				add(PersistenceItem{Kind: "rc_local", Location: "/etc/rc.local", Command: MaskSecrets(l)})
			}
		}
	}

	names, err := src.ReadDir("/etc/systemd/system")
	note("/etc/systemd/system", err)
	for _, n := range names {
		if !strings.HasSuffix(n, ".service") && !strings.HasSuffix(n, ".timer") {
			continue
		}
		p := "/etc/systemd/system/" + n
		b, ok := read(p)
		if !ok {
			continue
		}
		it := PersistenceItem{Kind: "systemd", Location: p}
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "ExecStart="); ok {
				it.Command = MaskSecrets(v)
				break
			}
		}
		add(it)
	}

	for _, it := range authorizedKeyItems(keys.Value) {
		add(it)
	}
	if keys.Status == StatusPartial || !keys.Known() {
		denied = append(denied, "authorized_keys: "+keys.Detail)
	}
	rules, rs := c.SudoRules(src)
	for _, r := range rules {
		loc, cmd, _ := strings.Cut(r, ": ")
		add(PersistenceItem{Kind: "sudo_rule", Location: loc, Command: cmd})
	}
	if rs.Status == StatusPartial {
		denied = append(denied, rs.Detail)
	}
	for _, f := range c.CronFiles(src) {
		add(PersistenceItem{Kind: "cron_file", Location: f})
	}
	for _, m := range c.UnpackagedPAM(src, RpmOwned(ctx, src)) {
		add(PersistenceItem{Kind: "pam_unpackaged", Location: m, Detail: "no package installed this PAM module"})
	}
	switch {
	case dropped > 0:
		return Partial(out, ReasonTruncated, fmt.Sprintf("%d entries over the %d-per-kind cap dropped; unread: %s",
			dropped, MaxPersistenceItems, strings.Join(denied, ", ")))
	case len(denied) > 0:
		return Partial(out, ReasonPermission, "not fully read: "+strings.Join(denied, ", "))
	}
	return OK(out)
}

// authorizedKeyItems turns authorized_keys files into persistence items:
// one per key, and one per line sshd would ignore.
func authorizedKeyItems(files []AuthorizedKeyFile) []PersistenceItem {
	var out []PersistenceItem
	for _, kf := range files {
		for _, l := range kf.Unparsed { // sshd ignores these, but never drop them silently
			out = append(out, PersistenceItem{Kind: "authorized_key_unparsed", Location: fmt.Sprintf("%s:%d", kf.Path, l),
				Detail: "neither a key nor a comment; check it is not a key written in another form"})
		}
		for _, k := range kf.Keys {
			d := k.Type + " " + k.Fingerprint
			if k.Options {
				d += " (with options)"
			}
			if k.CloudInitRefusal {
				d += " (cloud-init refusal)"
			}
			out = append(out, PersistenceItem{Kind: "authorized_key", Location: kf.Path, Detail: d})
		}
		if kf.OutsideHome {
			out = append(out, PersistenceItem{Kind: "authorized_keys_symlink", Location: kf.Path,
				Detail: "links to " + kf.SymlinkTarget + ", outside the home; sshd reads the keys there"})
		}
	}
	return out
}
