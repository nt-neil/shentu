package hostenv

// Parsers for Linux sources. Pure functions, deliberately without a build
// tag (and the file name avoids the _linux suffix, which would add one), so
// they are tested on every platform against recorded fixtures.

import (
	"bufio"
	"encoding/hex"
	"net"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ParseOSRelease reads /etc/os-release KEY=value lines.
func ParseOSRelease(b []byte) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			if uq, err := strconv.Unquote(v); err == nil {
				v = uq
			} else {
				v = strings.Trim(v, `"'`)
			}
			m[k] = v
		}
	}
	return m
}

// LinuxFamily folds an os-release ID and ID_LIKE into a family.
func LinuxFamily(id, idLike string) string {
	words := append([]string{id}, strings.Fields(idLike)...)
	for _, w := range words {
		switch w {
		case "debian", "ubuntu":
			return "debian"
		case "rhel", "fedora", "centos", "rocky", "almalinux", "amzn", "ol":
			return "rhel"
		case "alpine":
			return "alpine"
		case "suse", "opensuse", "sles", "opensuse-leap", "opensuse-tumbleweed":
			return "suse"
		case "arch", "manjaro":
			return "arch"
		}
	}
	return id
}

// OSVEcosystem names the OSV ecosystem for a distro, "" when OSV has none.
func OSVEcosystem(osr map[string]string) string {
	id, ver := osr["ID"], osr["VERSION_ID"]
	major := strings.Split(ver, ".")[0]
	switch id {
	case "debian":
		return "Debian:" + major
	case "ubuntu":
		eco := "Ubuntu:" + ver
		if strings.Contains(osr["VERSION"], "LTS") {
			eco += ":LTS"
		}
		return eco
	case "alpine":
		parts := strings.Split(ver, ".")
		return "Alpine:v" + strings.Join(parts[:min(2, len(parts))], ".")
	case "rocky":
		return "Rocky Linux:" + major
	case "almalinux":
		return "AlmaLinux:" + major
	}
	return ""
}

// ProcNetEntry is one row of /proc/net/{tcp,udp}{,6}.
type ProcNetEntry struct {
	LocalIP    net.IP
	LocalPort  int
	RemoteIP   net.IP
	RemotePort int
	State      string // hex, 0A = LISTEN for TCP
	UID        string
	Inode      string
}

// ParseProcNet reads one /proc/net table.
func ParseProcNet(b []byte) []ProcNetEntry {
	var out []ProcNetEntry
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		if e, ok := ParseProcNetLine(sc.Text()); ok {
			out = append(out, e)
		}
	}
	return out
}

// ParseProcNetLine reads one row of a /proc/net table; the header and
// anything else that is not a row give false.
func ParseProcNetLine(l string) (ProcNetEntry, bool) {
	f := strings.Fields(l)
	if len(f) < 10 {
		return ProcNetEntry{}, false
	}
	lip, lport := parseHexAddr(f[1])
	rip, rport := parseHexAddr(f[2])
	if lip == nil {
		return ProcNetEntry{}, false
	}
	return ProcNetEntry{lip, lport, rip, rport, f[3], f[7], f[9]}, true
}

// ScanProcNet streams /proc/net/<proto> row by row: a busy server's table
// (tens of thousands of sockets, many MiB) is never held whole and never
// cut at a size cap; only a single line is limited (MaxLineBytes).
func ScanProcNet(src Source, proto string, fn func(ProcNetEntry)) error {
	return ScanProcNetUntil(src, proto, func(e ProcNetEntry) bool { fn(e); return true })
}

// ScanProcNetUntil is ScanProcNet whose fn ends the scan by returning
// false, once it has what it looks for.
func ScanProcNetUntil(src Source, proto string, fn func(ProcNetEntry) bool) error {
	return scanFileUntil(src, "/proc/net/"+proto, false, func(l string) bool { // hex numbers: nothing to mask
		if e, ok := ParseProcNetLine(l); ok {
			return fn(e)
		}
		return true
	})
}

// parseHexAddr decodes "0100007F:0016" (little-endian 32-bit words).
func parseHexAddr(s string) (net.IP, int) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return nil, 0
	}
	b, err := hex.DecodeString(host)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return nil, 0
	}
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	p, _ := strconv.ParseInt(port, 16, 32)
	return net.IP(b), int(p)
}

// IsListening reports whether a row is a listening socket: TCP LISTEN, or an
// unconnected UDP socket.
func (e ProcNetEntry) IsListening(proto string) bool {
	if strings.HasPrefix(proto, "tcp") {
		return e.State == "0A"
	}
	return e.State == "07" // TCP_CLOSE for UDP: bound, not connected
}

// DpkgQueryFormat is the -f argument the Linux collector passes to dpkg-query.
const DpkgQueryFormat = "${Package}\t${source:Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n"

// dpkgStates are dpkg's package states other than installed and
// not-installed, by their letter in db:Status-Abbrev (the second).
var dpkgStates = map[byte]string{'c': "config-files", 'H': "half-installed", 'U': "unpacked",
	'F': "half-configured", 'W': "triggers-awaited", 't': "triggers-pending"}

// ParseDpkgQuery reads DpkgQueryFormat output, keeping installed packages.
func ParseDpkgQuery(b []byte) []Package {
	pkgs, _, _ := ParseDpkgQueryStates(b)
	return pkgs
}

// ParseDpkgQueryStates reads DpkgQueryFormat output. A package whose state
// is installed is kept, whatever dpkg is asked to do with it next (install,
// hold, deinstall, purge: ii, hi, ri, pi): it is on the disk. So is one
// whose files are all unpacked but not yet configured in full (unpacked,
// half-configured, triggers awaited or pending): the version dpkg records is
// the one on the disk; it is in half too, as "name version (state)". One
// half-installed, or in a state not read, has no version known to be on the
// disk: it is in other (not checked) and in half. One with only its
// configuration left is in other only. Not-installed ones (purged, only
// known) have nothing on the disk and are dropped.
func ParseDpkgQueryStates(b []byte) (pkgs []Package, other, half []string) {
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, "\t")
		if len(f) < 5 || f[0] == "" {
			continue
		}
		st, name := f[4], f[0]+" "+f[2]
		switch {
		case len(st) >= 2 && st[1] == 'i':
		case len(st) >= 2 && st[1] == 'n':
			continue
		case len(st) >= 2 && st[1] == 'c':
			other = append(other, name+" ("+dpkgStates['c']+")")
			continue
		case len(st) >= 2 && st[1] == 'H':
			other = append(other, name+" ("+dpkgStates['H']+")")
			half = append(half, name+" ("+dpkgStates['H']+", not checked)")
			continue
		case len(st) >= 2 && dpkgStates[st[1]] != "":
			half = append(half, name+" ("+dpkgStates[st[1]]+")")
		default:
			state := "state not read"
			if t := strings.TrimSpace(st); t != "" {
				state = "state " + t + " not read"
			}
			other = append(other, name+" ("+state+")")
			half = append(half, name+" ("+state+", not checked)")
			continue
		}
		p := Package{Name: f[0], Version: f[2], Arch: f[3]}
		if f[1] != "" && f[1] != f[0] {
			p.Source = f[1]
		}
		pkgs = append(pkgs, p)
	}
	return pkgs, other, half
}

// RpmSourceFormat: each package's source rpm, for the advisories that name
// only it (Rocky Linux, SUSE, openSUSE in OSV). A second query, so the
// package list's (RpmQueryFormat) recordings stay as they are.
const RpmSourceFormat = "%{NAME}\t%{ARCH}\t%{SOURCERPM}\n"

// RpmModuleFormat: each package's module stream, for Red Hat's advisories
// (one of a stream is not another's). Asked on RHEL only: rpm before 4.15
// has no MODULARITYLABEL (RHEL 8's 4.14.3 has it, SUSE's 4.14.3 not).
const RpmModuleFormat = "%{NAME}\t%{ARCH}\t%{MODULARITYLABEL}\n"

// ParseRpmModules is name<TAB>arch to the module stream (name:stream) of
// the packages from a module, from RpmModuleFormat's output. bad names the
// packages whose label is neither "(none)" nor name:stream:version:context.
func ParseRpmModules(b []byte) (out map[string]string, bad []string) {
	out = map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 3 || f[0] == "" || f[2] == "(none)" || f[2] == "" {
			continue
		}
		m := strings.Split(f[2], ":")
		if len(m) != 4 || m[0] == "" || m[1] == "" {
			bad = append(bad, f[0])
			continue
		}
		out[f[0]+"\t"+f[1]] = m[0] + ":" + m[1]
	}
	return out, bad
}

// RpmQFFailed says why an `rpm -qa --qf` answer that exited 0 is not one
// ("" when it is): rpm 4.14 prints "incorrect format" on stderr for a tag
// it does not know, nothing on stdout, and exits 0.
func RpmQFFailed(res CmdResult) string {
	if strings.Contains(res.Stderr, "incorrect format") {
		return "rpm: " + firstLine(res.Stderr)
	}
	if strings.TrimSpace(string(res.Stdout)) == "" {
		return "rpm printed nothing"
	}
	return ""
}

// RpmSource is a package's source rpm: its name and version-release (from
// the file name; the epoch is not in it, and is the package's own).
type RpmSource struct{ Src, SrcVR string }

// ParseRpmSources is name<TAB>arch to the source rpm, from RpmSourceFormat's
// output. bad names the packages whose SOURCERPM is not of the form
// <name>-<version>-<release>.src.rpm (gpg-pubkey's "(none)" is not one).
func ParseRpmSources(b []byte) (out map[string]RpmSource, bad []string) {
	out = map[string]RpmSource{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 3 || f[0] == "" {
			continue
		}
		if f[2] == "(none)" || f[2] == "" {
			continue
		}
		n, vr := srpmSplit(f[2])
		if n == "" {
			bad = append(bad, f[0])
			continue
		}
		out[f[0]+"\t"+f[1]] = RpmSource{Src: n, SrcVR: vr}
	}
	return out, bad
}

// srpmSplit is <name> and <version>-<release> of
// <name>-<version>-<release>.src.rpm (or .nosrc.rpm); "" when not of it.
func srpmSplit(s string) (name, vr string) {
	s, ok := strings.CutSuffix(s, ".src.rpm")
	if !ok {
		if s, ok = strings.CutSuffix(s, ".nosrc.rpm"); !ok {
			return "", ""
		}
	}
	r := strings.LastIndexByte(s, '-')
	if r <= 0 || r == len(s)-1 {
		return "", ""
	}
	v := strings.LastIndexByte(s[:r], '-')
	if v <= 0 || v == r-1 {
		return "", ""
	}
	return s[:v], s[v+1:]
}

// RpmQueryFormat is the --qf argument the Linux collector passes to rpm -qa.
const RpmQueryFormat = "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n"

func ParseRpmQA(b []byte) []Package {
	var out []Package
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, "\t")
		if len(f) < 3 || f[0] == "" { // gpg-pubkey entries stay: they are in the rpm database
			continue
		}
		out = append(out, Package{Name: f[0], Version: f[1], Arch: f[2]})
	}
	return out
}

// ApkInstalledDB is apk's database of installed packages and their files,
// streamed (ScanApkDB): with many packages it outgrows MaxFileBytes.
const ApkInstalledDB = "/lib/apk/db/installed"

// ScanApkDB streams apk's database once, line by line: the packages, and
// for each file keep asks about (nil: none) whether a package installed it.
// Only those files are kept, so memory does not grow with the database.
func ScanApkDB(src Source, keep func(path string) bool) ([]Package, map[string]bool, error) {
	var out []Package
	owned := map[string]bool{}
	var p Package
	dir := ""
	flush := func() {
		if p.Name != "" {
			out = append(out, p)
		}
		p, dir = Package{}, ""
	}
	err := scanFile(src, ApkInstalledDB, false, func(l string) { // names and versions: nothing to mask
		switch {
		case l == "":
			flush()
		case strings.HasPrefix(l, "P:"):
			p.Name = l[2:]
		case strings.HasPrefix(l, "V:"):
			p.Version = l[2:]
		case strings.HasPrefix(l, "A:"):
			p.Arch = l[2:]
		case strings.HasPrefix(l, "o:"):
			if l[2:] != p.Name {
				p.Source = l[2:]
			}
		case strings.HasPrefix(l, "F:"):
			dir = l[2:]
		case strings.HasPrefix(l, "R:") && keep != nil:
			if f := "/" + path.Join(dir, l[2:]); keep(f) {
				owned[f] = true
			}
		}
	})
	flush()
	return out, owned, err
}

// ParseApkInstalled reads /lib/apk/db/installed.
func ParseApkInstalled(b []byte) []Package {
	var out []Package
	var p Package
	flush := func() {
		if p.Name != "" {
			out = append(out, p)
		}
		p = Package{}
	}
	for _, l := range strings.Split(string(b)+"\n\n", "\n") {
		switch {
		case l == "":
			flush()
		case strings.HasPrefix(l, "P:"):
			p.Name = l[2:]
		case strings.HasPrefix(l, "V:"):
			p.Version = l[2:]
		case strings.HasPrefix(l, "A:"):
			p.Arch = l[2:]
		case strings.HasPrefix(l, "o:"):
			if l[2:] != p.Name {
				p.Source = l[2:]
			}
		}
	}
	return out
}

// PasswdEntry is one /etc/passwd line.
type PasswdEntry struct{ Name, UID, GID, Home, Shell string }

func ParsePasswd(b []byte) []PasswdEntry {
	var out []PasswdEntry
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		// A line with extra fields still counts: a UID 0 account hidden behind
		// a stray colon must be listed, as v0.2.5 did.
		if len(f) < 7 || strings.HasPrefix(f[0], "#") || f[0] == "" {
			continue
		}
		out = append(out, PasswdEntry{f[0], f[2], f[3], f[5], f[6]})
	}
	return out
}

// ParseGroup maps group name to members from /etc/group.
func ParseGroup(b []byte) map[string][]string {
	m := map[string][]string{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) != 4 || f[0] == "" {
			continue
		}
		var mem []string
		for _, u := range strings.Split(f[3], ",") {
			if u = strings.TrimSpace(u); u != "" {
				mem = append(mem, u)
			}
		}
		m[f[0]] = mem
	}
	return m
}

// AdminGroups are the groups that grant root through the stock sudoers.
var AdminGroups = []string{"sudo", "wheel", "admin"}

// CanLoginShell is false for nologin and false shells, and for RHEL's
// sync, shutdown and halt accounts, whose shells are those commands. An
// empty shell is a login: login(1) and sshd use /bin/sh.
func CanLoginShell(shell string) bool {
	b := shell[strings.LastIndex(shell, "/")+1:]
	return !strings.HasSuffix(shell, "nologin") && b != "false" && b != "sync" && b != "halt" && b != "shutdown"
}

// SSHDDirective is one keyword line of sshd_config.
type SSHDDirective struct{ Key, Value string }

// ParseSSHDConfig returns the directives before the first Match block (which
// apply globally) and whether a Match block was reached. Include lines are
// returned as directives with Key "include"; the collector resolves them.
func ParseSSHDConfig(b []byte) (dirs []SSHDDirective, sawMatch bool) {
	for _, l := range strings.Split(string(b), "\n") {
		k, args := sshdLine(l)
		if k == "" || len(args) == 0 {
			continue
		}
		if k == "match" {
			return dirs, true
		}
		k = sshdAlias(k)
		if k == "include" {
			for _, p := range args {
				dirs = append(dirs, SSHDDirective{"include", p})
			}
			continue
		}
		dirs = append(dirs, SSHDDirective{k, strings.ToLower(args[0])})
	}
	return dirs, false
}

// sshdAlias maps a keyword to the one sshd reads it as:
// ChallengeResponseAuthentication is KbdInteractiveAuthentication's old
// name (Ubuntu 20.04's and RHEL 8's files still write it).
func sshdAlias(k string) string {
	if k == "challengeresponseauthentication" {
		return "kbdinteractiveauthentication"
	}
	return k
}

// SSHDMatchBlock is one Match block: its Match line as written, and its
// directives (keywords lower-cased and aliased, first argument
// lower-cased; Include lines keep key "include" and the path as written).
type SSHDMatchBlock struct {
	Line string
	Dirs []SSHDDirective
}

// SSHDMatchBlocks returns the Match blocks of b.
func SSHDMatchBlocks(b []byte) []SSHDMatchBlock {
	var blocks []SSHDMatchBlock
	for _, l := range strings.Split(string(b), "\n") {
		k, args := sshdLine(l)
		if k == "" || len(args) == 0 {
			continue
		}
		if k == "match" {
			blocks = append(blocks, SSHDMatchBlock{Line: strings.TrimSpace(l)})
			continue
		}
		if len(blocks) == 0 {
			continue
		}
		d := SSHDDirective{sshdAlias(k), strings.ToLower(args[0])}
		if k == "include" {
			d.Value = strings.Join(args, " ")
		}
		blocks[len(blocks)-1].Dirs = append(blocks[len(blocks)-1].Dirs, d)
	}
	return blocks
}

// sshdLine is SplitSSHDLine with the keyword lower-cased.
func sshdLine(l string) (string, []string) {
	k, args := SplitSSHDLine(l)
	return strings.ToLower(k), args
}

// SplitSSHDLine tokenises one sshd_config line the way sshd does: the
// keyword ends at white space or '=', one optional '=' may follow
// ("Key=Value", "Key = Value"), and arguments may be double-quoted. A
// comment line or an empty one gives "".
func SplitSSHDLine(l string) (string, []string) {
	l = strings.TrimSpace(l)
	if l == "" || strings.HasPrefix(l, "#") {
		return "", nil
	}
	i := strings.IndexAny(l, " \t=")
	if i < 0 {
		return l, nil
	}
	key, rest := l[:i], strings.TrimLeft(l[i:], " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	var args []string
	for rest != "" {
		if rest[0] == '"' {
			end := strings.IndexByte(rest[1:], '"')
			if end < 0 {
				args = append(args, rest[1:])
				break
			}
			args = append(args, rest[1:1+end])
			rest = strings.TrimLeft(rest[2+end:], " \t")
			continue
		}
		if rest[0] == '#' {
			break
		}
		j := strings.IndexAny(rest, " \t")
		if j < 0 {
			args = append(args, rest)
			break
		}
		args = append(args, rest[:j])
		rest = strings.TrimLeft(rest[j:], " \t")
	}
	return key, args
}

// SSHDDefaults are OpenSSH's built-in values for the keys the checks read.
func SSHDDefaults() map[string]string {
	return map[string]string{"port": "22", "permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
		"pubkeyauthentication": "yes", "permitemptypasswords": "no", "x11forwarding": "no",
		"kbdinteractiveauthentication": "yes", "usepam": "no"}
}

// SSHPasswordLogin says whether sshd with these settings takes a password:
// "yes" with PasswordAuthentication yes, or with KbdInteractiveAuthentication
// yes and UsePAM yes (PAM then asks for the password); "unknown" when a
// setting it turns on is unknown; else "no".
func SSHPasswordLogin(s map[string]string) string {
	pa, kbd, pam := s["passwordauthentication"], s["kbdinteractiveauthentication"], s["usepam"]
	switch {
	case pa == "yes" || kbd == "yes" && pam == "yes":
		return "yes"
	case pa == "unknown" || pa == "" || kbd == "unknown" && pam != "no" || pam == "unknown" && kbd != "no":
		return "unknown"
	}
	return "no"
}

// SSHPasswordWhy names the settings that let sshd take a password (s as
// SSHPasswordLogin says "yes").
func SSHPasswordWhy(s map[string]string) string {
	if s["passwordauthentication"] == "yes" {
		return "PasswordAuthentication yes"
	}
	return "KbdInteractiveAuthentication yes with UsePAM yes (PAM asks for the password)"
}

// ParseCron returns the command lines of a crontab (system crontabs carry a
// user column; the command is kept whole either way).
func ParseCron(b []byte) []string {
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if k, _, ok := strings.Cut(l, "="); ok && !strings.ContainsAny(k, " \t*") {
			continue // VAR=value
		}
		out = append(out, l)
	}
	return out
}

// ProcStatus holds the /proc/<pid>/status fields the collector uses.
type ProcStatus struct {
	Name string
	PPID int
	UID  string // real uid
}

func ParseProcStatus(b []byte) ProcStatus {
	var s ProcStatus
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Name":
			s.Name = v
		case "PPid":
			s.PPID, _ = strconv.Atoi(v)
		case "Uid":
			if f := strings.Fields(v); len(f) > 0 {
				s.UID = f[0]
			}
		}
	}
	return s
}

// MaxCmdline caps a recorded command line.
const MaxCmdline = 512

// ParseCmdline turns NUL-separated /proc/<pid>/cmdline into one masked
// line, cut at MaxCmdline bytes on a character boundary. It is masked
// argument by argument (MaskArgv), before the arguments are joined.
func ParseCmdline(b []byte) string {
	return CutString(strings.TrimSpace(MaskArgv(strings.Split(strings.TrimRight(string(b), "\x00"), "\x00"))), MaxCmdline)
}

// ParseRawCmdline is ParseCmdline unmasked, cut at MaxRawCmdline: what a
// check matches (Process.RawCmdline).
func ParseRawCmdline(b []byte) string {
	return CutString(strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " ")), MaxRawCmdline)
}

// CutString shortens s to at most n bytes without splitting a UTF-8
// character, adding "…" when it cuts (tools.Cut, shared).
func CutString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// ParseProcStartTicks is field 22 of /proc/PID/stat: when the process
// started, in clock ticks after boot. The name field may hold spaces and
// parentheses, so fields count from the last ')'.
func ParseProcStartTicks(b []byte) (int64, bool) {
	i := strings.LastIndexByte(string(b), ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 20 {
		return 0, false
	}
	t, err := strconv.ParseInt(f[19], 10, 64)
	return t, err == nil
}

// TempDirs are world-writable places a binary has no business running from.
var TempDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"}

func InTempDir(exe string) bool {
	for _, d := range TempDirs {
		if strings.HasPrefix(exe, d) {
			return true
		}
	}
	return false
}
