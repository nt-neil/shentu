package hostenv

import "time"

// SchemaVersion names the facts format. Adding fields keeps "hostfacts/1";
// renaming, removing or changing the meaning of one bumps the major number.
const SchemaVersion = "hostfacts/1"

// Status says how much an observation can be trusted.
type Status string

const (
	StatusOK            Status = "ok"             // complete
	StatusPartial       Status = "partial"        // some entries hidden (Reason says why)
	StatusUnknown       Status = "unknown"        // could not be determined: checks must say so, not pass
	StatusNotApplicable Status = "not_applicable" // the platform has no such thing (RDP on Linux)
	StatusError         Status = "error"          // the collector itself failed
)

// Reason explains a non-ok Status.
type Reason string

const (
	ReasonPermission    Reason = "permission_denied"
	ReasonNotInstalled  Reason = "not_installed"
	ReasonTimeout       Reason = "timeout"
	ReasonTruncated     Reason = "output_truncated"
	ReasonNotCollected  Reason = "not_collected" // this collector does not gather it yet
	ReasonUnsupported   Reason = "unsupported_platform"
	ReasonNotRecorded   Reason = "not_recorded" // replay asked for something the fixture lacks
	ReasonCommandFailed Reason = "command_failed"
	ReasonParse         Reason = "parse_error"
	ReasonSymlink       Reason = "symlink_not_followed"
	ReasonNotRegular    Reason = "not_regular_file"
	// ReasonUntrusted: readable, but owned or writable by someone other
	// than the system's administrators (root; SYSTEM, Administrators,
	// TrustedInstaller), so the content is not used.
	ReasonUntrusted Reason = "untrusted_owner"
	// ReasonUnverified: read, but the source does not record who wrote
	// it, so any local user could have forged the content.
	ReasonUnverified Reason = "unverified_source"
)

// Obs wraps every fact so that "unknown" can never be mistaken for "empty".
type Obs[T any] struct {
	Status Status `json:"status"`
	Reason Reason `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
	Value  T      `json:"value"`
}

func OK[T any](v T) Obs[T] { return Obs[T]{Status: StatusOK, Value: v} }

// Partial is a usable value with entries missing for reason r.
func Partial[T any](v T, r Reason, detail string) Obs[T] {
	return Obs[T]{Status: StatusPartial, Reason: r, Detail: detail, Value: v}
}

func Unknown[T any](r Reason, detail string) Obs[T] {
	return Obs[T]{Status: StatusUnknown, Reason: r, Detail: detail}
}

func NotApplicable[T any]() Obs[T] { return Obs[T]{Status: StatusNotApplicable} }

// Known reports whether the value can be relied on (fully or partly).
func (o Obs[T]) Known() bool { return o.Status == StatusOK || o.Status == StatusPartial }

// Facts is one snapshot of a host.
type Facts struct {
	Schema      string        `json:"schema"`
	CollectedAt time.Time     `json:"collected_at"`
	Collector   CollectorInfo `json:"collector"`

	Platform     Obs[Platform]            `json:"platform"`
	Privilege    Obs[Privilege]           `json:"privilege"`
	Resources    Obs[Resources]           `json:"resources"`
	Packages     Obs[PackageSet]          `json:"packages"`
	Patches      Obs[[]Patch]             `json:"patches"`
	Services     Obs[[]Service]           `json:"services"`
	Processes    Obs[[]Process]           `json:"processes"`
	Accounts     Obs[[]Account]           `json:"accounts"`
	Listeners    Obs[[]Listener]          `json:"listeners"`
	Persistence  Obs[[]PersistenceItem]   `json:"persistence"`
	SSHKeys      Obs[[]AuthorizedKeyFile] `json:"ssh_keys"`
	Firewall     Obs[Firewall]            `json:"firewall"`
	RemoteAccess RemoteAccess             `json:"remote_access"`
	Antimalware  Obs[Antimalware]         `json:"antimalware"`
	Protections  Obs[Protections]         `json:"protections"`
	AuthEvents   Obs[AuthEvents]          `json:"auth_events"`
	Web          Obs[Web]                 `json:"web"`
	// Connections is filled on macOS only (M2, plan 743e09 item 3); nil,
	// and left out, elsewhere.
	Connections *Obs[Connections] `json:"connections,omitempty"`
}

// Connections are the established TCP connections, counted: how many, by
// remote address, and by the listener port they came in to. No process,
// command line or user.
type Connections struct {
	Established    int            `json:"established"`
	ByRemote       map[string]int `json:"by_remote,omitempty"`        // the MaxConnRemotes busiest addresses
	OtherRemote    int            `json:"other_remote,omitempty"`     // connections to every other address
	ByLocalPort    map[string]int `json:"by_local_port,omitempty"`    // "22", "443": inbound, to a TCP listener's port (the MaxConnRemotes busiest)
	OtherLocalPort int            `json:"other_local_port,omitempty"` // inbound to every other listener port
	Outbound       int            `json:"outbound,omitempty"`         // from a local port no TCP listener has: made from this Mac
}

// MaxConnRemotes is how many remote addresses, and listener ports,
// Connections names.
const MaxConnRemotes = 50

type CollectorInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Platform struct {
	OS          string `json:"os"`               // GOOS spelling: linux, windows, darwin, freebsd
	Family      string `json:"family,omitempty"` // debian, rhel, alpine, suse, arch, windows-server
	Distro      string `json:"distro,omitempty"` // os-release ID, or "windows"
	Version     string `json:"version,omitempty"`
	PrettyName  string `json:"pretty_name,omitempty"`
	Build       string `json:"build,omitempty"` // Windows CurrentBuild.UBR, macOS build
	Kernel      string `json:"kernel,omitempty"`
	Arch        string `json:"arch,omitempty"`
	InContainer bool   `json:"in_container"`
	ServerCore  bool   `json:"server_core,omitempty"`
}

// Resources is the machine's capacity as the collecting process sees it:
// cgroup limits are those of the collector's own cgroup (the service that
// runs Shentu). Zero means not known.
type Resources struct {
	MemTotalBytes     uint64  `json:"mem_total_bytes"`
	MemAvailableBytes uint64  `json:"mem_available_bytes"`
	Load1             float64 `json:"load1"`
	CgroupMemoryLimit uint64  `json:"cgroup_memory_limit,omitempty"` // lowest limit on the way up
	CgroupCPUs        int     `json:"cgroup_cpus,omitempty"`         // CPU quota, rounded up
}

type Privilege struct {
	Elevated bool `json:"elevated"` // root, or an elevated Administrator token
}

type PackageSet struct {
	Manager   string     `json:"manager"`             // dpkg, rpm, apk, msi-registry
	Ecosystem string     `json:"ecosystem,omitempty"` // OSV ecosystem, e.g. "Debian:12"
	Feed      *PatchFeed `json:"feed,omitempty"`      // where this distribution's security fixes are published
	Items     []Package  `json:"items"`
	// ThirdParty names the repositories configured that are not the
	// distribution's (apt Origin, apk URL); OriginNotes what could not be
	// read to tell a package's origin.
	ThirdParty  []string `json:"third_party,omitempty"`
	OriginNotes []string `json:"origin_notes,omitempty"`
	// NotChecked are the packages the manager knows but has not installed
	// in full ("name version (state)": dpkg's config-files, half-installed,
	// unpacked...): not in Items, so not checked, and said.
	NotChecked []string `json:"not_checked,omitempty"`
	// SrcRPMUnread says why rpm's source package names were not read
	// (each package is then looked up by its own name only).
	SrcRPMUnread string `json:"src_rpm_unread,omitempty"`
	// ModulesUnread says why rpm's module streams were not read, or some of
	// them (RHEL only): a package's stream not read is taken as no module.
	ModulesUnread string `json:"modules_unread,omitempty"`
	// BuiltUsingUnread says why the Built-Using of Debian's signed packages
	// was not read, or some of it: their sources are then not told.
	BuiltUsingUnread string `json:"built_using_unread,omitempty"`
}

type Package struct {
	Name   string `json:"name"`
	Source string `json:"source,omitempty"` // source package (dpkg) when it differs
	// SrcRPM is the name of rpm's source package when it differs from
	// Name: Rocky Linux's and SUSE's advisories in OSV name only it.
	SrcRPM string `json:"src_rpm,omitempty"`
	// SrcRPMVR is the source rpm's version-release (also when SrcRPM is
	// the package's own name): a package may have a version of its own
	// (openssh's pam_ssh_agent_auth), and an epoch (perl 4, perl-Errno 0).
	SrcRPMVR string `json:"src_rpm_vr,omitempty"`
	// Module is the rpm's module stream (name:stream, from MODULARITYLABEL;
	// RHEL): Red Hat's advisories of a module apply to its stream only.
	Module string `json:"module,omitempty"`
	// BuiltUsing is a Debian signed package's Built-Using, as dpkg gives it
	// ("grub2 (= 2.06-13+deb12u2)"): the source and version it signs.
	BuiltUsing string `json:"built_using,omitempty"`
	// BuiltUsingRead says dpkg gave the package's line in the Built-Using
	// query: an empty BuiltUsing then is none (no other source built in),
	// not one not read.
	BuiltUsingRead bool `json:"built_using_read,omitempty"`
	// BuiltUsingWhy says why this package's Built-Using was not read (its
	// query failed, dpkg gave no line for it, or lines that differ).
	BuiltUsingWhy string `json:"built_using_why,omitempty"`
	Version       string `json:"version"`
	Arch          string `json:"arch,omitempty"`
	// Origin is the third-party repository the package came from ("" for
	// the distribution's own or unknown), OriginBy how that was found.
	Origin   string `json:"origin,omitempty"`
	OriginBy string `json:"origin_by,omitempty"`
}

type Patch struct {
	ID          string `json:"id"` // KB number, advisory id
	InstalledOn string `json:"installed_on,omitempty"`
}

type Service struct {
	Name      string `json:"name"`
	Exe       string `json:"exe,omitempty"`
	StartMode string `json:"start_mode,omitempty"` // auto, manual, disabled
	State     string `json:"state,omitempty"`
	RunAs     string `json:"run_as,omitempty"`
}

type Process struct {
	PID        int    `json:"pid"`
	PPID       int    `json:"ppid"`
	Name       string `json:"name"`
	Exe        string `json:"exe,omitempty"`     // empty when it could not be read
	ExeKnown   bool   `json:"exe_known"`         // false: permission or kernel thread
	ExeExists  bool   `json:"exe_exists"`        // false: deleted after start
	InTemp     bool   `json:"in_temp"`           // exe under a world-writable temp dir
	Cmdline    string `json:"cmdline,omitempty"` // secret-masked, capped
	User       string `json:"user,omitempty"`
	UID        string `json:"uid,omitempty"`         // uid or SID
	Started    string `json:"started,omitempty"`     // RFC3339; Linux: mtime of /proc/PID
	StartTicks int64  `json:"start_ticks,omitempty"` // Linux: clock ticks after boot (stat field 22)

	// RawCmdline is the command line as written, capped at MaxRawCmdline,
	// for checks only (N-286-1: a mask must not hide a miner's options); it
	// is never output and is empty when read back from a fixture.
	RawCmdline string `json:"-"`
	// RawExe is Exe as written where the source masked it (macOS's ps),
	// for checks only; empty otherwise.
	RawExe string `json:"-"`
}

type Account struct {
	Name     string `json:"name"`
	UID      string `json:"uid"` // uid or SID
	Home     string `json:"home,omitempty"`
	Shell    string `json:"shell,omitempty"`
	CanLogin bool   `json:"can_login"`
	IsAdmin  bool   `json:"is_admin"` // uid 0, sudo/wheel/admin group, Administrators
	Disabled bool   `json:"disabled,omitempty"`
}

type Listener struct {
	Proto   string `json:"proto"` // tcp, tcp6, udp, udp6
	Addr    string `json:"addr"`
	Port    int    `json:"port"`
	PID     int    `json:"pid,omitempty"` // 0 when the owner could not be seen
	Process string `json:"process,omitempty"`
	UID     string `json:"uid,omitempty"` // socket owner (uid or SID)
	// Unconfirmed: a bound TCP socket not known to listen (OpenBSD without
	// netstat's answer for its family).
	Unconfirmed bool `json:"unconfirmed,omitempty"`
}

// PersistenceItem is anything that makes code run again without a person
// starting it.
type PersistenceItem struct {
	Kind     string `json:"kind"` // cron, cron_file, systemd, openrc, local_d, inittab, ld_preload, rc_local, authorized_key, authorized_key_unparsed, authorized_keys_symlink, sudo_rule, pam_unpackaged, run_key, schtask, service, wmi_subscription, startup_folder, launchd, periodic_conf, at_job, security_agent_plugin, startup_item, login_hook
	Location string `json:"location"`
	Command  string `json:"command,omitempty"` // secret-masked
	Detail   string `json:"detail,omitempty"`
}

type Firewall struct {
	Backend        string            `json:"backend"` // nftables, iptables, ufw, firewalld, windows, pf
	Enabled        bool              `json:"enabled"`
	DefaultInbound string            `json:"default_inbound,omitempty"` // allow, block
	Profiles       map[string]bool   `json:"profiles,omitempty"`        // Windows Domain/Private/Public
	Extra          map[string]string `json:"extra,omitempty"`
}

type RemoteAccess struct {
	SSH   Obs[SSHConfig]   `json:"ssh"`
	RDP   Obs[RDPConfig]   `json:"rdp"`
	WinRM Obs[WinRMConfig] `json:"winrm"`
	SMB   Obs[SMBConfig]   `json:"smb"`
	// ScreenSharing is filled on macOS only; nil, and left out, elsewhere.
	ScreenSharing *Obs[ScreenSharing] `json:"screen_sharing,omitempty"`
}

// ScreenSharing is macOS's remote screen: Screen Sharing (VNC, tcp 5900,
// a socket launchd holds) and Remote Management (Apple Remote Desktop:
// the ARDAgent process, udp/tcp 3283).
type ScreenSharing struct {
	ScreenSharing    bool `json:"screen_sharing"`
	RemoteManagement bool `json:"remote_management"`
}

type SSHConfig struct {
	ConfigPath string            `json:"config_path"`
	Settings   map[string]string `json:"settings"` // lower-case keys; "unknown" when a file could not be read
	Unread     []string          `json:"unread,omitempty"`
	Hash       string            `json:"hash,omitempty"`
	// Set lists the settings a file sets (lower-case keys); the others
	// hold sshd's default.
	Set []string `json:"set,omitempty"`
	// Match says whether a Match block may change a setting for some user:
	// "none" (no Match in any file, every file read), "yes", or "unknown"
	// (a file or folder not read, past the caps, an Include with a %-token
	// or ~). Linux only; empty elsewhere.
	Match string `json:"match,omitempty"`
	// MatchPassword says whether a Match block lets some user log in with
	// a password, by the rule of SSHPasswordLogin (a setting a block does
	// not set is the global one): "yes", "no", or "unknown" (a block with
	// an Include, a setting unknown, Match "unknown"). Empty without a
	// Match block. Linux and FreeBSD only.
	MatchPassword string `json:"match_password,omitempty"`
	// MatchUnread says what kept MatchPassword or Match "unknown": a Match
	// block with an Include ("<file>: <Match line>: Include <path>"), an
	// Include with a %-token or ~ ("<file>: Include <path>"). Files not
	// read are in Unread.
	MatchUnread []string `json:"match_unread,omitempty"`
}

type RDPConfig struct {
	Enabled       bool   `json:"enabled"`
	NLA           bool   `json:"nla"`
	Port          int    `json:"port"`
	SecurityLayer string `json:"security_layer,omitempty"`
}

type WinRMConfig struct {
	Running          bool `json:"running"`
	HTTPListener     bool `json:"http_listener"`
	AllowUnencrypted bool `json:"allow_unencrypted"`
	BasicAuth        bool `json:"basic_auth"`
}

type SMBConfig struct {
	SMB1Enabled     bool     `json:"smb1_enabled"`
	SigningRequired bool     `json:"signing_required"`
	WritableShares  []string `json:"writable_shares,omitempty"`
}

// Protections are the operating system's own safeguards, each "on", "off"
// or "" (not known). Extra holds platform detail.
type Protections struct {
	Integrity       string            `json:"integrity"`        // macOS SIP
	AppVerification string            `json:"app_verification"` // macOS Gatekeeper
	DiskEncryption  string            `json:"disk_encryption"`  // macOS FileVault
	Extra           map[string]string `json:"extra,omitempty"`
}

type Antimalware struct {
	Product          string   `json:"product"`
	RealTime         bool     `json:"real_time"`
	SignatureAgeDays int      `json:"signature_age_days"`
	Exclusions       []string `json:"exclusions,omitempty"`
}

type AuthEvents struct {
	WindowHours int            `json:"window_hours"`
	FailedBySrc map[string]int `json:"failed_by_source,omitempty"`
	Notable     []AuthEvent    `json:"notable,omitempty"` // log cleared, account created, ...
}

type AuthEvent struct {
	Kind string `json:"kind"`
	When string `json:"when"`
	Who  string `json:"who,omitempty"`
}

type Web struct {
	Server           string   `json:"server,omitempty"` // nginx, apache, iis
	WebRoots         []string `json:"webroots,omitempty"`
	UploadDirs       []string `json:"upload_dirs,omitempty"`
	ConfigUnreadable []string `json:"config_unreadable,omitempty"` // "path (why)": web roots they name are missing
}

// NewFacts returns a Facts with every observation marked not collected, so a
// collector that forgets a field leaves an honest "unknown" behind.
func NewFacts(name, version string, at time.Time) *Facts {
	nc := ReasonNotCollected
	return &Facts{
		Schema:      SchemaVersion,
		CollectedAt: at.UTC(),
		Collector:   CollectorInfo{Name: name, Version: version},
		Platform:    Unknown[Platform](nc, ""),
		Privilege:   Unknown[Privilege](nc, ""),
		Resources:   Unknown[Resources](nc, ""),
		Packages:    Unknown[PackageSet](nc, ""),
		Patches:     Unknown[[]Patch](nc, ""),
		Services:    Unknown[[]Service](nc, ""),
		Processes:   Unknown[[]Process](nc, ""),
		Accounts:    Unknown[[]Account](nc, ""),
		Listeners:   Unknown[[]Listener](nc, ""),
		Persistence: Unknown[[]PersistenceItem](nc, ""),
		SSHKeys:     Unknown[[]AuthorizedKeyFile](nc, ""),
		Firewall:    Unknown[Firewall](nc, ""),
		RemoteAccess: RemoteAccess{
			SSH:   Unknown[SSHConfig](nc, ""),
			RDP:   Unknown[RDPConfig](nc, ""),
			WinRM: Unknown[WinRMConfig](nc, ""),
			SMB:   Unknown[SMBConfig](nc, ""),
		},
		Antimalware: Unknown[Antimalware](nc, ""),
		Protections: Unknown[Protections](nc, ""),
		AuthEvents:  Unknown[AuthEvents](nc, ""),
		Web:         Unknown[Web](nc, ""),
	}
}

// MaxRawCmdline caps Process.RawCmdline.
const MaxRawCmdline = 8192

// MatchCmdline is the command line a check matches: as written when the
// Source gave it so, else the masked one (a replayed fixture).
func (p Process) MatchCmdline() string {
	if p.RawCmdline != "" {
		return p.RawCmdline
	}
	return p.Cmdline
}

// MatchExe is the executable a check matches: as written when the source
// kept it so, else Exe.
func (p Process) MatchExe() string {
	if p.RawExe != "" {
		return p.RawExe
	}
	return p.Exe
}
