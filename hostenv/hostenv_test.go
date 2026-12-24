package hostenv

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestParsers(t *testing.T) {
	osr := ParseOSRelease([]byte("ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.1 LTS (Noble Numbat)\"\n# c\n"))
	if osr["VERSION_ID"] != "24.04" || OSVEcosystem(osr) != "Ubuntu:24.04:LTS" || LinuxFamily(osr["ID"], osr["ID_LIKE"]) != "debian" {
		t.Errorf("os-release: %v eco=%q", osr, OSVEcosystem(osr))
	}
	if got := LinuxFamily("rocky", "rhel centos fedora"); got != "rhel" {
		t.Errorf("rocky family %q", got)
	}
	if got := OSVEcosystem(map[string]string{"ID": "alpine", "VERSION_ID": "3.20.3"}); got != "Alpine:v3.20" {
		t.Errorf("alpine eco %q", got)
	}

	ip, port := parseHexAddr("0100007F:0016")
	if ip.String() != "127.0.0.1" || port != 22 {
		t.Errorf("hex addr %v %d", ip, port)
	}
	ip6, _ := parseHexAddr("00000000000000000000000001000000:0050")
	if ip6.String() != "::1" {
		t.Errorf("hex v6 %v", ip6)
	}
	if ip, _ := parseHexAddr("zz:0016"); ip != nil {
		t.Error("bad hex accepted")
	}

	pk := ParseDpkgQuery([]byte("bash\t\t5.2\tarm64\tii \nlibssl3\topenssl\t3.0\tarm64\tii \ngone\t\t1\tarm64\trc \n"))
	if len(pk) != 2 || pk[1].Source != "openssl" || pk[0].Source != "" {
		t.Errorf("dpkg %+v", pk)
	}
	rp := ParseRpmQA([]byte("openssl\t1:3.0.7-27.el9\taarch64\ngpg-pubkey\t0:abc-def\t(none)\n"))
	if len(rp) != 2 || rp[0].Version != "1:3.0.7-27.el9" {
		t.Errorf("rpm %+v", rp)
	}
	ap := ParseApkInstalled([]byte("C:Q1x\nP:musl\nV:1.2.5-r0\nA:aarch64\no:musl\n\nP:libcrypto3\nV:3.3.2-r0\no:openssl\n"))
	if len(ap) != 2 || ap[1].Source != "openssl" || ap[0].Source != "" {
		t.Errorf("apk %+v", ap)
	}

	for _, l := range []string{"PermitRootLogin=yes", "PermitRootLogin = yes", "  permitrootlogin\t\"yes\"", "PermitRootLogin yes # c"} {
		d, _ := ParseSSHDConfig([]byte(l))
		if len(d) != 1 || d[0] != (SSHDDirective{"permitrootlogin", "yes"}) {
			t.Errorf("sshd %q -> %+v", l, d)
		}
	}
	dirs, match := ParseSSHDConfig([]byte("# c\nInclude a/*.conf b.conf\nPermitRootLogin YES\nMatch User x\nPasswordAuthentication no\n"))
	if !match || len(dirs) != 3 || dirs[2] != (SSHDDirective{"permitrootlogin", "yes"}) {
		t.Errorf("sshd %+v %v", dirs, match)
	}
	if c := ParseCron([]byte("SHELL=/bin/sh\nPATH=/usr/bin\n*/5 * * * * root FOO=1 /x\n# no\n")); len(c) != 1 {
		t.Errorf("cron %q", c)
	}
	if st := ParseProcStatus([]byte("Name:\tnginx\nPPid:\t1\nUid:\t33\t33\t33\t33\n")); st != (ProcStatus{"nginx", 1, "33"}) {
		t.Errorf("status %+v", st)
	}
	if c := ParseCmdline([]byte("app\x00--password=" + fakeSecret() + "\x00")); strings.Contains(c, fakeSecret()) {
		t.Errorf("cmdline not masked: %q", c)
	}
	if CanLoginShell("/usr/sbin/nologin") || !CanLoginShell("") || !CanLoginShell("/bin/bash") || CanLoginShell("/sbin/shutdown") {
		t.Error("login shell")
	}
	ak, bad := ParseAuthorizedKeys([]byte(`command="/bin/x" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA== c` + "\nssh-rsa notbase64!! d\n"))
	if len(ak) != 1 || !ak[0].Options || ak[0].Line != 1 || !strings.HasPrefix(ak[0].Fingerprint, "SHA256:") || !reflect.DeepEqual(bad, []int{2}) {
		t.Errorf("authorized_keys %+v, unparsed %v", ak, bad) // the invalid ssh-rsa line is reported, not used
	}
}

func TestLinuxCollectorRoot(t *testing.T) {
	f := Collect(context.Background(), debianHost(true))
	if f.Schema != SchemaVersion || f.Collector.Name != "linux" {
		t.Fatalf("header %+v", f.Collector)
	}
	if f.Platform.Status != StatusOK || f.Platform.Value.Distro != "debian" || f.Platform.Value.Kernel != "6.1.0-26-arm64" || f.Platform.Value.InContainer {
		t.Errorf("platform %+v", f.Platform)
	}
	if f.Packages.Status != StatusOK || f.Packages.Value.Ecosystem != "Debian:12" || len(f.Packages.Value.Items) != 2 {
		t.Errorf("packages %+v", f.Packages)
	}
	var admins []string
	for _, a := range f.Accounts.Value {
		if a.IsAdmin {
			admins = append(admins, a.Name)
		}
	}
	if !reflect.DeepEqual(admins, []string{"root", "alice"}) {
		t.Errorf("admins %v", admins)
	}
	byPID := map[int]Process{}
	for _, p := range f.Processes.Value {
		byPID[p.PID] = p
	}
	if f.Processes.Status != StatusOK || !byPID[4242].InTemp || byPID[4243].ExeExists || byPID[4243].Exe != "/usr/sbin/sshd" || byPID[7].ExeKnown || byPID[4242].User != "www-data" {
		t.Errorf("processes %+v", f.Processes)
	}
	if strings.Contains(byPID[4242].Cmdline, fakeSecret()) {
		t.Errorf("cmdline leaked a password: %q", byPID[4242].Cmdline)
	}
	want := []Listener{{Proto: "tcp", Addr: "0.0.0.0", Port: 22, PID: 4243, Process: "sshd", UID: "0"}, {Proto: "tcp", Addr: "127.0.0.1", Port: 8080, PID: 4242, Process: "kworkerds", UID: "33"}, {Proto: "udp", Addr: "0.0.0.0", Port: 68, UID: "0"}}
	if f.Listeners.Status != StatusOK || !reflect.DeepEqual(f.Listeners.Value, want) {
		t.Errorf("listeners %+v", f.Listeners)
	}
	ssh := f.RemoteAccess.SSH
	if ssh.Status != StatusOK || ssh.Value.Settings["permitrootlogin"] != "yes" || ssh.Value.Settings["passwordauthentication"] != "yes" {
		t.Errorf("ssh %+v", ssh)
	}
	kinds := map[string]int{}
	for _, it := range f.Persistence.Value {
		kinds[it.Kind]++
		if strings.Contains(it.Command+it.Detail, fakeSecret()) || strings.Contains(it.Detail, "AAAA") {
			t.Errorf("persistence leaked: %+v", it)
		}
	}
	if !reflect.DeepEqual(kinds, map[string]int{"cron": 1, "ld_preload": 1, "systemd": 1, "authorized_key": 1}) {
		t.Errorf("persistence kinds %v", kinds)
	}
	if f.RemoteAccess.RDP.Status != StatusNotApplicable || f.Firewall.Status != StatusOK || f.Firewall.Value.Extra["summary"] != "none detected" {
		t.Errorf("rdp/firewall %+v %+v", f.RemoteAccess.RDP, f.Firewall)
	}
}

// Without root, hidden data must surface as partial/unknown, never as clean.
func TestLinuxCollectorPermissionDenied(t *testing.T) {
	h := debianHost(false)
	h.denied["/proc/4243/exe"] = true
	h.denied["/proc/4243/fd"] = true
	h.denied["/etc/ssh/sshd_config.d"] = true
	h.denied["/var/spool/cron/crontabs"] = true
	h.files["/var/spool/cron/crontabs/alice"] = "* * * * * /x\n"
	f := Collect(context.Background(), h)
	if f.Processes.Status != StatusPartial || f.Processes.Reason != ReasonPermission {
		t.Errorf("processes %s/%s", f.Processes.Status, f.Processes.Reason)
	}
	if f.Listeners.Status != StatusPartial {
		t.Errorf("listeners %s", f.Listeners.Status)
	}
	ssh := f.RemoteAccess.SSH
	if ssh.Status != StatusPartial || ssh.Value.Settings["passwordauthentication"] != "unknown" || ssh.Value.Settings["permitrootlogin"] != "unknown" {
		t.Errorf("ssh %+v", ssh)
	}
	if f.Persistence.Status != StatusPartial || !strings.Contains(f.Persistence.Detail, "/var/spool/cron/crontabs") {
		t.Errorf("persistence %s %q", f.Persistence.Status, f.Persistence.Detail)
	}

	h = debianHost(false)
	h.denied["/etc/passwd"] = true
	f = Collect(context.Background(), h)
	if f.Accounts.Status != StatusUnknown || f.Accounts.Reason != ReasonPermission {
		t.Errorf("accounts %+v", f.Accounts)
	}
}

func TestPackagesCommandMissing(t *testing.T) {
	h := debianHost(true)
	h.cmds = map[string]CmdResult{}
	f := Collect(context.Background(), h)
	if f.Packages.Status != StatusUnknown || f.Packages.Reason != ReasonNotInstalled {
		t.Errorf("packages %+v", f.Packages)
	}
}

func TestUnsupportedPlatform(t *testing.T) {
	h := newFake(true)
	h.info.GOOS = "netbsd"
	f := Collect(context.Background(), h)
	if f.Processes.Status != StatusUnknown || f.Processes.Reason != ReasonUnsupported || f.Platform.Value.OS != "netbsd" {
		t.Errorf("unsupported %+v", f.Processes)
	}
}

func TestRecordReplayMasked(t *testing.T) {
	h := debianHost(true)
	h.files["/etc/hosts"] = "127.0.0.1 localhost\n192.168.1.100 web01.corp.example web01\n203.0.113.9 api\n"
	rec := NewRecorder(h)
	live := Collect(context.Background(), rec)
	dir := filepath.Join(t.TempDir(), "fx")
	m := &Masker{Hosts: []string{"web01.corp.example", "web01"}, Users: []string{"alice"}}
	if err := rec.Save(dir, m); err != nil {
		t.Fatal(err)
	}
	all := readTree(t, dir)
	for _, leak := range []string{"alice", "Alice", "web01", "192.168.1.100", "203.0.113.9", "0F02000A", "6401A8C0",
		fakeKeyBlob(), "laptop.example.com", fakeSecret()} {
		if strings.Contains(all, leak) {
			t.Errorf("fixture still contains %q", leak)
		}
	}
	if !strings.Contains(all, "/home/user1/.ssh/authorized_keys") || !strings.Contains(all, "0100007F:1F90") {
		t.Error("masking changed paths inconsistently or touched loopback")
	}
	if err := rec.Save(dir, m); err == nil {
		t.Error("Save wrote into an existing directory")
	}
	// Windows has no Unix permission bits (files read as 0666).
	if st, _ := os.Stat(filepath.Join(dir, "manifest.json")); runtime.GOOS != "windows" && (st == nil || st.Mode().Perm() != 0o600) {
		t.Errorf("manifest mode %v, want 0600", st)
	}

	rp, err := LoadReplay(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := Collect(context.Background(), rp)
	if got.Persistence.Status != StatusOK || len(got.Persistence.Value) != len(live.Persistence.Value) {
		t.Errorf("replayed persistence %+v", got.Persistence)
	}
	if len(got.Listeners.Value) != len(live.Listeners.Value) || got.Packages.Status != StatusOK {
		t.Errorf("replay differs: %+v", got.Listeners)
	}
	for _, a := range got.Accounts.Value {
		if a.Name == "alice" {
			t.Error("replayed account not masked")
		}
	}
	// A replay twice gives the same facts.
	again := Collect(context.Background(), rp)
	if !reflect.DeepEqual(mustJSON(t, got), mustJSON(t, again)) {
		t.Error("replay not deterministic")
	}
}

func TestReplayNotRecorded(t *testing.T) {
	rp := &Replay{info: SourceInfo{GOOS: "linux"}, byK: map[string]*entry{}}
	_, err := rp.ReadFile("/etc/os-release")
	if !errors.Is(err, ErrNotRecorded) || Classify(err) != ReasonNotRecorded {
		t.Fatalf("err %v", err)
	}
	f := Collect(context.Background(), rp)
	if f.Accounts.Reason != ReasonNotRecorded {
		t.Errorf("accounts %+v", f.Accounts)
	}
}

func TestMaskerIPClasses(t *testing.T) {
	m := &Masker{}
	m.init()
	got := m.text("a 10.1.2.3 b 8.8.8.8 c 127.0.0.1 d 0.0.0.0 e 10.1.2.3 f fe80::1ff:fe23:4567:890a g 2400:cb00::1 h ::1 i 1.2.3", true, true)
	want := "a 10.0.0.1 b 198.51.100.1 c 127.0.0.1 d 0.0.0.0 e 10.0.0.1 f fe80::1 g 2001:db8::2 h ::1 i 1.2.3"
	if got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
	if s := m.procNet("0F02000A:0016 0100007F:0050"); s != encodeHexAddr(m.ip(mustIP("10.0.2.15")))+":0016 0100007F:0050" {
		t.Errorf("procnet %s", s)
	}
}

// The secret rules here must stay identical to the root package's mask.go.
func TestMaskSecretsMatchesRoot(t *testing.T) {
	b, err := os.ReadFile("../mask.go")
	if err != nil {
		t.Skip("root mask.go not found")
	}
	// Each rule and its replacement (S-286-4: a replacement changed on one
	// side only would mask differently with the same pattern).
	lits := regexp.MustCompile("regexp.MustCompile\\(`([^`]*)`\\), (\"(?:[^\"\\\\]|\\\\.)*\")").FindAllStringSubmatch(string(b), -1)
	if len(lits) != len(secretRules) {
		t.Fatalf("root has %d rules, hostenv has %d", len(lits), len(secretRules))
	}
	for i, l := range lits {
		if l[1] != secretRules[i].re.String() {
			t.Errorf("rule %d differs:\nroot    %s\nhostenv %s", i, l[1], secretRules[i].re.String())
		}
		repl, err := strconv.Unquote(l[2])
		if err != nil || repl != secretRules[i].repl {
			t.Errorf("rule %d's replacement differs: root %s, hostenv %q", i, l[2], secretRules[i].repl)
		}
	}
}

func readTree(t *testing.T, dir string) string {
	var sb strings.Builder
	blobs, err := loadBlobs(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range blobs { // what is inside blobs.tgz, not its compressed bytes
		sb.Write(b)
	}
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			sb.Write(b)
		}
		return nil
	})
	return sb.String()
}

func mustJSON(t *testing.T, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Failures other than "missing" and anything over the cap must surface.
func TestPersistenceFailClosed(t *testing.T) {
	h := debianHost(true)
	h.links["/home/alice/.ssh/authorized_keys2"] = "/etc/shadow" // planted link
	h.files["/etc/shadow"] = "root:$6$x:19000:0:99999:7:::\n"
	var cron strings.Builder
	for i := 0; i < MaxPersistenceItems+5; i++ {
		cron.WriteString("* * * * * root /bin/true\n")
	}
	h.files["/etc/cron.d/flood"] = cron.String()
	f := Collect(context.Background(), h)
	if f.Persistence.Status != StatusPartial || f.Persistence.Reason != ReasonTruncated {
		t.Errorf("cap: %s %s %q", f.Persistence.Status, f.Persistence.Reason, f.Persistence.Detail)
	}
	// N4: sshd follows the link, so it is read; leaving the home is a warning.
	n := map[string]int{}
	warned := false
	for _, it := range f.Persistence.Value {
		n[it.Kind]++
		warned = warned || it.Kind == "authorized_keys_symlink" && it.Location == "/home/alice/.ssh/authorized_keys2" &&
			strings.Contains(it.Detail, "/etc/shadow")
	}
	if !warned {
		t.Errorf("symlink out of the home not reported: %+v", f.Persistence.Value)
	}
	if n["cron"] != MaxPersistenceItems || n["ld_preload"] != 1 || n["authorized_key"] != 1 {
		t.Errorf("per-kind cap starved other kinds: %v", n)
	}

	h = debianHost(true)
	h.denied["/proc/4243/exe"] = true
	if f := Collect(context.Background(), h); f.Processes.Status != StatusPartial {
		t.Errorf("hidden process as root: %s", f.Processes.Status)
	}
}

func TestResources(t *testing.T) {
	h := debianHost(true)
	h.files["/proc/meminfo"] = "MemTotal:        2014976 kB\nMemFree:  100 kB\nMemAvailable:    1024000 kB\n"
	h.files["/proc/loadavg"] = "0.52 0.40 0.30 1/200 999\n"
	h.files["/proc/self/cgroup"] = "0::/system.slice/shentu-patrol.service\n"
	h.files["/sys/fs/cgroup/system.slice/shentu-patrol.service/memory.max"] = "536870912\n"
	h.files["/sys/fs/cgroup/system.slice/memory.max"] = "max\n"
	h.files["/sys/fs/cgroup/system.slice/shentu-patrol.service/cpu.max"] = "150000 100000\n"
	r := Collect(context.Background(), h).Resources
	want := Resources{MemTotalBytes: 2014976 << 10, MemAvailableBytes: 1024000 << 10, Load1: 0.52, CgroupMemoryLimit: 536870912, CgroupCPUs: 2}
	if r.Status != StatusOK || r.Value != want {
		t.Errorf("resources %+v", r)
	}
	h.denied["/proc/meminfo"] = true
	if r := Collect(context.Background(), h).Resources; r.Status != StatusPartial || r.Reason != ReasonPermission {
		t.Errorf("unreadable meminfo %+v", r)
	}
}

func TestLiveRemap(t *testing.T) {
	l := &Live{Remap: map[string]string{"/proc": "/tmp/p", "/proc/net": "/tmp/n"}}
	for in, want := range map[string]string{"/proc/meminfo": "/tmp/p/meminfo", "/proc/net/tcp": "/tmp/n/tcp", "/procx": "/procx", "/etc/x": "/etc/x", "/proc": "/tmp/p"} {
		if got := l.path(in); got != want {
			t.Errorf("path(%q) = %q, want %q", in, got, want)
		}
	}
}

// A second process on the same port stays visible; one process's
// SO_REUSEPORT sockets collapse.
func TestListenersKeepSecondOwner(t *testing.T) {
	h := debianHost(true)
	h.files["/proc/net/tcp"] += "   3: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9002 1 0 100 0 0 10 0\n" +
		"   4: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 9001 1 0 100 0 0 10 0\n"
	var n22 []int
	for _, l := range Collect(context.Background(), h).Listeners.Value {
		if l.Port == 22 && l.Proto == "tcp" && l.Addr == "0.0.0.0" {
			n22 = append(n22, l.PID)
		}
	}
	if !reflect.DeepEqual(n22, []int{4243, 4242}) {
		t.Errorf("port 22 owners %v, want sshd and the intruder", n22)
	}
}

func TestMaskKeepsNOPASSWD(t *testing.T) {
	for in, want := range map[string]string{
		"user ALL=(ALL) NOPASSWD:ALL":                          "user ALL=(ALL) NOPASSWD:ALL",
		"www ALL=(ALL) NOPASSWD: ALL":                          "www ALL=(ALL) NOPASSWD: ALL",
		"ann ALL=(ALL) PASSWD: /usr/bin/apt":                   "ann ALL=(ALL) PASSWD: /usr/bin/apt",
		"%adm ALL=(ALL) NOEXEC:SETENV: ALL":                    "%adm ALL=(ALL) NOEXEC:SETENV: ALL",
		"password: " + fakeSecret():                            "password: [REDACTED]",
		"PASSWORD=" + fakeSecret():                             "PASSWORD=[REDACTED]",
		"db_passwd: " + fakeSecret():                           "db_passwd: [REDACTED]",
		"token=" + fakeSecret():                                "token=[REDACTED]",
		"(ALL) NOPASSWD:ALL; passwd=" + fakeSecret():           "(ALL) NOPASSWD:ALL; passwd=[REDACTED]",
		"PASSWD: " + fakeSecret():                              "PASSWD: [REDACTED]",
		"X-PASSWD: " + fakeSecret():                            "X-PASSWD: [REDACTED]",
		"ann ALL=(root) NOEXEC: NOPASSWD: !/bin/sh":            "ann ALL=(root) NOEXEC: NOPASSWD: !/bin/sh",
		"NOPASSWD: " + fakeSecret():                            "NOPASSWD: [REDACTED]",
		"https://u:" + fakeSecret() + "@h (ALL) NOPASSWD: ALL": "https://[REDACTED]@h (ALL) NOPASSWD: ALL",
		// N-274-6: outside sudoers files a value after these is masked,
		// as on integ; and ALL-x, !x after a tag (integ's leaks) too.
		"ADMIN=PASSWD: !" + fakeSecret():                                     "ADMIN=PASSWD: [REDACTED]",
		"k=PASSWD:\t!" + fakeSecret():                                        "k=PASSWD:\t[REDACTED]",
		"x = PASSWD: /" + fakeSecret() + "+=":                                "x = PASSWD: [REDACTED]",
		"x=PASSWD: ABC:" + fakeSecret():                                      "x=PASSWD: [REDACTED]",
		"auth=(prod) PASSWD: " + strings.ToUpper(fakeSecret()):               "auth=(prod) PASSWD: [REDACTED]",
		"k = (r) PASSWD: " + strings.ToUpper(fakeSecret()):                   "k = (r) PASSWD: [REDACTED]",
		"k=(r) NOPASSWD: " + strings.ToUpper(fakeSecret()):                   "k=(r) NOPASSWD: [REDACTED]",
		`{"a": "=(r) PASSWD: ` + strings.ToUpper(fakeSecret()) + `"}`:        `{"a": "=(r) PASSWD: [REDACTED]"}`,
		"=(x) PASSWD: P@" + fakeSecret():                                     "=(x) PASSWD: [REDACTED]",
		"=(x) PASSWD: " + strings.ToUpper(fakeSecret()) + "-" + fakeSecret(): "=(x) PASSWD: [REDACTED]",
		"note MAIL: PASSWD: " + strings.ToUpper(fakeSecret()):                "note MAIL: PASSWD: [REDACTED]",
		"SMTP-MAIL: PASSWD: " + strings.ToUpper(fakeSecret()):                "SMTP-MAIL: PASSWD: [REDACTED]",
		"EXEC: PASSWD: ABC." + fakeSecret():                                  "EXEC: PASSWD: [REDACTED]",
		"PASSWORD=(a) PASSWD: " + strings.ToUpper(fakeSecret()):              "PASSWORD=[REDACTED] PASSWD: [REDACTED]",
		"(prod) PASSWD: !" + fakeSecret():                                    "(prod) PASSWD: [REDACTED]",
		"FOO: PASSWD: ALL-" + fakeSecret():                                   "FOO: PASSWD: [REDACTED]",
	} {
		if got := MaskSecrets(in); got != want {
			t.Errorf("MaskSecrets(%q) = %q, want %q", in, got, want)
		}
	}
}

// N-274-6: MaskSudoers keeps the tags of a sudoers rule line where
// sudoers puts them (the rule's "=(run-as)" or a tag before a command or
// an alias; its bare "=" before a path, sudoedit, ALL); a line that is no
// rule, or a word after the tag that is no command, is masked as
// MaskSecrets masks it.
func TestMaskSudoers(t *testing.T) {
	up := strings.ToUpper(fakeSecret())
	for in, want := range map[string]string{
		"deploy ALL=NOPASSWD: /usr/bin/systemctl restart app":    "deploy ALL=NOPASSWD: /usr/bin/systemctl restart app",
		"deploy ALL = NOPASSWD: /bin/ls, /bin/cat":               "deploy ALL = NOPASSWD: /bin/ls, /bin/cat",
		"%deploy ALL=(root) NOPASSWD: DEPLOY":                    "%deploy ALL=(root) NOPASSWD: DEPLOY",
		"%deploy ALL=(root) SETENV: NOPASSWD: DEPLOY, /bin/x":    "%deploy ALL=(root) SETENV: NOPASSWD: DEPLOY, /bin/x",
		"bob ALL=(root) NOPASSWD: sudoedit /etc/hosts":           "bob ALL=(root) NOPASSWD: sudoedit /etc/hosts",
		"bob ALL=NOPASSWD: sudoedit /etc/hosts":                  "bob ALL=NOPASSWD: sudoedit /etc/hosts",
		"bob ALL = (root:adm) NOPASSWD: CWD=/tmp /bin/ls":        "bob ALL = (root:adm) NOPASSWD: CWD=/tmp /bin/ls",
		"bob ALL=(root) NOPASSWD: !/bin/sh, /bin/ls":             "bob ALL=(root) NOPASSWD: !/bin/sh, /bin/ls",
		"#include /etc/sudoers.local\nann ALL=NOPASSWD: /bin/ls": "#include /etc/sudoers.local\nann ALL=NOPASSWD: /bin/ls",
		// kept by MaskSecrets already (integ)
		"user ALL=(ALL) NOPASSWD:ALL": "user ALL=(ALL) NOPASSWD:ALL",
		// an alias right after a bare "=" stays masked (fail closed)
		"deploy ALL=NOPASSWD: DEPLOY": "deploy ALL=NOPASSWD: [REDACTED]",
		// (1) not a rule line: one word before "="
		"ADMIN=NOPASSWD: /x" + fakeSecret(): "ADMIN=NOPASSWD: [REDACTED]",
		"k=(r) NOPASSWD: " + up:             "k=(r) NOPASSWD: [REDACTED]",
		"note MAIL: PASSWD: " + up:          "note MAIL: PASSWD: [REDACTED]",
		// (2) the word after the tag is no command
		"bob ALL=(r) PASSWD: P@" + fakeSecret():                  "bob ALL=(r) PASSWD: [REDACTED]",
		"bob ALL=(r) PASSWD: " + up + "-x":                       "bob ALL=(r) PASSWD: [REDACTED]",
		"bob ALL=(r) EXEC: PASSWD: ABC." + fakeSecret():          "bob ALL=(r) EXEC: PASSWD: [REDACTED]",
		"bob ALL=(r) PASSWD: !" + fakeSecret():                   "bob ALL=(r) PASSWD: [REDACTED]",
		"bob ALL=PASSWD: " + up:                                  "bob ALL=PASSWD: [REDACTED]",
		"bob ALL=(r) NOPASSWD: /bin/ls password=" + fakeSecret(): "bob ALL=(r) NOPASSWD: /bin/ls password=[REDACTED]",
	} {
		if got := MaskSudoers(in); got != want {
			t.Errorf("MaskSudoers(%q) = %q, want %q", in, got, want)
		}
	}
	// Any other text: word for word as MaskSecrets.
	for _, s := range []string{"x=PASSWD: ABC:" + fakeSecret(), "password: " + fakeSecret(), "token=" + fakeSecret(), "(prod) PASSWD: !" + fakeSecret()} {
		if MaskSudoers(s) != MaskSecrets(s) {
			t.Errorf("MaskSudoers(%q) = %q, MaskSecrets %q", s, MaskSudoers(s), MaskSecrets(s))
		}
	}
}

// sudoTag (double-quoted, so TestMaskSecretsMatchesRoot skips it) is the
// same as the root package's.
func TestSudoTagMatchesRoot(t *testing.T) {
	line := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Skip(path + " not found")
		}
		m := regexp.MustCompile(`(?m)^var sudoTag = regexp\.MustCompile\(.*\)$`).FindString(string(b))
		if m == "" {
			t.Fatalf("no sudoTag in %s", path)
		}
		return m
	}
	if root, here := line("../mask.go"), line("mask.go"); root != here {
		t.Errorf("sudoTag differs:\nroot    %s\nhostenv %s", root, here)
	}
}

func TestKeyTypesAsSSHDReadsThem(t *testing.T) {
	blob := func(typ string) string {
		b := append([]byte{0, 0, 0, byte(len(typ))}, typ...)
		b = append(b, []byte(strings.Repeat("k", 32))...)
		return base64.StdEncoding.EncodeToString(b)
	}
	keys, bad := ParseAuthorizedKeys([]byte("ED25519 " + blob("ssh-ed25519") + " c\nrsa " + blob("ssh-rsa") + "\nfrom=\"x\" ssh-ed25519 " + blob("ssh-ed25519") + "\ngarbage line\n"))
	if !reflect.DeepEqual(bad, []int{4}) {
		t.Errorf("unparsed %v", bad)
	}
	if len(keys) != 3 || keys[0].Type != "ssh-ed25519" || keys[1].Type != "ssh-rsa" || !keys[2].Options || keys[0].Options {
		t.Errorf("keys %+v", keys)
	}
	h := debianHost(true)
	h.files["/home/alice/.ssh/authorized_keys"] = "ED25519 " + blob("ssh-ed25519") + "\nnot a key at all\n"
	f := Collect(context.Background(), h)
	n := map[string]int{}
	for _, it := range f.Persistence.Value {
		n[it.Kind]++
	}
	if n["authorized_key"] != 1 || n["authorized_key_unparsed"] != 1 {
		t.Errorf("kinds %v", n)
	}
}

func TestWebFact(t *testing.T) {
	h := debianHost(true)
	h.files["/etc/nginx/nginx.conf"] = "http {\n  root /usr/share/nginx/html;\n}\n" // a root directive starts its line
	h.files["/etc/nginx/conf.d/shop.conf"] = "server {\n\troot /var/www/shop;\n}\n"
	w := Collect(context.Background(), h).Web
	if w.Status != StatusOK || w.Value.Server != "nginx" || !reflect.DeepEqual(w.Value.WebRoots, []string{"/usr/share/nginx/html", "/var/www/shop"}) {
		t.Errorf("web %+v", w)
	}
}

// statHost adds Stat to fakeHost: files and link targets with a mode and
// an owner.
type statHost struct {
	*fakeHost
	st   map[string]FileStat
	lst  map[string]FileStat // links' own stat; a link not in it is root's
	acl  map[string]bool
	acle map[string][]ACLEntry // ACLEntries; a path not in it has none
}

func (h statHost) ACLEntries(p string) ([]ACLEntry, error) { return h.acle[p], nil }

// Lstat is a link's own stat: lst, or root's for a link in links.
func (h statHost) Lstat(p string) (FileStat, error) {
	if s, ok := h.lst[p]; ok {
		return s, nil
	}
	if _, ok := h.links[p]; ok {
		return FileStat{Mode: fs.ModeSymlink | 0o777, UID: 0}, nil
	}
	return h.Stat(p)
}

func (h statHost) HasACL(p string) (bool, error) { return h.acl[p], nil }

func (h statHost) Stat(p string) (FileStat, error) {
	for i := 0; i < 8; i++ { // follow links on the whole path, as stat(2) does
		t, ok := h.links[p]
		if !ok {
			break
		}
		if !strings.HasPrefix(t, "/") {
			t = path.Join(path.Dir(p), t)
		}
		p = t
	}
	if s, ok := h.st[p]; ok {
		return s, nil
	}
	if _, ok := h.files[p]; ok {
		return FileStat{Mode: 0o644, UID: 0}, nil
	}
	return FileStat{}, fs.ErrNotExist
}

func TestWebRootsTrustedLinks(t *testing.T) {
	h := statHost{fakeHost: debianHost(true), st: map[string]FileStat{}}
	h.files["/etc/nginx/sites-available/shop"] = "server {\n root /var/www/shop;\n}\n"
	h.links["/etc/nginx/sites-enabled/shop"] = "../sites-available/shop"
	h.files["/etc/nginx/sites-available/w"] = "server {\n root /var/www/w;\n}\n"
	h.links["/etc/nginx/sites-enabled/w"] = "/etc/nginx/sites-available/w"
	h.st["/etc/nginx/sites-available/w"] = FileStat{Mode: 0o666, UID: 0} // world-writable target
	h.files["/home/bob/site.conf"] = "server {\n root /var/www/bob;\n}\n"
	h.links["/etc/nginx/sites-enabled/bob"] = "/home/bob/site.conf" // leaves /etc
	h.files["/etc/nginx/sites-available/u"] = "server {\n root /var/www/u;\n}\n"
	h.links["/etc/nginx/sites-enabled/u"] = "../sites-available/u"
	h.st["/etc/nginx/sites-available/u"] = FileStat{Mode: 0o644, UID: 1000} // not root's
	got := LinuxCollector{}.WebRoots(h)
	if !reflect.DeepEqual(got, []string{"/var/www/shop"}) {
		t.Errorf("web roots %q, want only the root-owned, root-only link", got)
	}
}
