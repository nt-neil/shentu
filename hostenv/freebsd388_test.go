package hostenv

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// N-388-1: an answer not understood is not an empty or zero one. Each row
// breaks one command of freebsdHost; the shared BSD parts (ps, sysctl)
// count for macOS too.
func TestFreeBSDFailClosed(t *testing.T) {
	for name, c := range map[string]struct {
		argv  []string
		out   string
		check func(f *Facts) bool // true: as it must be
	}{
		"pkg query empty": {pkgQueryArgv, "", func(f *Facts) bool {
			return f.Packages.Status == StatusUnknown && f.Packages.Reason == ReasonParse
		}},
		"pkg query lines not understood": {pkgQueryArgv, "pkg 2.1.2\nGARBAGE\npkg: warning: database locked\n", func(f *Facts) bool {
			return f.Packages.Status == StatusPartial && f.Packages.Reason == ReasonParse && len(f.Packages.Value.Items) == 1
		}},
		"sockstat without its header": {sockstatListenArgv, "", func(f *Facts) bool {
			return f.Listeners.Status == StatusUnknown && f.Listeners.Reason == ReasonParse
		}},
		"freebsd-version not a version": {freebsdVersionArgv, "usage: freebsd-version [-kru] [-j jail]\n", func(f *Facts) bool {
			return f.Platform.Status == StatusUnknown && f.Platform.Value.Version == ""
		}},
		"ps empty": {freebsdPsArgv, "", func(f *Facts) bool {
			return f.Processes.Status == StatusUnknown && f.Processes.Reason == ReasonParse
		}},
		"sysctl numbers not understood": {freebsdSysctlArgv, "14.3-RELEASE-p2\nlots\n{ x y z }\n", func(f *Facts) bool {
			return f.Resources.Status == StatusUnknown && f.Resources.Reason == ReasonParse
		}},
		// S-388-4: available memory is not read: 0 is said, not taken
		"available memory not read": {nil, "", func(f *Facts) bool {
			return f.Resources.Status == StatusPartial && f.Resources.Value.MemTotalBytes > 0
		}},
	} {
		h := freebsdHost()
		if c.argv != nil {
			h.cmds[argvKey(c.argv)] = CmdResult{Stdout: []byte(c.out)}
		}
		if f := Collect(context.Background(), h); !c.check(f) {
			t.Errorf("%s: platform %+v packages %s/%s listeners %s/%s processes %s/%s resources %+v", name, f.Platform,
				f.Packages.Status, f.Packages.Reason, f.Listeners.Status, f.Listeners.Reason, f.Processes.Status, f.Processes.Reason, f.Resources)
		}
	}
	// the same ps and sysctl readers on macOS
	mac := newFake(true)
	mac.info.GOOS = "darwin"
	mac.cmds[argvKey(macPsArgv)] = CmdResult{Stdout: []byte("")}
	if p := (DarwinCollector{}).Processes(context.Background(), mac, mac.info.RecordedAt); p.Status != StatusUnknown {
		t.Errorf("macOS ps empty: %+v", p)
	}
	if r := macResources([]string{"25.1.0", "", "{ }"}); r.Status != StatusUnknown {
		t.Errorf("macOS sysctl not understood: %+v", r)
	}
}

// N-388-2: not run as root, ps and sockstat may show this user's own only
// (security.bsd.see_other_uids=0): said, as on macOS.
func TestFreeBSDNotRoot(t *testing.T) {
	h := freebsdHost()
	h.info.Elevated = false
	f := Collect(context.Background(), h)
	if f.Processes.Status != StatusPartial || f.Processes.Reason != ReasonPermission || f.Listeners.Status != StatusPartial || f.Listeners.Reason != ReasonPermission {
		t.Errorf("not root: processes %s/%s, listeners %s/%s", f.Processes.Status, f.Processes.Reason, f.Listeners.Status, f.Listeners.Reason)
	}
}

// N-388-3: FreeBSD's stock sshd_config (as recorded on FreeBSD 14.5, less
// the five lines the CI action adds) sets nothing: its built-in defaults
// apply, no root login and no PasswordAuthentication. The file's comments
// say passwords may still come in through PAM (KbdInteractiveAuthentication
// and UsePAM, both yes by default), which this does not model.
func TestFreeBSDSSHDDefaults(t *testing.T) {
	b, err := os.ReadFile("testdata/freebsd/sshd/sshd_config.14.5")
	if err != nil {
		t.Fatal(err)
	}
	h := freebsdHost()
	h.files[SSHDConfigPath] = string(b)
	f := Collect(context.Background(), h)
	s := f.RemoteAccess.SSH.Value.Settings
	if s["permitrootlogin"] != "no" || s["passwordauthentication"] != "no" || !strings.Contains(string(b), "#PermitRootLogin no") {
		t.Errorf("sshd: %v %+v", s, f.RemoteAccess.SSH)
	}
}

// S-388-2: nsswitch.conf names databases ("passwd: files"), no password:
// the recorder keeps it as written.
func TestMaskKeepsNsswitch(t *testing.T) {
	h := freebsdHost()
	h.files["/etc/nsswitch.conf"] = "group: compat\npasswd: compat\nhosts: files dns\n"
	rec := NewRecorder(rawFiles{h}) // as Live reads: unmasked
	rec.ReadFile("/etc/nsswitch.conf")
	dir := filepath.Join(t.TempDir(), "fx")
	if err := rec.Save(dir, &Masker{}); err != nil {
		t.Fatal(err)
	}
	rp, err := LoadReplay(dir)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := rp.ReadFile("/etc/nsswitch.conf"); err != nil || !strings.Contains(string(b), "passwd: compat") {
		t.Errorf("nsswitch replayed: %q %v", b, err)
	}
}

// rawFiles reads files as written, as Live does (fakeHost masks them, as
// a fixture holds them).
type rawFiles struct{ *fakeHost }

func (r rawFiles) ReadFile(p string) ([]byte, error) {
	if s, ok := r.files[p]; ok {
		return []byte(s), nil
	}
	return r.fakeHost.ReadFile(p)
}
