package hostenv

import (
	"context"
	"os"
	"strings"
	"testing"
)

// Passwords come in by PasswordAuthentication, or by
// KbdInteractiveAuthentication when UsePAM is on (PAM asks for one).
func TestSSHPasswordLogin(t *testing.T) {
	for _, c := range []struct {
		pa, kbd, pam, want string
	}{
		{"yes", "no", "no", "yes"},
		{"no", "yes", "yes", "yes"}, // FreeBSD's and RHEL's defaults with PasswordAuthentication off
		{"no", "yes", "no", "no"},   // upstream: keyboard-interactive without PAM asks no password
		{"no", "no", "yes", "no"},   // Debian's and Ubuntu's files
		{"no", "unknown", "yes", "unknown"},
		{"no", "yes", "unknown", "unknown"},
		{"no", "unknown", "no", "no"},
		{"unknown", "no", "no", "unknown"},
		{"yes", "unknown", "unknown", "yes"},
	} {
		s := map[string]string{"passwordauthentication": c.pa, "kbdinteractiveauthentication": c.kbd, "usepam": c.pam}
		if got := SSHPasswordLogin(s); got != c.want {
			t.Errorf("%v: %s, want %s", s, got, c.want)
		}
	}
}

// What a file says, with the platform's defaults for the rest; Match
// blocks judged by the same rule.
func TestSSHDPasswordFromFiles(t *testing.T) {
	stock, err := os.ReadFile("testdata/freebsd/sshd/sshd_config.14.5")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		goos, conf      string
		global, inMatch string
	}{
		// Made up: a file with UsePAM yes that leaves keyboard-interactive at
		// OpenSSH's yes. The recorded RHEL-family files (rocky9, alma8,
		// al2023) set KbdInteractiveAuthentication (or its old name) no.
		"pam, no kbd line": {"linux", "PasswordAuthentication no\nUsePAM yes\n", "yes", ""},
		// Ubuntu 20.04's file writes the old name
		"challenge-response alias": {"linux", "ChallengeResponseAuthentication no\nPasswordAuthentication no\nUsePAM yes\n", "no", ""},
		"debian 12":                {"linux", "KbdInteractiveAuthentication no\nUsePAM yes\n", "yes", ""}, // PasswordAuthentication left at yes
		// Recorded on the runner (less the 5 lines the action adds): it sets
		// none of the three, so FreeBSD's defaults decide: PasswordAuthentication
		// no, keyboard-interactive and UsePAM yes (TestFreeBSDStockSSHDPath).
		"freebsd stock":               {"freebsd", string(stock), "yes", ""},
		"match turns on passwords":    {"linux", "PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM yes\nMatch User ops\n  PasswordAuthentication yes\n", "no", "yes"},
		"match turns on kbd with pam": {"linux", "PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM yes\nMatch Address 10.0.0.0/8\n  KbdInteractiveAuthentication yes\n", "no", "yes"},
		"match kbd without pam":       {"linux", "PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nMatch Address 10.0.0.0/8\n  KbdInteractiveAuthentication yes\n", "no", "no"},
		"match sets nothing":          {"linux", "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User ops\n  X11Forwarding yes\n", "no", "no"},
		"match first value wins":      {"linux", "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User ops\n  PasswordAuthentication no\n  PasswordAuthentication yes\n", "no", "no"},
		"match with an include":       {"linux", "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User ops\n  Include /etc/ssh/ops.conf\n", "no", "unknown"},
	} {
		h := newFake(true)
		h.info.GOOS = c.goos
		h.files[SSHDConfigPath] = c.conf
		defaults := SSHDDefaults()
		if c.goos == "freebsd" {
			defaults = FreeBSDSSHDDefaults()
		}
		o := sshdWith(h, SSHDConfigPath, defaults)
		if got := SSHPasswordLogin(o.Value.Settings); got != c.global || o.Value.MatchPassword != c.inMatch {
			t.Errorf("%s: global %s, match %q; want %s, %q (%v)", name, got, o.Value.MatchPassword, c.global, c.inMatch, o.Value.Settings)
		}
	}
}

// Windows' sshd has no PAM: UsePAM never turns keyboard-interactive into
// a password prompt there.
func TestWindowsSSHDNoPAM(t *testing.T) {
	w := weakServer()
	w.svcs = append(w.svcs, WinService{Name: "sshd", State: "running", StartType: "auto"})
	w.files[winSSHDConfig] = "PasswordAuthentication no\nUsePAM yes\n"
	ssh := WindowsCollector{}.Collect(context.Background(), w).RemoteAccess.SSH
	if s := ssh.Value.Settings; ssh.Status != StatusOK || s["usepam"] != "no" || SSHPasswordLogin(s) != "no" {
		t.Errorf("windows sshd: %+v", ssh)
	}
}

// The recorded FreeBSD stock sshd_config takes the new path: no
// PasswordAuthentication, keyboard-interactive and UsePAM not set (both
// yes by FreeBSD's defaults), and the finding comes from them (S-390-2).
func TestFreeBSDStockSSHDPath(t *testing.T) {
	stock, err := os.ReadFile("testdata/freebsd/sshd/sshd_config.14.5")
	if err != nil {
		t.Fatal(err)
	}
	h := newFake(true)
	h.info.GOOS = "freebsd"
	h.files[SSHDConfigPath] = string(stock)
	c := sshdWith(h, SSHDConfigPath, FreeBSDSSHDDefaults()).Value
	s := c.Settings
	if len(c.Set) != 0 || s["passwordauthentication"] != "no" || s["kbdinteractiveauthentication"] != "yes" || s["usepam"] != "yes" {
		t.Fatalf("stock: set %v, settings %v", c.Set, s)
	}
	if SSHPasswordLogin(s) != "yes" || !strings.Contains(SSHPasswordWhy(s), "UsePAM") {
		t.Errorf("stock: %s (%s)", SSHPasswordLogin(s), SSHPasswordWhy(s))
	}
}

// What keeps a Match block's answer unknown is named (N-390-1).
func TestSSHDMatchUnread(t *testing.T) {
	h := newFake(true)
	h.files[SSHDConfigPath] = "PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User ops\n  Include /etc/ssh/ops.conf\n"
	c := sshdWith(h, SSHDConfigPath, SSHDDefaults()).Value
	if c.MatchPassword != "unknown" || strings.Join(c.MatchUnread, "|") != SSHDConfigPath+": Match User ops: Include /etc/ssh/ops.conf" {
		t.Errorf("include in a block: %q %q", c.MatchPassword, c.MatchUnread)
	}
	h.files[SSHDConfigPath] = "PasswordAuthentication no\nKbdInteractiveAuthentication no\nInclude /etc/ssh/users/%u.conf\n"
	c = sshdWith(h, SSHDConfigPath, SSHDDefaults()).Value
	if c.Match != "unknown" || strings.Join(c.MatchUnread, "|") != SSHDConfigPath+": Include /etc/ssh/users/%u.conf" {
		t.Errorf("%%u include: %q %q", c.Match, c.MatchUnread)
	}
}
