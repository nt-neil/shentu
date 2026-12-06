package checks

import (
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// ssh.password_auth by the shared rule: PasswordAuthentication yes, or
// KbdInteractiveAuthentication yes with UsePAM yes; a Match block that
// turns passwords on for some users is a finding too.
func TestSSHPasswordByPAMAndMatch(t *testing.T) {
	for name, c := range map[string]struct {
		pa, kbd, pam, match string
		want                string // evidence text; "" for no finding
	}{
		"password":              {"yes", "no", "yes", "", "PasswordAuthentication yes"},
		"pam":                   {"no", "yes", "yes", "", "UsePAM yes"},
		"kbd without pam":       {"no", "yes", "no", "", ""},
		"off":                   {"no", "no", "yes", "", ""},
		"a match turns it on":   {"no", "no", "yes", "yes", "a Match block"},
		"a match leaves it off": {"no", "no", "yes", "no", ""},
	} {
		f := facts()
		f.RemoteAccess.SSH = hostenv.OK(hostenv.SSHConfig{ConfigPath: "/etc/ssh/sshd_config", MatchPassword: c.match,
			Settings: map[string]string{"permitrootlogin": "no", "passwordauthentication": c.pa, "kbdinteractiveauthentication": c.kbd, "usepam": c.pam}})
		var got string
		for _, x := range sshSettings(f) {
			if x.Check == "ssh.password_auth" {
				got = x.Evidence
			}
		}
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// Passwords off for everyone, but a Match block that could not be judged:
// cannot_tell, naming the block (N-390-1).
func TestSSHMatchUnknownSaid(t *testing.T) {
	for name, c := range map[string]hostenv.SSHConfig{
		"include in a match block": {MatchPassword: "unknown", Match: "yes",
			MatchUnread: []string{"/etc/ssh/sshd_config: Match User ops: Include /etc/ssh/ops.conf"}},
		"%u include": {Match: "unknown", MatchUnread: []string{"/etc/ssh/sshd_config: Include /etc/ssh/users/%u.conf"}},
	} {
		c.ConfigPath = "/etc/ssh/sshd_config"
		c.Settings = map[string]string{"permitrootlogin": "no", "passwordauthentication": "no", "kbdinteractiveauthentication": "no", "usepam": "yes"}
		f := facts()
		f.RemoteAccess.SSH = hostenv.OK(c)
		var got *Finding
		for _, x := range sshSettings(f) {
			if x.Check == "ssh.settings" && x.Status == StatusCannotTell {
				got = &x
			}
		}
		if got == nil || !strings.Contains(got.Title, "Match block") || got.Evidence != c.MatchUnread[0] {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A Match block judged unknown with nothing unread still names what it can
// (S-390-4): the config and the global setting that is unknown.
func TestSSHMatchUnknownEvidence(t *testing.T) {
	f := facts()
	f.RemoteAccess.SSH = hostenv.OK(hostenv.SSHConfig{ConfigPath: "/etc/ssh/sshd_config", Match: "yes", MatchPassword: "unknown",
		Settings: map[string]string{"permitrootlogin": "no", "passwordauthentication": "no", "kbdinteractiveauthentication": "no", "usepam": "unknown"}})
	for _, x := range sshSettings(f) {
		if x.Check == "ssh.settings" && x.Status == StatusCannotTell {
			if x.Evidence != "/etc/ssh/sshd_config: a Match block, with UsePAM unknown" {
				t.Errorf("evidence %q", x.Evidence)
			}
			return
		}
	}
	t.Errorf("no cannot_tell")
}
