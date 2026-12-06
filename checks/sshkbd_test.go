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
