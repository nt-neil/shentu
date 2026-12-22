package tools

import (
	"errors"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/nt-neil/shentu/hostenv"
)

// Two holes in the PAM conversation logins of Webmin's miniserv (pam_conv in
// miniserv.conf, off by default). Both are reached through pam_login.cgi
// only, which miniserv serves with sessions on (session) and PAM usable
// (miniserv-lib.pl:736 of 2.680).
//
// CVE-2026-156569 (VulnCheck, CVE.org; Webmin is not in OSV nor in the
// distributions, which do not ship it), up to 2.680: a failed login is read
// as a successful one for another user when the login name carries
// whitespace, so anyone who reaches Webmin can log in without a password.
// can_user_login refuses such a name, no Webmin nor Unix user's, unless
// pamany says which Webmin user stands for the names PAM alone knows
// (miniserv-lib.pl:2875 and 2963). That user's password setting does not
// matter, so miniserv.users is not read. The fixes, commits 722aaa74 and
// c65f8296 of 2026-11-29 and 6c450ef9 (the Host header) of 2026-12-20, came
// after 2.680, the newest release when this was written: no release fixes it
// yet.
//
// Before 2.680, a login request gives root whenever pam_conv is on
// (webmin.com/security, "Webmin prior to 2.680"; no CVE number there).

// webminDirs are Webmin's configuration directories (Linux packages and
// setup.sh, FreeBSD's port).
var webminDirs = []string{"/etc/webmin", "/usr/local/etc/webmin"}

const (
	webminLastAffected = "2.680" // the newest release CVE-2026-156569 affects
	webminRootFixed    = "2.680" // the release that fixes the root login of pam_conv
)

var webminVer = regexp.MustCompile(`^(\d{1,4})\.(\d{1,3})$`)

// webminNum turns a Webmin version ("2.680", "1.994", "2.1") into a number
// that orders them: the part after the dot is thousandths (2.1 is 2.100).
func webminNum(v string) (int, bool) {
	m := webminVer.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1] + m[2] + strings.Repeat("0", 3-len(m[2])))
	return n, err == nil
}

// webminSettings are the miniserv.conf settings the check reads.
type webminSettings struct {
	pamConv, noPAM, assumePAM, session, pamAny bool
}

// parseMiniservConf reads the settings as miniserv's read_config_file does:
// whitespace around a name and a value is dropped, the last of a name's
// lines counts, and a value is on when it is set and not "0" (Perl's truth).
func parseMiniservConf(b []byte) webminSettings {
	var s webminSettings
	const space = " \t\n\v\f\r"
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok || strings.HasPrefix(l, "#") {
			continue
		}
		v = strings.Trim(v, space)
		on := v != "" && v != "0"
		switch strings.Trim(k, space) {
		case "pam_conv":
			s.pamConv = on
		case "no_pam":
			s.noPAM = on
		case "assume_pam":
			s.assumePAM = on
		case "session":
			s.session = on
		case "pamany":
			s.pamAny = on
		}
	}
	return s
}

// webminRisk is the risks of Webmin's PAM conversation logins on this server.
func webminRisk() []Risk {
	var out []Risk
	for _, dir := range webminDirs {
		out = append(out, webminDirRisk(dir)...)
	}
	return out
}

func webminDirRisk(dir string) []Risk {
	const key = "webmin:CVE-2026-156569"
	src, conf := hostSource(), hostenv.WebConf{Root: webConfRoot, Owner: int(webConfOwner)}
	cfile, vfile := path.Join(dir, "miniserv.conf"), path.Join(dir, "version")
	switch _, err := hostenv.Stat(src, cfile); {
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, hostenv.ErrNotRecorded) || errors.Is(err, hostenv.ErrNoStat):
		return nil // no Webmin here, or a recording that says nothing of it
	case err != nil:
		return []Risk{{uncheckedPrefix + key, "info", "whether Webmin is installed, and whether CVE-2026-156569 (login without a password, no release fixes it yet) " +
			"affects it, is unknown: " + cfile + " could not be looked at"}}
	}
	noVersion := func(why string) []Risk {
		return []Risk{{uncheckedPrefix + key, "info", "Webmin is installed (" + cfile + "), but its version is unknown, so whether CVE-2026-156569 " +
			"(login without a password, no release fixes it yet) affects it is unknown: " + vfile + " " + why}}
	}
	vb, why := hostenv.ReadWebConf(src, vfile, conf)
	if why != "" {
		return noVersion("could not be read (" + why + ")")
	}
	v := strings.TrimSpace(string(vb))
	n, ok := webminNum(v)
	if !ok {
		return noVersion("states no version this check can read")
	}
	if last, _ := webminNum(webminLastAffected); n > last {
		return nil
	}
	in := "Webmin " + v + " is in the range of CVE-2026-156569 (up to " + webminLastAffected + "; no release fixes it yet)"
	cb, why := hostenv.ReadWebConf(src, cfile, conf)
	if why != "" {
		return []Risk{{uncheckedPrefix + key, "info", in + ", but whether its configuration uses what that needs (PAM conversation logins, " +
			"open to users only PAM knows) is unknown: " + cfile + " could not be read (" + why + ")"}}
	}
	s := parseMiniservConf(cb)
	var not string
	switch {
	case !s.pamConv:
		not = "pam_conv is off in " + cfile
	case s.noPAM && !s.assumePAM:
		not = "no_pam is set in " + cfile
	case !s.session:
		not = "session is off in " + cfile + ", and Webmin takes PAM conversation logins only with it on"
	}
	var out []Risk
	if fixed, _ := webminNum(webminRootFixed); not == "" && n < fixed {
		out = append(out, Risk{"webmin:pam-conversation-root", "warning", "Webmin " + v + " accepts PAM conversation logins (pam_conv in " + cfile + "), and in releases before " +
			webminRootFixed + " a login request to them can give anyone who can reach Webmin root (webmin.com/security, \"Webmin prior to 2.680\"). " +
			"Upgrade to " + webminRootFixed + " first, or turn pam_conv off. " + webminRootFixed + " does not fix CVE-2026-156569, which needs pam_conv and pamany both set. " +
			"If Webmin cannot use PAM on this server (Authen::PAM missing), this does not apply"})
	}
	if not == "" && !s.pamAny {
		not = "pamany is not set in " + cfile
	}
	if not != "" {
		return append(out, Risk{key, "info", in + ", but the configuration does not use what it needs (PAM conversation logins, open to users only PAM knows): " + not})
	}
	return append(out, Risk{key, "warning", "Webmin " + v + " accepts PAM conversation logins (pam_conv in " + cfile + ") from users only PAM knows (pamany), " +
		"which CVE-2026-156569 affects: a login name with whitespace can be read as another user's successful login, so anyone who can reach " +
		"Webmin can log in without a password. No release fixes it yet (" + webminLastAffected + " is affected): turn off pamany or PAM conversation " +
		"logins (pam_conv), or let only trusted addresses reach Webmin (allow= in miniserv.conf, or the firewall). " +
		"If the Webmin user pamany names does not exist, or Webmin cannot use PAM on this server (Authen::PAM missing), this does not apply"})
}
