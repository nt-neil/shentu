package tools

import (
	"bufio"
	"bytes"
	"path"
	"strconv"
	"strings"

	"github.com/nt-neil/shentu/hostenv"
)

// CVE-2026-156569 (VulnCheck, CVE.org; Webmin is not in OSV nor in the
// distributions, which do not ship it): Webmin's miniserv up to 2.680 can
// read a failed PAM conversation login as a successful one for another user
// when the login name carries whitespace, so anyone who reaches Webmin can
// log in without a password. It holds only when PAM conversation logins
// (pam_conv in miniserv.conf) are on and a Webmin user logs in through PAM
// (password "x" in miniserv.users, as the packages' root is). The fixes,
// commits 722aaa74 and c65f8296 of 2026-11-29, came after 2.680, the newest
// release when this was written: no release fixes it yet.

// webminDirs are Webmin's configuration directories (Linux packages and
// setup.sh, FreeBSD's port).
var webminDirs = []string{"/etc/webmin", "/usr/local/etc/webmin"}

// webminLastAffected is the newest Webmin release CVE-2026-156569 affects.
const webminLastAffected = "2.680"

// webminNum turns a Webmin version ("2.680", "1.994", "2.1") into a number
// that orders them: the part after the dot is thousandths (2.1 is 2.100).
func webminNum(v string) (int, bool) {
	major, minor, ok := strings.Cut(strings.TrimSpace(v), ".")
	if !ok || len(minor) == 0 || len(minor) > 3 {
		return 0, false
	}
	minor += strings.Repeat("0", 3-len(minor))
	a, err1 := strconv.Atoi(major)
	b, err2 := strconv.Atoi(minor)
	if err1 != nil || err2 != nil || a < 0 || b < 0 {
		return 0, false
	}
	return a*1000 + b, true
}

// webminAffected reports whether a Webmin version is one CVE-2026-156569
// affects.
func webminAffected(v string) bool {
	n, ok := webminNum(v)
	last, _ := webminNum(webminLastAffected)
	return ok && n <= last
}

// webminSettings are the miniserv.conf settings the check reads.
type webminSettings struct {
	pamConv, noPAM, assumePAM bool
	userfile                  string
}

// perlTrue is how miniserv reads a setting's value: set, and not "0".
func perlTrue(v string) bool { return v != "" && v != "0" }

func parseMiniservConf(b []byte) webminSettings {
	var s webminSettings
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimRight(sc.Text(), "\r"), "=")
		if !ok {
			continue
		}
		switch k {
		case "pam_conv":
			s.pamConv = perlTrue(v)
		case "no_pam":
			s.noPAM = perlTrue(v)
		case "assume_pam":
			s.assumePAM = perlTrue(v)
		case "userfile":
			s.userfile = v
		}
	}
	return s
}

// webminPAMUser reports whether a Webmin user logs in through PAM: password
// "x" in miniserv.users (name:password:...). Only that field is looked at,
// and nothing of the file is kept: the others are password hashes.
func webminPAMUser(b []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.SplitN(sc.Text(), ":", 3)
		if len(f) >= 2 && f[1] == "x" {
			return true
		}
	}
	return false
}

// webminRisk is the risk of CVE-2026-156569 on this server, if any.
func webminRisk() []Risk {
	src, conf := hostSource(), hostenv.WebConf{Root: webConfRoot, Owner: int(webConfOwner)}
	for _, dir := range webminDirs {
		cfile := path.Join(dir, "miniserv.conf")
		if _, err := hostenv.Stat(src, cfile); err != nil {
			continue
		}
		const key = "webmin:CVE-2026-156569"
		vb, why := hostenv.ReadWebConf(src, path.Join(dir, "version"), conf)
		if why != "" {
			return []Risk{{uncheckedPrefix + key, "info", "Webmin is installed (" + cfile + "), but its version is unknown, so whether CVE-2026-156569 " +
				"(login without a password, no release fixes it yet) affects it is unknown: " + path.Join(dir, "version") + " could not be read (" + why + ")"}}
		}
		v := strings.TrimSpace(string(vb))
		if !webminAffected(v) {
			return nil
		}
		in := "Webmin " + v + " is in the range of CVE-2026-156569 (up to " + webminLastAffected + "; no release fixes it yet)"
		unknown := func(f, why string) []Risk {
			return []Risk{{uncheckedPrefix + key, "info", in + ", but whether it accepts PAM conversation logins for users who log in through PAM, " +
				"which it needs, is unknown: " + f + " could not be read (" + why + ")"}}
		}
		cb, why := hostenv.ReadWebConf(src, cfile, conf)
		if why != "" {
			return unknown(cfile, why)
		}
		s := parseMiniservConf(cb)
		var not string
		switch {
		case !s.pamConv:
			not = "pam_conv is off in " + cfile
		case s.noPAM && !s.assumePAM:
			not = "no_pam is set in " + cfile
		default:
			ufile := s.userfile
			if ufile == "" {
				ufile = path.Join(dir, "miniserv.users")
			}
			ub, why := hostenv.ReadWebConf(src, ufile, conf)
			if why != "" {
				return unknown(ufile, why)
			}
			if !webminPAMUser(ub) {
				not = "no Webmin user in " + ufile + " logs in through PAM"
			}
		}
		if not != "" {
			return []Risk{{key, "info", in + ", but the configuration does not use what it needs (PAM conversation logins for users who log in through PAM): " + not}}
		}
		return []Risk{{key, "warning", "Webmin " + v + " accepts PAM conversation logins (pam_conv in " + cfile + ") for users who log in through PAM, " +
			"which CVE-2026-156569 affects: a login name with whitespace can be read as another user's successful login, so anyone who can reach " +
			"Webmin can log in without a password. No release fixes it yet (" + webminLastAffected + " is affected): turn off PAM conversation " +
			"logins (pam_conv), or let only trusted addresses reach Webmin (allow= in miniserv.conf, or the firewall). " +
			"If Webmin cannot use PAM on this server (Authen::PAM missing), this does not apply"}}
	}
	return nil
}
