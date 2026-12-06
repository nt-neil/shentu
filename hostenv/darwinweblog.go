package hostenv

import "strings"

// darwinWebLogs are Homebrew's nginx and Apache httpd logs at the paths its
// packages write by default, under both of its prefixes (Apple silicon,
// Intel), in the formats their default configurations use.
func darwinWebLogs() []LogSource {
	var out []LogSource
	for _, prefix := range []string{"/opt/homebrew", "/usr/local"} {
		out = append(out,
			LogSource{Path: prefix + "/var/log/nginx/access.log", Server: "nginx", Kind: "access", Format: "combined", Spec: ngxCombined},
			LogSource{Path: prefix + "/var/log/nginx/error.log", Server: "nginx", Kind: "error"},
			LogSource{Path: prefix + "/var/log/httpd/access_log", Server: "apache", Kind: "access", Format: "common", Spec: apacheCLF},
			LogSource{Path: prefix + "/var/log/httpd/error_log", Server: "apache", Kind: "error"},
		)
	}
	return out
}

// darwinLogWhy is why no Homebrew log is verified: Homebrew's tree belongs
// to the user who installed it, so that user, or any program they run, can
// replace a log or link it to another file (a hard link needs no write on
// the target). Its lines are reported, never enough alone to block, as
// Linux does with a log a web account can write.
const darwinLogWhy = "Homebrew's directories belong to a user account, so its logs are read but never verified"

// WebLogs on macOS: the Homebrew logs that are there, none verified, each
// readable only as a regular file with one link owned by the owner of its
// Homebrew prefix (OwnerUID: the patrol reads them as root). A
// configuration that writes elsewhere is not read (known limit).
func (DarwinCollector) WebLogs(src Source) Obs[[]LogSource] {
	var out []LogSource
	owners := map[string]int{}
	for _, l := range darwinWebLogs() {
		if !exists(src, l.Path) {
			continue
		}
		prefix := strings.SplitN(l.Path, "/var/log/", 2)[0]
		uid, ok := owners[prefix]
		if !ok {
			uid = -1 // not told: the reader reads nothing
			if st, err := Stat(src, prefix); err == nil && st.UID >= 0 {
				uid = st.UID
			}
			owners[prefix] = uid
		}
		l.OwnerUID = &uid
		l.Reason, l.Detail = ReasonWebUserWritable, darwinLogWhy
		l.Config = "default (Homebrew)"
		out = append(out, l)
	}
	return OK(out)
}

// AppUnits: macOS has no systemd units.
func (DarwinCollector) AppUnits(Source) Obs[[]AppUnit] { return OK[[]AppUnit](nil) }

// WebAccounts: none are judged on macOS; every web log is unverified.
func (DarwinCollector) WebAccounts(Source) WebAccounts { return WebAccounts{} }
