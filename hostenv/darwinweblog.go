package hostenv

import (
	"fmt"
	"io/fs"
	"path"
	"strings"
)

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
	for _, l := range darwinWebLogs() {
		if !exists(src, l.Path) {
			continue
		}
		uid := darwinLogOwner(src, path.Dir(l.Path))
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

// darwinLogOwner is the owner of dir, the folder holding a Homebrew log,
// when no folder from / down to it is a link (looked at without following
// one) and it is not root: the user who owns Homebrew's tree. Else -1, and
// nothing is read: a root folder reached through a user's tree (Intel's
// /usr/local is root's, its var a user's), or a link, could put another
// owner's file there (a log nginx writes as root, started with sudo, is
// not read either).
func darwinLogOwner(src Source, dir string) int {
	cur := "/"
	var st FileStat
	for _, part := range strings.Split(strings.Trim(dir, "/"), "/") {
		cur = path.Join(cur, part)
		var err error
		if st, err = Lstat(src, cur); err != nil || st.Mode&fs.ModeSymlink != 0 || !st.Mode.IsDir() {
			return -1
		}
	}
	if st.UID <= 0 {
		return -1
	}
	return st.UID
}

// TreeOwner looks at the folders from / down to dir without following a
// link: user is true when one of them is not root's (a user's tree, as
// Homebrew's), and owner is dir's own owner. A link on the way, or a
// folder that cannot be looked at, is an error.
func TreeOwner(src Source, dir string) (owner int, user bool, err error) {
	cur := "/"
	st, err := Lstat(src, cur)
	if err != nil {
		return -1, false, err
	}
	user = st.UID != 0
	for _, part := range strings.Split(strings.Trim(dir, "/"), "/") {
		if part == "" {
			continue
		}
		cur = path.Join(cur, part)
		if st, err = Lstat(src, cur); err != nil {
			return -1, false, err
		}
		if st.Mode&fs.ModeSymlink != 0 || !st.Mode.IsDir() {
			return -1, false, fmt.Errorf("%s is not a folder (a link?)", cur)
		}
		user = user || st.UID != 0
	}
	return st.UID, user, nil
}
