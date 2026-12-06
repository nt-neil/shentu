package hostenv

import (
	"io/fs"
	"path"
	"strings"
)

// freebsdWebLogs are the nginx and Apache (apache24) logs at the paths
// their packages' default configurations write, in their formats.
func freebsdWebLogs() []LogSource {
	return []LogSource{
		{Path: "/var/log/nginx/access.log", Server: "nginx", Kind: "access", Format: "combined", Spec: ngxCombined},
		{Path: "/var/log/nginx/error.log", Server: "nginx", Kind: "error"},
		{Path: "/var/log/httpd-access.log", Server: "apache", Kind: "access", Format: "common", Spec: apacheCLF},
		{Path: "/var/log/httpd-error.log", Server: "apache", Kind: "error"},
	}
}

// freebsdLogWhy is why no web log is verified on FreeBSD yet: the servers'
// configurations are not read, so whether application code runs in the
// processes that hold a log open (as Linux judges) cannot be told. Its
// lines are reported, never enough alone to block.
const freebsdLogWhy = "the web servers' configurations are not read on FreeBSD, so their logs are read but never verified"

// WebLogs on FreeBSD: the default logs that are there, none verified, each
// readable only as a regular file with one link owned by root, in a folder
// tree of root's no one else can write (OwnerUID 0: the patrol reads them
// as root). A configuration that writes elsewhere is not read (known
// limit).
func (FreeBSDCollector) WebLogs(src Source) Obs[[]LogSource] {
	var out []LogSource
	for _, l := range freebsdWebLogs() {
		if !exists(src, l.Path) || !rootTree(src, path.Dir(l.Path)) {
			continue
		}
		root := 0
		l.OwnerUID, l.OwnerRoot = &root, true
		l.Reason, l.Detail = ReasonWebUserWritable, freebsdLogWhy
		l.Config = "default (FreeBSD packages)"
		out = append(out, l)
	}
	return OK(out)
}

// AppUnits: FreeBSD has no systemd units.
func (FreeBSDCollector) AppUnits(Source) Obs[[]AppUnit] { return OK[[]AppUnit](nil) }

// WebAccounts: none are judged on FreeBSD; every web log is unverified.
func (FreeBSDCollector) WebAccounts(Source) WebAccounts { return WebAccounts{} }

// rootTree: every folder from / down to dir, looked at without following
// a link, is a folder of root's that neither group nor others can write.
// A log in any other folder is not read: its owner could put a link or
// another file there for a root reader to open.
func rootTree(src Source, dir string) bool {
	cur := "/"
	for _, part := range append([]string{""}, strings.Split(strings.Trim(dir, "/"), "/")...) {
		cur = path.Join(cur, part)
		st, err := Lstat(src, cur)
		if err != nil || st.Mode&fs.ModeSymlink != 0 || !st.Mode.IsDir() || st.UID != 0 || st.Mode.Perm()&0o022 != 0 {
			return false
		}
	}
	return true
}
