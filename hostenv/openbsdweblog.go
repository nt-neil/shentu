package hostenv

import (
	"errors"
	"io/fs"
	"path"
	"strings"
)

// OpenBSD's web logs (O3b): base httpd(8) writes /var/www/logs/access.log
// and error.log (root:daemon 644 in a root:daemon 755 folder), each access
// line led by the server's name; the nginx package's default
// configuration writes the same two files, in nginx's combined format.
// Formats taken from OpenBSD 7.8 and 7.9 VMs (.agent-team probes
// bsd-openbsd-o3b, run 48441632461).

// httpd's log styles detect reads, as nginx formats ($server_name is the
// server block's name). forwarded (X-Forwarded-For and -Port unquoted)
// and connection (no request line) are not read.
var httpdStyles = map[string]string{
	"common":   `$server_name $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent`,
	"combined": `$server_name $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`,
}

const (
	httpdConf     = "/etc/httpd.conf"
	openbsdNginx  = "/usr/local/sbin/nginx"
	openbsdLogDir = "/var/www/logs"
)

// openbsdLogWhy is why no web log is verified on OpenBSD: as on FreeBSD,
// whether application code runs in the processes that write a log cannot
// be told. Its lines are reported, never enough alone to block.
const openbsdLogWhy = "the web servers' processes are not judged on OpenBSD, so their logs are read but never verified"

// httpdConfMax is the most of httpd.conf read; a longer one is not
// guessed at.
const httpdConfMax = 1 << 20

// uncomment is a line of httpd.conf without its comment: from a # that is
// not between quotes to the end (N-443-1).
func uncomment(l string) string {
	quoted := false
	for i, c := range l {
		switch {
		case c == '"':
			quoted = !quoted
		case c == '#' && !quoted:
			return l[:i]
		}
	}
	return l
}

// httpdStyle is the log style httpd.conf sets (common when it sets none),
// or why it cannot be told: two styles (a server that sets none writes
// common), one detect does not read, or files included, which are not
// read (N-443-1). httpd.conf's words are read with its comments out and
// braces and semicolons as spaces, so "log style combined" and
// "log {style combined}" are both seen; "style" is a word of log's alone.
func httpdStyle(conf string) (style, why string) {
	var b strings.Builder
	for _, l := range strings.Split(conf, "\n") {
		b.WriteString(strings.NewReplacer("{", " ", "}", " ", ";", " ").Replace(uncomment(l)) + "\n")
	}
	style = "common"
	seen := map[string]bool{}
	servers, styles := 0, 0
	words := strings.Fields(b.String())
	for i, w := range words {
		switch {
		case w == "include":
			return "", "httpd.conf includes other files, which are not read"
		case w == "server" && i+1 < len(words) && strings.HasPrefix(words[i+1], `"`):
			servers++
		case w == "style" && i+1 < len(words):
			style = strings.Trim(words[i+1], `"`)
			seen[style] = true
			styles++
		}
	}
	if styles < servers { // a server that sets no style writes common
		seen["common"] = true
	}
	switch {
	case len(seen) > 1:
		return "", "httpd.conf's servers log in more than one style"
	case httpdStyles[style] == "":
		return "", "httpd's log style " + style + " is not read"
	}
	return style, ""
}

// WebLogs on OpenBSD: /var/www/logs's access and error logs, when there,
// in a folder tree of root's no one else can write, owner root, none
// verified. Whose they are: httpd's when httpd.conf is there, nginx's when
// only the nginx package is; both there, the access log's format is not
// guessed (the two may write the same file). httpd.conf there but not
// read, or too long, leaves the format unknown: never taken for nginx's
// (S-443-2). A configuration that writes elsewhere is not read (known
// limit). The folders are looked at here; the log file itself (a regular
// file with one link, owned by root) is checked when detect opens it,
// against OwnerUID and OwnerRoot (detect's logread, S-443-1).
func (OpenBSDCollector) WebLogs(src Source) Obs[[]LogSource] {
	conf, confErr := ReadFileMax(src, httpdConf, httpdConfMax+1)
	httpd, nginx := !errors.Is(confErr, fs.ErrNotExist), exists(src, openbsdNginx)
	confWhy := ""
	switch {
	case confErr != nil && httpd:
		confWhy = "httpd.conf cannot be read"
	case len(conf) > httpdConfMax:
		confWhy = "httpd.conf is longer than is read"
	}
	if !httpd && !nginx {
		return OK[[]LogSource](nil)
	}
	access := LogSource{Path: path.Join(openbsdLogDir, "access.log"), Kind: "access"}
	errLog := LogSource{Path: path.Join(openbsdLogDir, "error.log"), Kind: "error"}
	switch {
	case httpd && nginx:
		access.Server, errLog.Server = "httpd", "httpd"
		access.Format = "httpd and nginx (both write " + openbsdLogDir + ")"
	case httpd:
		access.Server, errLog.Server = "httpd", "httpd"
		style, why := httpdStyle(string(conf))
		if confWhy != "" {
			style, why = "", confWhy
		}
		access.Format, access.Spec = style, httpdStyles[style]
		if why != "" {
			access.Format = why
		}
	default:
		access.Server, errLog.Server = "nginx", "nginx"
		access.Format, access.Spec = "combined", ngxCombined
	}
	var out []LogSource
	for _, l := range []LogSource{access, errLog} {
		if !exists(src, l.Path) || !rootTree(src, path.Dir(l.Path)) {
			continue
		}
		root := 0
		l.OwnerUID, l.OwnerRoot = &root, true
		l.Reason, l.Detail = ReasonWebUserWritable, openbsdLogWhy
		l.Config = "default (OpenBSD)"
		out = append(out, l)
	}
	return OK(out)
}

// AppUnits: OpenBSD has no systemd units.
func (OpenBSDCollector) AppUnits(Source) Obs[[]AppUnit] { return OK[[]AppUnit](nil) }

// WebAccounts: none are judged on OpenBSD; every web log is unverified.
func (OpenBSDCollector) WebAccounts(Source) WebAccounts { return WebAccounts{} }
