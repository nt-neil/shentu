package hostenv

import (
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

// httpdStyle is the log style httpd.conf sets (common when it sets none),
// or why it cannot be told: two styles (servers differ), or one detect
// does not read. httpd.conf's words are read with its comments out and
// braces and semicolons as spaces, so "log style combined" and
// "log { style combined }" are both seen; "style" is a word of log's
// alone.
func httpdStyle(conf string) (style, why string) {
	var b strings.Builder
	for _, l := range strings.Split(conf, "\n") {
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = l[:i]
		}
		b.WriteString(strings.NewReplacer("{", " ", "}", " ", ";", " ").Replace(l) + "\n")
	}
	style = "common"
	seen := map[string]bool{}
	words := strings.Fields(b.String())
	for i, w := range words {
		if w == "style" && i+1 < len(words) {
			style = strings.Trim(words[i+1], `"`)
			seen[style] = true
		}
	}
	switch {
	case len(seen) > 1:
		return "", "httpd.conf sets more than one log style"
	case httpdStyles[style] == "":
		return "", "httpd's log style " + style + " is not read"
	}
	return style, ""
}

// WebLogs on OpenBSD: /var/www/logs's access and error logs, when there,
// in a folder tree of root's no one else can write, owner root, none
// verified. Whose they are: httpd's when httpd.conf is there, nginx's when
// only the nginx package is; both there, the access log's format is not
// guessed (the two may write the same file). A configuration that writes
// elsewhere is not read (known limit).
func (OpenBSDCollector) WebLogs(src Source) Obs[[]LogSource] {
	conf, confErr := ReadFileMax(src, httpdConf, 1<<20)
	httpd, nginx := confErr == nil, exists(src, openbsdNginx)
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
