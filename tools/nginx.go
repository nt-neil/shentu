package tools

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nt-neil/shentu/hostenv"
)

// nginx.org's security advisories of 2026-11-18, fixed in 1.31.9 and 1.30.7
// (the checks say to move to the newest fixed release, below):
// CVE-2026-123007 (memory corruption in HTTP/2 flow control) and
// CVE-2026-123633 (a use-after-free in HTTP/2) reach a server that speaks
// HTTP/2; CVE-2026-118899 (an infinite loop reading a request body over
// TLS 1.3) one that speaks TLS 1.3, HTTP/2 or not; CVE-2026-113425 (a
// use-after-free in the mail proxy) one with a mail block. The other six,
// medium and minor, need features this check does not read (a resolver,
// HTTP/3, stream, PROXY protocol, alias): they are one line of advice by
// version. The package scan reports them once the distributions' advisories
// reach OSV, but not for nginx.org's own packages (their versions compare as
// newer than the distribution's fix), a PPA's, or an nginx built from
// source: this check covers those, by version and configuration, until the
// advisories are in OSV everywhere.
//
// Since then: of 2026-11-23, fixed in 1.31.10 and 1.30.8, CVE-2026-132779
// (excessive CPU in TLS 1.3 with ssl_early_data); of 2026-12-09, fixed in
// 1.31.11 and 1.30.9, six more (a use-after-free discarding a request body,
// a crash in TLS 1.3 keepalive connections, a buffer overflow with
// underscores_in_headers, memory disclosure through $document_root, a
// use-after-free in HTTP/3 with OCSP, a buffer overflow in the mp4 module).
// They need features this check does not read: they are on the version line.

// nginxFix is the fixed release of the mainline (1.31) and the stable (1.30)
// branch of one of nginx.org's releases of fixes.
type nginxFix struct{ mainline, stable int }

var (
	ngx1118 = nginxFix{9, 7}
	ngx1123 = nginxFix{10, 8}
	ngx1209 = nginxFix{11, 9}
	// nginxLatest is the newest release the tables know.
	nginxLatest = ngx1209
)

// nginxUpgrade is what to move to.
var nginxUpgrade = fmt.Sprintf("Upgrade to 1.31.%d (mainline) or 1.30.%d (stable)", nginxLatest.mainline, nginxLatest.stable)

// nginxCVE is one advisory: affected from first up to its fix; what it needs.
type nginxCVE struct {
	id    string
	first [3]int
	fix   nginxFix
	what  string
}

var (
	nginxH2CVEs   = []nginxCVE{{"CVE-2026-123007", [3]int{1, 9, 5}, ngx1118, "HTTP/2"}, {"CVE-2026-123633", [3]int{1, 19, 7}, ngx1118, "HTTP/2"}}
	nginxTLS13CVE = []nginxCVE{{"CVE-2026-118899", [3]int{1, 13, 0}, ngx1118, "TLS 1.3"}}
	nginxMailCVE  = []nginxCVE{{"CVE-2026-113425", [3]int{0, 5, 33}, ngx1118, "the mail proxy"}}
	// a use-after-free when a subrequest is made while the request body is
	// discarded (nginx's commit "Avoid discarding body in subrequests")
	nginxSubreqCVE = []nginxCVE{{"CVE-2026-137663", [3]int{0, 8, 21}, ngx1209, "subrequests"}}
	// a use-after-free when OCSP during a QUIC handshake opens a connection and
	// the worker is short of free ones ("QUIC: disabled connection reuse while
	// in SSL handshake")
	nginxQUICOCSPCVE = []nginxCVE{{"CVE-2026-141135", [3]int{1, 25, 0}, ngx1209, "HTTP/3 with OCSP"}}
	// PROXY protocol v2 is mainline only
	nginxOtherCVEs = []nginxCVE{{"CVE-2026-123634", [3]int{0, 6, 18}, ngx1118, "the resolver"},
		{"CVE-2026-121810", [3]int{1, 25, 0}, ngx1118, "HTTP/3"},
		{"CVE-2026-120967", [3]int{1, 25, 5}, ngx1118, "stream with client certificates"},
		{"CVE-2026-123640", [3]int{1, 15, 2}, ngx1118, "stream ssl_preread"},
		{"CVE-2026-125283", [3]int{0, 9, 6}, ngx1118, "try_files with alias"},
		{"CVE-2026-120993", [3]int{1, 31, 4}, ngx1118, "PROXY protocol v2"},
		{"CVE-2026-132779", [3]int{1, 21, 4}, ngx1123, "ssl_early_data"},
		{"CVE-2026-141128", [3]int{1, 13, 0}, ngx1209, "TLS 1.3 keepalive"},
		{"CVE-2026-141132", [3]int{1, 23, 0}, ngx1209, "underscores_in_headers with FastCGI, SCGI or uwsgi"},
		{"CVE-2026-141133", [3]int{0, 7, 44}, ngx1209, "$document_root"},
		{"CVE-2026-141138", [3]int{1, 21, 4}, ngx1209, "the mp4 module"}}
)

// nginxAllCVEs is every advisory of the lists above, each in exactly one of
// them: what a package's changelog is read for and the package comparison
// counts. A new list goes here too (TestNginxAllCVEs counts them).
var nginxAllCVEs = slices.Concat(nginxH2CVEs, nginxTLS13CVE, nginxMailCVE, nginxSubreqCVE, nginxQUICOCSPCVE, nginxOtherCVEs)

// nginxTLS13Default is the first nginx whose default ssl_protocols holds TLSv1.3.
var nginxTLS13Default = [3]int{1, 23, 4}

// nginxRelease is the upstream version in a package's or the binary's
// version ("1.22.1-9+deb12u2", "1:1.20.1-14.el9_2.1", "1.31.8-1~bookworm").
func nginxRelease(version string) ([3]int, bool) {
	if i := strings.IndexByte(version, ':'); i >= 0 {
		version = version[i+1:] // the epoch
	}
	if i := strings.IndexAny(version, "-~+"); i >= 0 {
		version = version[:i] // the packager's revision
	}
	var v [3]int
	f := strings.Split(version, ".")
	if len(f) == 4 {
		f = f[:3] // OpenResty's 1.25.3.1 is nginx 1.25.3 and its own release
	}
	if len(f) != 3 {
		return v, false
	}
	for i, s := range f {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

// atLeast reports whether version v is first or later.
func atLeast(v, first [3]int) bool {
	for i := range v {
		if v[i] != first[i] {
			return v[i] > first[i]
		}
	}
	return true
}

// nginxAffected is the advisories of list a version of nginx is in: from
// first, and not its fix in 1.31 or 1.30 nor what comes after it.
func nginxAffected(version string, list []nginxCVE) []string {
	v, ok := nginxRelease(version)
	if !ok || v[0] > 1 || v[0] == 1 && v[1] > 31 {
		return nil
	}
	var out []string
	for _, c := range list {
		fixed := v[0] == 1 && (v[1] == 31 && v[2] >= c.fix.mainline || v[1] == 30 && v[2] >= c.fix.stable)
		if atLeast(v, c.first) && !fixed {
			out = append(out, c.id)
		}
	}
	return out
}

// nginxH2Affected is the HTTP/2 advisories a version of nginx is in.
func nginxH2Affected(version string) []string { return nginxAffected(version, nginxH2CVEs) }

// nginxPackages are the package names nginx is installed under (Debian and
// Ubuntu split it into nginx-core, -full, -light and -extras before 1.24;
// OpenResty is nginx with its own release number after nginx's).
var nginxPackages = hostenv.NginxPackages

// nginxBinaries are where nginx is found when no package holds it: the
// distributions' places (Arch's /usr/bin), a build from source's, and
// OpenResty's.
var nginxBinaries = []string{"/usr/sbin/nginx", "/usr/bin/nginx", "/usr/local/sbin/nginx", "/usr/local/nginx/sbin/nginx",
	"/usr/local/openresty/nginx/sbin/nginx"}

// ngxVersionString is the version a binary names itself with: nginx/1.24.0,
// openresty/1.25.3.1.
var ngxVersionString = regexp.MustCompile(`(?:nginx|openresty)/(\d+\.\d+\.\d+(?:\.\d+)?)\x00`)

// ngxInstall is the nginx this host has: its version ("" when none is
// found), the package holding it ("" for a binary no package holds), the
// package manager, and its configuration file. removed: a package of it was
// removed and its configuration left behind (dpkg's config-files, rpm's
// .rpmsave), so a configuration without a version is no nginx.
type ngxInstall struct {
	version, pkg, dist, conf string
	removed                  bool
}

// pkgQuery runs a package manager's query through the host source. Its
// output is read masked (its fields are output in many places, N-293-1),
// but for rpm's changelog, which is only searched for CVE ids (backports)
// and never output: read as written (S-293-3), so a key BEGIN in an entry
// does not take the ids after it.
func pkgQuery(ctx context.Context, argv []string) (hostenv.CmdResult, error) {
	if len(argv) == 4 && argv[1] == "-q" && argv[2] == "--changelog" {
		return hostenv.RunUnmasked(ctx, hostSource(), argv)
	}
	return hostSource().Run(ctx, argv)
}

// ngxRun, ngxRead and ngxExists run a package manager's query, read a binary
// (up to 64 MiB) and look for a file, all through the host source (a
// replay, or another host's survey, is never answered by the machine
// running it); variables for the tests. ngxRun takes the query's argv
// (hostenv's, allowlisted exactly); a command that exits non-zero is an
// error, its output kept (dpkg-query's "config-files").
var (
	ngxRun = func(ctx context.Context, argv []string) ([]byte, error) {
		res, err := pkgQuery(ctx, argv)
		if err == nil && res.ExitCode != 0 {
			err = fmt.Errorf("%s exited %d", argv[0], res.ExitCode)
		}
		return res.Stdout, err
	}
	ngxRead   = func(p string) ([]byte, error) { return hostenv.ReadFileMax(hostSource(), p, 64<<20) }
	ngxExists = func(p string) bool { _, err := hostenv.Stat(hostSource(), p); return err == nil }
)

// ngxConfOf is the configuration of nginx installed by pkg or at bin:
// OpenResty keeps its own under its prefix.
func ngxConfOf(pkg, bin string) string {
	if pkg == "openresty" || strings.HasPrefix(bin, "/usr/local/openresty/") {
		return hostenv.OpenRestyConf
	}
	return hostenv.NginxConf
}

// nginxVersion finds the installed nginx. The binary's version is read from
// the file, not by running it.
var nginxVersion = func(ctx context.Context) ngxInstall {
	removed := false
	for _, p := range nginxPackages {
		out, err := ngxRun(ctx, hostenv.DpkgStatusArgv(p))
		switch f := strings.Fields(string(out)); {
		case err == nil && len(f) == 2 && f[0] == "installed":
			return ngxInstall{version: f[1], pkg: p, dist: "dpkg", conf: ngxConfOf(p, "")}
		case len(f) > 0 && f[0] == "config-files":
			removed = true // dpkg -r without --purge: the configuration stays
		}
	}
	for _, p := range hostenv.NginxRPMs {
		if out, err := ngxRun(ctx, hostenv.RPMVersionArgv(p)); err == nil {
			if v := strings.TrimSpace(string(out)); v != "" && !strings.Contains(v, "not installed") {
				return ngxInstall{version: v, pkg: p, dist: "rpm", conf: ngxConfOf(p, "")}
			}
		}
	}
	for _, b := range nginxBinaries {
		if data, err := ngxRead(b); err == nil {
			if m := ngxVersionString.FindSubmatch(data); m != nil {
				return ngxInstall{version: string(m[1]), conf: ngxConfOf("", b)}
			}
		}
	}
	// rpm -e keeps a changed configuration as nginx.conf.rpmsave
	for _, c := range []string{hostenv.NginxConf, hostenv.OpenRestyConf} {
		removed = removed || ngxExists(c+".rpmsave")
	}
	return ngxInstall{removed: removed}
}

// nginxChangelog is the installed package's changelog, where a distribution
// names the CVEs it backported a fix of without changing the version.
var nginxChangelog = func(ctx context.Context, pkg, dist string) string {
	switch dist {
	case "dpkg":
		for _, n := range []string{pkg, "nginx-common", "nginx"} {
			if b, err := hostSource().ReadFile("/usr/share/doc/" + n + "/changelog.Debian.gz"); err == nil {
				if z, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
					text, _ := io.ReadAll(io.LimitReader(z, 16<<20))
					return string(text)
				}
			}
		}
	case "rpm":
		if out, err := ngxRun(ctx, hostenv.RPMChangelogArgv(pkg)); err == nil {
			return string(out)
		}
	}
	return ""
}

// mentionsCVE reports whether text names the CVE id, not one it is the start
// of (CVE-2026-123007 in CVE-2026-1230071).
func mentionsCVE(text, id string) bool {
	for i := 0; ; {
		j := strings.Index(text[i:], id)
		if j < 0 {
			return false
		}
		end := i + j + len(id)
		if end == len(text) || text[end] < '0' || text[end] > '9' {
			return true
		}
		i = end
	}
}

// nginxFeatures reads what of nginx's configuration at conf the advisories need.
var nginxFeatures = func(conf string) hostenv.NginxFeatures { return hostenv.NginxFeaturesAt(hostSource(), conf) }

// nginxRisks is the risk of nginx's advisories since 2026-11-18 on this server, if any.
func nginxRisks(ctx context.Context) []Risk {
	in := nginxVersion(ctx)
	v, conf := in.version, in.conf
	if conf == "" {
		conf = hostenv.NginxConf
	}
	f := nginxFeatures(conf)
	if v == "" && f.Found && !in.removed {
		// nginx is configured, but neither a package nor a binary where one is
		// looked for gives its version (a build installed elsewhere, a fork);
		// a package removed without its configuration is no nginx
		return []Risk{{uncheckedPrefix + "nginx:version", "info", conf + " is there, but the version of nginx could not be found " +
			"(no package, no binary in " + strings.Join(nginxBinaries, ", ") + "), so whether CVE-2026-123007, CVE-2026-118899 " +
			"and the other nginx advisories since 2026-11-18 affect it is unknown"}}
	}
	log := ""
	if in.pkg != "" && len(nginxAffected(v, nginxAllCVEs)) > 0 {
		log = nginxChangelog(ctx, in.pkg, in.dist)
	}
	open := func(list []nginxCVE) []string {
		var out []string
		for _, c := range nginxAffected(v, list) {
			if !mentionsCVE(log, c) {
				out = append(out, c) // not backported by the package
			}
		}
		return out
	}
	rel, _ := nginxRelease(v)
	tls13 := f.TLS13 || f.TLSDefault && atLeast(rel, nginxTLS13Default)
	var out []Risk
	var unknown []string     // in range, but the configuration that decides could not all be read
	var needs []string       // what the unknown ones need
	var unused, off []string // in range, the configuration read does not use what they need: info
	for _, g := range []struct {
		cves []string
		on   bool
		why  string
		need string
		off  string // "" drops the CVEs when the configuration read does not use it
	}{
		{open(nginxH2CVEs), f.HTTP2, " serves HTTP/2, which %s (HTTP/2 memory corruption: " +
			"a client can crash the worker processes; a public proof of concept exists). " + nginxUpgrade + ", " +
			"or to your distribution's fixed package; until then, turning HTTP/2 off (remove http2 from listen, or http2 off;) avoids it, " +
			"and clients fall back to HTTP/1.1", "HTTP/2", ""},
		{open(nginxTLS13CVE), tls13, " serves TLS 1.3, which %s (an infinite loop while reading a request body over TLS 1.3: " +
			"a client can tie up the worker processes). Turning HTTP/2 off does not avoid it; an nginx built with OpenSSL older than 1.1.1 has no TLS 1.3 and is not affected. " + nginxUpgrade + ", " +
			"or to your distribution's fixed package", "TLS 1.3", ""},
		{open(nginxMailCVE), f.Mail, " runs the mail proxy (a mail block with a server), which %s (a use-after-free in the mail proxy module). " +
			nginxUpgrade + ", or to your distribution's fixed package; a mail block not needed can be removed", "the mail proxy", ""},
		{open(nginxSubreqCVE), f.Subrequests, " makes subrequests (ssi, add_before_body or add_after_body, auth_request, mirror, slice, or a cache's background update), which %s " +
			"(a use-after-free when a subrequest is made while nginx discards the request body, which a client can cause by sending one: " +
			"the worker processes can crash). " + nginxUpgrade + ", or to your distribution's fixed package",
			"subrequests", "none of the subrequest directives this check knows is used: ssi, add_before_body, add_after_body, auth_request, mirror, slice, " +
				"proxy_cache_background_update and the FastCGI, uwsgi and SCGI ones; subrequests made by other modules, such as njs, Perl " +
				"or OpenResty's Lua (ngx.location.capture), are not checked"},
		{open(nginxQUICOCSPCVE), f.QUICOCSP, " serves HTTP/3 with OCSP (a server with listen ... quic and ssl_stapling, or ssl_ocsp with client certificates), " +
			"which %s (a use-after-free in the QUIC handshake when the worker runs short of free connections: the worker processes can crash). " +
			nginxUpgrade + ", or to your distribution's fixed package; until then, turning ssl_stapling and ssl_ocsp off on the QUIC servers avoids it",
			"HTTP/3 with OCSP", "no server listening for QUIC with ssl_stapling or ssl_ocsp"},
	} {
		switch {
		case len(g.cves) == 0:
		case g.on:
			out = append(out, Risk{"nginx:" + g.cves[0], "warning", "nginx " + v + fmt.Sprintf(g.why, affects(g.cves)) +
				". If your distribution has published a fixed package, its advisory is what counts " +
				"(an image without package changelogs, such as Ubuntu's minimized ones, keeps this warning after the fix)"})
		case !f.Found || len(f.Unread) > 0:
			unknown, needs = append(unknown, g.cves...), append(needs, g.need)
		case g.off != "":
			unused, off = append(unused, g.cves...), append(off, g.off)
		}
	}
	if len(unknown) > 0 {
		why := conf + " was not found"
		if f.Found {
			why = strings.Join(f.Unread, ", ") + " could not be read"
		}
		out = append(out, Risk{uncheckedPrefix + "nginx:" + unknown[0], "info", "nginx " + v + " is in the range of " +
			strings.Join(unknown, ", ") + ", but whether it uses " + orList(needs) + ", which they need, is unknown: " + why})
	}
	if len(unused) > 0 {
		out = append(out, Risk{"nginx:" + unused[0], "info", "nginx " + v + " is in the range of " + strings.Join(unused, ", ") +
			", but the configuration does not use what they need (" + strings.Join(off, "; ") + "). " + nginxUpgrade + ", " +
			"or to your distribution's fixed package"})
	}
	if other := open(nginxOtherCVEs); len(other) > 0 {
		var what []string
		for _, c := range nginxOtherCVEs {
			if slices.Contains(other, c.id) && !slices.Contains(what, c.what) {
				what = append(what, c.what)
			}
		}
		out = append(out, Risk{"nginx:" + other[0], "info", "nginx " + v + " is in the range of " + strings.Join(other, ", ") +
			" (" + strings.Join(what, ", ") + "), which this check does not look for in the configuration. " + nginxUpgrade + ", " +
			"or to your distribution's fixed package"})
	}
	return out
}

// orList is "X", "X or Y" or "X, Y or Z".
func orList(s []string) string {
	if len(s) < 2 {
		return strings.Join(s, "")
	}
	return strings.Join(s[:len(s)-1], ", ") + " or " + s[len(s)-1]
}

// affects is "X affects" or "X and Y affect".
func affects(cves []string) string {
	if len(cves) == 1 {
		return cves[0] + " affects"
	}
	return strings.Join(cves, " and ") + " affect"
}
