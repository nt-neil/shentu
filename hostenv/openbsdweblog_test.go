package hostenv

import (
	"io/fs"
	"strings"
	"testing"
)

// O3b: /var/www/logs's logs, httpd's (its log style from httpd.conf) or
// the nginx package's, listed only when there and in a folder tree of
// root's no one else can write, owner root, never verified; httpd and
// nginx both installed, the access log's format is not guessed.
func TestOpenBSDWebLogs(t *testing.T) {
	dir := FileStat{Mode: fs.ModeDir | 0o755}
	file := FileStat{Mode: 0o644}
	st := map[string]FileStat{"/": dir, "/var": dir, "/var/www": dir, "/var/www/logs": dir,
		"/var/www/logs/access.log": file, "/var/www/logs/error.log": file}
	host := func(conf string, nginx bool) lstatHost {
		h := openbsdHost()
		h.files["/var/www/logs/access.log"] = "x\n"
		h.files["/var/www/logs/error.log"] = ""
		if conf != "" {
			h.files[httpdConf] = conf
		}
		hs := map[string]FileStat{}
		for k, v := range st {
			hs[k] = v
		}
		if nginx {
			h.files[openbsdNginx] = "elf"
			hs[openbsdNginx] = FileStat{Mode: 0o755}
		}
		return lstatHost{h, hs}
	}
	const server = "server \"default\" {\n\tlisten on * port 80\n"
	for _, c := range []struct {
		name, conf     string
		nginx          bool
		server, format string
		spec           string
	}{
		{"httpd, no log style", server + "}\n", false, "httpd", "common", httpdStyles["common"]},
		{"httpd combined", server + "\tlog style combined\n}\n", false, "httpd", "combined", httpdStyles["combined"]},
		{"httpd style commented out", server + "\t# log style combined\n}\n", false, "httpd", "common", httpdStyles["common"]},
		{"httpd log block", server + "\tlog {style combined}\n}\n", false, "httpd", "combined", httpdStyles["combined"]},
		{"httpd on one line", "server \"a\" { listen on * port 80; log style combined }\n", false, "httpd", "combined", httpdStyles["combined"]},
		{"httpd connection", server + "\tlog style connection\n}\n", false, "httpd", "httpd's log style connection is not read", ""},
		{"httpd forwarded", server + "\tlog style forwarded\n}\n", false, "httpd", "httpd's log style forwarded is not read", ""},
		{"httpd two styles", server + "\tlog style combined\n}\nserver \"b\" {\n\tlog style common\n}\n", false, "httpd", "httpd.conf's servers log in more than one style", ""},
		// N-443-1: what cannot be told is not guessed
		{"httpd one combined, one unset", server + "\tlog style combined\n}\nserver \"b\" {\n\tlisten on * port 8080\n}\n", false, "httpd", "httpd.conf's servers log in more than one style", ""},
		{"httpd both combined", server + "\tlog style combined\n}\nserver \"b\" {\n\tlog style combined\n}\n", false, "httpd", "combined", httpdStyles["combined"]},
		{"httpd include", server + "}\ninclude \"/etc/httpd.d/b.conf\"\n", false, "httpd", "httpd.conf includes other files, which are not read", ""},
		{"httpd # in quotes", "server \"a\" { root \"/htdocs/a#b\"; log style combined }\n", false, "httpd", "combined", httpdStyles["combined"]},
		// N-443-3: httpd.conf split as its parser does; servers by their
		// braces, each deciding alone; what is not understood is unknown
		{"httpd # in single quotes", "server \"a\" { root '/a#b'; log style combined }\n", false, "httpd", "combined", httpdStyles["combined"]},
		{"httpd escaped quote", "server \"a\" { root \"/a\\\"#b\"; log style combined }\n", false, "httpd", "combined", httpdStyles["combined"]},
		{"httpd unquoted server unset", server + "\tlog style combined\n}\nserver b {\n\tlisten on * port 8080\n}\n", false, "httpd", "httpd.conf's servers log in more than one style", ""},
		{"httpd single-quoted server unset", server + "\tlog style combined\n}\nserver 'b' {\n}\n", false, "httpd", "httpd.conf's servers log in more than one style", ""},
		{"httpd macro server unset", "n = \"b\"\n" + server + "\tlog style combined\n}\nserver $n {\n}\n", false, "httpd", "httpd.conf's servers log in more than one style", ""},
		{"httpd style twice in a server", server + "\tlog style combined\n\tlog style combined\n}\n", false, "httpd", "a server in httpd.conf sets its log style more than once", ""},
		{"httpd twice in one, other unset", server + "\tlog style combined\n\tlog style combined\n}\nserver \"b\" {\n}\n", false, "httpd", "a server in httpd.conf sets its log style more than once", ""},
		{"httpd style in a location", server + "\tlocation \"/x/*\" {\n\t\tlog style combined\n\t}\n}\n", false, "httpd", "httpd.conf sets a log style in a location block", ""},
		{"httpd braces not balanced", server + "\tlog style combined\n", false, "httpd", "httpd.conf's braces do not balance", ""},
		{"httpd brace closed twice", server + "}\n}\n", false, "httpd", "httpd.conf's braces do not balance", ""},
		{"httpd quote not closed", server + "\troot \"/a\n}\n", false, "httpd", "httpd.conf has a quote not closed", ""},
		{"httpd macro in log", "s = \"combined\"\n" + server + "\tlog style $s\n}\n", false, "httpd", "httpd.conf's log statement uses a macro", ""},
		{"httpd macro in log access", "f = \"a.log\"\n" + server + "\tlog access $f\n}\n", false, "httpd", "httpd.conf's log statement uses a macro", ""},
		{"httpd backslash outside quotes", server + "\tlog style \\\n\t\tcombined\n}\n", false, "httpd", "httpd.conf has a backslash outside quotes", ""},
		{"httpd server inside a block", server + "\tserver \"b\" {\n\t}\n}\n", false, "httpd", "httpd.conf has a server inside a block", ""},
		{"httpd style without log", server + "\tstyle combined\n}\n", false, "httpd", "httpd.conf sets a log style outside a server's log statement", ""},
		// N-443-4: macros as httpd.conf(5)'s example uses them are read; one
		// whose value would set a log, or one not defined, cannot be told
		{"httpd example macro", "ext_addr=\"egress\"\n" + "server \"default\" {\n\tlisten on $ext_addr port 80\n\tlog style combined\n}\n", false, "httpd", "combined", httpdStyles["combined"]},
		{"httpd macro holding log style", "m = \"log style combined\"\n" + server + "\t$m\n}\n", false, "httpd", "httpd.conf has a macro whose value holds \"log\"", ""},
		{"httpd macro holding a brace", "m = \"{\"\n" + server + "\t$m\n}\n", false, "httpd", "httpd.conf has a macro whose value holds \"{\"", ""},
		{"httpd macro not defined", server + "\tlisten on $nope port 80\n}\n", false, "httpd", "httpd.conf uses a macro not defined before", ""},
		// S-443-4: an include in the top types block only (mime.types)
		{"httpd types include", "types {\n\tinclude \"/usr/share/misc/mime.types\"\n}\n" + server + "}\n", false, "httpd", "common", httpdStyles["common"]},
		{"httpd types include elsewhere", "types {\n\tinclude \"/etc/my.types\"\n}\n" + server + "}\n", false, "httpd", "httpd.conf includes other files, which are not read", ""},
		{"httpd types include by macro", "t = \"/usr/share/misc/mime.types\"\ntypes {\n\tinclude $t\n}\n" + server + "}\n", false, "httpd", "httpd.conf includes other files, which are not read", ""},
		{"httpd include in a server", server + "\tinclude \"/etc/b.conf\"\n}\n", false, "httpd", "httpd.conf includes other files, which are not read", ""},
		{"httpd log block with access", server + "\tlog {\n\t\taccess \"access.log\"\n\t\tstyle combined\n\t}\n}\n", false, "httpd", "combined", httpdStyles["combined"]},
		{"httpd tls block, quoted style", server + "\ttls {\n\t\tkey \"/k\"\n\t}\n\tlog style \"combined\"\n}\n", false, "httpd", "combined", httpdStyles["combined"]},
		{"nginx only", "", true, "nginx", "combined", ngxCombined},
		{"both", server + "}\n", true, "httpd", "httpd and nginx (both write /var/www/logs)", ""},
	} {
		got := OpenBSDCollector{}.WebLogs(host(c.conf, c.nginx))
		if got.Status != StatusOK || len(got.Value) != 2 {
			t.Fatalf("%s: %+v", c.name, got)
		}
		for _, l := range got.Value {
			if l.OwnerUID == nil || *l.OwnerUID != 0 || !l.OwnerRoot || l.Verified || l.Reason != ReasonWebUserWritable || l.Server != c.server || l.Config != "default (OpenBSD)" {
				t.Errorf("%s: %+v", c.name, l)
			}
			if l.Kind == "access" && (l.Format != c.format || l.Spec != c.spec || l.Path != "/var/www/logs/access.log") {
				t.Errorf("%s: access %q %q", c.name, l.Format, l.Spec)
			}
		}
	}
	if got := (OpenBSDCollector{}).WebLogs(host("", false)); len(got.Value) != 0 {
		t.Errorf("neither httpd nor nginx: %+v", got)
	}
	// S-443-2: httpd.conf there but not read, or too long: unknown, never
	// nginx's format
	for name, mod := range map[string]func(lstatHost){
		"httpd.conf denied":   func(h lstatHost) { h.denied[httpdConf] = true },
		"httpd.conf too long": func(h lstatHost) { h.files[httpdConf] = server + "}\n" + strings.Repeat("#\n", httpdConfMax/2) },
	} {
		for _, nginx := range []bool{false, true} {
			h := host(server+"}\n", nginx)
			mod(h)
			listed := false
			for _, l := range (OpenBSDCollector{}).WebLogs(h).Value {
				if l.Kind != "access" {
					continue
				}
				listed = true
				if l.Server != "httpd" || l.Spec != "" || !nginx && !strings.HasPrefix(l.Format, "httpd.conf ") {
					t.Errorf("%s, nginx %v: %+v", name, nginx, l)
				}
			}
			if !listed {
				t.Errorf("%s, nginx %v: access log not listed", name, nginx)
			}
		}
	}
	for name, d := range map[string]FileStat{
		"logs folder a user's":       {Mode: fs.ModeDir | 0o755, UID: 67},
		"logs folder group-writable": {Mode: fs.ModeDir | 0o775},
		"logs folder a link":         {Mode: fs.ModeSymlink | 0o777},
	} {
		h := host(server+"}\n", false)
		h.st = map[string]FileStat{"/": dir, "/var": dir, "/var/www": dir, "/var/www/logs": d, "/var/www/logs/access.log": file}
		if got := (OpenBSDCollector{}).WebLogs(h).Value; len(got) != 0 {
			t.Errorf("%s: %+v listed", name, got)
		}
	}
	for name, d := range map[string]FileStat{ // a folder above (S-443-1)
		"/var/www group-writable": {Mode: fs.ModeDir | 0o775},
		"/var/www a user's":       {Mode: fs.ModeDir | 0o755, UID: 1000},
	} {
		h := host(server+"}\n", false)
		h.st = map[string]FileStat{"/": dir, "/var": dir, "/var/www": d, "/var/www/logs": dir, "/var/www/logs/access.log": file}
		if got := (OpenBSDCollector{}).WebLogs(h).Value; len(got) != 0 {
			t.Errorf("%s: %+v listed", name, got)
		}
	}
	h := host(server+"}\n", false)
	if r := JudgeLog(h, "/var/www/logs/access.log", WebAccounts{}); r.Verified || r.Reason != ReasonWebUserWritable || !strings.Contains(r.Detail, "OpenBSD") {
		t.Errorf("JudgeLog: %+v", r)
	}
}
