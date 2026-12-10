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
		{"httpd two styles", server + "\tlog style combined\n}\nserver \"b\" {\n\tlog style common\n}\n", false, "httpd", "httpd.conf sets more than one log style", ""},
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
	h := host(server+"}\n", false)
	if r := JudgeLog(h, "/var/www/logs/access.log", WebAccounts{}); r.Verified || r.Reason != ReasonWebUserWritable || !strings.Contains(r.Detail, "OpenBSD") {
		t.Errorf("JudgeLog: %+v", r)
	}
}
