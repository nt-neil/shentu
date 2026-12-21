package tools

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// CVE-2026-137663 (a subrequest made while the request body is discarded)
// and CVE-2026-141135 (OCSP in a QUIC handshake), fixed in 1.31.11 and
// 1.30.9, are a warning when the configuration uses what they need and an
// info line when the configuration read does not.
func TestNginxUAFByConfiguration(t *testing.T) {
	const sub, quic = "CVE-2026-137663", "CVE-2026-141135"
	const http = "http {\n  include /etc/nginx/conf.d/*.conf;\n}\n"
	const httpStapling = "http {\n  ssl_stapling on;\n  include /etc/nginx/conf.d/*.conf;\n}\n"
	const quicSite = "server {\n  listen 443 quic reuseport;\n  listen 443 ssl;\n%s}\n"
	site := func(body string) string { return "server {\n  listen 80;\n  location / {\n    " + body + "\n  }\n}\n" }
	for _, c := range []struct {
		name, v, log, conf, site string
		warn, unused             []string
	}{
		{"ssi on", "1.30.8", "", http, site("ssi on;"), []string{sub}, []string{quic}},
		{"ssi On", "1.30.8", "", http, site("ssi On;"), []string{sub}, []string{quic}},
		{"ssi off", "1.30.8", "", http, site("ssi off;"), nil, []string{sub, quic}},
		{"add_after_body", "1.30.8", "", http, site("add_after_body /footer.html;"), []string{sub}, []string{quic}},
		{"add_before_body", "1.30.8", "", http, site("add_before_body /header.html;"), []string{sub}, []string{quic}},
		{"auth_request", "1.30.8", "", http, site("auth_request /auth;"), []string{sub}, []string{quic}},
		{"auth_request off", "1.30.8", "", http, site("auth_request off;"), nil, []string{sub, quic}},
		{"mirror", "1.30.8", "", http, site("mirror /mirror;"), []string{sub}, []string{quic}},
		{"mirror off", "1.30.8", "", http, site("mirror off;"), nil, []string{sub, quic}},
		{"slice", "1.30.8", "", http, site("slice 1m;"), []string{sub}, []string{quic}},
		{"slice 0", "1.30.8", "", http, site("slice 0;"), nil, []string{sub, quic}},
		// a cache's background update is a subrequest of nginx's core (N-518-1)
		{"proxy_cache_background_update on", "1.30.8", "", http, site("proxy_cache_background_update on;"), []string{sub}, []string{quic}},
		{"proxy_cache_background_update off", "1.30.8", "", http, site("proxy_cache_background_update off;"), nil, []string{sub, quic}},
		{"fastcgi_cache_background_update ON", "1.30.8", "", http, site("fastcgi_cache_background_update ON;"), []string{sub}, []string{quic}},
		{"uwsgi_cache_background_update", "1.30.8", "", http, site("uwsgi_cache_background_update on;"), []string{sub}, []string{quic}},
		{"scgi_cache_background_update", "1.30.8", "", http, site("scgi_cache_background_update on;"), []string{sub}, []string{quic}},
		{"background update from http", "1.30.8", "", "http {\n  proxy_cache_background_update on;\n  include /etc/nginx/conf.d/*.conf;\n}\n",
			"server {\n  listen 80;\n}\n", []string{sub}, []string{quic}},
		{"quic stapling", "1.30.8", "", http, strings.Replace(quicSite, "%s", "  ssl_stapling on;\n", 1), []string{quic}, []string{sub}},
		{"quic stapling from http", "1.31.10", "", httpStapling, strings.Replace(quicSite, "%s", "", 1), []string{quic}, []string{sub}},
		{"quic stapling off in server", "1.31.10", "", httpStapling, strings.Replace(quicSite, "%s", "  ssl_stapling off;\n", 1), nil, []string{sub, quic}},
		{"stapling without quic", "1.30.8", "", httpStapling, "server {\n  listen 443 ssl;\n}\n", nil, []string{sub, quic}},
		{"quic ssl_ocsp without client certificates", "1.30.8", "", http, strings.Replace(quicSite, "%s", "  ssl_ocsp on;\n", 1), nil, []string{sub, quic}},
		{"quic ssl_ocsp leaf", "1.30.8", "", http, strings.Replace(quicSite, "%s", "  ssl_verify_client optional;\n  ssl_ocsp leaf;\n", 1), []string{quic}, []string{sub}},
		{"both", "1.30.8", "", http, strings.Replace(quicSite, "%s", "  ssl_stapling on;\n  location / {\n    ssi on;\n  }\n", 1), []string{sub, quic}, nil},
		// before HTTP/3 (1.25.0): 141135 is not in range
		{"1.24.0", "1.24.0", "", http, strings.Replace(quicSite, "%s", "  ssl_stapling on;\n", 1), nil, []string{sub}},
		// fixed
		{"1.30.9", "1.30.9", "", http, strings.Replace(quicSite, "%s", "  ssl_stapling on;\n  ssi on;\n", 1), nil, nil},
		{"1.31.11", "1.31.11", "", http, strings.Replace(quicSite, "%s", "  ssl_stapling on;\n  ssi on;\n", 1), nil, nil},
		// the package names the fix in its changelog
		{"backported", "1.24.0-2ubuntu7.23", "nginx (1.24.0-2ubuntu7.23) noble-security\n  * SECURITY UPDATE: CVE-2026-137663\n", http, site("ssi on;"), nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := nginxOn(t, c.v, c.log, c.conf, c.site)
			var warn, unused []string
			for _, x := range r {
				for _, id := range []string{sub, quic} {
					switch {
					case x.Key == "nginx:"+id && x.Severity == "warning":
						warn = append(warn, id)
					case strings.Contains(x.Summary, "but the configuration does not use what they need") && strings.Contains(x.Summary, id):
						if x.Severity != "info" {
							t.Errorf("unused line not info: %+v", x)
						}
						unused = append(unused, id)
					case strings.Contains(x.Summary, id) && x.Severity == "warning" && x.Key != "nginx:"+id:
						t.Errorf("%s on another warning: %+v", id, x)
					}
				}
				if strings.Contains(x.Summary, "which this check does not look for in the configuration") &&
					(strings.Contains(x.Summary, sub) || strings.Contains(x.Summary, quic)) {
					t.Errorf("on the version-only line: %s", x.Summary)
				}
			}
			if !slices.Equal(warn, c.warn) || !slices.Equal(unused, c.unused) {
				t.Errorf("warning %v unused %v, want %v %v (all: %v)", warn, unused, c.warn, c.unused, keys(r))
			}
			for _, x := range r {
				if strings.Contains(x.Summary, "but the configuration does not use what they need") && strings.Contains(x.Summary, sub) &&
					(!strings.Contains(x.Summary, "none of the subrequest directives this check knows is used") ||
						!strings.Contains(x.Summary, "proxy_cache_background_update") ||
						!strings.Contains(x.Summary, "OpenResty's Lua (ngx.location.capture), are not checked")) {
					t.Errorf("subrequest info: %s", x.Summary)
				}
				switch x.Key {
				case "nginx:" + sub:
					if x.Severity == "warning" && (!strings.Contains(x.Summary, "makes subrequests") || !strings.Contains(x.Summary, "1.30.9")) {
						t.Errorf("subrequest advice: %s", x.Summary)
					}
				case "nginx:" + quic:
					if x.Severity == "warning" && (!strings.Contains(x.Summary, "ssl_stapling and ssl_ocsp off") || !strings.Contains(x.Summary, "1.31.11")) {
						t.Errorf("HTTP/3 with OCSP advice: %s", x.Summary)
					}
				}
			}
		})
	}
}

// A configuration not all read leaves both unknown, on the line that says
// what they need.
func TestNginxUAFUnread(t *testing.T) {
	ver, chlog, feat := nginxVersion, nginxChangelog, nginxFeatures
	t.Cleanup(func() { nginxVersion, nginxChangelog, nginxFeatures = ver, chlog, feat })
	nginxVersion = func(context.Context) ngxInstall { return ngxInstall{version: "1.30.8"} }
	nginxFeatures = func(string) hostenv.NginxFeatures {
		return hostenv.NginxFeatures{Found: true, Unread: []string{"/etc/nginx/conf.d/x.conf (owned by www-data)"}}
	}
	r := nginxRisks(context.Background())
	var line *Risk
	for i := range r {
		if Unchecked(r[i]) {
			line = &r[i]
		}
	}
	if line == nil || !strings.Contains(line.Summary, "CVE-2026-137663, CVE-2026-141135") ||
		!strings.Contains(line.Summary, "whether it uses subrequests or HTTP/3 with OCSP, which they need, is unknown") {
		t.Errorf("unread: %v", r)
	}
}
