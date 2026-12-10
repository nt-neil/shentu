package detect

import (
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// O3b: OpenBSD httpd's access lines (common and combined, as an OpenBSD
// 7.9 VM wrote them: probe run 48441632461) split into their fields with
// the formats hostenv gives; an nginx line in httpd's file does not.
func TestHttpdOpenBSDLines(t *testing.T) {
	for _, c := range []struct {
		name, spec, line string
		path, query, ua  string
		status           int
	}{
		{"common", `$server_name $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent`,
			`default 127.0.0.1 - - [10/Dec/2026:00:40:46 +0000] "GET /index.php?id=1%27%20OR%201=1-- HTTP/1.1" 404 0`, "/index.php", "id=1%27%20OR%201=1--", "", 404},
		{"combined", `$server_name $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`,
			`default 127.0.0.1 - - [10/Dec/2026:00:40:49 +0000] "GET /style-combined?x=1 HTTP/1.1" 404 0 "" "OpenBSD ftp"`, "/style-combined", "x=1", "OpenBSD ftp", 404},
	} {
		p, err := ParserFor(hostenv.LogSource{Server: "httpd", Kind: "access", Format: c.name, Spec: c.spec})
		if err != nil {
			t.Fatal(c.name, err)
		}
		r, ok := p.Parse([]byte(c.line))
		if !ok || r.Vhost != "default" || r.Client != "127.0.0.1" || r.Path != c.path || r.Query != c.query || r.Status != c.status || r.UserAgent != c.ua || r.Time.IsZero() {
			t.Errorf("%s: %v %+v", c.name, ok, r)
		}
		if _, ok := p.Parse([]byte(`127.0.0.1 - - [10/Dec/2026:00:41:06 +0000] "GET /ngx?id=1 HTTP/1.1" 404 146 "-" "OpenBSD ftp"`)); ok {
			t.Errorf("%s: an nginx line parsed", c.name)
		}
	}
	if _, err := ParserFor(hostenv.LogSource{Server: "httpd", Kind: "access", Format: "httpd's log style connection is not read"}); err == nil {
		t.Error("a style with no format parsed")
	}
}
