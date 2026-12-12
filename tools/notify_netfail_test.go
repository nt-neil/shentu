package tools

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// A webhook that cannot be reached is said by its host (the user's own) and
// the reason alone: no proxy host:port, no address. Addresses are made at
// run time (closed local ports).
func TestNotifyPostErrorKinds(t *testing.T) {
	closed := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		a := ln.Addr().String()
		ln.Close()
		return a
	}
	refused, proxy := closed(), closed()
	_, rport, _ := net.SplitHostPort(refused)
	_, pport, _ := net.SplitHostPort(proxy)
	for _, c := range []struct {
		name, kind, target string
		hc                 *http.Client
		leak               []string
	}{
		{"refused", "connection refused", "http://" + refused + "/hook/secret", &http.Client{Transport: &http.Transport{Proxy: nil}}, []string{"127.0.0.1", rport, "secret"}},
		{"proxy", "proxy unreachable", "http://hooks.example.test/hook/secret", &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxy})}}, []string{proxy, pport, "127.0.0.1", "secret"}},
	} {
		err := post(context.Background(), c.hc, c.target, []byte(`{}`), nil)
		if err == nil || !strings.Contains(err.Error(), "cannot connect: "+c.kind) {
			t.Errorf("%s: %v, want %q", c.name, err, c.kind)
			continue
		}
		// the host the user set comes first; the rest is the reason alone
		u, _ := url.Parse(c.target)
		rest, ok := strings.CutPrefix(err.Error(), u.Host+": ")
		if !ok {
			t.Errorf("%s: %q, want it to start with %q", c.name, err, u.Host+": ")
		}
		for _, l := range c.leak {
			if strings.Contains(rest, l) {
				t.Errorf("%s: %q shows %q", c.name, err, l)
			}
		}
	}
}
