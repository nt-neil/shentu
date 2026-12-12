package tools

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/internal/netfail"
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

// Telegram: a failed connection stays a *netfail.Error under the token mask;
// any other error has the token masked and nothing to unwrap. The token here
// is the test server's own host:port, so the HTTP error names it.
func TestNotifyTelegramMasked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer srv.Close()
	old := telegramAPI
	t.Cleanup(func() { telegramAPI = old })
	u, _ := url.Parse(srv.URL)
	telegramAPI = srv.URL
	err := Notify(context.Background(), &Env{NotifyURL: "telegram://" + u.Host + "@telegram?chats=1", HTTP: srv.Client()}, "t", "m", "info")
	if err == nil || strings.Contains(err.Error(), u.Host) || !strings.Contains(err.Error(), "***: HTTP 401") || errors.Unwrap(err) != nil {
		t.Errorf("HTTP error: %v (unwraps to %v), want the token masked and nothing under it", err, errors.Unwrap(err))
	}

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	proxy := ln.Addr().String()
	ln.Close()
	telegramAPI = "http://api.example.test"
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxy})}}
	err = Notify(context.Background(), &Env{NotifyURL: "telegram://1:T@telegram?chats=1", HTTP: hc}, "t", "m", "info")
	var ne *netfail.Error
	if !errors.As(err, &ne) || ne.Kind != "proxy unreachable" || strings.Contains(err.Error(), proxy) || strings.Contains(err.Error(), "1:T") {
		t.Errorf("proxy: %v, want a *netfail.Error (proxy unreachable), no address, no token", err)
	}
}
