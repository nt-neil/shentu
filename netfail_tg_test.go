package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/tools"
)

// failingTargets are requests that fail to connect, each its own way, with
// addresses made at run time: a closed local port (refused), a proxy at a
// closed local port, and a name whose lookup fails (no lookup is made).
// leak is what the error must not show.
func failingTargets(t *testing.T) []struct {
	name, kind, target string
	hc                 *http.Client
	leak               []string
} {
	t.Helper()
	closed := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		a := ln.Addr().String()
		ln.Close()
		return a
	}
	b := make([]byte, 6)
	rand.Read(b)
	name := "tg-" + hex.EncodeToString(b) + ".test"
	refused, proxy := closed(), closed()
	_, rport, _ := net.SplitHostPort(refused)
	_, pport, _ := net.SplitHostPort(proxy)
	return []struct {
		name, kind, target string
		hc                 *http.Client
		leak               []string
	}{
		{"refused", "connection refused", "http://" + refused, &http.Client{Transport: &http.Transport{Proxy: nil}}, []string{refused, rport, "127.0.0.1"}},
		{"proxy", "proxy unreachable", "http://" + name, &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxy})}}, []string{proxy, pport, "127.0.0.1", name}},
		{"name lookup", "name lookup failed", "http://" + name, &http.Client{Transport: &http.Transport{Proxy: nil,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, &net.DNSError{Err: "no such host", Name: name, Server: "127.0.0.53:53", IsNotFound: true}
			}}}, []string{name, "127.0.0.53"}},
	}
}

func TestTelegramCallErrorKinds(t *testing.T) {
	for _, c := range failingTargets(t) {
		b := &bot{token: "1:T", api: c.target, hc: c.hc}
		tg := &telegramClient{token: "1:T", api: c.target, hc: c.hc}
		for who, err := range map[string]error{
			"bot":     b.call(context.Background(), "getMe", map[string]any{}, nil),
			"onboard": tg.call(context.Background(), "getMe", nil, nil),
		} {
			if err == nil || !strings.Contains(err.Error(), "cannot connect: "+c.kind) {
				t.Errorf("%s, %s: %v, want %q", who, c.name, err, c.kind)
				continue
			}
			for _, l := range append(c.leak, "1:T") {
				if strings.Contains(err.Error(), l) {
					t.Errorf("%s, %s: %q shows %q", who, c.name, err, l)
				}
			}
		}
	}
}

// The wizard says a failed connection by its reason, in its language, with
// no program words.
func TestWizardConnErr(t *testing.T) {
	for _, c := range failingTargets(t) {
		tg := &telegramClient{token: "1:T", api: c.target, hc: c.hc}
		err := tg.call(context.Background(), "getMe", nil, nil)
		want := map[string][2]string{
			"refused":     {"cannot reach Telegram (the connection was refused)", "連不上 Telegram（連線被拒絕）"},
			"proxy":       {"cannot reach Telegram (the proxy did not answer)", "連不上 Telegram（proxy 沒有回應）"},
			"name lookup": {"cannot reach Telegram (the name could not be looked up)", "連不上 Telegram（查不到網域名稱）"},
		}[c.name]
		for i, zh := range []bool{false, true} {
			if got := (&wiz{zh: zh}).connErr(err, "Telegram").Error(); got != want[i] {
				t.Errorf("%s zh %t: %q, want %q", c.name, zh, got, want[i])
			}
		}
		if got := (&wiz{zh: true}).connErr(err, "").Error(); !strings.HasPrefix(got, "連不上（") {
			t.Errorf("%s: %q, want 連不上（…）", c.name, got)
		}
	}
	other := (&wiz{}).connErr(errString("the code did not arrive within 10 minutes"), "Telegram")
	if other.Error() != "the code did not arrive within 10 minutes" {
		t.Errorf("other errors as they are: %q", other)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

// The setup wizard in Chinese, Telegram chosen (the default), the proxy not
// answering: the test message's failure says the reason in Chinese.
func TestWizardTelegramTestMessageZh(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	proxy := ln.Addr().String()
	ln.Close()
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxy})}}
	err := tools.Notify(context.Background(), &tools.Env{NotifyURL: "telegram://1:T@telegram?chats=1", HTTP: hc}, "t", "m", "info")
	if got := (&wiz{zh: true}).connErr(err, "").Error(); got != "連不上（proxy 沒有回應）" {
		t.Errorf("%q, want 連不上（proxy 沒有回應）", got)
	}
}
