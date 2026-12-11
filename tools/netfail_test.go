package tools

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// S-450-1: OSV and KEV (getJSON, postJSON) and ALAS (httpBody, httpStream)
// unreachable through a proxy say so by kind, without the proxy's address
// or port, or the URL.
func TestFeedsBehindDeadProxy(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := l.Addr().String()
	l.Close()
	_, port, _ := net.SplitHostPort(dead)
	proxy, _ := url.Parse("http://" + dead)
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	ctx := context.Background()
	u := "https://feed.example.test/v1/query"
	var out any
	_, errB := httpBody(ctx, hc, u, 1<<10)
	_, errS := httpStream(ctx, hc, u)
	for name, err := range map[string]error{"getJSON": getJSON(ctx, hc, u, &out), "httpBody": errB, "httpStream": errS} {
		if err == nil || err.Error() != "cannot connect: proxy unreachable" || strings.Contains(err.Error(), port) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
