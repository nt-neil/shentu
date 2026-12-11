package msrc

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// S-450-1: MSRC unreachable through a proxy says so by kind, without the
// proxy's address or port, or the URL.
func TestReleasesBehindDeadProxy(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := l.Addr().String()
	l.Close()
	_, port, _ := net.SplitHostPort(dead)
	proxy, _ := url.Parse("http://" + dead)
	c := &Client{HTTP: &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}, API: "https://msrc.example.test/cvrf/v3.0", CacheDir: t.TempDir()}
	_, err = c.Releases(context.Background())
	if err == nil || !strings.Contains(err.Error(), "cannot connect: proxy unreachable") || strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), port) || strings.Contains(err.Error(), "example") {
		t.Errorf("%v", err)
	}
}
