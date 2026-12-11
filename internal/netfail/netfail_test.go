package netfail

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// deadAddr is 127.0.0.1 and a port nothing listens on.
func deadAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := l.Addr().String()
	l.Close()
	return a
}

// S-450-1: a proxy, a name lookup, a timeout and a reset mid-answer are each
// said by a fixed kind, with no host, address, port or URL in it.
func TestKindNamesNoHost(t *testing.T) {
	dead := deadAddr(t)
	_, port, _ := net.SplitHostPort(dead)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()
	proxy, _ := url.Parse("http://" + dead)
	lookup := &net.DNSError{Err: "no such host", Name: "feed.example.test", Server: "192.0.2.53:53", IsNotFound: true}
	for name, c := range map[string]struct {
		hc   *http.Client
		url  string
		want string
	}{
		"proxy":       {&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}, "https://feed.example.test/list", "proxy unreachable"},
		"name lookup": {&http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, lookup }}}, "https://feed.example.test/list", "name lookup failed"},
		"refused":     {&http.Client{}, "http://" + dead + "/list", "connection refused"},
		"timeout":     {&http.Client{Timeout: 100 * time.Millisecond}, slow.URL + "/list", "timeout"},
	} {
		req, _ := http.NewRequest("GET", c.url, nil)
		_, err := c.hc.Do(req)
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		got := Wrap(err).Error()
		if got != "cannot connect: "+c.want || strings.Contains(got, "127.0.0.1") || strings.Contains(got, port) || strings.Contains(got, "example") {
			t.Errorf("%s: %q (from %q), want %q", name, got, err, c.want)
		}
		if Kind(Wrap(err)) != c.want {
			t.Errorf("%s: Kind of the wrapped error is %q", name, Kind(Wrap(err)))
		}
	}
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }
func (failing) Close() error               { return nil }

// A read that fails mid-answer names both ends; Body says its kind only, and
// the end of the body stays io.EOF.
func TestBodyReadError(t *testing.T) {
	reset := &net.OpError{Op: "read", Net: "tcp", Source: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 7), Port: 51234}, Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 3128}, Err: errors.New("connection reset by peer")}
	_, err := Body(failing{reset}).Read(make([]byte, 1))
	if err == nil || strings.Contains(err.Error(), "10.0.0.7") || strings.Contains(err.Error(), "192.0.2.9") || strings.Contains(err.Error(), "3128") {
		t.Errorf("%v", err)
	}
	if _, err := Body(failing{io.EOF}).Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("EOF: %v", err)
	}
	if Wrap(nil) != nil {
		t.Error("Wrap(nil)")
	}
}
