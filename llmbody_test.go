package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// S-451-2, n39: the model's answer cut off mid-body (a reset before its
// declared length) is said as a cut-off answer, a failed connection, not
// as an unexpected one, and without either end's address, for both a model
// on this host and one outside it: the read error names both ends ("read
// tcp 127.0.0.1:a->127.0.0.1:b: connection reset"), so chat says it by
// kind (netfail).
func TestChatBodyCutOff(t *testing.T) {
	for _, status := range []string{"200 OK", "500 Internal Server Error"} { // S-510-1: an error status's body too
		chatCutOff(t, status)
	}
}

func chatCutOff(t *testing.T, status string) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		rw.WriteString("HTTP/1.1 " + status + "\r\nContent-Type: application/json\r\nContent-Length: 4096\r\n\r\n{\"choices\":[{\"message\":")
		rw.Flush()
		if tc, ok := conn.(*net.TCPConn); ok {
			tc.SetLinger(0) // a reset, not a clean close
		}
		conn.Close()
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	for _, opaque := range []bool{false, true} {
		l := &llmClient{baseURL: srv.URL, http: srv.Client(), opaqueErrors: opaque}
		_, err := l.chat(context.Background(), []message{{Role: "user", Content: "hi"}}, nil)
		if err == nil || !strings.HasPrefix(err.Error(), "LLM answer cut off: ") || strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), port) || strings.Contains(err.Error(), "choices") || strings.Contains(err.Error(), "hi") {
			t.Errorf("%s, opaque %v: %v", status, opaque, err)
		}
		t.Logf("%s, opaque %v: %v", status, opaque, err)
	}
}
