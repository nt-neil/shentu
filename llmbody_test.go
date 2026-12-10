package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// S-451-2: the model's answer cut off mid-body (a reset before its declared
// length) is said without either end's address, for both a model on this
// host and one outside it. What keeps it so is chat's
// `raw, _ := io.ReadAll(...)` (llm.go): the read error, which names both
// ends ("read tcp 127.0.0.1:a->127.0.0.1:b: connection reset"), is dropped
// and the cut answer reads as an unexpected one. A change that returns the
// read error must say it by kind (netfail), or this test fails.
func TestChatBodyCutOff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		rw.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4096\r\n\r\n{\"choices\":[{\"message\":")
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
		if err == nil || strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), port) {
			t.Errorf("opaque %v: %v", opaque, err)
		}
		t.Logf("opaque %v: %v", opaque, err)
	}
}
