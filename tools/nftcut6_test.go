package tools

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// B-412-1: ss takes "dst ADDR" with the last ":N" as a port, so an IPv6
// address goes as dst [ADDR] (run 47974010620: plain lists none and cuts
// none on iproute2 ss200127 to 6.2; [ADDR] and ADDR/128 work). The
// stand-in ss below does the same: only [ADDR] finds the connection. "Cut"
// is said only when the connection is gone.
func TestSSKillIPv6Bracketed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts stand in for nft and ss")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	open := filepath.Join(dir, "open")
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	prevN, prevS := nftPath, ssPaths
	t.Cleanup(func() { nftPath, ssPaths = prevN, prevS })
	nftPath = write("nft", `echo "nft $*" >> `+log+"\n")
	ssPaths = []string{write("ss", `echo "ss $*" >> `+log+`
case "$3" in
'[2001:db8::1234:5678]') mine=1 ;;
*) mine= ;;
esac
case "$1" in
-K) [ -n "$mine" ] && rm -f `+open+` ;;
-tn) echo "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process"
     [ -n "$mine" ] && [ -e `+open+` ] && echo "ESTAB 0 0 [2001:db8::1]:22 [2001:db8::1234:5678]:40000" ;;
esac
exit 0
`)}
	for _, c := range []struct{ ip, arg string }{
		{"2001:db8::1234:5678", "dst [2001:db8::1234:5678]"},
		{"203.0.113.77", "dst 203.0.113.77"},
	} {
		os.WriteFile(open, nil, 0o600)
		os.Remove(log)
		r, err := nftBlock(context.Background(), net.ParseIP(c.ip), time.Hour)
		if err != nil {
			t.Fatalf("%s: %v", c.ip, err)
		}
		m := r.(map[string]any)
		calls, _ := os.ReadFile(log)
		_, stillOpen := os.Stat(open)
		if m["connections_cut"] == true && stillOpen == nil && strings.Contains(c.ip, ":") {
			t.Errorf("%s: said cut, the connection is still open: %v\n%s", c.ip, m, calls)
		}
		if !strings.Contains(string(calls), "ss -K "+c.arg) || !strings.Contains(string(calls), "ss -tn "+c.arg) {
			t.Errorf("%s: ss not given %q:\n%s", c.ip, c.arg, calls)
		}
	}
	p, err := blockIP.Preview([]byte(`{"ip":"2001:db8::1234:5678","ttl":"1h","reason":"x"}`))
	if err != nil || !strings.Contains(p, "ss -K dst [2001:db8::1234:5678]") {
		t.Errorf("preview: %q %v", p, err)
	}
}
