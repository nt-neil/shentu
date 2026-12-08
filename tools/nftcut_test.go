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

// t1: after nft adds the address, the TCP connections already made with
// it are cut (ss -K), read back: "cut" only when none is left; a kernel
// that kills nothing, or no ss, is said, the block itself kept.
func TestNFTBlockCutsConnections(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts stand in for nft and ss")
	}
	dir := t.TempDir()
	script := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	log := filepath.Join(dir, "calls")
	prevN, prevS := nftPath, ssPaths
	t.Cleanup(func() { nftPath, ssPaths = prevN, prevS })
	nftPath = script("nft", `echo "nft $*" >> `+log+"\n")
	const est = "ESTAB 0      0          10.99.0.1:22    203.0.113.77:40000\n"
	killing := script("ss-kills", `echo "ss $*" >> `+log+`
case "$1" in
-K) touch `+dir+`/killed ;;
-tn) echo "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process"; [ -e `+dir+`/killed ] || printf '`+est+`' ;;
esac
`)
	notKilling := script("ss-stays", `echo "ss $*" >> `+log+`
case "$1" in
-K) echo "RTNETLINK answers: Operation not supported" >&2 ;;
-tn) echo "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process"; printf '`+est+`' ;;
esac
`)
	ip := net.ParseIP("203.0.113.77")
	for name, c := range map[string]struct {
		ss   []string
		cut  bool
		says string
		why  any // connections_why, for the Telegram reply (S-412-1)
	}{
		"cut":               {[]string{killing}, true, "the TCP connections already made with it were cut", nil},
		"kernel kills none": {[]string{notKilling}, false, "1 still open after ss -K", CutStillOpen},
		"no ss":             {[]string{filepath.Join(dir, "nope")}, false, "ss (iproute2) not found", CutNoSS},
	} {
		os.Remove(filepath.Join(dir, "killed"))
		os.Remove(log)
		ssPaths = c.ss
		r, err := nftBlock(context.Background(), ip, time.Hour)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		m := r.(map[string]any)
		calls, _ := os.ReadFile(log)
		if m["blocked"] != "203.0.113.77" || m["connections_cut"] != c.cut || m["connections_why"] != c.why || !strings.Contains(m["connections"].(string), c.says) ||
			!strings.Contains(string(calls), "nft add element inet shentu block4 { 203.0.113.77 timeout 3600s }") {
			t.Errorf("%s: %v\n%s", name, m, calls)
		}
		if c.cut && !strings.Contains(string(calls), "ss -K dst 203.0.113.77") {
			t.Errorf("%s: no ss -K: %s", name, calls)
		}
	}
}
