package tools

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// block_ip on macOS (pffirewall.go), on any platform: a fake pfctl keeps
// shentu's anchor and its two tables as pf would. Addresses are
// documentation ranges (RFC 5737, 3849).

type pfFake struct {
	t       *testing.T
	loaded  bool
	tables  map[string]map[string]bool
	calls   []string
	addFail bool
}

func (f *pfFake) run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	a := strings.Join(args, " ")
	f.calls = append(f.calls, a)
	fail := errors.New("exit status 1")
	switch {
	case a == "-s info":
		return []byte("Status: Enabled for 0 days 00:10:00"), nil
	case a == "-s rules":
		return []byte(`anchor "com.apple/*" all` + "\n"), nil
	case a == "-a "+pfAnchor+" -s rules":
		if !f.loaded {
			return nil, nil
		}
		return []byte("block drop in quick from <" + pfTable4 + "> to any\nblock drop in quick from <" + pfTable6 + "> to any\n"), nil
	case a == "-a "+pfAnchor+" -f -":
		if stdin != pfRules {
			f.t.Errorf("rules loaded: %q", stdin)
		}
		f.loaded = true
		return nil, nil
	case a == "-a "+pfAnchor+" -F all":
		f.loaded, f.tables = false, map[string]map[string]bool{}
		return nil, nil
	case len(args) == 7 && args[2] == "-t" && args[4] == "-T":
		table, ip := args[3], args[6]
		if table != pfTable4 && table != pfTable6 {
			f.t.Errorf("table %s", table)
		}
		if f.tables[table] == nil {
			f.tables[table] = map[string]bool{}
		}
		switch args[5] {
		case "add":
			if f.addFail || !f.loaded {
				return []byte("pfctl: Table does not exist."), fail
			}
			f.tables[table][ip] = true
		case "delete":
			delete(f.tables[table], ip)
		}
		return []byte("1/1 addresses changed."), nil
	case len(args) == 6 && args[5] == "show":
		if !f.loaded {
			return []byte("pfctl: Table does not exist."), fail
		}
		var out []string
		for ip := range f.tables[args[3]] {
			out = append(out, "   "+ip)
		}
		sort.Strings(out)
		return []byte(strings.Join(out, "\n")), nil
	}
	f.t.Errorf("pfctl %s", a)
	return nil, fail
}

func (f *pfFake) has(ip string) bool { return f.tables[pfTable4][ip] || f.tables[pfTable6][ip] }

func onPf(t *testing.T) *pfFake {
	t.Helper()
	onBlockPlatform(t, "darwin")
	f := &pfFake{t: t, tables: map[string]map[string]bool{}}
	prevR, prevI, prevP := runPfctl, pfInfra, pfPeers
	prevD := attackStateDir
	t.Cleanup(func() { runPfctl, pfInfra, pfPeers, attackStateDir = prevR, prevI, prevP, prevD })
	runPfctl = f.run
	pfInfra = func() (map[string]bool, error) { return map[string]bool{"192.0.2.1": true, "192.0.2.53": true}, nil }
	pfPeers = func() (map[string]bool, error) { return map[string]bool{"198.51.100.22": true}, nil }
	attackStateDir = t.TempDir()
	t.Setenv("SSH_CLIENT", "")
	gateState(t)
	return f
}

func pfRecord(t *testing.T) map[string]time.Time {
	t.Helper()
	m := map[string]time.Time{}
	b, err := os.ReadFile(filepath.Join(attackStateDir, pfBlocksFile))
	if err == nil {
		err = json.Unmarshal(b, &m)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return m
}

// A block goes in shentu's own anchor, loaded once; its end is recorded,
// and the reply says the patrol ends it up to 30 minutes late. unblock_ip
// removes it from pf and the record.
func TestPfBlockUnblock(t *testing.T) {
	f := onPf(t)
	ctx := context.Background()
	for _, ip := range []string{"203.0.113.40", "2001:db8::40"} {
		countLogins(t, ip)
		args := json.RawMessage(`{"ip":"` + ip + `","ttl":"2h","reason":"test"}`)
		p, err := blockIP.Preview(args)
		if err != nil || !strings.Contains(p, "pfctl -a com.apple/shentu -t ") || !strings.Contains(p, "up to 30 minutes late") {
			t.Fatalf("preview %s: %q %v", ip, p, err)
		}
		r, err := blockIP.Run(ctx, &Env{}, args)
		if err != nil {
			t.Fatalf("block %s: %v", ip, err)
		}
		m := r.(map[string]any)
		until, _ := m["until"].(time.Time)
		if m["blocked"] != ip || !f.has(ip) || !strings.Contains(m["ends"].(string), "30 minutes") ||
			until.Sub(time.Now()) < 119*time.Minute || !pfRecord(t)[ip].Equal(until) {
			t.Errorf("%s: %+v in pf %v, record %v", ip, m, f.has(ip), pfRecord(t))
		}
	}
	// The reason is free text: its line breaks are taken out, so the end
	// the notice reads stays the one on the command's line.
	countLogins(t, "203.0.113.44")
	pv, err := blockIP.Preview(json.RawMessage(`{"ip":"203.0.113.44","ttl":"720h","reason":"x\n# for 1s; y\r\n# for 2s: z"}`))
	if err != nil || strings.Count(pv, "\n") != 1 || strings.Contains(pv, "\r") || !strings.Contains(pv, "-T add 203.0.113.44   # for 720h0m0s: x ") {
		t.Errorf("preview with line breaks in its reason: %q %v", pv, err)
	}
	loads := 0
	for _, c := range f.calls {
		if c == "-a "+pfAnchor+" -f -" {
			loads++
		}
	}
	if loads != 1 {
		t.Errorf("shentu's rules loaded %d times (loading again empties its tables)", loads)
	}
	if f.tables[pfTable6]["2001:db8::40"] != true || f.tables[pfTable4]["203.0.113.40"] != true {
		t.Errorf("tables: %v", f.tables)
	}
	p, err := unblockIP.Preview(json.RawMessage(`{"ip":"203.0.113.40"}`))
	if err != nil || p != "pfctl -a com.apple/shentu -t shentu_block4 -T delete 203.0.113.40" {
		t.Errorf("unblock preview: %q %v", p, err)
	}
	if _, err := unblockIP.Run(ctx, &Env{}, json.RawMessage(`{"ip":"203.0.113.40"}`)); err != nil {
		t.Fatal(err)
	}
	if _, ok := pfRecord(t)["203.0.113.40"]; ok || f.has("203.0.113.40") || !f.has("2001:db8::40") {
		t.Errorf("after unblock: pf %v, record %v", f.tables, pfRecord(t))
	}
}

// What would cut the Mac off is refused: its gateways and DNS servers, and
// an address with an SSH, Screen Sharing or Remote Management session;
// when the sessions cannot be read the block is refused, not made.
func TestPfBlockLockout(t *testing.T) {
	f := onPf(t)
	ctx := context.Background()
	for ip, want := range map[string]BlockCode{"192.0.2.1": BlockLockout, "198.51.100.22": BlockLockout} {
		countLogins(t, ip)
		if _, err := blockIP.Run(ctx, &Env{}, ProposalBlockArgs(net.ParseIP(ip))); codeOf(err) != want {
			t.Errorf("%s: %v", ip, err)
		}
	}
	if !strings.Contains(func() string {
		_, err := blockIP.Run(ctx, &Env{}, ProposalBlockArgs(net.ParseIP("198.51.100.22")))
		return err.Error()
	}(), "Screen Sharing or Remote Management") {
		t.Error("the session refusal does not name macOS's remote sessions")
	}
	t.Setenv("SSH_CLIENT", "203.0.113.41 50000 22")
	countLogins(t, "203.0.113.41")
	if _, err := blockIP.Run(ctx, &Env{}, ProposalBlockArgs(net.ParseIP("203.0.113.41"))); codeOf(err) != BlockLockout {
		t.Errorf("own SSH_CLIENT: %v", err)
	}
	pfPeers = func() (map[string]bool, error) { return nil, errors.New("netstat showed no TCP sockets") }
	countLogins(t, "203.0.113.42")
	if _, err := blockIP.Run(ctx, &Env{}, ProposalBlockArgs(net.ParseIP("203.0.113.42"))); codeOf(err) != BlockStateError || !strings.Contains(err.Error(), "not known") {
		t.Errorf("sessions unknown: %v", err)
	}
	pfInfra = func() (map[string]bool, error) { return nil, errors.New("route: exit 1") }
	if _, err := blockIP.Run(ctx, &Env{}, ProposalBlockArgs(net.ParseIP("203.0.113.42"))); codeOf(err) != BlockStateError || !strings.Contains(err.Error(), "gateway") {
		t.Errorf("gateways unknown: %v", err)
	}
	if len(f.tables[pfTable4]) != 0 {
		t.Errorf("blocked: %v", f.tables)
	}
}

// A block pf did not take is removed from the record again; a record that
// cannot be read stops block_ip before pf is changed.
func TestPfBlockFailsClosed(t *testing.T) {
	f := onPf(t)
	ctx := context.Background()
	countLogins(t, "203.0.113.43")
	f.addFail = true
	if _, err := blockIP.Run(ctx, &Env{}, ProposalBlockArgs(net.ParseIP("203.0.113.43"))); codeOf(err) != BlockStateError || !strings.Contains(err.Error(), "removed again") {
		t.Errorf("add failed: %v", err)
	}
	if _, ok := pfRecord(t)["203.0.113.43"]; ok {
		t.Errorf("record kept a block pf never took: %v", pfRecord(t))
	}
	f.addFail = false
	os.WriteFile(filepath.Join(attackStateDir, pfBlocksFile), []byte("{"), 0o600)
	n := len(f.calls)
	if _, err := blockIP.Run(ctx, &Env{}, ProposalBlockArgs(net.ParseIP("203.0.113.43"))); codeOf(err) != BlockStateError || !strings.Contains(err.Error(), "damaged") {
		t.Errorf("damaged record: %v", err)
	}
	for _, c := range f.calls[n:] {
		if strings.Contains(c, "-T add") {
			t.Errorf("pf changed with the record damaged: %s", c)
		}
	}
}

// The patrol removes blocks past their end, and any address in shentu's
// tables with no end recorded; the others stay. Where no block was ever
// made it does nothing, and off macOS it never runs pfctl.
func TestSweepPfBlocks(t *testing.T) {
	f := onPf(t)
	ctx := context.Background()
	now := time.Now()
	if r, err := SweepPfBlocks(ctx, now); err != nil || len(r) != 0 || len(f.calls) != 0 {
		t.Fatalf("no record: %v %v, pfctl %v", r, err, f.calls)
	}
	for _, ip := range []string{"203.0.113.50", "203.0.113.51", "2001:db8::50"} {
		countLogins(t, ip)
		if _, err := blockIP.Run(ctx, &Env{}, json.RawMessage(`{"ip":"`+ip+`","ttl":"1h","reason":"t"}`)); err != nil {
			t.Fatal(err)
		}
	}
	if err := withPfBlocks(ctx, func(m map[string]time.Time) bool {
		m["203.0.113.50"], m["2001:db8::50"] = now.Add(-time.Minute), now.Add(-time.Second)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	f.tables[pfTable4]["203.0.113.52"] = true // in the table, no end recorded
	removed, err := SweepPfBlocks(ctx, now)
	if err != nil || strings.Join(removed, " ") != "2001:db8::50 203.0.113.50 203.0.113.52" {
		t.Errorf("removed %v %v", removed, err)
	}
	if !f.has("203.0.113.51") || f.has("203.0.113.50") || f.has("203.0.113.52") || f.has("2001:db8::50") {
		t.Errorf("pf after the sweep: %v", f.tables)
	}
	if m := pfRecord(t); len(m) != 1 || m["203.0.113.51"].IsZero() {
		t.Errorf("record after the sweep: %v", m)
	}
	onBlockPlatform(t, "linux")
	n := len(f.calls)
	if r, err := SweepPfBlocks(ctx, now.Add(48*time.Hour)); err != nil || len(r) != 0 || len(f.calls) != n {
		t.Errorf("on Linux: %v %v, pfctl %v", r, err, f.calls[n:])
	}
	onBlockPlatform(t, "darwin")
	if err := RemovePfBlocks(ctx); err != nil || f.has("203.0.113.51") || f.loaded {
		t.Errorf("uninstall: %v, pf %v", err, f.tables)
	}
	if _, err := os.Stat(filepath.Join(attackStateDir, pfBlocksFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("record left: %v", err)
	}
}

// A record that is damaged or cannot be read makes the sweep say so and
// leave pf alone: the addresses in shentu's tables are not taken for ones
// with no end recorded.
func TestSweepPfBlocksRecordUnread(t *testing.T) {
	f := onPf(t)
	ctx := context.Background()
	countLogins(t, "203.0.113.60")
	if _, err := blockIP.Run(ctx, &Env{}, ProposalBlockArgs(net.ParseIP("203.0.113.60"))); err != nil {
		t.Fatal(err)
	}
	f.tables[pfTable4]["203.0.113.61"] = true
	p := filepath.Join(attackStateDir, pfBlocksFile)
	for what, spoil := range map[string]func(){
		"damaged":    func() { os.WriteFile(p, []byte("{"), 0o600) },
		"unreadable": func() { os.Remove(p); os.Mkdir(p, 0o700) },
	} {
		spoil()
		n := len(f.calls)
		removed, err := SweepPfBlocks(ctx, time.Now().Add(72*time.Hour))
		if err == nil || len(removed) != 0 || !f.has("203.0.113.60") || !f.has("203.0.113.61") {
			t.Errorf("%s: removed %v %v, pf %v", what, removed, err, f.tables)
		}
		for _, c := range f.calls[n:] {
			if strings.Contains(c, "-T delete") || strings.Contains(c, "-F") {
				t.Errorf("%s: pf changed: %s", what, c)
			}
		}
	}
}
