package tools

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// block_ip on macOS (pffirewall.go), on any platform: a fake pfctl keeps
// shentu's anchor and its two tables as pf would. Addresses are
// documentation ranges (RFC 5737, 3849).

type pfFake struct {
	mu       sync.Mutex // run is called from several goroutines (TestBlockRateRemoteAtOnce)
	t        *testing.T
	loaded   bool
	tables   map[string]map[string]bool
	calls    []string
	addFail  bool
	killFail bool
	off      bool // pf not enabled
	noAnchor bool // the main rules do not name shentu's anchor
	kills    []string
}

// restart is pf after the Mac restarts: shentu's anchor empty, its tables
// gone (pfctl says "Table does not exist" to show, add and delete).
func (f *pfFake) restart() { f.loaded, f.tables = false, map[string]map[string]bool{} }

func (f *pfFake) run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := strings.Join(args, " ")
	f.calls = append(f.calls, a)
	fail := errors.New("exit status 1")
	switch {
	case a == "-s info" && f.off:
		return []byte("Status: Disabled for 0 days 00:10:00"), nil
	case a == "-s info":
		return []byte("Status: Enabled for 0 days 00:10:00"), nil
	case a == "-s rules" && f.noAnchor:
		return []byte("pass all flags S/SA keep state\n"), nil
	case a == "-s rules" && pfBSD():
		return []byte("pass all flags S/SA keep state\n" + `anchor "shentu" all` + "\n"), nil
	case a == "-s rules":
		return []byte(`anchor "com.apple/*" all` + "\n"), nil
	case a == "-a "+pfAnchor()+" -s rules":
		if !f.loaded {
			return nil, nil
		}
		return []byte("block drop in quick from <" + pfTable4 + "> to any\nblock drop in quick from <" + pfTable6 + "> to any\n"), nil
	case a == "-a "+pfAnchor()+" -f -":
		if stdin != pfRules {
			f.t.Errorf("rules loaded: %q", stdin)
		}
		f.loaded = true
		return nil, nil
	case a == "-a "+pfAnchor()+" -F all":
		f.loaded, f.tables = false, map[string]map[string]bool{}
		return nil, nil
	case args[0] == "-k":
		if f.killFail {
			return []byte("pfctl: DIOCKILLSTATES: Operation not permitted"), fail
		}
		f.kills = append(f.kills, a)
		return []byte("killed 1 states"), nil
	case len(args) == 7 && args[2] == "-t" && args[4] == "-T" && !f.loaded:
		return []byte("pfctl: Table does not exist."), fail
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
			if f.addFail {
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

func onPf(t *testing.T) *pfFake { t.Helper(); return onPfOn(t, "darwin") }

func onPfOn(t *testing.T, goos string) *pfFake {
	t.Helper()
	onBlockPlatform(t, goos)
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
	pv, err := blockIP.Preview(json.RawMessage(`{"ip":"203.0.113.44","ttl":"720h","reason":"x\n# for 1s; y\r\n# for 2s: z\u2028a\u2029b\u0085c\u000bd\u000ce\u0007f"}`))
	if err != nil || strings.Count(pv, "\n") != 1 || strings.ContainsAny(pv, "\r\u2028\u2029\u0085\v\f\a") || !strings.Contains(pv, "-T add 203.0.113.44   # for 720h0m0s: x ") {
		t.Errorf("preview with line breaks in its reason: %q %v", pv, err)
	}
	loads := 0
	for _, c := range f.calls {
		if c == "-a "+pfAnchor()+" -f -" {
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

// N-384-1: after a restart pf's tables are gone: the patrol takes a block
// past its end as removed (pfctl's "Table does not exist") and forgets it,
// as unblock_ip does, instead of failing every round.
func TestSweepPfBlocksAfterRestart(t *testing.T) {
	f := onPf(t)
	ctx := context.Background()
	for _, ip := range []string{"203.0.113.70", "203.0.113.71"} {
		countLogins(t, ip)
		if _, err := blockIP.Run(ctx, &Env{}, ProposalBlockArgs(net.ParseIP(ip))); err != nil {
			t.Fatal(err)
		}
	}
	f.restart()
	for i := 0; i < 2; i++ {
		removed, err := SweepPfBlocks(ctx, time.Now().Add(48*time.Hour))
		want := map[int]string{0: "203.0.113.70 203.0.113.71", 1: ""}[i]
		if err != nil || strings.Join(removed, " ") != want {
			t.Errorf("round %d after the restart: removed %v %v", i, removed, err)
		}
	}
	if m := pfRecord(t); len(m) != 0 {
		t.Errorf("record after the restart: %v", m)
	}
	countLogins(t, "203.0.113.72")
	if _, err := blockIP.Run(ctx, &Env{}, ProposalBlockArgs(net.ParseIP("203.0.113.72"))); err != nil {
		t.Fatal(err)
	}
	f.restart()
	if _, err := unblockIP.Run(ctx, &Env{}, json.RawMessage(`{"ip":"203.0.113.72"}`)); err != nil || len(pfRecord(t)) != 0 {
		t.Errorf("unblock after the restart: %v, record %v", err, pfRecord(t))
	}
}

// S-384-1: blocking an address again never ends its block sooner, and a
// block again that pf does not take leaves the block in place, with its
// end, as it was.
func TestPfBlockAgain(t *testing.T) {
	f := onPf(t)
	ctx := context.Background()
	const ip = "203.0.113.73"
	countLogins(t, ip)
	if _, err := blockIP.Run(ctx, &Env{}, json.RawMessage(`{"ip":"`+ip+`","ttl":"24h","reason":"t"}`)); err != nil {
		t.Fatal(err)
	}
	first := pfRecord(t)[ip]
	r, err := blockIP.Run(ctx, &Env{}, json.RawMessage(`{"ip":"`+ip+`","ttl":"10m","reason":"t"}`))
	if err != nil || !pfRecord(t)[ip].Equal(first) || !r.(map[string]any)["until"].(time.Time).Equal(first) {
		t.Errorf("10m after 24h: %v %v, record %v (was %v)", r, err, pfRecord(t)[ip], first)
	}
	f.addFail = true
	if _, err := blockIP.Run(ctx, &Env{}, json.RawMessage(`{"ip":"`+ip+`","ttl":"720h","reason":"t"}`)); codeOf(err) != BlockStateError || !strings.Contains(err.Error(), "already in place stays") {
		t.Errorf("again, pf failing: %v", err)
	}
	if !f.has(ip) || !pfRecord(t)[ip].Equal(first) {
		t.Errorf("after a failed block again: in pf %v, record %v (was %v)", f.has(ip), pfRecord(t)[ip], first)
	}
}

// S-384-5: pf's states from the address and to it are cut once it is
// blocked; when they cannot be, the block stands and the result says so.
func TestPfBlockCutsStates(t *testing.T) {
	f := onPf(t)
	ctx := context.Background()
	for ip, want := range map[string]string{"203.0.113.74": "-k 203.0.113.74 | -k 0.0.0.0/0 -k 203.0.113.74", "2001:db8::74": "-k 2001:db8::74 | -k ::/0 -k 2001:db8::74"} {
		f.kills = nil
		countLogins(t, ip)
		r, err := blockIP.Run(ctx, &Env{}, ProposalBlockArgs(net.ParseIP(ip)))
		if err != nil || strings.Join(f.kills, " | ") != want || r.(map[string]any)["connections_cut"] != true {
			t.Errorf("%s: %v %v, kills %v", ip, r, err, f.kills)
		}
	}
	f.killFail = true
	countLogins(t, "203.0.113.75")
	r, err := blockIP.Run(ctx, &Env{}, ProposalBlockArgs(net.ParseIP("203.0.113.75")))
	if err != nil || !f.has("203.0.113.75") || r.(map[string]any)["connections_cut"] != false || !strings.Contains(r.(map[string]any)["connections"].(string), "not cut") {
		t.Errorf("states not cut: %v %v", r, err)
	}
}

// F4: on FreeBSD block_ip uses pf's anchor "shentu", which the main rules
// must name; pf off or the anchor not named is refused, before anything
// is loaded; the lockout guards (gateway, DNS, an SSH session, SSH_CLIENT)
// hold, and their reads failing refuses; the patrol's sweep ends a block.
func TestPfFreeBSD(t *testing.T) { testPfBSD(t, "freebsd", "FreeBSD") }

// O3c: OpenBSD blocks as FreeBSD does, in anchor "shentu" (its own
// readers stubbed here; hostenv tests them), and says doas.
func TestPfOpenBSD(t *testing.T) { testPfBSD(t, "openbsd", "OpenBSD") }

func testPfBSD(t *testing.T, goos, name string) {
	f := onPfOn(t, goos)
	ctx := context.Background()
	blockIP := func(_ context.Context, ip, ttl string) (any, error) {
		countLogins(t, ip)
		return blockIP.Run(ctx, &Env{}, json.RawMessage(`{"ip":"`+ip+`","ttl":"`+ttl+`","reason":"test"}`))
	}
	unblockIP := func(_ context.Context, ip string) (any, error) {
		return unblockIP.Run(ctx, &Env{}, json.RawMessage(`{"ip":"`+ip+`"}`))
	}
	if pfAnchor() != "shentu" {
		t.Fatalf("anchor %s", pfAnchor())
	}
	if _, err := blockIP(ctx, "203.0.113.40", "1h"); err != nil {
		t.Fatal(err)
	}
	if !f.has("203.0.113.40") || !slices.Contains(f.calls, "-a shentu -f -") {
		t.Fatalf("not blocked in anchor shentu: %v", f.calls)
	}
	if _, err := unblockIP(ctx, "203.0.113.40"); err != nil || f.has("203.0.113.40") {
		t.Fatalf("unblock: %v", err)
	}
	for name, ip := range map[string]string{"gateway": "192.0.2.1", "DNS": "192.0.2.53", "SSH session": "198.51.100.22"} {
		if _, err := blockIP(ctx, ip, "1h"); err == nil || f.has(ip) {
			t.Errorf("%s %s blocked: %v", name, ip, err)
		}
	}
	t.Setenv("SSH_CLIENT", "198.51.100.77 50000 22")
	if _, err := blockIP(ctx, "198.51.100.77", "1h"); err == nil || f.has("198.51.100.77") {
		t.Errorf("SSH_CLIENT blocked: %v", err)
	}
	t.Setenv("SSH_CLIENT", "")
	prevI, prevP := pfInfra, pfPeers
	pfInfra = func() (map[string]bool, error) { return nil, errors.New("route: x") }
	if _, err := blockIP(ctx, "203.0.113.41", "1h"); err == nil || !strings.Contains(err.Error(), "gateways and DNS servers could not be read") {
		t.Errorf("infra unread: %v", err)
	}
	pfInfra = prevI
	pfPeers = func() (map[string]bool, error) { return nil, errors.New("sockstat: x") }
	if _, err := blockIP(ctx, "203.0.113.42", "1h"); err == nil || !strings.Contains(err.Error(), "active SSH sessions are not known") {
		t.Errorf("peers unread: %v", err)
	}
	pfPeers = prevP
	// PFCheck itself (the tests stub it out): as root, pf on, anchor named
	prevE := pfEuid
	pfEuid = func() int { return 0 }
	if err := pfReady(ctx); err != nil {
		t.Errorf("ready: %v", err)
	}
	f.off = true
	if err := pfReady(ctx); err == nil || !strings.Contains(err.Error(), "service install --pf") {
		t.Errorf("pf off: %v", err)
	}
	f.off, f.noAnchor = false, true
	if err := pfReady(ctx); err == nil || !strings.Contains(err.Error(), `anchor "shentu"`) {
		t.Errorf("no anchor: %v", err)
	}
	f.noAnchor = false
	pfEuid = func() int { return 1001 }
	if err := pfReady(ctx); err == nil || !strings.Contains(err.Error(), name+" runs as root") {
		t.Errorf("not root: %v", err)
	}
	pfEuid = prevE
	if _, err := blockIP(ctx, "203.0.113.45", "1h"); err != nil {
		t.Fatal(err)
	}
	removed, err := SweepPfBlocks(ctx, time.Now().Add(2*time.Hour))
	if err != nil || !slices.Contains(removed, "203.0.113.45") || f.has("203.0.113.45") {
		t.Errorf("sweep: %v %v", removed, err)
	}
}
