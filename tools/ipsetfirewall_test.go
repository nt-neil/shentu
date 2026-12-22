package tools

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeFw is ipset and iptables as fwRun sees them: sets and their entries
// (seconds left), the chain, its rule, the jump. fail names a command
// (its first arguments, joined by spaces) that fails.
type fakeFw struct {
	sets   map[string]map[string]int
	family map[string]string
	chains map[string][]string // "iptables:SHENTU", "iptables:INPUT": the rules after the chain's name
	fail   string
	calls  []string
	onRead func(rule int) // run when a rule of INPUT is read by its number
}

// restore is iptables-restore --noflush: its -D and -I lines applied to a
// copy, kept only if every one of them did (one transaction).
func (f *fakeFw) restore(ctx context.Context, bin, in string, args ...string) ([]byte, error) {
	b := filepath.Base(bin)
	f.calls = append(f.calls, b+" "+strings.Join(args, " ")+" <<"+strings.ReplaceAll(in, "\n", ";"))
	if f.fail != "" && strings.HasPrefix(b, f.fail) {
		return []byte("iptables-restore: line 2 failed"), errors.New("exit status 1")
	}
	ipt := strings.TrimSuffix(b, "-restore")
	keep := map[string][]string{}
	for k, v := range f.chains {
		keep[k] = append([]string{}, v...)
	}
	n := len(f.calls)
	defer func() { f.calls = f.calls[:n] }() // its lines are not commands of their own
	for _, l := range strings.Split(in, "\n") {
		if l == "" || l == "*filter" || l == "COMMIT" {
			continue
		}
		if _, err := f.run(ctx, ipt, append([]string{"-w"}, strings.Fields(l)...)...); err != nil {
			f.chains = keep
			return []byte("iptables-restore: line failed: " + l), err
		}
	}
	return nil, nil
}

func (f *fakeFw) run(_ context.Context, bin string, args ...string) ([]byte, error) {
	b := filepath.Base(bin)
	line := b + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	if f.fail != "" && strings.HasPrefix(line, f.fail) {
		return []byte("Can't open socket to ipset."), errors.New("exit status 1")
	}
	no := errors.New("exit status 1")
	switch b {
	case "ipset":
		switch args[0] {
		case "list":
			s := args[len(args)-1]
			m, ok := f.sets[s]
			if !ok {
				return []byte("The set with the given name does not exist"), no
			}
			fam := f.family[s]
			if fam == "" {
				fam = "inet"
			}
			out := "Name: " + s + "\nType: hash:ip\nHeader: family " + fam + " hashsize 1024 maxelem 65536 timeout 0\nMembers:\n"
			if args[1] == "-terse" {
				return []byte(out), nil
			}
			for ip, left := range m {
				out += ip + " timeout " + strconv.Itoa(left) + "\n"
			}
			return []byte(out), nil
		case "create":
			f.sets[args[1]] = map[string]int{}
			f.family[args[1]] = args[4]
		case "destroy":
			delete(f.sets, args[1])
		case "add":
			n, _ := strconv.Atoi(args[5])
			f.sets[args[2]][args[3]] = n
		case "del":
			s, ip := args[len(args)-2], args[len(args)-1]
			if _, ok := f.sets[s][ip]; !ok {
				return []byte("Element cannot be deleted from the set: it's not added"), no
			}
			delete(f.sets[s], ip)
		}
		return nil, nil
	case "iptables", "ip6tables":
		if args[0] == "-V" {
			return []byte(b + " v1.8.4 (legacy)\n"), nil
		}
		op, chain := args[1], args[2]
		key := b + ":" + chain
		rules, ok := f.chains[key]
		if chain == "INPUT" {
			ok = true
		}
		rest := args[3:]
		if op == "-I" {
			rest = args[4:]
		}
		r := strings.Join(rest, " ")
		switch op {
		case "-S":
			if !ok {
				return []byte(b + ": No chain/target/match by that name."), no
			}
			if k, err := strconv.Atoi(r); err == nil {
				if f.onRead != nil {
					f.onRead(k)
					rules = f.chains[key]
				}
				if k < 1 || k > len(rules) {
					return nil, no
				}
				return []byte("-A " + chain + " " + rules[k-1] + "\n"), nil
			}
			out := "-N " + chain + "\n"
			if chain == "INPUT" {
				out = "-P INPUT ACCEPT\n"
			}
			for _, x := range rules {
				out += "-A " + chain + " " + x + "\n"
			}
			return []byte(out), nil
		case "-C":
			for _, x := range rules {
				if x == r {
					return nil, nil
				}
			}
			return nil, no
		case "-N":
			if ok {
				return nil, no
			}
			f.chains[key] = []string{}
		case "-X":
			if len(rules) > 0 {
				return nil, no
			}
			delete(f.chains, key)
		case "-F":
			if !ok {
				return nil, no
			}
			f.chains[key] = []string{}
		case "-A":
			f.chains[key] = append(rules, r)
		case "-I":
			f.chains[key] = append([]string{r}, rules...)
		case "-D":
			if k, err := strconv.Atoi(r); err == nil {
				if k < 1 || k > len(rules) {
					return nil, no
				}
				f.chains[key] = append(append([]string{}, rules[:k-1]...), rules[k:]...)
				break
			}
			for k, x := range rules {
				if x == r {
					f.chains[key] = append(append([]string{}, rules[:k]...), rules[k+1:]...)
					return nil, nil
				}
			}
			return nil, no
		}
		if chain == "INPUT" && len(f.chains[key]) == 0 {
			delete(f.chains, key)
		}
		return nil, nil
	}
	return nil, errors.New("unexpected " + line)
}

func withFakeFw(t *testing.T) *fakeFw {
	t.Helper()
	d := t.TempDir()
	for _, n := range []string{"iptables", "ip6tables", "ipset"} {
		if err := os.WriteFile(filepath.Join(d, n), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f := &fakeFw{sets: map[string]map[string]int{}, family: map[string]string{}, chains: map[string][]string{}}
	prev := []any{fwRun, iptablesPaths, ip6tablesPaths, ipsetPaths, firewallCmdPaths, ssPaths, fwRestore}
	t.Cleanup(func() {
		fwRun = prev[0].(func(context.Context, string, ...string) ([]byte, error))
		fwRestore = prev[6].(func(context.Context, string, string, ...string) ([]byte, error))
		iptablesPaths, ip6tablesPaths, ipsetPaths, firewallCmdPaths, ssPaths = prev[1].([]string), prev[2].([]string), prev[3].([]string), prev[4].([]string), prev[5].([]string)
	})
	fwRun, fwRestore = f.run, f.restore
	iptablesPaths, ip6tablesPaths, ipsetPaths = []string{filepath.Join(d, "iptables")}, []string{filepath.Join(d, "ip6tables")}, []string{filepath.Join(d, "ipset")}
	firewallCmdPaths, ssPaths = []string{filepath.Join(d, "none")}, []string{filepath.Join(d, "none")}
	return f
}

// Where a step fails (here the rule matching the set: xt_set not loaded,
// or no CAP_NET_RAW), what this call made is taken away again and nothing
// is added to the set: no half-made block.
func TestIPSetEnsureFailsClosed(t *testing.T) {
	for _, fail := range []string{"iptables -w -A SHENTU", "iptables -w -I INPUT", "iptables -w -N SHENTU", "ipset create"} {
		f := withFakeFw(t)
		f.fail = fail
		_, err := ipsetBlock(context.Background(), net.ParseIP("203.0.113.9").To4(), time.Hour)
		if codeOf(err) != BlockStateError || !strings.Contains(err.Error(), fail) {
			t.Errorf("%s: %v", fail, err)
		}
		if len(f.sets) != 0 || len(f.chains) != 0 {
			t.Errorf("%s: left behind: sets %v, rules %v (calls %q)", fail, f.sets, f.chains, f.calls)
		}
		for _, c := range f.calls {
			if strings.HasPrefix(c, "ipset add") {
				t.Errorf("%s: added to the set anyway: %q", fail, c)
			}
		}
	}
	// What was there before is not taken away when a later step fails.
	f := withFakeFw(t)
	f.sets[ipset4] = map[string]int{}
	f.chains["iptables:SHENTU"] = []string{}
	f.fail = "iptables -w -A SHENTU"
	if _, err := ipsetBlock(context.Background(), net.ParseIP("203.0.113.9").To4(), time.Hour); err == nil {
		t.Fatal("blocked with no rule")
	}
	if _, ok := f.sets[ipset4]; !ok || f.chains["iptables:SHENTU"] == nil {
		t.Errorf("took away what it had not made: sets %v, rules %v", f.sets, f.chains)
	}
}

func TestIPSetBlock(t *testing.T) {
	f := withFakeFw(t)
	ip := net.ParseIP("203.0.113.9").To4()
	r, err := ipsetBlock(context.Background(), ip, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if f.sets[ipset4]["203.0.113.9"] != 3600 || strings.Join(f.chains["iptables:INPUT"], ",") != "-j SHENTU" || strings.Join(f.chains["iptables:SHENTU"], ",") != "-m set --match-set shentu4 src -j DROP" || r["backend"] != "ipset" || r["ends"] != ipsetEnds {
		t.Errorf("sets %v rules %v reply %v", f.sets, f.chains, r)
	}
	// Again for less: the longer block in place stays.
	f.sets[ipset4]["203.0.113.9"] = 5000
	r, err = ipsetBlock(context.Background(), ip, time.Minute)
	if err != nil || f.sets[ipset4]["203.0.113.9"] != 5000 || time.Until(r["until"].(time.Time)) < 4900*time.Second {
		t.Errorf("shortened: %v %v %v", err, f.sets, r["until"])
	}
	// A timeout of 0 would never end: under a second is 1.
	if _, err := ipsetBlock(context.Background(), net.ParseIP("203.0.113.10").To4(), time.Millisecond); err != nil || f.sets[ipset4]["203.0.113.10"] != 1 {
		t.Errorf("1ms: %v %v", err, f.sets)
	}
	// IPv6: its own set, through ip6tables.
	if _, err := ipsetBlock(context.Background(), net.ParseIP("2001:db8::9"), time.Hour); err != nil || f.sets[ipset6]["2001:db8::9"] != 3600 || strings.Join(f.chains["ip6tables:INPUT"], ",") != "-j SHENTU" {
		t.Errorf("v6: %v %v %v", err, f.sets, f.chains)
	}
	// A set of that name with no timeouts is not shentu's: refused.
	g := withFakeFw(t)
	g.sets[ipset4] = map[string]int{}
	fwRun = func(ctx context.Context, bin string, args ...string) ([]byte, error) {
		if filepath.Base(bin) == "ipset" && args[0] == "list" {
			return []byte("Name: shentu4\nType: hash:net\nHeader: family inet\n"), nil
		}
		return g.run(ctx, bin, args...)
	}
	if _, err := ipsetBlock(context.Background(), ip, time.Hour); err == nil || !strings.Contains(err.Error(), "not shentu's") {
		t.Errorf("foreign set: %v", err)
	}
}

// Through block_ip and unblock_ip, with nft not installed.
func TestIPSetThroughTools(t *testing.T) {
	onBlockPlatform(t, "linux")
	f := withFakeFw(t)
	prevC := NFTCheck
	t.Cleanup(func() { NFTCheck = prevC })
	NFTCheck = func() error { return errors.New("no nft") }
	if err := LinuxBlockCheck(); err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP("203.0.113.9").To4()
	if r, err := blockOn(context.Background(), ip, time.Hour); err != nil || r.(map[string]any)["backend"] != "ipset" {
		t.Fatal(r, err)
	}
	p, err := blockIP.Preview([]byte(`{"ip":"203.0.113.9","reason":"x"}`))
	if err != nil || !strings.Contains(p, "ipset add -exist shentu4 203.0.113.9 timeout 86400") || !strings.Contains(p, ipsetEnds) {
		t.Errorf("preview %q %v", p, err)
	}
	if p, err := unblockIP.Preview([]byte(`{"ip":"203.0.113.9"}`)); err != nil || p != "ipset del shentu4 203.0.113.9" {
		t.Errorf("unblock preview %q %v", p, err)
	}
	if _, err := unblockIP.Run(context.Background(), &Env{}, []byte(`{"ip":"203.0.113.9"}`)); err != nil || len(f.sets[ipset4]) != 0 {
		t.Errorf("unblock: %v %v", err, f.sets)
	}
	if _, err := unblockIP.Run(context.Background(), &Env{}, []byte(`{"ip":"203.0.113.9"}`)); err == nil {
		t.Error("unblocked an address not blocked")
	}
}

func TestIPSetCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in commands are shell scripts")
	}
	withFakeFw(t)
	d := t.TempDir()
	sh := func(name, script string) string {
		p := filepath.Join(d, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	fwRun = func(ctx context.Context, bin string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, bin, args...).CombinedOutput()
	}
	iptablesPaths = []string{sh("iptables", `echo "iptables v1.8.4 (legacy)"`)}
	ipsetPaths = []string{sh("ipset", "exit 0")}
	cases := []struct {
		name, firewalld, iptables string
		ipset                     bool
		want                      string // "" for no refusal
	}{
		{"no firewalld", "", "", true, ""},
		{"firewalld stopped", "echo not running; exit 252", "", true, ""},
		{"firewalld running", "echo running", "", true, "firewalld is running"},
		{"firewalld unreadable", "echo boom; exit 1", "", true, "whether firewalld is running could not be read"},
		{"no ipset", "", "", false, "sudo apt install ipset"},
		{"iptables unknown", "", `echo "iptables 9 something"`, true, "which iptables this is could not be told"},
		{"nf_tables build", "", `echo "iptables v1.8.7 (nf_tables)"`, true, ""},
		{"CentOS 7", "", `echo "iptables v1.4.21"`, true, ""},
	}
	for _, c := range cases {
		firewallCmdPaths = []string{filepath.Join(d, "none")}
		if c.firewalld != "" {
			firewallCmdPaths = []string{sh("firewall-cmd", c.firewalld)}
		}
		if c.iptables != "" {
			iptablesPaths = []string{sh("iptables-"+c.name, c.iptables)}
		} else {
			iptablesPaths = []string{filepath.Join(d, "iptables")}
		}
		ipsetPaths = []string{filepath.Join(d, "ipset")}
		if !c.ipset {
			ipsetPaths = []string{filepath.Join(d, "none")}
		}
		err := IPSetCheck()
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (codeOf(err) != BlockUnsupported || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "sudo apt install nftables")):
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// N-513-1: past ipset's longest timeout, refused, nothing made; the
// preview refuses too.
func TestIPSetTooLong(t *testing.T) {
	f := withFakeFw(t)
	_, err := ipsetBlock(context.Background(), net.ParseIP("203.0.113.9").To4(), 720*time.Hour)
	if err == nil || !strings.Contains(err.Error(), "about 596 hours") || len(f.sets) != 0 || len(f.chains) != 0 || len(f.calls) != 0 {
		t.Errorf("720h: %v; sets %v rules %v calls %q", err, f.sets, f.chains, f.calls)
	}
	if _, err := ipsetBlock(context.Background(), net.ParseIP("203.0.113.9").To4(), ipsetMaxSecs*time.Second); err != nil || f.sets[ipset4]["203.0.113.9"] != ipsetMaxSecs {
		t.Errorf("the longest: %v %v", err, f.sets)
	}
	onBlockPlatform(t, "linux")
	prevC := NFTCheck
	t.Cleanup(func() { NFTCheck = prevC })
	NFTCheck = func() error { return errors.New("no nft") }
	if _, err := blockIP.Preview([]byte(`{"ip":"203.0.113.9","ttl":"720h","reason":"x"}`)); err == nil || !strings.Contains(err.Error(), "about 596 hours") {
		t.Errorf("preview: %v", err)
	}
}

// N-513-2: a rule of someone else's in shentu's chain is refused; a jump
// that is not INPUT's first is moved there (every one of shentu's taken
// out first) and read back.
func TestIPSetChainAndJump(t *testing.T) {
	ip := net.ParseIP("203.0.113.9").To4()
	own := "-m set --match-set shentu4 src -j DROP"
	for _, other := range []string{"-j RETURN", "-s 203.0.113.0/24 -j ACCEPT"} {
		for _, before := range []bool{true, false} {
			f := withFakeFw(t)
			f.chains["iptables:SHENTU"] = []string{other}
			if !before {
				f.chains["iptables:SHENTU"] = []string{own, other}
			}
			_, err := ipsetBlock(context.Background(), ip, time.Hour)
			if err == nil || !strings.Contains(err.Error(), "holds a rule shentu did not make") || len(f.sets[ipset4]) != 0 {
				t.Errorf("%q (before %v): %v; set %v", other, before, err, f.sets)
			}
			if f.chains["iptables:INPUT"] != nil {
				t.Errorf("%q: a jump was left: %v", other, f.chains["iptables:INPUT"])
			}
		}
	}
	// An ACCEPT before the jump, and the jump twice: shentu's jumps are
	// taken out and one put back first.
	f := withFakeFw(t)
	f.chains["iptables:INPUT"] = []string{"-p tcp --dport 22 -j ACCEPT", "-j SHENTU", "-j SHENTU", "-j ACCEPT"}
	if _, err := ipsetBlock(context.Background(), ip, time.Hour); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.chains["iptables:INPUT"], ","); got != "-j SHENTU,-p tcp --dport 22 -j ACCEPT,-j ACCEPT" {
		t.Errorf("INPUT is %s", got)
	}
	// One that will not move: refused, the set not added to, and the jump
	// already there kept, so the blocks in the set still hold (N-513r2-1).
	for _, fail := range []string{"iptables -w -I INPUT", "iptables -w -D INPUT"} {
		g := withFakeFw(t)
		g.sets[ipset4] = map[string]int{"203.0.113.50": 600}
		g.chains["iptables:INPUT"] = []string{"-j ACCEPT", "-j SHENTU"}
		g.fail = fail
		if _, err := ipsetBlock(context.Background(), ip, time.Hour); err == nil || len(g.sets[ipset4]) != 1 {
			t.Errorf("%s: %v %v", fail, err, g.sets)
		}
		k := 0
		for _, x := range g.chains["iptables:INPUT"] {
			if x == "-j SHENTU" {
				k++
			}
		}
		if k == 0 {
			t.Errorf("%s: no jump left: %v", fail, g.chains["iptables:INPUT"])
		}
	}
}

// S-513-1: a set of the name that is not a hash:ip set of the family with
// timeouts is refused before anything is added; S-513-2: ipset not read
// is said as such, not as "not in the set".
func TestIPSetForeignAndUnread(t *testing.T) {
	for out, why := range map[string]string{
		"Name: shentu4\nType: hash:ip,port\nHeader: family inet timeout 0\n": "not of type hash:ip",
		"Name: shentu4\nType: hash:ip\nHeader: family inet6 timeout 0\n":     "not of family inet",
		"Name: shentu4\nType: hash:ip\nHeader: family inet hashsize 1024\n":  "has no timeouts",
	} {
		f := withFakeFw(t)
		f.sets[ipset4] = map[string]int{}
		fwRun = func(ctx context.Context, bin string, args ...string) ([]byte, error) {
			if filepath.Base(bin) == "ipset" && args[0] == "list" {
				return []byte(out), nil
			}
			return f.run(ctx, bin, args...)
		}
		_, err := ipsetBlock(context.Background(), net.ParseIP("203.0.113.9").To4(), time.Hour)
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%q: %v", out, err)
		}
		for _, c := range f.calls {
			if strings.HasPrefix(c, "ipset add") {
				t.Errorf("%q: added anyway", out)
			}
		}
	}
	f := withFakeFw(t)
	fwRun = func(ctx context.Context, bin string, args ...string) ([]byte, error) {
		if filepath.Base(bin) == "ipset" && args[0] == "list" {
			return []byte("ipset v7.5: Kernel error received: Operation not permitted"), errors.New("exit status 1")
		}
		return f.run(ctx, bin, args...)
	}
	if _, err := ipsetDelete(context.Background(), net.ParseIP("203.0.113.9").To4()); err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		t.Errorf("unread: %v", err)
	}
	if _, err := ipsetBlock(context.Background(), net.ParseIP("203.0.113.9").To4(), time.Hour); err == nil || !strings.Contains(err.Error(), "Operation not permitted") || len(f.sets) != 0 {
		t.Errorf("unread block: %v %v", err, f.sets)
	}
}

// shentu service uninstall: the jumps, the chain and the sets go, for
// both families, and the blocks still in the sets are counted (they end
// now); another's rule in the chain, or a set of another kind, is left
// and said; a host where nothing was made is no error.
func TestIPSetRemove(t *testing.T) {
	ctx := context.Background()
	f := withFakeFw(t)
	if n, err := IPSetRemove(ctx); n != 0 || err != nil {
		t.Fatalf("nothing made: %d %v", n, err)
	}
	for _, ip := range []string{"203.0.113.9", "2001:db8::9"} {
		if _, err := ipsetBlock(ctx, net.ParseIP(ip), time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	f.chains["iptables:INPUT"] = append(f.chains["iptables:INPUT"], "-p tcp --dport 22 -j ACCEPT", "-j SHENTU")
	n, err := IPSetRemove(ctx)
	if n != 2 || err != nil {
		t.Fatalf("removed: %d %v", n, err)
	}
	if len(f.sets) != 0 || f.chains["iptables:SHENTU"] != nil || f.chains["ip6tables:SHENTU"] != nil || len(f.chains["ip6tables:INPUT"]) != 0 {
		t.Errorf("left: sets %v chains %v", f.sets, f.chains)
	}
	if got := strings.Join(f.chains["iptables:INPUT"], ","); got != "-p tcp --dport 22 -j ACCEPT" {
		t.Errorf("INPUT is %s", got)
	}

	g := withFakeFw(t)
	if _, err := ipsetBlock(ctx, net.ParseIP("203.0.113.9"), time.Hour); err != nil {
		t.Fatal(err)
	}
	g.chains["iptables:SHENTU"] = append(g.chains["iptables:SHENTU"], "-j RETURN")
	g.sets[ipset6] = map[string]int{}
	g.family[ipset6] = "inet"
	n, err = IPSetRemove(ctx)
	if err == nil || !strings.Contains(err.Error(), "-j RETURN") || !strings.Contains(err.Error(), "not of family inet6") || n != 0 {
		t.Errorf("another's: %d %v", n, err)
	}
	if len(g.chains["iptables:SHENTU"]) != 2 || len(g.chains["iptables:INPUT"]) != 1 || g.sets[ipset4] == nil || g.sets[ipset6] == nil {
		t.Errorf("another's taken: sets %v chains %v", g.sets, g.chains)
	}

	h := withFakeFw(t)
	if _, err := ipsetBlock(ctx, net.ParseIP("203.0.113.9"), time.Hour); err != nil {
		t.Fatal(err)
	}
	h.fail = "ipset list shentu4"
	if _, err := IPSetRemove(ctx); err == nil || h.sets[ipset4] == nil {
		t.Errorf("unread: %v %v", err, h.sets)
	}
}

// S-513r3-1: with iptables-restore there, the jump is moved in one
// transaction, the old ones deleted by their content, never by a number;
// a restore that fails changes nothing, and it is done by number then,
// each rule read again just before it is deleted: one that changed in
// between is left, and said.
func TestIPSetJumpFirst(t *testing.T) {
	ip := net.ParseIP("203.0.113.9").To4()
	input := []string{"-p tcp --dport 22 -j ACCEPT", "-j SHENTU", "-j SHENTU", "-j ACCEPT"}
	f := withFakeFw(t)
	if err := os.WriteFile(iptablesPaths[0]+"-restore", nil, 0o755); err != nil {
		t.Fatal(err)
	}
	f.chains["iptables:INPUT"] = append([]string{}, input...)
	r, err := ipsetBlock(context.Background(), ip, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.chains["iptables:INPUT"], ","); got != "-j SHENTU,-p tcp --dport 22 -j ACCEPT,-j ACCEPT" {
		t.Errorf("INPUT is %s", got)
	}
	if r["jump"] != "iptables: the jump to SHENTU moved first in one iptables-restore transaction" {
		t.Errorf("jump: %v", r["jump"])
	}
	calls := strings.Join(f.calls, "\n")
	if !strings.Contains(calls, "iptables-restore -w --noflush <<*filter;-D INPUT -j SHENTU;-D INPUT -j SHENTU;-I INPUT 1 -j SHENTU;COMMIT;") {
		t.Errorf("not one transaction: %s", calls)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "iptables -w -D INPUT") || strings.HasPrefix(c, "iptables -w -I INPUT") {
			t.Errorf("a step of its own: %s", c)
		}
	}

	// The restore fails: by number, as before.
	g := withFakeFw(t)
	os.WriteFile(iptablesPaths[0]+"-restore", nil, 0o755)
	g.fail = "iptables-restore"
	g.chains["iptables:INPUT"] = append([]string{}, input...)
	r, err = ipsetBlock(context.Background(), ip, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(g.chains["iptables:INPUT"], ","); got != "-j SHENTU,-p tcp --dport 22 -j ACCEPT,-j ACCEPT" {
		t.Errorf("by number: INPUT is %s", got)
	}
	// Said, with why (S-525-1).
	if j, _ := r["jump"].(string); !strings.HasPrefix(j, "iptables: the jump to SHENTU moved first by rule number, since ") || !strings.Contains(j, "iptables-restore -w --noflush") {
		t.Errorf("by number: jump: %v", r["jump"])
	}

	// The first rule is Shentu's jump, and another is below (a move by
	// number cut short, S-525-2): the other is taken out; INPUT's other
	// rules stay.
	k := withFakeFw(t)
	os.WriteFile(iptablesPaths[0]+"-restore", nil, 0o755)
	k.chains["iptables:INPUT"] = []string{"-j SHENTU", "-p tcp --dport 22 -j ACCEPT", "-j SHENTU"}
	r, err = ipsetBlock(context.Background(), ip, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(k.chains["iptables:INPUT"], ","); got != "-j SHENTU,-p tcp --dport 22 -j ACCEPT" {
		t.Errorf("two, first ours: INPUT is %s", got)
	}
	if r["jump"] != "iptables: the extra jumps to SHENTU below the first taken out in one iptables-restore transaction" {
		t.Errorf("two, first ours: jump: %v", r["jump"])
	}

	// The other cannot be taken out: the block works without that, so it
	// is made, and the result says so; no jump is added each time
	// (S-525r2-1).
	two := []string{"-j SHENTU", "-p tcp --dport 22 -j ACCEPT", "-j SHENTU"}
	l := withFakeFw(t)
	l.fail = "iptables -w -D INPUT"
	l.chains["iptables:INPUT"] = append([]string{}, two...)
	for range 2 {
		r, err = ipsetBlock(context.Background(), ip, time.Hour)
		if err != nil || l.sets[ipset4]["203.0.113.9"] != 3600 {
			t.Fatalf("clean-up failed: %v %v", err, l.sets)
		}
		if j, _ := r["jump"].(string); !strings.HasPrefix(j, "iptables: the extra jumps to SHENTU below the first were not all taken out (1 left; ") || !strings.Contains(j, "iptables -w -D INPUT 3") || !strings.Contains(j, "iptables-restore is not installed") {
			t.Errorf("clean-up failed: jump: %v", r["jump"])
		}
		if got := strings.Join(l.chains["iptables:INPUT"], ","); got != strings.Join(two, ",") {
			t.Errorf("clean-up failed: INPUT is %s", got)
		}
	}

	// A rule put above the first meanwhile: the jump is not first any
	// more, so the block is refused, and the jump stays.
	m := withFakeFw(t)
	m.chains["iptables:INPUT"] = append([]string{}, two...)
	m.onRead = func(int) {
		m.onRead = nil
		m.chains["iptables:INPUT"] = append([]string{"-j ACCEPT"}, m.chains["iptables:INPUT"]...)
	}
	if _, err := ipsetBlock(context.Background(), ip, time.Hour); err == nil || !strings.Contains(err.Error(), "no longer INPUT's first rule") || len(m.sets[ipset4]) != 0 {
		t.Errorf("one above meanwhile: %v %v", err, m.sets)
	}
	if got := strings.Join(m.chains["iptables:INPUT"], ","); got != "-j ACCEPT,"+strings.Join(two, ",") {
		t.Errorf("one above meanwhile: INPUT is %s", got)
	}

	// No jump yet: one is added, not moved (S-525r2-2).
	o := withFakeFw(t)
	if r, err = ipsetBlock(context.Background(), ip, time.Hour); err != nil || r["jump"] != "iptables: the jump to SHENTU added as INPUT's first rule by rule number, since "+iptablesPaths[0]+"-restore is not installed" {
		t.Errorf("first block: jump: %v %v (INPUT %v)", r["jump"], err, o.chains["iptables:INPUT"])
	}

	// By number, a rule put in above while it is being moved: the rule now
	// at the number read is not deleted, the block is refused, and a jump
	// is still there.
	h := withFakeFw(t)
	h.chains["iptables:INPUT"] = append([]string{}, input...)
	h.onRead = func(int) {
		if h.onRead != nil {
			h.onRead = nil
			h.chains["iptables:INPUT"] = append([]string{"-s 198.51.100.7 -j ACCEPT"}, h.chains["iptables:INPUT"]...)
		}
	}
	_, err = ipsetBlock(context.Background(), ip, time.Hour)
	if err == nil || !strings.Contains(err.Error(), "changed while shentu moved its jump") || !strings.Contains(err.Error(), "iptables-restore is not installed") || len(h.sets[ipset4]) != 0 {
		t.Errorf("changed: %v %v", err, h.sets)
	}
	got := strings.Join(h.chains["iptables:INPUT"], ",")
	if !strings.Contains(got, "-s 198.51.100.7 -j ACCEPT") || !strings.Contains(got, "-p tcp --dport 22 -j ACCEPT") || !strings.Contains(got, "-j SHENTU") {
		t.Errorf("INPUT is %s", got)
	}
}
