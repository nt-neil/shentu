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
	sets  map[string]map[string]int
	chain map[string]bool // "iptables:chain", "iptables:rule:<set>", "iptables:jump"
	fail  string
	calls []string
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
			out := "Name: " + s + "\nType: hash:ip\nHeader: family inet hashsize 1024 maxelem 65536 timeout 0\nMembers:\n"
			if args[1] == "-terse" {
				return []byte(out), nil
			}
			for ip, left := range m {
				out += ip + " timeout " + strconv.Itoa(left) + "\n"
			}
			return []byte(out), nil
		case "create":
			f.sets[args[1]] = map[string]int{}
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
		key := b + ":" + args[2]
		switch {
		case args[2] == "INPUT":
			key = b + ":jump"
		case len(args) > 5:
			key = b + ":rule:" + args[6]
		}
		switch args[1] {
		case "-S", "-C":
			if !f.chain[key] {
				return nil, no
			}
		case "-N", "-A", "-I":
			f.chain[key] = true
		case "-X", "-D":
			delete(f.chain, key)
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
	f := &fakeFw{sets: map[string]map[string]int{}, chain: map[string]bool{}}
	prev := []any{fwRun, iptablesPaths, ip6tablesPaths, ipsetPaths, firewallCmdPaths, ssPaths}
	t.Cleanup(func() {
		fwRun = prev[0].(func(context.Context, string, ...string) ([]byte, error))
		iptablesPaths, ip6tablesPaths, ipsetPaths, firewallCmdPaths, ssPaths = prev[1].([]string), prev[2].([]string), prev[3].([]string), prev[4].([]string), prev[5].([]string)
	})
	fwRun = f.run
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
		if len(f.sets) != 0 || len(f.chain) != 0 {
			t.Errorf("%s: left behind: sets %v, rules %v (calls %q)", fail, f.sets, f.chain, f.calls)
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
	f.chain["iptables:SHENTU"] = true
	f.fail = "iptables -w -A SHENTU"
	if _, err := ipsetBlock(context.Background(), net.ParseIP("203.0.113.9").To4(), time.Hour); err == nil {
		t.Fatal("blocked with no rule")
	}
	if _, ok := f.sets[ipset4]; !ok || !f.chain["iptables:SHENTU"] {
		t.Errorf("took away what it had not made: sets %v, rules %v", f.sets, f.chain)
	}
}

func TestIPSetBlock(t *testing.T) {
	f := withFakeFw(t)
	ip := net.ParseIP("203.0.113.9").To4()
	r, err := ipsetBlock(context.Background(), ip, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if f.sets[ipset4]["203.0.113.9"] != 3600 || !f.chain["iptables:jump"] || !f.chain["iptables:rule:"+ipset4] || r["backend"] != "ipset" || r["ends"] != ipsetEnds {
		t.Errorf("sets %v rules %v reply %v", f.sets, f.chain, r)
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
	if _, err := ipsetBlock(context.Background(), net.ParseIP("2001:db8::9"), time.Hour); err != nil || f.sets[ipset6]["2001:db8::9"] != 3600 || !f.chain["ip6tables:jump"] {
		t.Errorf("v6: %v %v %v", err, f.sets, f.chain)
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
