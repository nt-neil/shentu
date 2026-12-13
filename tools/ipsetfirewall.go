package tools

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// block_ip on Linux where nftables is not installed (platform gap 1; Ubuntu
// 20.04 ships without it): each blocked address is an entry with a timeout
// in an ipset set of Shentu's own, so the kernel ends the block on time, as
// nftables' sets do; no process has to be running for it to end. A rule in
// Shentu's own iptables chain SHENTU drops what the set holds, and the first
// rule of INPUT jumps to that chain. iptables is whichever one the host's
// iptables command is (legacy or the nf_tables build: the rules go where the
// administrator's own go). ufw's reload, and its disable and enable, leave
// the chain and the jump in place; firewalld's reload removes them, so
// where firewalld runs block_ip refuses. Where ipset is not installed it
// refuses too: no block is made that would not end by itself.
const (
	iptChain = "SHENTU"
	ipset4   = "shentu4"
	ipset6   = "shentu6"
)

// ipsetEnds is what a reply says of a block's end.
const ipsetEnds = "the kernel removes it at until (an ipset timeout), on time"

// The binaries, by their absolute paths, never looked up on PATH (tests
// replace them).
var (
	iptablesPaths    = []string{"/usr/sbin/iptables", "/sbin/iptables"}
	ip6tablesPaths   = []string{"/usr/sbin/ip6tables", "/sbin/ip6tables"}
	ipsetPaths       = []string{"/usr/sbin/ipset", "/sbin/ipset"}
	firewallCmdPaths = []string{"/usr/bin/firewall-cmd", "/bin/firewall-cmd"}
)

// fwRun runs one firewall command (tests replace it).
var fwRun = func(ctx context.Context, bin string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, bin, args...).CombinedOutput()
}

// firstFile is the first of paths that is there (a link followed), "" if none is.
func firstFile(paths []string) string {
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

const nftInstall = "install nftables: sudo apt install nftables (Debian, Ubuntu) or sudo dnf install nftables (Rocky, Alma, RHEL)"

// iptablesVersion is `iptables -V` as the versions seen print it: v1.4.21
// (CentOS 7), v1.8.4 (legacy) (Ubuntu 20.04), v1.8.7 (nf_tables) (Debian 11).
var iptablesVersion = regexp.MustCompile(`^ip6?tables v[0-9]+(\.[0-9]+)+( \((legacy|nf_tables)\))?$`)

// IPSetCheck refuses, saying what to install, where block_ip cannot block
// with ipset: firewalld running (or its state not read), iptables or ipset
// not installed, or an iptables whose version it does not know.
var IPSetCheck = func() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if fc := firstFile(firewallCmdPaths); fc != "" {
		out, err := fwRun(ctx, fc, "--state")
		var ee *exec.ExitError
		switch {
		case err == nil:
			return coded(BlockUnsupported, fmt.Errorf("nftables is not installed and firewalld is running, so no address can be blocked or unblocked here (firewalld's reload removes rules it did not make); %s", nftInstall))
		case errors.As(err, &ee) && ee.ExitCode() == 252: // "not running"
		default:
			return coded(BlockUnsupported, fmt.Errorf("nftables is not installed and whether firewalld is running could not be read (firewall-cmd --state: %v %s), so no address can be blocked or unblocked here; %s", err, firstLine(strings.TrimSpace(string(out)), 200), nftInstall))
		}
	}
	ipt, set := firstFile(iptablesPaths), firstFile(ipsetPaths)
	if ipt == "" || set == "" {
		return coded(BlockUnsupported, fmt.Errorf("nftables is not installed (%s), nor are both iptables and ipset, so no address can be blocked or unblocked here; %s, or ipset: sudo apt install ipset (Debian, Ubuntu) or sudo dnf install ipset (Rocky, Alma, RHEL)", nftPath, nftInstall))
	}
	out, err := fwRun(ctx, ipt, "-V")
	if v := strings.TrimSpace(string(out)); err != nil || !iptablesVersion.MatchString(v) {
		return coded(BlockUnsupported, fmt.Errorf("nftables is not installed and which iptables this is could not be told (%s -V: %v %s), so no address can be blocked or unblocked here; %s", ipt, err, firstLine(v, 200), nftInstall))
	}
	return nil
}

// LinuxBlockCheck is nil where block_ip can block on Linux: with nftables,
// or else with ipset (IPSetCheck says why not).
func LinuxBlockCheck() error {
	if NFTCheck() == nil {
		return nil
	}
	return IPSetCheck()
}

func ipsetFor(ip net.IP) string {
	if ip.To4() != nil {
		return ipset4
	}
	return ipset6
}

// ipsetSecs is ttl in whole seconds, at least 1: a timeout of 0 in an ipset
// set is an entry that never ends.
func ipsetSecs(ttl time.Duration) int {
	if s := int(ttl / time.Second); s >= 1 {
		return s
	}
	return 1
}

func fwErr(bin string, args []string, out []byte, err error) error {
	return fmt.Errorf("%s %s: %v %s", bin, strings.Join(args, " "), err, firstLine(strings.TrimSpace(string(out)), 200))
}

// ipsetEnsure makes the set for this family, the chain, its rule and the
// jump to it, each only when it is not there. If one step fails, what this
// call made is taken away again: nothing is left half made.
func ipsetEnsure(ctx context.Context, v6 bool) error {
	set, family, paths, name := ipset4, "inet", iptablesPaths, "iptables"
	if v6 {
		set, family, paths, name = ipset6, "inet6", ip6tablesPaths, "ip6tables"
	}
	ipt, ips := firstFile(paths), firstFile(ipsetPaths)
	if ipt == "" || ips == "" {
		return coded(BlockUnsupported, fmt.Errorf("%s or ipset is not installed, so no address of this family can be blocked here", name))
	}
	var undo [][]string // binary then arguments, in the order made
	fail := func(err error) error {
		uctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var left []string
		for i := len(undo) - 1; i >= 0; i-- {
			if out, uerr := fwRun(uctx, undo[i][0], undo[i][1:]...); uerr != nil {
				left = append(left, fwErr(undo[i][0], undo[i][1:], out, uerr).Error())
			}
		}
		if !hasNetRaw() {
			err = fmt.Errorf("%v; this process does not have CAP_NET_RAW, which iptables needs here: run `sudo shentu setup` again (it gives the bot service CAP_NET_RAW), then restart the bot", err)
		}
		if len(left) > 0 {
			return fmt.Errorf("%v; what was made for it could not all be taken away again: %s", err, strings.Join(left, "; "))
		}
		return err
	}
	step := func(check []string, make []string, bin string, back []string) error {
		if _, err := fwRun(ctx, bin, check...); err == nil {
			return nil
		}
		if out, err := fwRun(ctx, bin, make...); err != nil {
			return fwErr(bin, make, out, err)
		}
		undo = append(undo, append([]string{bin}, back...))
		return nil
	}
	if out, err := fwRun(ctx, ips, "list", "-terse", set); err == nil {
		// A set of that name with no timeout is not Shentu's, or its
		// entries would never end: refused, not used.
		if !strings.Contains(string(out), "timeout") || !strings.Contains(string(out), "hash:ip") {
			return fmt.Errorf("an ipset set named %s is there but is not a hash:ip set with timeouts, so it is not shentu's: refused (ipset list -terse %s)", set, set)
		}
	} else {
		mk := []string{"create", set, "hash:ip", "family", family, "timeout", "0"}
		if out, err := fwRun(ctx, ips, mk...); err != nil {
			return fwErr(ips, mk, out, err)
		}
		undo = append(undo, []string{ips, "destroy", set})
	}
	rule := []string{iptChain, "-m", "set", "--match-set", set, "src", "-j", "DROP"}
	for _, s := range []struct{ check, make, back []string }{
		{[]string{"-w", "-S", iptChain}, []string{"-w", "-N", iptChain}, []string{"-w", "-X", iptChain}},
		{append([]string{"-w", "-C"}, rule...), append([]string{"-w", "-A"}, rule...), append([]string{"-w", "-D"}, rule...)},
		{[]string{"-w", "-C", "INPUT", "-j", iptChain}, []string{"-w", "-I", "INPUT", "1", "-j", iptChain}, []string{"-w", "-D", "INPUT", "-j", iptChain}},
	} {
		if err := step(s.check, s.make, ipt, s.back); err != nil {
			return fail(err)
		}
	}
	return nil
}

// ipsetLeft is whether ip is in set, and its seconds left.
func ipsetLeft(ctx context.Context, set string, ip net.IP) (left int, in bool, err error) {
	ips := firstFile(ipsetPaths)
	out, err := fwRun(ctx, ips, "list", set)
	if err != nil {
		return 0, false, fwErr(ips, []string{"list", set}, out, err)
	}
	members := false
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "Members:") {
			members = true
			continue
		}
		f := strings.Fields(l)
		if !members || len(f) == 0 || !ip.Equal(net.ParseIP(f[0])) {
			continue
		}
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "timeout" {
				left, _ = strconv.Atoi(f[i+1])
			}
		}
		return left, true, nil
	}
	return 0, false, nil
}

// ipsetBlock adds ip to Shentu's set for ttl (a block already in place
// with longer left keeps it), reads it back, then cuts the connections
// already made with it, as nftBlock does.
func ipsetBlock(ctx context.Context, ip net.IP, ttl time.Duration) (map[string]any, error) {
	if err := ipsetEnsure(ctx, ip.To4() == nil); err != nil {
		var ce *codedError
		if !errors.As(err, &ce) {
			err = coded(BlockStateError, err)
		}
		return nil, err
	}
	set, ips, secs := ipsetFor(ip), firstFile(ipsetPaths), ipsetSecs(ttl)
	left, had, err := ipsetLeft(ctx, set, ip)
	if err != nil {
		return nil, coded(BlockStateError, err)
	}
	if !had || left < secs {
		add := []string{"add", "-exist", set, ip.String(), "timeout", strconv.Itoa(secs)}
		if out, err := fwRun(ctx, ips, add...); err != nil {
			return nil, coded(BlockStateError, fmt.Errorf("ipset did not block %s (%v)", ip, fwErr(ips, add, out, err)))
		}
	} else {
		secs = left
	}
	if _, in, err := ipsetLeft(ctx, set, ip); err != nil || !in {
		if err == nil {
			err = errors.New("it is not in the set read back")
		}
		why := "the block already in place stays"
		if !had {
			why = "it was removed again"
			uctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if out, uerr := fwRun(uctx, ips, "del", "-exist", set, ip.String()); uerr != nil {
				why = "removing it failed too (" + fwErr(ips, []string{"del", set, ip.String()}, out, uerr).Error() + "); its timeout still ends it"
			}
		}
		return nil, coded(BlockStateError, fmt.Errorf("ipset did not block %s (%v); %s", ip, err, why))
	}
	r := map[string]any{"blocked": ip.String(), "until": time.Now().Add(time.Duration(secs) * time.Second), "backend": "ipset", "ends": ipsetEnds,
		"set": set, "chain": iptChain, "undo": "unblock_ip " + ip.String(), "connections_cut": true}
	if why, err := ssKill(ctx, ip); err != nil {
		r["connections_cut"] = false
		r["connections_why"] = why
		r["connections"] = "blocked, but the TCP connections already made with it were not cut (" + err.Error() + "): they are paused while the block lasts and go on when it ends"
	} else {
		r["connections"] = "the TCP connections already made with it were cut"
	}
	return r, nil
}

// ipsetDelete takes ip out of Shentu's set: there says it was in it.
// Where ipset or the set is not there, it was not.
func ipsetDelete(ctx context.Context, ip net.IP) (there bool, err error) {
	ips, set := firstFile(ipsetPaths), ipsetFor(ip)
	if ips == "" {
		return false, nil
	}
	if _, err := fwRun(ctx, ips, "list", "-terse", set); err != nil {
		return false, nil
	}
	if _, in, err := ipsetLeft(ctx, set, ip); err != nil || !in {
		return false, err
	}
	del := []string{"del", set, ip.String()}
	if out, err := fwRun(ctx, ips, del...); err != nil {
		return true, fwErr(ips, del, out, err)
	}
	return true, nil
}

// hasNetRaw: this process holds CAP_NET_RAW (bit 13 of CapEff), or that
// cannot be read (then nothing is said of it). Tests replace it.
var hasNetRaw = func() bool {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return true
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "CapEff:"); ok {
			caps, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err != nil || caps&(1<<13) != 0
		}
	}
	return true
}
