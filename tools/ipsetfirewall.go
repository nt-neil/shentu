package tools

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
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

// fwRestore runs iptables-restore (or ip6tables-restore) with in on its
// standard input (tests replace it).
var fwRestore = func(ctx context.Context, bin, in string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(in)
	return cmd.CombinedOutput()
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

// ipsetMaxSecs is the longest timeout ipset takes ((UINT_MAX>>1)/1000,
// since ipset 6.12): about 596 hours, less than block_ip's 720.
const ipsetMaxSecs = 2147483

// ipsetTTL refuses a ttl longer than ipset takes (N-513-1): it is not cut
// short without saying.
func ipsetTTL(ttl time.Duration) error {
	if ipsetSecs(ttl) > ipsetMaxSecs {
		return fmt.Errorf("invalid ttl: %s is longer than a block with ipset can last (%d seconds, about 596 hours, where nftables is not installed); ask for 596h or less", ttl, ipsetMaxSecs)
	}
	return nil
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
// call made is taken away again: nothing is left half made. moved is set
// to what was done to INPUT's jumps, when anything was.
func ipsetEnsure(ctx context.Context, v6 bool, moved *string) error {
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
	switch out, err := fwRun(ctx, ips, "list", "-terse", set); {
	case err == nil:
		// A set of that name that is not a hash:ip set of this family with
		// timeouts is not Shentu's (or its entries would never end): refused,
		// before anything is added to it (S-513-1).
		if why := ipsetNotOurs(string(out), family); why != "" {
			return fmt.Errorf("an ipset set named %s is there but %s, so it is not shentu's: refused (ipset list -terse %s)", set, why, set)
		}
	case !ipsetMissing(out):
		return fwErr(ips, []string{"list", "-terse", set}, out, err)
	default:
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
	} {
		if err := step(s.check, s.make, ipt, s.back); err != nil {
			return fail(err)
		}
	}
	// The chain holds Shentu's rule and nothing else: another rule in it
	// (a RETURN or ACCEPT before the DROP) would let the packets through
	// (N-513-2).
	out, err := fwRun(ctx, ipt, "-w", "-S", iptChain)
	if err != nil {
		return fail(fwErr(ipt, []string{"-w", "-S", iptChain}, out, err))
	}
	want := "-A " + strings.Join(rule, " ")
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l = strings.TrimSpace(l); l != "" && l != "-N "+iptChain && l != want {
			return fail(fmt.Errorf("%s's chain %s holds a rule shentu did not make (%s), which could let blocked addresses through: refused; remove it, or the chain (%s -F %s)", name, iptChain, firstLine(l, 200), name, iptChain))
		}
	}
	// The jump is INPUT's first rule: one after an ACCEPT would block
	// nothing. Where it is not first, every jump of Shentu's is taken out
	// and one put back first, then read back (N-513-2).
	first, n, err := inputJumps(ctx, ipt)
	if err != nil {
		return fail(err)
	}
	// Two or more jumps with the first Shentu's (a move by number cut
	// short, S-525-2): the others are taken out the same way. Those not
	// taken out block nothing less: where the first is still Shentu's, the
	// block goes on and says so (S-525r2-1).
	if first && n > 1 {
		_, how, err := jumpFirst(ctx, ipt, first, n)
		*moved = name + ": " + how
		still, left, rerr := inputJumps(ctx, ipt)
		switch {
		case rerr != nil:
			return fail(rerr)
		case !still:
			return fail(fmt.Errorf("the jump to %s is no longer INPUT's first rule (taking out the extra ones: %v)", iptChain, err))
		case err != nil:
			*moved = fmt.Sprintf("%s: the extra jumps to %s below the first were not all taken out (%d left; the block works without that): %v", name, iptChain, left-1, err)
		}
	}
	if !first {
		inserted, how, err := jumpFirst(ctx, ipt, first, n)
		*moved = name + ": " + how
		if inserted && n == 0 {
			undo = append(undo, []string{ipt, "-w", "-D", "INPUT", "-j", iptChain})
		}
		if err == nil {
			if first, n, err = inputJumps(ctx, ipt); err == nil && (!first || n != 1) {
				err = fmt.Errorf("the jump to %s is not INPUT's first rule, and its only jump, after it was put there", iptChain)
			}
		}
		if err != nil {
			return fail(err)
		}
	}
	return nil
}

// jumpFirst makes the jump to Shentu's chain INPUT's first rule and its
// only jump (n are there; first: one of them is first). One iptables-restore
// --noflush transaction deletes the old ones by their content and inserts
// one first, committed together: packets never meet INPUT without the
// jump (N-513r2-1), and no rule number read before is trusted
// (S-513r3-1). By content alone, one command at a time, cannot do it: the
// jumps are all alike, so `iptables -D INPUT -j SHENTU` takes the first,
// the one just put there; telling them apart would need a match module
// (comment) the bot may not load. Where iptables-restore is not there or
// fails (it then changes nothing; 1.4's takes no -w), it is done by
// number: one inserted first (unless one is there: a clean-up that keeps
// failing would add one each time), then the others from the last up, each read
// again by its number (iptables -S INPUT <n>) just before it is deleted
// and left if it is no longer the jump. A moment is still left between
// that read and the delete in which another program may insert a rule
// above it: iptables has no delete-if-unchanged, so the rule deleted
// would then be the one moved down into that number. inserted: a jump
// was put in. how: what was done, for the block's result.
func jumpFirst(ctx context.Context, ipt string, first bool, n int) (inserted bool, how string, err error) {
	did := "the jump to " + iptChain + " moved first"
	switch {
	case first:
		did = "the extra jumps to " + iptChain + " below the first taken out"
	case n == 0:
		did = "the jump to " + iptChain + " added as INPUT's first rule"
	}
	why := ipt + "-restore is not installed"
	if rs := firstFile([]string{ipt + "-restore"}); rs != "" {
		in := "*filter\n" + strings.Repeat("-D INPUT -j "+iptChain+"\n", n) + "-I INPUT 1 -j " + iptChain + "\nCOMMIT\n"
		out, err := fwRestore(ctx, rs, in, "-w", "--noflush")
		if err == nil {
			return true, did + " in one iptables-restore transaction", nil
		}
		why = fwErr(rs, []string{"-w", "--noflush"}, out, err).Error()
	}
	// Said, not kept quiet: why it went by number (S-525-1).
	how = did + " by rule number, since " + why
	fail := func(inserted bool, err error) (bool, string, error) {
		return inserted, how, fmt.Errorf("%w (by rule number, since %s)", err, why)
	}
	ins := []string{"-w", "-I", "INPUT", "1", "-j", iptChain}
	if !first {
		if out, err := fwRun(ctx, ipt, ins...); err != nil {
			return fail(false, fwErr(ipt, ins, out, err))
		}
	}
	_, _, at, err := inputJumpsAt(ctx, ipt)
	if err != nil {
		return fail(!first, err)
	}
	for i := len(at) - 1; i > 0; i-- { // the topmost stays, whatever its number now
		k := strconv.Itoa(at[i])
		read := []string{"-w", "-S", "INPUT", k}
		out, err := fwRun(ctx, ipt, read...)
		if err != nil {
			return fail(!first, fwErr(ipt, read, out, err))
		}
		if l := strings.TrimSpace(string(out)); l != "-A INPUT -j "+iptChain {
			return fail(!first, fmt.Errorf("INPUT's rule %s changed while shentu moved its jump (it is now %s): nothing more was deleted", k, firstLine(l, 200)))
		}
		del := []string{"-w", "-D", "INPUT", k}
		if out, err := fwRun(ctx, ipt, del...); err != nil {
			return fail(!first, fwErr(ipt, del, out, err))
		}
	}
	return !first, how, nil
}

// ipsetMissing: ipset's answer says the set does not exist (any other
// failure, a missing permission say, is not taken for it).
func ipsetMissing(out []byte) bool {
	return strings.Contains(string(out), "does not exist")
}

// ipsetNotOurs is why ipset list -terse's out is not a hash:ip set of
// family with timeouts, "" when it is.
func ipsetNotOurs(out, family string) string {
	typ, fam, timeout := false, false, false
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if l == "Type: hash:ip" {
			typ = true
		}
		if h, ok := strings.CutPrefix(l, "Header:"); ok {
			f := strings.Fields(h)
			for i := range f {
				if f[i] == "family" && i+1 < len(f) && f[i+1] == family {
					fam = true
				}
				if f[i] == "timeout" {
					timeout = true
				}
			}
		}
	}
	switch {
	case !typ:
		return "is not of type hash:ip"
	case !fam:
		return "is not of family " + family
	case !timeout:
		return "has no timeouts"
	}
	return ""
}

// inputJumps reads INPUT: whether its first rule is the jump to Shentu's
// chain, and how many such jumps it has.
func inputJumps(ctx context.Context, ipt string) (first bool, n int, err error) {
	first, n, _, err = inputJumpsAt(ctx, ipt)
	return first, n, err
}

// inputJumpsAt is inputJumps, with the rule numbers of the jumps.
func inputJumpsAt(ctx context.Context, ipt string) (first bool, n int, at []int, err error) {
	out, err := fwRun(ctx, ipt, "-w", "-S", "INPUT")
	if err != nil {
		return false, 0, nil, fwErr(ipt, []string{"-w", "-S", "INPUT"}, out, err)
	}
	k := 0
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "-A INPUT ") {
			continue
		}
		k++
		if l == "-A INPUT -j "+iptChain {
			n++
			at = append(at, k)
			if k == 1 {
				first = true
			}
		}
	}
	return first, n, at, nil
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
	if err := ipsetTTL(ttl); err != nil {
		return nil, err
	}
	var moved string // what was done to INPUT's jumps
	if err := ipsetEnsure(ctx, ip.To4() == nil, &moved); err != nil {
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
	if moved != "" {
		r["jump"] = moved
	}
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
	if out, err := fwRun(ctx, ips, "list", "-terse", set); err != nil {
		if ipsetMissing(out) {
			return false, nil
		}
		return false, fwErr(ips, []string{"list", "-terse", set}, out, err) // not "not in the set" (S-513-2)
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

// IPSetRemove takes away what block_ip made with ipset, for `shentu
// service uninstall`: the jumps to SHENTU in INPUT, the chain, and the
// sets, for IPv4 and IPv6. lifted is how many blocks the sets still held:
// they end now. What is not Shentu's alone is left as it is and said: a
// chain holding another rule, or a set of that name of another kind.
func IPSetRemove(ctx context.Context) (lifted int, err error) {
	ips := firstFile(ipsetPaths)
	var errs []error
	for _, v := range []struct {
		paths       []string
		set, family string
	}{
		{iptablesPaths, ipset4, "inet"}, {ip6tablesPaths, ipset6, "inet6"},
	} {
		if ipt := firstFile(v.paths); ipt != "" {
			if err := iptRemove(ctx, ipt, v.set); err != nil {
				errs = append(errs, err) // the set stays: the chain may still name it
				continue
			}
		}
		if ips == "" {
			continue
		}
		out, err := fwRun(ctx, ips, "list", v.set)
		if err != nil {
			if !ipsetMissing(out) {
				errs = append(errs, fwErr(ips, []string{"list", v.set}, out, err))
			}
			continue
		}
		if why := ipsetNotOurs(string(out), v.family); why != "" {
			errs = append(errs, fmt.Errorf("the ipset set %s %s, so it is not shentu's: left as it is", v.set, why))
			continue
		}
		n, members := 0, false
		for _, l := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(l, "Members:") {
				members = true
			} else if members && strings.TrimSpace(l) != "" {
				n++
			}
		}
		if out, err := fwRun(ctx, ips, "destroy", v.set); err != nil {
			errs = append(errs, fwErr(ips, []string{"destroy", v.set}, out, err))
			continue
		}
		lifted += n
	}
	return lifted, errors.Join(errs...)
}

// iptRemove takes Shentu's jumps out of INPUT, then its chain, which must
// hold Shentu's rule alone.
func iptRemove(ctx context.Context, ipt, set string) error {
	out, err := fwRun(ctx, ipt, "-w", "-S", iptChain)
	if err != nil {
		if strings.Contains(string(out), "No chain/target/match by that name") {
			return nil
		}
		return fwErr(ipt, []string{"-w", "-S", iptChain}, out, err)
	}
	want := "-A " + iptChain + " -m set --match-set " + set + " src -j DROP"
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l = strings.TrimSpace(l); l != "" && l != "-N "+iptChain && l != want {
			return fmt.Errorf("%s's chain %s holds a rule shentu did not make (%s): it and its jumps are left as they are", filepath.Base(ipt), iptChain, firstLine(l, 200))
		}
	}
	_, n, err := inputJumps(ctx, ipt)
	if err != nil {
		return err
	}
	for i := 0; i < n; i++ {
		del := []string{"-w", "-D", "INPUT", "-j", iptChain}
		if out, err := fwRun(ctx, ipt, del...); err != nil {
			return fwErr(ipt, del, out, err)
		}
	}
	for _, a := range [][]string{{"-w", "-F", iptChain}, {"-w", "-X", iptChain}} {
		if out, err := fwRun(ctx, ipt, a...); err != nil {
			return fwErr(ipt, a, out, err)
		}
	}
	return nil
}
