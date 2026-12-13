package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/nt-neil/shentu/hostenv"
)

// All blocks live in their own nftables table, so shentu never touches the
// administrator's own rules and `nft delete table inet shentu` removes everything.
const nftTable = "shentu"

const nftSetup = `table inet shentu {
	set block4 { type ipv4_addr; flags timeout; }
	set block6 { type ipv6_addr; flags timeout; }
	chain input {
		type filter hook input priority -10; policy accept;
		ip saddr @block4 drop
		ip6 saddr @block6 drop
	}
}
`

type ipArgs struct {
	IP     string `json:"ip"`
	TTL    string `json:"ttl"`
	Reason string `json:"reason"`
	// OverrideUnverified blocks an IP whose SSH login events come only from
	// text logs (verified=false), which anyone on the host can write to. Set
	// only after the operator has checked those logs; the preview shows it.
	OverrideUnverified bool `json:"override_unverified"`
}

// RemoteRefused says why a control tool call from a chat channel (env.Remote)
// is refused before it is shown for confirmation; nil when it is not. A
// remote request cannot override the login gate, at any interaction level:
// the operator checks the logs on the server and blocks with shentu chat.
func RemoteRefused(env *Env, name string, args json.RawMessage) error {
	if env == nil || !env.Remote || name != "block_ip" {
		return nil
	}
	var a ipArgs
	if decode(args, &a) == nil && !a.OverrideUnverified {
		return nil
	}
	return errors.New("override_unverified is not accepted from a chat channel: check the logs on the server and block it there with shentu chat")
}

// loginSummary is SSHSummary, textLogins counts ip's SSH login events in
// the text auth logs alone, and sshdJournal the journal lines sshd itself
// wrote about ip (tests replace all three).
var (
	sshdJournal = func(ctx context.Context, since, until time.Time, ip string) (SSHSource, error) {
		return hostenv.SSHDJournalLines(ctx, hostSource(), since, until, ip)
	}
	loginSummary = SSHSummary
	textLogins   = func(env *Env, ip string) (n int, files, unread []string) {
		// Whatever a line's time says: a forged line may be dated before any
		// window, and ssh_logins could have been asked about it. Each log
		// path is read on its own, to name the files the events are in.
		for _, p := range env.LogPaths {
			c := hostenv.NewSSHLogins(time.Time{}, time.Now(), ip)
			read, un := linux.ScanTextAuthLogs(hostSource(), []string{p}, time.Time{}, c.Add)
			unread = append(unread, un...)
			list, _ := hostenv.MaxLogins(c)
			k := 0
			for _, s := range list {
				k += s.Failed + s.InvalidUser + s.Accepted
			}
			if k > 0 {
				n += k
				files = append(files, read...)
			}
		}
		return n, files, unread
	}
)

// block_ip looks for the IP's SSH logins over the last day first, and over
// loginGateWindow (as long as the longest block, since ssh_logins may have
// been asked about any span before it) only when the day has none: a month
// of journald may take past its timeout, which would leave the logins
// unverified and the operator overriding for nothing.
const (
	loginGateFirst  = 24 * time.Hour
	loginGateWindow = 720 * time.Hour
)

// loginGate refuses to block ip when its SSH login events may be forged:
// events for it in the text logs (which anyone on the host can write sshd
// lines to) that journald does not confirm with events of its own, a summary
// that is unverified and has some, or a summary that could not be read in
// full. The text logs are read whatever journald holds, since ssh_logins may
// have read them for a shorter span in which journald was empty. override
// lets the operator, having checked the logs, go ahead. An IP with no login
// events anywhere is not blocked for its logins: the gate does not apply.
func loginGate(ctx context.Context, env *Env, ip net.IP, override bool) error {
	if override {
		return nil
	}
	_, err := loginCheck(ctx, env, ip)
	return err
}

// HostGOOS is the platform block_ip runs on; tests swap it.
var HostGOOS = runtime.GOOS

// blockUnsupported refuses block_ip where it has no firewall to use:
// before any check, so a system does not read its logs to refuse.
func blockUnsupported() error {
	if SupportedOn("block_ip", HostGOOS) {
		return nil
	}
	return coded(BlockUnsupported, fmt.Errorf("block_ip is not supported on %s: it blocks with nftables (or else ipset) on Linux, Windows Firewall on Windows and pf on macOS, FreeBSD and OpenBSD", HostGOOS))
}

// blockReady is blockUnsupported, on Linux LinuxBlockCheck (nftables, or
// else ipset; refused, saying what to install, where neither can block) and on macOS PFCheck (refused, saying
// how to turn it on, where pf is off).
func blockReady() error {
	if err := blockUnsupported(); err != nil {
		return err
	}
	switch HostGOOS {
	case "linux":
		return LinuxBlockCheck()
	case "darwin", "freebsd", "openbsd":
		return PFCheck()
	}
	return nil
}

// NFTCheck refuses when nftPath is not there (Ubuntu 20.04 ships without
// nftables). Tests that block through a stub replace it.
var NFTCheck = func() error {
	if _, err := os.Stat(nftPath); err != nil {
		return coded(BlockUnsupported, fmt.Errorf("nftables is not installed (%s: %s), so no address can be blocked or unblocked here; install it: sudo apt install nftables (Debian, Ubuntu) or sudo dnf install nftables (Rocky, Alma, RHEL)", nftPath, errText(err)))
	}
	return nil
}

// loginMemoTTL is how long a read-only check (RemoteBlockCheck: the dispatch
// archive, the proposal buttons, a chat channel's precheck) reuses
// loginCheck's answer for the same address, so one dispatch reads up to a
// month of logs once per address rather than once per check. block_ip's Run
// always reads again. An answer cut short by its context is not kept. (A
// var: the tests, which swap the readers, set it to 0.)
var loginMemoTTL = 2 * time.Minute

type loginMemoKey struct{}

type loginMemoEntry struct {
	at       time.Time
	verified bool
	err      error
}

var (
	loginMemoMu sync.Mutex
	loginMemo   = map[string]loginMemoEntry{}
	memoNow     = time.Now // tests move the clock
)

func withLoginMemo(ctx context.Context) context.Context {
	return context.WithValue(ctx, loginMemoKey{}, true)
}

// loginCheck is loginGate's check: an error refuses; verified says the IP
// has SSH login events journald itself confirms (nil and not verified: it
// has none anywhere). Under withLoginMemo a recent answer for the same
// address and log paths is reused; a check its context cut short refuses
// with BlockTimeout.
func loginCheck(ctx context.Context, env *Env, ip net.IP) (verified bool, err error) {
	memo := ctx.Value(loginMemoKey{}) != nil
	var paths []string
	if env != nil {
		paths = env.LogPaths
	}
	// The key is the address and the log paths only. That holds because one
	// process has one setting: what else decides the answer (the journal
	// read, its caps, env.Remote) is the same for every check in it. A key
	// that comes to vary with more of these (an index, other caps, Remote)
	// must take them in too, or one setting's answer is given to another.
	key := hostenv.CanonicalIP(ip.String()) + "\x00" + strings.Join(paths, "\x00")
	if memo {
		loginMemoMu.Lock()
		e, ok := loginMemo[key]
		loginMemoMu.Unlock()
		if age := memoNow().Sub(e.at); ok && age >= 0 && age < loginMemoTTL {
			return e.verified, e.err
		}
	}
	verified, err = loginCheckRead(ctx, env, ip)
	if ctx.Err() != nil {
		if err != nil {
			err = coded(BlockTimeout, fmt.Errorf("refusing to block %s: the check of its SSH logins ran out of time (%v); ask again later, or check it on the server", ip, err))
		}
		return verified, err
	}
	if memo && loginMemoTTL > 0 {
		now := memoNow()
		loginMemoMu.Lock()
		for k, e := range loginMemo {
			if now.Sub(e.at) >= loginMemoTTL || now.Before(e.at) {
				delete(loginMemo, k)
			}
		}
		loginMemo[key] = loginMemoEntry{at: now, verified: verified, err: err}
		loginMemoMu.Unlock()
	}
	return verified, err
}

// loginCheckRead is loginCheck's read of the logs: from the login index
// when it answers (loginindex.go), else by reading the whole window.
func loginCheckRead(ctx context.Context, env *Env, ip net.IP) (verified bool, err error) {
	want := hostenv.CanonicalIP(ip.String())
	x, err := updateLoginIndex(ctx)
	switch {
	case err == nil:
		seen, err := x.indexedLogins(ip, indexNow())
		if errors.Is(err, errIndexDoesNotCover) {
			break
		}
		if err != nil || seen {
			return err == nil, err // seen, and sshd itself wrote every event in the window
		}
		return textLoginCheck(env, ip, want, false, "journald")
	case !errors.Is(err, errNoLoginIndex) && ctx.Err() != nil: // the index read on as far as it could in the time: the next check goes on
		return false, coded(BlockTimeout, fmt.Errorf("refusing to block %s: its SSH logins could not be read in time (%v)", ip, err))
	}
	var r map[string]any
	seen, complete := false, false
	var summarySince, summaryUntil time.Time // the window the summary last read
	for _, back := range []time.Duration{loginGateFirst, loginGateWindow} {
		var err error
		summarySince = time.Now().Add(-back)
		if r, err = loginSummary(ctx, env, summarySince, want); err != nil {
			return false, coded(BlockStateError, fmt.Errorf("refusing to block %s: its SSH logins could not be read to check whether they are real (%v); if the block rests on other evidence, ask again with override_unverified", ip, err))
		}
		// The summary read up to now (journald without --until): the
		// confirming read must cover all it may have counted, an attack
		// still going on included.
		summaryUntil = time.Now()
		sources, _ := r["sources"].([]SSHSource)
		seen = false
		for _, s := range sources {
			if hostenv.CanonicalIP(s.IP) == want && s.Failed+s.InvalidUser+s.Accepted > 0 {
				seen = true
			}
		}
		// SSHSummary reports a log it could not read in r, not as an error.
		complete, _ = r["complete"].(bool)
		if e, _ := r["error"].(string); e != "" {
			complete = false
		}
		if seen || !complete {
			break // the day already tells, or cannot tell
		}
	}
	verified, _ = r["verified"].(bool)
	if !complete {
		why := fmt.Sprint(r["source"])
		if e, _ := r["error"].(string); e != "" {
			why += ": " + e
		}
		return false, coded(BlockStateError, fmt.Errorf("refusing to block %s: its SSH logins could not be read in full (%s), so forged ones cannot be ruled out; check the logs as root and, if they are real, ask again with override_unverified", ip, why))
	}
	if seen && verified && HostGOOS == "windows" {
		return true, nil // only the system (LSA) writes the Security log
	}
	if seen && verified && HostGOOS == "darwin" {
		return true, nil // the unified log names the process that logged: only root's sshd is counted
	}
	if seen && verified {
		// journald has the IP's logins in sshd's units; a user's shell left
		// in that cgroup (no pam_systemd) can write sshd lines with logger,
		// so they count only when sshd itself wrote them (_COMM, _UID).
		// Every event the summary counted must be sshd's own, kind by
		// kind, over the very window the summary read (later events
		// cannot make up for forged ones).
		var claimed SSHSource
		sources, _ := r["sources"].([]SSHSource)
		for _, s := range sources {
			if hostenv.CanonicalIP(s.IP) == want {
				claimed.Failed, claimed.InvalidUser, claimed.Accepted = claimed.Failed+s.Failed, claimed.InvalidUser+s.InvalidUser, claimed.Accepted+s.Accepted
			}
		}
		own, err := sshdJournal(ctx, summarySince, summaryUntil, want)
		if err != nil {
			return false, coded(BlockStateError, fmt.Errorf("refusing to block %s: whether its SSH login events in journald were written by sshd itself could not be checked (%v); check them as root and, if they are real, ask again with override_unverified", ip, err))
		}
		if own.Failed < claimed.Failed || own.InvalidUser < claimed.InvalidUser || own.Accepted < claimed.Accepted {
			return false, coded(BlockUnverified, fmt.Errorf("refusing to block %s: of its SSH login events in journald (failed %d, invalid user %d, accepted %d), sshd itself wrote failed %d, invalid user %d, accepted %d (the others came from another program in sshd's unit, e.g. logger), so they may be forged; check them as root and, if they are real, ask again with override_unverified",
				ip, claimed.Failed, claimed.InvalidUser, claimed.Accepted, own.Failed, own.InvalidUser, own.Accepted))
		}
		return true, nil // sshd itself logged the IP: the text logs need not be read
	}
	if HostGOOS == "windows" {
		return false, nil // the Security log is all there is: no text logs
	}
	return textLoginCheck(env, ip, want, seen, fmt.Sprint(r["source"]))
}

// textLoginCheck is the check of the text auth logs, when journald does not
// show sshd itself logging ip: seen says the logins read had events for it
// (unverified ones), source what they were read from.
func textLoginCheck(env *Env, ip net.IP, want string, seen bool, source string) (verified bool, err error) {
	text, files, unread := textLogins(env, want)
	switch {
	case len(unread) > 0:
		return false, coded(BlockStateError, fmt.Errorf("refusing to block %s: the text auth logs could not all be read (%s), so forged SSH logins in them cannot be ruled out; check them as root and, if the block is right, ask again with override_unverified", ip, strings.Join(unread, ", ")))
	case seen, text > 0: // seen here means unverified
		// Name the text logs the events are in, not the summary's source
		// (that is "journald" when journald had other sshd entries).
		where := strings.Join(files, ", ")
		if where == "" {
			where = source
		}
		return false, coded(BlockUnverified, fmt.Errorf("refusing to block %s: its SSH login events come from text logs (%s), which anyone on this host can write to, so they may be forged; check them (journalctl -u ssh, the IP's other traffic) and, if they are real, ask again with override_unverified", ip, where))
	}
	return false, nil
}

var blockIP = Tool{
	Name:        "block_ip",
	Description: "Block all inbound traffic from one IP address, for a limited time (nftables on Linux, or where nftables is not installed an ipset set with iptables, which the kernel also ends on time, refused where firewalld runs or ipset is not installed; on Windows a Windows Firewall rule in the Shentu group, with a one-time scheduled task that removes it; on macOS pf, in the anchor com.apple/shentu, and on FreeBSD and OpenBSD pf, in the anchor shentu, removed by the patrol up to 30 minutes after the end). Requires the operator to confirm. Refuses loopback, this server's own addresses, its default gateway and DNS servers, and the IPs of current SSH sessions (and RDP sessions on Windows). On Windows the SSH login evidence is the Security log (logons 4624 and 4625). An IP attack detection saw is blocked only for a verified L2 or L3 group of its own (not an overflow summary); one seen only from unverified sources needs override_unverified, from the server's terminal only. Any other IP is refused when its SSH login events are only in text logs anyone here can write to, or could not be read in full (override_unverified likewise). From a chat channel (Telegram) only an IP with verified evidence is blocked: a verified L2 or L3 group listing it, or SSH login events sshd itself logged; any other is refused, for the operator on the server. On the server, that check covers SSH login evidence only: a block based on other logs (log_search over syslog, nginx) is not checked, so say where the evidence came from; from a chat channel such a block is refused.",
	Control:     true,
	Params: schema(`{"type":"object","required":["ip","reason"],"properties":{
		"ip":{"type":"string","description":"single IPv4 or IPv6 address"},
		"ttl":{"type":"string","description":"how long, e.g. 1h, 24h, 168h (default 24h, max 720h)"},
		"reason":{"type":"string","description":"why, shown to the operator"},
		"override_unverified":{"type":"boolean","description":"block even though the IP's SSH login events come only from text logs (verified=false); only after the operator has checked those logs"}}}`),
	Preview: func(args json.RawMessage) (string, error) {
		if err := blockReady(); err != nil {
			return "", err
		}
		a, ip, ttl, err := checkBlock(args)
		if err != nil {
			return "", err
		}
		// The reason is free text: with its line breaks taken out it stays
		// on the command's line, after the end, and adds no lines that read
		// as another command or another end.
		reason := oneLine(a.Reason)
		// one line: then ss -K cuts the TCP connections already made with it
		s := fmt.Sprintf("nft add element inet %s %s { %s timeout %ds }; ss -K dst %s   # %s", nftTable, setFor(ip), ip, int(ttl.Seconds()), ssDst(ip), reason)
		if HostGOOS == "linux" && NFTCheck() != nil {
			if err := ipsetTTL(ttl); err != nil {
				return "", err
			}
			s = fmt.Sprintf("ipset add -exist %s %s timeout %d; ss -K dst %s   # %s\n# %s", ipsetFor(ip), ip, ipsetSecs(ttl), ssDst(ip), reason, ipsetEnds)
		}
		switch HostGOOS {
		case "windows":
			id := winRuleID(ip)
			s = fmt.Sprintf("New-NetFirewallRule -Name %s -Group %s -Direction Inbound -Action Block -RemoteAddress %s -Profile Any   # for %s: %s\n# the one-time task %s%s removes it then", id, winFwGroup, ip, ttl, reason, winTaskPath, id)
		case "darwin", "freebsd", "openbsd":
			s = fmt.Sprintf("pfctl -a %s -t %s -T add %s   # for %s: %s\n# %s", pfAnchor(), pfTable(ip), ip, ttl, reason, pfLate)
		}
		if a.OverrideUnverified {
			s += "\n# override_unverified: blocks even if this IP's SSH logins come only from text logs anyone here can write to; confirm only if you checked them"
		}
		return s, nil
	},
	Run: func(ctx context.Context, env *Env, args json.RawMessage) (any, error) {
		if err := RemoteRefused(env, "block_ip", args); err != nil {
			return nil, err
		}
		if err := blockReady(); err != nil {
			return nil, err
		}
		a, ip, ttl, err := checkBlock(args)
		if err != nil {
			return nil, err
		}
		if err := blockGate(ctx, env, ip, a.OverrideUnverified); err != nil {
			return nil, err
		}
		// a remote request is refused past [tools] block_max_per_hour /
		// block_max_per_day; whether it is remote is the caller's to say
		// (env.Remote), never read from the arguments. Every block made is
		// counted, after it is made.
		if env.Remote {
			blockRateRemote.Lock()
			defer blockRateRemote.Unlock()
			if err := blockRateCheck(ctx, ip, time.Now()); err != nil {
				return nil, err
			}
		}
		res, err := blockOn(ctx, ip, ttl)
		if err != nil {
			return nil, err
		}
		if warn := blockRateCount(ctx, ip, time.Now()); warn != "" {
			if m, ok := res.(map[string]any); ok {
				m["block_count"] = warn
			}
		}
		return res, nil
	},
}

// blockOn blocks ip for ttl with this platform's firewall.
func blockOn(ctx context.Context, ip net.IP, ttl time.Duration) (any, error) {
	switch HostGOOS {
	case "windows":
		return winBlock(ctx, ip, ttl)
	case "darwin", "freebsd", "openbsd":
		return pfBlock(ctx, ip, ttl)
	}
	if NFTCheck() != nil {
		return ipsetBlock(ctx, ip, ttl)
	}
	return nftBlock(ctx, ip, ttl)
}

// nftBlock adds ip to Shentu's nft set, then cuts the TCP connections
// already made with it. nft drops its packets from then on, but a
// connection made before is only paused: it goes on when the block ends
// (24 hours by default; an idle SSH session has nothing to time out), and
// deleting its conntrack entry changes nothing, the next packet makes a
// new one (t1, .agent-team probes plat-t1-conntrack, Ubuntu 24.04 and
// 22.04). ss -K ends it at once, an RST to the peer; read back after, as
// a kernel without SOCK_DESTROY kills nothing and ss says so only on
// stderr.
func nftBlock(ctx context.Context, ip net.IP, ttl time.Duration) (any, error) {
	if err := ensureTable(ctx); err != nil {
		return nil, err
	}
	elem := fmt.Sprintf("{ %s timeout %ds }", ip, int(ttl.Seconds()))
	if err := nft(ctx, "add", "element", "inet", nftTable, setFor(ip), elem); err != nil {
		return nil, err
	}
	r := map[string]any{"blocked": ip.String(), "until": time.Now().Add(ttl), "backend": "nftables", "ends": "the kernel removes it at until (an nftables timeout), on time",
		"undo": "unblock_ip " + ip.String(), "connections_cut": true}
	if why, err := ssKill(ctx, ip); err != nil {
		r["connections_cut"] = false
		r["connections_why"] = why // for the Telegram reply (S-412-1)
		r["connections"] = "blocked, but the TCP connections already made with it were not cut (" + err.Error() + "): they are paused while the block lasts and go on when it ends"
	} else {
		r["connections"] = "the TCP connections already made with it were cut"
	}
	return r, nil
}

// ssPaths are where iproute2's ss is (Debian, Ubuntu: /usr/bin; Rocky,
// Alma: /usr/sbin); never looked up on PATH.
var ssPaths = []string{"/usr/bin/ss", "/usr/sbin/ss", "/bin/ss", "/sbin/ss"}

// Why ssKill could not say the connections were cut.
const (
	CutNoSS      = "no_ss"      // ss (iproute2) is not installed
	CutUnread    = "unread"     // ss could not list them after
	CutStillOpen = "still_open" // some still open after ss -K: a kernel without SOCK_DESTROY
)

// ssDst is ip as ss's dst filter takes it: an IPv6 address in brackets,
// or ss reads its last ":N" as a port, another address (B-412-1; run
// 47974010620: plain lists and cuts none on iproute2 ss200127 to 6.2).
func ssDst(ip net.IP) string {
	if ip.To4() != nil {
		return ip.String()
	}
	return "[" + ip.String() + "]"
}

// ssKill ends this host's TCP connections with ip (ss -K) and reads them
// back: nil only when none is left; else why (CutNoSS, CutUnread,
// CutStillOpen) and the error.
func ssKill(ctx context.Context, ip net.IP) (string, error) {
	ss := ""
	for _, p := range ssPaths {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			ss = p
			break
		}
	}
	if ss == "" {
		return CutNoSS, errors.New("ss (iproute2) not found")
	}
	exec.CommandContext(ctx, ss, "-K", "dst", ssDst(ip)).Run() // its answer is read back below
	out, err := exec.CommandContext(ctx, ss, "-tn", "dst", ssDst(ip)).Output()
	if err != nil {
		return CutUnread, fmt.Errorf("ss could not list them after: %v", err)
	}
	left := 0
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] != "State" {
			left++
		}
	}
	if left > 0 {
		return CutStillOpen, fmt.Errorf("%d still open after ss -K (a kernel without SOCK_DESTROY?)", left)
	}
	return "", nil
}

var unblockIP = Tool{
	Name:        "unblock_ip",
	Description: "Remove an IP address that block_ip blocked. Requires the operator to confirm.",
	Control:     true,
	Params: schema(`{"type":"object","required":["ip"],"properties":{
		"ip":{"type":"string"}}}`),
	Preview: func(args json.RawMessage) (string, error) {
		var a ipArgs
		if err := decode(args, &a); err != nil {
			return "", err
		}
		ip := net.ParseIP(a.IP)
		if ip == nil {
			return "", errors.New("not an IP address: " + a.IP)
		}
		if HostGOOS == "windows" {
			id := winRuleID(ip)
			return fmt.Sprintf("Remove-NetFirewallRule -Name %s   # only if it is in the %s group; its task %s%s is removed too", id, winFwGroup, winTaskPath, id), nil
		}
		if err := blockReady(); err != nil {
			return "", err
		}
		if HostGOOS == "darwin" || pfBSD() {
			return fmt.Sprintf("pfctl -a %s -t %s -T delete %s", pfAnchor(), pfTable(ip), ip), nil
		}
		if NFTCheck() != nil {
			return fmt.Sprintf("ipset del %s %s", ipsetFor(ip), ip), nil
		}
		return fmt.Sprintf("nft delete element inet %s %s { %s }", nftTable, setFor(ip), ip), nil
	},
	Run: func(ctx context.Context, env *Env, args json.RawMessage) (any, error) {
		var a ipArgs
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		ip := net.ParseIP(a.IP)
		if ip == nil {
			return nil, errors.New("not an IP address: " + a.IP)
		}
		if HostGOOS == "windows" {
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			return winUnblock(ctx, ip)
		}
		if err := blockReady(); err != nil {
			return nil, err
		}
		if HostGOOS == "darwin" || pfBSD() {
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			return pfUnblock(ctx, ip)
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		// Shentu's ipset set too, where there is one: a block made before
		// nftables was installed is taken away as well.
		inSet, err := ipsetDelete(ctx, ip)
		if NFTCheck() != nil {
			if err == nil && !inSet {
				err = fmt.Errorf("%s is not in shentu's ipset set %s", ip, ipsetFor(ip))
			}
			if err != nil {
				return nil, err
			}
			return map[string]any{"unblocked": ip.String()}, nil
		}
		if nerr := nft(ctx, "delete", "element", "inet", nftTable, setFor(ip), "{ "+ip.String()+" }"); nerr != nil && !inSet {
			if err != nil {
				nerr = fmt.Errorf("%v; and shentu's ipset set could not be read (%v)", nerr, err)
			}
			return nil, nerr
		}
		return map[string]any{"unblocked": ip.String()}, nil
	},
}

// adminNets are [tools] admin_networks (SetAdminNetworks): block_ip never
// blocks an address in them, on any system.
var (
	adminNetsMu sync.RWMutex
	adminNets   []netip.Prefix
)

// SetAdminNetworks sets the networks block_ip never blocks, from the
// configuration: each a CIDR or a single address. One that does not parse
// is an error, and nothing is set.
func SetAdminNetworks(list []string) error {
	var ps []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil || a.Zone() != "" {
				return fmt.Errorf("%q is not a network (203.0.113.0/24) or an address", s)
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return fmt.Errorf("%q is an IPv4-mapped network shorter than /96, which is not one IPv4 network; write the IPv4 network (198.51.100.0/24)", s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		ps = append(ps, p.Masked())
	}
	adminNetsMu.Lock()
	adminNets = ps
	adminNetsMu.Unlock()
	return nil
}

// AdminNetworkWarnings: entries SetAdminNetworks takes that cover a whole
// address family (0.0.0.0/0, ::/0), so no address of it can be blocked.
// Loading warns, it does not refuse. ::/0 does not cover IPv4; an
// IPv4-mapped network is judged as the IPv4 network it is read as.
func AdminNetworkWarnings(list []string) []string {
	var w []string
	for _, s := range list {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 { // as SetAdminNetworks reads it: ::ffff:0:0/96 is 0.0.0.0/0
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if p.Bits() != 0 {
			continue
		}
		fam, other := "IPv4", "IPv6"
		if p.Addr().Is6() {
			fam, other = "IPv6", "IPv4"
		}
		w = append(w, fmt.Sprintf("%q covers every %s address, so block_ip will refuse every %s address (it does not cover %s)", strings.TrimSpace(s), fam, fam, other))
	}
	return w
}

// inAdminNets is the admin network that holds ip, if any.
func inAdminNets(ip net.IP) (netip.Prefix, bool) {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	adminNetsMu.RLock()
	defer adminNetsMu.RUnlock()
	for _, p := range adminNets {
		if p.Contains(a) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// checkBlock validates block_ip arguments, including the self-lockout guards.
func checkBlock(args json.RawMessage) (ipArgs, net.IP, time.Duration, error) {
	var a ipArgs
	if err := decode(args, &a); err != nil {
		return a, nil, 0, err
	}
	ip := net.ParseIP(strings.TrimSpace(a.IP))
	if ip == nil {
		return a, nil, 0, coded(BlockNotCanonical, errors.New("not a single IP address (ranges are not allowed): "+a.IP))
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return a, nil, 0, coded(BlockInternal, errors.New("refusing to block a loopback, unspecified, multicast or link-local address"))
	}
	if ownAddrs()[ip.String()] {
		return a, nil, 0, coded(BlockInternal, errors.New("refusing to block one of this server's own addresses"))
	}
	if p, ok := inAdminNets(ip); ok {
		return a, nil, 0, coded(BlockLockout, fmt.Errorf("refusing to block %s: it is in [tools] admin_networks (%s), the networks this server is managed from", ip, p))
	}
	infra, err := infraAddrs(hostSource())
	switch HostGOOS {
	case "windows":
		infra, err = winInfra()
	case "darwin", "freebsd", "openbsd":
		infra, err = pfInfra()
	}
	if err != nil && HostGOOS != "linux" {
		err = fmt.Errorf("the default gateways and DNS servers could not be read (%s)", errText(err))
	}
	if err != nil {
		return a, nil, 0, coded(BlockStateError, errors.New("refusing to block: "+err.Error()+"; the IP may be this server's gateway or DNS server"))
	}
	if infra[ip.String()] {
		return a, nil, 0, coded(BlockLockout, errors.New("refusing to block this server's default gateway or DNS server"))
	}
	peers, err := SSHPeers()
	session := "an active SSH session"
	switch HostGOOS {
	case "windows":
		peers, err = winSessionPeers()
		session = "an active SSH, RDP or WinRM session"
	case "darwin":
		peers, err = pfPeers()
		session = "an active SSH, Screen Sharing or Remote Management session"
		if err != nil {
			err = fmt.Errorf("the established connections could not be read (%s), so active SSH, Screen Sharing and Remote Management sessions are not known", errText(err))
		} else if c := os.Getenv("SSH_CLIENT"); c != "" {
			peers[strings.Fields(c)[0]] = true
		}
	case "freebsd", "openbsd":
		peers, err = pfPeers()
		if err != nil {
			err = fmt.Errorf("the established connections could not be read (%s), so active SSH sessions are not known", errText(err))
		} else if c := os.Getenv("SSH_CLIENT"); c != "" {
			peers[strings.Fields(c)[0]] = true
		}
	}
	if err != nil {
		return a, nil, 0, coded(BlockStateError, errors.New("refusing to block: "+err.Error()+"; the IP may be the operator's"))
	}
	if peers[ip.String()] {
		return a, nil, 0, coded(BlockLockout, errors.New("refusing to block an IP with "+session+" to this server (it may be the operator)"))
	}
	ttl := 24 * time.Hour
	if a.TTL != "" {
		d, err := time.ParseDuration(a.TTL)
		if err != nil || d <= 0 {
			return a, nil, 0, errors.New("invalid ttl: " + a.TTL)
		}
		ttl = d
	}
	if ttl > 720*time.Hour {
		ttl = 720 * time.Hour
	}
	if HostGOOS == "windows" && ttl < time.Minute {
		return a, nil, 0, errors.New("invalid ttl: " + a.TTL + "; on Windows a block lasts at least 1m (its task, which ends it, must not be due before it is made)")
	}
	return a, ip, ttl, nil
}

func setFor(ip net.IP) string {
	if ip.To4() != nil {
		return "block4"
	}
	return "block6"
}

func ownAddrs() map[string]bool {
	m := map[string]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			m[normIP(n.IP)] = true
		}
	}
	return m
}

// infraAddrs returns the default gateways and DNS servers; blocking them would cut the server off.
// They are read from the host source (as SSHPeers is). A file absent is no entry (no systemd-resolved,
// no IPv6); one there but not read is an error, so the block is refused rather than the list taken
// for empty.
func infraAddrs(src hostenv.Source) (map[string]bool, error) {
	m := map[string]bool{}
	read := func(f string) (string, error) {
		b, err := src.ReadFile(f)
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", fmt.Errorf("%s could not be read (%s)", f, errText(err)) // the path said once
		}
		return string(b), nil
	}
	for _, f := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		s, err := read(f)
		if err != nil {
			return nil, err
		}
		for _, l := range strings.Split(s, "\n") {
			if f := strings.Fields(l); len(f) >= 2 && f[0] == "nameserver" {
				if ip := net.ParseIP(f[1]); ip != nil {
					m[normIP(ip)] = true
				}
			}
		}
	}
	// /proc/net/route: Iface Destination Gateway ..., hex in host (little-endian) byte order.
	s, err := read("/proc/net/route")
	if err != nil {
		return nil, err
	}
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) > 2 && f[1] == "00000000" && len(f[2]) == 8 && f[2] != "00000000" {
			var v [4]byte
			if _, err := fmt.Sscanf(f[2], "%02x%02x%02x%02x", &v[3], &v[2], &v[1], &v[0]); err == nil {
				m[net.IP(v[:]).String()] = true
			}
		}
	}
	// /proc/net/ipv6_route: dest dest_len src src_len next_hop ...
	if s, err = read("/proc/net/ipv6_route"); err != nil {
		return nil, err
	}
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) > 4 && f[1] == "00" && f[4] != strings.Repeat("0", 32) {
			if ip := net.ParseIP(hexToIPv6(f[4])); ip != nil {
				m[normIP(ip)] = true
			}
		}
	}
	return m, nil
}

func hexToIPv6(h string) string {
	if len(h) != 32 {
		return ""
	}
	var parts []string
	for i := 0; i < 32; i += 4 {
		parts = append(parts, h[i:i+4])
	}
	return strings.Join(parts, ":")
}

// nftPath is the nft binary block_ip runs: by its absolute path, never one
// found first on PATH (Debian, Ubuntu, Rocky, Alma and RHEL put it here).
var nftPath = "/usr/sbin/nft"

func ensureTable(ctx context.Context) error {
	if exec.CommandContext(ctx, nftPath, "list", "table", "inet", nftTable).Run() == nil {
		return nil
	}
	cmd := exec.CommandContext(ctx, nftPath, "-f", "-")
	cmd.Stdin = strings.NewReader(nftSetup)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("creating nftables table: %v: %s", err, out)
	}
	return nil
}

func nft(ctx context.Context, args ...string) error {
	if out, err := exec.CommandContext(ctx, nftPath, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("nft %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// oneLine is free text on one line: every control character (\r, \n, \v,
// \f, U+0085 and the rest of Cc) and Unicode's line and paragraph
// separators (U+2028, U+2029) read as a space (S-384-2).
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
}
