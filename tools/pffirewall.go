package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nt-neil/shentu/hostenv"
	"github.com/nt-neil/shentu/internal/osutil"
)

// block_ip on macOS (M3 of plan 743e09) blocks with pf, in an anchor of
// its own below com.apple/* (which macOS's /etc/pf.conf already names), so
// the user's pf.conf is never changed and `pfctl -a com.apple/shentu -F
// all` removes everything. On FreeBSD (F4) the anchor is "shentu", which
// /etc/pf.conf must name (shentu service install --pf adds the line, with
// the user's consent); on OpenBSD (O3c) the same, where pf is on from the
// start and /etc/pf.conf is always the file loaded. pf's tables have no timeout per entry: each
// block's end is recorded in pfBlocksFile and the patrol (every 30 minutes)
// removes those past it, so a block ends up to 30 minutes late. pf's
// tables are empty after a restart, as nftables' are.
const (
	pfTable4 = "shentu_block4"
	pfTable6 = "shentu_block6"
)

// pfBSD is whether this is FreeBSD or OpenBSD: anchor "shentu", named in
// /etc/pf.conf by shentu service install --pf.
func pfBSD() bool { return HostGOOS == "freebsd" || HostGOOS == "openbsd" }

// pfAnchor is shentu's anchor on this platform.
func pfAnchor() string {
	if pfBSD() {
		return "shentu"
	}
	return "com.apple/shentu"
}

const pfRules = "table <" + pfTable4 + "> persist\n" +
	"table <" + pfTable6 + "> persist\n" +
	"block drop in quick from <" + pfTable4 + "> to any\n" +
	"block drop in quick from <" + pfTable6 + "> to any\n"

// pfLate is what a reply says of a block's end.
const pfLate = "the patrol removes it at its first round after until: up to 30 minutes late"

var pfctlPath = "/sbin/pfctl"

// runPfctl runs pfctl with stdin (tests replace it).
var runPfctl = func(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, pfctlPath, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.Bytes(), err
}

// pfInfra and pfPeers read the host (tests replace them).
var (
	pfInfra = func() (map[string]bool, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		switch HostGOOS {
		case "freebsd":
			return hostenv.FreeBSDGatewaysDNS(ctx, hostSource())
		case "openbsd":
			return hostenv.OpenBSDGatewaysDNS(ctx, hostSource())
		}
		return hostenv.DarwinGatewaysDNS(ctx, hostSource())
	}
	pfPeers = func() (map[string]bool, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		switch HostGOOS {
		case "freebsd":
			return hostenv.FreeBSDSessionPeers(ctx, hostSource(), map[int]bool{22: true})
		case "openbsd":
			return hostenv.OpenBSDSessionPeers(ctx, hostSource(), map[int]bool{22: true})
		}
		return hostenv.DarwinSessionPeers(ctx, hostSource(), map[int]bool{22: true, 5900: true, 3283: true})
	}
)

func pfTable(ip net.IP) string {
	if ip.To4() != nil {
		return pfTable4
	}
	return pfTable6
}

// pfOff is the refusal when pf is not enabled.
func pfOff() string {
	switch HostGOOS {
	case "freebsd":
		return pfOffBSD
	case "openbsd":
		return pfOffOBSD
	}
	return pfOffMac
}

const pfOffBSD = "pf, FreeBSD's packet filter, is off, so block_ip cannot block: run `sudo /usr/local/shentu/bin/shentu service install --pf` to turn it on (now and at every start) with shentu's anchor in /etc/pf.conf"

const pfOffOBSD = "pf, OpenBSD's packet filter, is off, so block_ip cannot block: turn it on with `doas pfctl -e` (and remove pf=NO from /etc/rc.conf.local, so it stays on at the next start), then run `doas /usr/local/shentu/bin/shentu service install --pf` to add shentu's anchor to /etc/pf.conf"

const pfOffMac = "pf, macOS's packet filter, is off, so block_ip cannot block: turn it on with `sudo pfctl -E -f /etc/pf.conf` (until the next restart), or run `sudo /usr/local/shentu/bin/shentu setup` and let it turn pf on at every start"

// PFCheck refuses block_ip unless it can block: root, pf on, and the main
// rules naming the com.apple/* anchors, without which the anchor's rules
// are never reached (tests replace it).
var PFCheck = func() error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return pfReady(ctx)
}

var pfEuid = os.Geteuid

func pfReady(ctx context.Context) error {
	if pfEuid() != 0 {
		if HostGOOS == "openbsd" {
			return coded(BlockUnsupported, errors.New("block_ip on OpenBSD runs as root: from the bot service (doas /usr/local/shentu/bin/shentu service start --bot) or with doas"))
		}
		return coded(BlockUnsupported, fmt.Errorf("block_ip on %s runs as root: from the bot service (sudo /usr/local/shentu/bin/shentu service start --bot) or with sudo", map[bool]string{true: "FreeBSD", false: "macOS"}[HostGOOS == "freebsd"]))
	}
	out, err := runPfctl(ctx, "", "-s", "info")
	if err != nil {
		return coded(BlockStateError, fmt.Errorf("pf's state could not be read (pfctl -s info: %v %s)", err, firstLine(string(out), 200)))
	}
	if !strings.Contains(string(out), "Status: Enabled") {
		return coded(BlockStateError, errors.New(pfOff()))
	}
	out, err = runPfctl(ctx, "", "-s", "rules")
	if err != nil {
		return coded(BlockStateError, fmt.Errorf("pf's rules could not be read (pfctl -s rules: %v %s)", err, firstLine(string(out), 200)))
	}
	if pfBSD() {
		if !pfNamesAnchor(string(out), "shentu") {
			su := map[bool]string{true: "doas", false: "sudo"}[HostGOOS == "openbsd"]
			return coded(BlockStateError, errors.New("pf is on, but its rules do not include anchor \"shentu\", so a block would not be applied: run `"+su+" /usr/local/shentu/bin/shentu service install --pf`, or add the line anchor \"shentu\" to /etc/pf.conf and load it with `"+su+" pfctl -f /etc/pf.conf`"))
		}
		return nil
	}
	if !strings.Contains(string(out), `anchor "com.apple/*"`) {
		return coded(BlockStateError, errors.New("pf is on, but its rules do not include anchor \"com.apple/*\", so a block would not be applied: load macOS's rules with `sudo pfctl -f /etc/pf.conf` (if /etc/pf.conf was changed, add the line anchor \"com.apple/*\" back to it)"))
	}
	return nil
}

// pfEnsureAnchor loads shentu's rules into its anchor when they are not
// there: loading them again would empty its tables.
func pfEnsureAnchor(ctx context.Context) error {
	loaded := func() (bool, error) {
		out, err := runPfctl(ctx, "", "-a", pfAnchor(), "-s", "rules")
		if err != nil {
			return false, fmt.Errorf("shentu's pf rules could not be read (%v %s)", err, firstLine(string(out), 200))
		}
		return strings.Contains(string(out), "<"+pfTable4+">") && strings.Contains(string(out), "<"+pfTable6+">"), nil
	}
	ok, err := loaded()
	if err != nil || ok {
		return err
	}
	if out, err := runPfctl(ctx, pfRules, "-a", pfAnchor(), "-f", "-"); err != nil {
		return fmt.Errorf("shentu's pf rules could not be loaded into %s (%v %s)", pfAnchor(), err, firstLine(string(out), 200))
	}
	if ok, err = loaded(); err == nil && !ok {
		err = fmt.Errorf("shentu's pf rules were loaded into %s but are not there", pfAnchor())
	}
	return err
}

// pfShow is the addresses in table.
func pfShow(ctx context.Context, table string) (map[string]bool, error) {
	out, err := runPfctl(ctx, "", "-a", pfAnchor(), "-t", table, "-T", "show")
	if err != nil {
		if strings.Contains(string(out), "Table does not exist") {
			return map[string]bool{}, nil
		}
		return nil, fmt.Errorf("pf table %s could not be read (%v %s)", table, err, firstLine(string(out), 200))
	}
	m := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		if ip := net.ParseIP(strings.TrimSpace(l)); ip != nil {
			m[normIP(ip)] = true
		}
	}
	return m, nil
}

func pfBlock(ctx context.Context, ip net.IP, ttl time.Duration) (map[string]any, error) {
	if err := pfEnsureAnchor(ctx); err != nil {
		return nil, coded(BlockStateError, err)
	}
	key, table := ip.String(), pfTable(ip)
	before, err := pfShow(ctx, table)
	if err != nil {
		return nil, coded(BlockStateError, err)
	}
	until := time.Now().Add(ttl).UTC().Truncate(time.Second)
	// Recorded first: a block cut off midway is still shentu's to end. A
	// block again never ends sooner than the one in place (S-384-1).
	var prev time.Time
	var had bool
	if err := withPfBlocks(ctx, func(m map[string]time.Time) bool {
		prev, had = m[key]
		if had && prev.After(until) {
			until = prev
		}
		m[key] = until
		return true
	}); err != nil {
		return nil, coded(BlockStateError, err)
	}
	out, err := runPfctl(ctx, "", "-a", pfAnchor(), "-t", table, "-T", "add", key)
	if err == nil {
		var in map[string]bool
		if in, err = pfShow(ctx, table); err == nil && !in[key] {
			err = errors.New("it is not in the table read back")
		}
	} else {
		err = fmt.Errorf("%v %s", err, firstLine(string(out), 200))
	}
	if err != nil {
		return nil, coded(BlockStateError, fmt.Errorf("pf did not block %s (%v); %s", ip, err, pfUndo(ip, before[key], prev, had)))
	}
	r := map[string]any{"blocked": key, "until": until, "ends": pfLate,
		"anchor": pfAnchor(), "table": table, "undo": "unblock_ip " + key, "connections_cut": true}
	// pf keeps the connections already made (their states) going: they are
	// cut too, both ways (S-384-5).
	if err := pfKillStates(ctx, ip); err != nil {
		r["connections_cut"] = false
		r["connections"] = "blocked, but the connections already made with it were not cut (" + err.Error() + "): they go on until they close"
	} else {
		r["connections"] = "the connections already made with it were cut"
	}
	return r, nil
}

// pfKillStates removes pf's states from ip and to it.
func pfKillStates(ctx context.Context, ip net.IP) error {
	all := "0.0.0.0/0"
	if ip.To4() == nil {
		all = "::/0"
	}
	for _, args := range [][]string{{"-k", ip.String()}, {"-k", all, "-k", ip.String()}} {
		if out, err := runPfctl(ctx, "", args...); err != nil {
			return fmt.Errorf("pfctl %s: %v %s", strings.Join(args, " "), err, firstLine(string(out), 200))
		}
	}
	return nil
}

// pfDelete takes ip out of shentu's table. A table that does not exist
// (pf's tables are gone after a restart) has it no more: that is done
// (N-384-1).
func pfDelete(ctx context.Context, ip net.IP) error {
	out, err := runPfctl(ctx, "", "-a", pfAnchor(), "-t", pfTable(ip), "-T", "delete", ip.String())
	if err != nil && !strings.Contains(string(out), "Table does not exist") {
		return fmt.Errorf("%v %s", err, firstLine(string(out), 200))
	}
	return nil
}

// pfUndo takes back a block that failed midway, with its own time (the
// caller's may be spent): an address that was blocked before stays in pf
// with its earlier end; one that was not is removed again.
func pfUndo(ip net.IP, wasIn bool, prev time.Time, had bool) string {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if !wasIn {
		if err := pfDelete(ctx, ip); err != nil {
			return fmt.Sprintf("removing it failed too (%v): it stays recorded, and the patrol removes it at its end", err)
		}
	}
	if err := withPfBlocks(ctx, func(m map[string]time.Time) bool {
		if had {
			m[ip.String()] = prev
		} else {
			delete(m, ip.String())
		}
		return true
	}); err != nil {
		return "its record was not put back (" + err.Error() + ")"
	}
	if wasIn {
		return "the block already in place stays, to its earlier end"
	}
	return "it was removed again"
}

func pfUnblock(ctx context.Context, ip net.IP) (map[string]any, error) {
	if err := pfDelete(ctx, ip); err != nil {
		return nil, fmt.Errorf("pf did not remove %s (%v)", ip, err)
	}
	if err := withPfBlocks(ctx, func(m map[string]time.Time) bool {
		_, ok := m[ip.String()]
		delete(m, ip.String())
		return ok
	}); err != nil {
		return nil, fmt.Errorf("%s was removed from pf, but shentu's record of it was not (%v)", ip, err)
	}
	return map[string]any{"unblocked": ip.String()}, nil
}

// SweepPfBlocks removes the blocks past their end, and any address in
// shentu's tables with no end recorded. The patrol runs it on macOS; it
// does nothing where no block was ever made.
func SweepPfBlocks(ctx context.Context, now time.Time) (removed []string, err error) {
	if HostGOOS != "darwin" && !pfBSD() {
		return nil, nil
	}
	p, perr := pfBlocksPath()
	if perr != nil {
		return nil, perr
	}
	if _, serr := os.Lstat(p); errors.Is(serr, fs.ErrNotExist) {
		return nil, nil
	}
	var errs []string
	err = withPfBlocks(ctx, func(m map[string]time.Time) bool {
		changed := false
		for _, table := range []string{pfTable4, pfTable6} {
			in, err := pfShow(ctx, table)
			if err != nil {
				errs = append(errs, err.Error())
				continue
			}
			for a := range in {
				if _, ok := m[a]; !ok {
					m[a] = time.Time{} // no end recorded: removed now
				}
			}
		}
		var due []string
		for a, until := range m {
			if !until.After(now) {
				due = append(due, a)
			}
		}
		sort.Strings(due)
		for _, a := range due {
			ip := net.ParseIP(a)
			if ip == nil {
				delete(m, a)
				changed = true
				continue
			}
			if err := pfDelete(ctx, ip); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", a, err))
				continue
			}
			delete(m, a)
			removed = append(removed, a)
			changed = true
		}
		return changed
	})
	if err == nil && len(errs) > 0 {
		err = errors.New("pf blocks not removed: " + strings.Join(errs, "; "))
	}
	return removed, err
}

// RemovePfBlocks empties shentu's anchor and its record (uninstall).
func RemovePfBlocks(ctx context.Context) error {
	if out, err := runPfctl(ctx, "", "-a", pfAnchor(), "-F", "all"); err != nil {
		return fmt.Errorf("shentu's pf anchor %s could not be emptied (%v %s)", pfAnchor(), err, firstLine(string(out), 200))
	}
	p, err := pfBlocksPath()
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// pfBlocksFile, in shentu's state directory, records each block's end.
// Two processes change it, the patrol (the sweep) and the bot (block_ip):
// every change holds pfBlocksLock, across processes, from reading the
// record to writing it back.
const (
	pfBlocksFile = "pfblocks.json"
	pfBlocksLock = "pfblocks.lock"
)

var pfBlocksMu sync.Mutex

var pfBlocksLockWait = 30 * time.Second

func pfBlocksPath() (string, error) {
	if attackStateDir == "" {
		return "", errors.New("shentu's state directory is not set, so the ends of its blocks cannot be recorded")
	}
	return filepath.Join(attackStateDir, pfBlocksFile), nil
}

// withPfBlocks runs change on the record (address: end), held against
// this process's other changes and the other process's; it writes the
// record back when change says so.
func withPfBlocks(ctx context.Context, change func(map[string]time.Time) bool) error {
	pfBlocksMu.Lock()
	defer pfBlocksMu.Unlock()
	p, err := pfBlocksPath()
	if err != nil {
		return err
	}
	lf, err := osutil.OpenNoFollow(filepath.Join(filepath.Dir(p), pfBlocksLock), os.O_RDWR|os.O_CREATE, 0o600, false)
	if err != nil {
		return fmt.Errorf("shentu's record of its blocks could not be locked: %v", err)
	}
	defer lf.Close()
	deadline := time.Now().Add(pfBlocksLockWait)
	for {
		err := osutil.TryLock(lf)
		if err == nil {
			break
		}
		if !errors.Is(err, osutil.ErrWouldBlock) {
			return fmt.Errorf("shentu's record of its blocks could not be locked: %v", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("shentu's record of its blocks is held by another shentu process (the patrol or the bot) for over %v: refused, try again", pfBlocksLockWait)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for shentu's record of its blocks, held by another shentu process: %v", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	defer osutil.Unlock(lf)
	m := map[string]time.Time{}
	b, err := os.ReadFile(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("shentu's record of its blocks (%s) could not be read: %v", p, err)
	default:
		if err := json.Unmarshal(b, &m); err != nil {
			return fmt.Errorf("shentu's record of its blocks (%s) is damaged (%v): block_ip, unblock_ip and the patrol's sweep stop until it is moved aside; then the patrol removes every address in shentu's pf tables at its next round", p, err)
		}
	}
	if !change(m) {
		return nil
	}
	nb, _ := json.Marshal(m)
	f, err := os.CreateTemp(filepath.Dir(p), pfBlocksFile+".*.tmp")
	if err != nil {
		return fmt.Errorf("shentu's record of its blocks could not be written: %v", err)
	}
	_, err = f.Write(nb)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), p)
	}
	if err != nil {
		os.Remove(f.Name())
		return fmt.Errorf("shentu's record of its blocks could not be written: %v", err)
	}
	return nil
}

// PFEnabled says whether pf is on (setup asks to turn it on when it is not).
func PFEnabled(ctx context.Context) (bool, error) {
	out, err := runPfctl(ctx, "", "-s", "info")
	if err != nil {
		return false, fmt.Errorf("pfctl -s info: %v %s", err, firstLine(string(out), 200))
	}
	return strings.Contains(string(out), "Status: Enabled"), nil
}

var rePfToken = regexp.MustCompile(`Token : (\d+)`)

// PFEnable takes a reference on pf (pfctl -E), turning it on if it is off,
// and returns its token, for PFRelease. loadConf also loads /etc/pf.conf:
// only for a pf that was off, never over the rules of one already on
// (S-384-4).
func PFEnable(ctx context.Context, loadConf bool) (string, error) {
	args := []string{"-E"}
	if loadConf {
		args = append(args, "-f", "/etc/pf.conf")
	}
	out, err := runPfctl(ctx, "", args...)
	m := rePfToken.FindSubmatch(out)
	if err != nil || m == nil {
		return "", fmt.Errorf("pfctl %s: %v %s", strings.Join(args, " "), err, firstLine(string(out), 200))
	}
	return string(m[1]), nil
}

// PFRelease gives back the reference token holds (pfctl -X): pf goes off
// only when no one else (a VPN, Internet Sharing) holds one.
func PFRelease(ctx context.Context, token string) error {
	if out, err := runPfctl(ctx, "", "-X", token); err != nil {
		return fmt.Errorf("pfctl -X: %v %s", err, firstLine(string(out), 200))
	}
	return nil
}

// pfNamesAnchor: pfctl -s rules lists the main ruleset's anchor name as
// `anchor "name" all` (with no options that would narrow it).
func pfNamesAnchor(rules, name string) bool {
	for _, l := range strings.Split(rules, "\n") {
		if strings.TrimSpace(l) == `anchor "`+name+`" all` {
			return true
		}
	}
	return false
}
