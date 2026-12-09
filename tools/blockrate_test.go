package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func rateCaps(t *testing.T, hour, day int) {
	t.Helper()
	ph, pd := blockMaxPerHour, blockMaxPerDay
	t.Cleanup(func() { SetBlockRate(ph, pd) })
	if err := SetBlockRate(hour, day); err != nil {
		t.Fatal(err)
	}
}

func rateDir(t *testing.T) {
	t.Helper()
	prevD := attackStateDir
	t.Cleanup(func() { attackStateDir = prevD })
	attackStateDir = t.TempDir()
}

func rateRecord(t *testing.T) []blockRateEntry {
	t.Helper()
	var es []blockRateEntry
	b, _ := os.ReadFile(filepath.Join(attackStateDir, blockRateFile))
	json.Unmarshal(b, &es)
	return es
}

// The caps, for a remote request: refused past one, nothing counted by the
// check; a block made is counted once per address a day; entries older than
// a day drop out; 0 is no cap.
func TestBlockRateCheck(t *testing.T) {
	rateDir(t)
	rateCaps(t, 2, 3)
	ctx := context.Background()
	now := time.Now()
	made := func(ip string, at time.Time) {
		if w := blockRateCount(ctx, net.ParseIP(ip), at); w != "" {
			t.Fatal(w)
		}
	}
	check := func(ip string, at time.Time) error { return blockRateCheck(ctx, net.ParseIP(ip), at) }
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		if err := check(ip, now); err != nil {
			t.Fatalf("%s: %v", ip, err)
		}
		made(ip, now)
	}
	err := check("203.0.113.3", now)
	if codeOf(err) != BlockRateLimit || !strings.Contains(err.Error(), "block_max_per_hour") || !strings.Contains(err.Error(), now.Add(time.Hour).Format("2006-01-02T15")) {
		t.Fatalf("third remote in the hour: %v", err)
	}
	if n := len(rateRecord(t)); n != 2 {
		t.Errorf("the check counted: %d entries", n)
	}
	if err := check("203.0.113.1", now.Add(30*time.Minute)); err != nil { // blocked already: passes
		t.Errorf("an address blocked already: %v", err)
	}
	made("203.0.113.1", now.Add(30*time.Minute)) // counted once
	made("203.0.113.3", now)                     // the terminal's, past the cap
	if n := len(rateRecord(t)); n != 3 {
		t.Errorf("record: %+v", rateRecord(t))
	}
	if err := check("203.0.113.4", now.Add(2*time.Hour)); codeOf(err) != BlockRateLimit || !strings.Contains(err.Error(), "block_max_per_day") {
		t.Errorf("past the day: %v", err)
	}
	if err := check("203.0.113.4", now.Add(25*time.Hour)); err != nil {
		t.Errorf("a day later: %v", err)
	}
	if es := rateRecord(t); len(es) != 0 { // the check drops the entries past the day
		t.Errorf("record a day later: %+v", es)
	}
	rateCaps(t, 0, 0) // no cap
	for i := 0; i < 5; i++ {
		ip := net.IPv4(198, 51, 100, byte(i)).String()
		if err := check(ip, now.Add(26*time.Hour)); err != nil {
			t.Errorf("no cap: %v", err)
		}
		made(ip, now.Add(26*time.Hour))
	}
	if SetBlockRate(-1, 3) == nil {
		t.Error("a negative cap was taken")
	}
}

// A record that cannot be read: a remote request is refused, saying how to
// repair it; a block made is told the count was not kept.
func TestBlockRateDamaged(t *testing.T) {
	rateDir(t)
	rateCaps(t, 30, 200)
	os.WriteFile(filepath.Join(attackStateDir, blockRateFile), []byte("{not json"), 0o600)
	ip := net.ParseIP("203.0.113.9")
	// ErrBlockCount: the button that asked is not spent (S-419-3)
	if err := blockRateCheck(context.Background(), ip, time.Now()); codeOf(err) != BlockStateError || !errors.Is(err, ErrBlockCount) || !strings.Contains(err.Error(), "move it aside") {
		t.Errorf("remote: %v", err)
	}
	if w := blockRateCount(context.Background(), ip, time.Now()); !strings.Contains(w, "not counted") || !strings.Contains(w, "remote requests are refused") {
		t.Errorf("count: %q", w)
	}
}

// Through block_ip itself (pf, faked): a button (Env.Remote, the caller's)
// past the cap is refused and pf is not touched; the terminal past it
// blocks; a block that fails is not counted; a damaged record lets the
// terminal block, saying so.
func TestBlockIPRateCap(t *testing.T) {
	f := onPf(t)
	rateCaps(t, 1, 200)
	ctx := context.Background()
	block := func(ip string, remote bool) (any, error) {
		countLogins(t, ip)
		return blockIP.Run(ctx, &Env{Remote: remote}, json.RawMessage(`{"ip":"`+ip+`","ttl":"2h","reason":"test"}`))
	}
	if _, err := block("203.0.113.40", true); err != nil {
		t.Fatalf("first button: %v", err)
	}
	if _, err := block("203.0.113.41", true); codeOf(err) != BlockRateLimit || f.has("203.0.113.41") {
		t.Errorf("second button in the hour: %v, in pf %v", err, f.has("203.0.113.41"))
	}
	r, err := block("203.0.113.42", false)
	if err != nil || !f.has("203.0.113.42") {
		t.Errorf("terminal past the cap: %v %v", r, err)
	}
	if m, _ := r.(map[string]any); m["block_count"] != nil {
		t.Errorf("a warning with a good record: %v", m)
	}
	// a button whose block fails in pf is not counted: the next goes
	rateCaps(t, 3, 200) // the hour has .40 and .42
	f.addFail = true
	if _, err := block("203.0.113.44", true); err == nil {
		t.Fatal("pf's add failing still blocked")
	}
	f.addFail = false
	if _, err := block("203.0.113.45", true); err != nil {
		t.Errorf("after a failed block, the hour's third: %v", err)
	}
	os.WriteFile(filepath.Join(attackStateDir, blockRateFile), []byte("{"), 0o600)
	r, err = block("203.0.113.43", false)
	if m, _ := r.(map[string]any); err != nil || !f.has("203.0.113.43") || !strings.Contains(fmt.Sprint(m["block_count"]), "could not be kept") {
		t.Errorf("terminal, damaged record: %v %v", r, err)
	}
}

// An address blocked again is counted at its first block, not again: its
// time is not moved, so it leaves the hour on time.
func TestBlockRateReblockKeepsTime(t *testing.T) {
	rateDir(t)
	rateCaps(t, 1, 100)
	now := time.Now()
	for _, c := range []struct {
		ip string
		at time.Duration
	}{{"203.0.113.1", 0}, {"203.0.113.1", 30 * time.Minute}, {"203.0.113.2", 61 * time.Minute}} {
		at := now.Add(c.at)
		if err := blockRateCheck(context.Background(), net.ParseIP(c.ip), at); err != nil {
			t.Errorf("%s at +%v: %v", c.ip, c.at, err)
		}
		blockRateCount(context.Background(), net.ParseIP(c.ip), at)
	}
}

// S-413-1: an entry dated after now (the clock turned back) is taken as
// now and written so: it leaves the hour an hour on, not hours later.
func TestBlockRateFutureEntry(t *testing.T) {
	rateDir(t)
	rateCaps(t, 1, 100)
	now := time.Now()
	b, _ := json.Marshal([]blockRateEntry{{IP: "203.0.113.1", At: now.Add(3 * time.Hour)}})
	os.WriteFile(filepath.Join(attackStateDir, blockRateFile), b, 0o600)
	if err := blockRateCheck(context.Background(), net.ParseIP("203.0.113.2"), now); codeOf(err) != BlockRateLimit {
		t.Errorf("now: %v", err) // the hour holds it, as now
	}
	if es := rateRecord(t); len(es) != 1 || !es[0].At.Equal(now) {
		t.Errorf("written as now: %+v", es)
	}
	if err := blockRateCheck(context.Background(), net.ParseIP("203.0.113.3"), now.Add(61*time.Minute)); err != nil {
		t.Errorf("61 minutes on: %v", err)
	}
}

// S-413-2: a block is counted when made, never before: two requests for one
// address, one failing and one made, leave it counted once.
func TestBlockRateCountedWhenMade(t *testing.T) {
	f := onPf(t)
	rateCaps(t, 30, 200)
	ctx := context.Background()
	ip := "203.0.113.7"
	countLogins(t, ip)
	args := json.RawMessage(`{"ip":"` + ip + `","ttl":"2h","reason":"test"}`)
	f.addFail = true
	if _, err := blockIP.Run(ctx, &Env{Remote: true}, args); err == nil {
		t.Fatal("pf's add failing still blocked")
	}
	f.addFail = false
	if _, err := blockIP.Run(ctx, &Env{Remote: true}, args); err != nil {
		t.Fatal(err)
	}
	if es := rateRecord(t); len(es) != 1 || es[0].IP != ip {
		t.Errorf("record: %+v", es)
	}
}

// Remote requests at once for different addresses: no more blocks than the
// cap (the check, the block and its count are one step).
func TestBlockRateRemoteAtOnce(t *testing.T) {
	f := onPf(t)
	rateCaps(t, 3, 200)
	ctx := context.Background()
	var ips []string
	for i := 0; i < 8; i++ {
		ips = append(ips, fmt.Sprintf("203.0.113.%d", 50+i))
	}
	gateFor(t, ips...)
	var wg sync.WaitGroup
	for _, ip := range ips {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			blockIP.Run(ctx, &Env{Remote: true}, json.RawMessage(`{"ip":"`+ip+`","ttl":"2h","reason":"test"}`))
		}(ip)
	}
	wg.Wait()
	n := 0
	for _, ip := range ips {
		if f.has(ip) {
			n++
		}
	}
	if n != 3 || len(rateRecord(t)) != 3 {
		t.Errorf("%d blocked, %d counted, of a cap of 3", n, len(rateRecord(t)))
	}
}

// gateFor: a verified L2 attack group lists ips, so a remote request may
// block them.
func gateFor(t *testing.T, ips ...string) {
	t.Helper()
	gateState(t, grp("a", "203.0.113.0/24", "L2", true, ips...))
}

// N-413-1: a block made whose count cannot be written (the directory not
// writable, the old record still read): remote requests are refused until
// the record is written again, and then the block is in it.
func TestBlockRateUnwritableRefusesRemote(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory its owner cannot write")
	}
	rateDir(t)
	rateCaps(t, 1, 200)
	ctx := context.Background()
	now := time.Now()
	if w := blockRateCount(ctx, net.ParseIP("203.0.113.1"), now.Add(-2*time.Hour)); w != "" {
		t.Fatal(w)
	}
	os.Chmod(attackStateDir, 0o500)
	t.Cleanup(func() { os.Chmod(attackStateDir, 0o700) })
	// refused already: the check writes the record before passing (S-413-5)
	if err := blockRateCheck(ctx, net.ParseIP("203.0.113.2"), now); codeOf(err) != BlockStateError {
		t.Fatalf("first in the hour, not writable: %v", err)
	}
	if w := blockRateCount(ctx, net.ParseIP("203.0.113.2"), now); !strings.Contains(w, "not counted") {
		t.Fatalf("count: %q", w)
	}
	for _, ip := range []string{"203.0.113.3", "203.0.113.2"} {
		if err := blockRateCheck(ctx, net.ParseIP(ip), now.Add(time.Minute)); codeOf(err) != BlockStateError {
			t.Errorf("%s, the count unkept: %v", ip, err)
		}
	}
	os.Chmod(attackStateDir, 0o700)
	if err := blockRateCheck(ctx, net.ParseIP("203.0.113.3"), now.Add(2*time.Minute)); codeOf(err) != BlockRateLimit {
		t.Errorf("writable again, the hour's block now counted: %v", err)
	}
	if es := rateRecord(t); len(es) != 2 || es[1].IP != "203.0.113.2" || !es[1].At.Equal(now) {
		t.Errorf("record: %+v", es)
	}
	blockRateMu.Lock()
	left := blockRateUnkept[attackStateDir]
	blockRateMu.Unlock()
	if len(left) != 0 { // written: no longer held in memory
		t.Errorf("still unkept after the write: %+v", left)
	}
}

// S-413-4: an address with an entry over a day old, blocked again while the
// record cannot be written, is counted once it can (the old entry is not
// taken for this block).
func TestBlockRateUnkeptOverOldEntry(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory its owner cannot write")
	}
	rateDir(t)
	rateCaps(t, 1, 200)
	ctx := context.Background()
	now := time.Now()
	if w := blockRateCount(ctx, net.ParseIP("198.51.100.9"), now.Add(-30*time.Hour)); w != "" {
		t.Fatal(w)
	}
	os.Chmod(attackStateDir, 0o500)
	t.Cleanup(func() { os.Chmod(attackStateDir, 0o700) })
	if w := blockRateCount(ctx, net.ParseIP("198.51.100.9"), now); w == "" {
		t.Fatal("counted in a directory not writable")
	}
	os.Chmod(attackStateDir, 0o700)
	if err := blockRateCheck(ctx, net.ParseIP("198.51.100.10"), now.Add(time.Minute)); codeOf(err) != BlockRateLimit {
		t.Errorf("the hour's re-block not counted: %v", err)
	}
	if es := rateRecord(t); len(es) != 1 || es[0].IP != "198.51.100.9" || !es[0].At.Equal(now) {
		t.Errorf("record: %+v", es)
	}
}

// S-413-5: the record cannot be written, and the process that failed to
// count is gone (the bot restarted, or the count was a terminal's): a
// remote check still refuses, as it writes the record before passing.
func TestBlockRateUnwritableAfterRestart(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory its owner cannot write")
	}
	rateDir(t)
	rateCaps(t, 5, 200)
	ctx := context.Background()
	now := time.Now()
	if w := blockRateCount(ctx, net.ParseIP("203.0.113.1"), now.Add(-2*time.Hour)); w != "" {
		t.Fatal(w)
	}
	os.Chmod(attackStateDir, 0o500)
	t.Cleanup(func() { os.Chmod(attackStateDir, 0o700) })
	w := blockRateCount(ctx, net.ParseIP("203.0.113.2"), now)
	blockRateMu.Lock()
	delete(blockRateUnkept, attackStateDir) // a new process: nothing held
	blockRateMu.Unlock()
	for _, ip := range []string{"203.0.113.3", "203.0.113.1"} { // .1: counted already
		if err := blockRateCheck(ctx, net.ParseIP(ip), now.Add(time.Minute)); codeOf(err) != BlockStateError {
			t.Errorf("%s after a restart, the record not writable: %v (count said %q)", ip, err, w)
		}
	}
	os.Chmod(attackStateDir, 0o700)
	if err := blockRateCheck(ctx, net.ParseIP("203.0.113.3"), now.Add(2*time.Minute)); err != nil {
		t.Errorf("writable again: %v", err)
	}
}

// S-419-2: the record's rename is tried again while another program holds
// the file a moment (Windows: an antivirus, the indexer), so a remote check
// is not refused for it; any other error refuses at once; held past 5
// tries, it refuses.
func TestBlockRateRenameRetry(t *testing.T) {
	rateDir(t)
	rateCaps(t, 30, 200)
	held := errors.New("held by another program")
	prevF, prevB := renameFile, renameBusy
	t.Cleanup(func() { renameFile, renameBusy = prevF, prevB })
	renameBusy = func(err error) bool { return errors.Is(err, held) }
	for _, c := range []struct {
		name  string
		fails int
		err   error
		calls int
		code  BlockCode
	}{
		{"held twice", 2, held, 3, BlockOK},
		{"another error", 1, errors.New("disk full"), 1, BlockStateError},
		{"held throughout", 99, held, 5, BlockStateError},
	} {
		n := 0
		renameFile = func(from, to string) error {
			n++
			if n <= c.fails {
				return c.err
			}
			return os.Rename(from, to)
		}
		err := blockRateCheck(context.Background(), net.ParseIP("203.0.113.1"), time.Now())
		if codeOf(err) != c.code || n != c.calls {
			t.Errorf("%s: %v after %d tries", c.name, err, n)
		}
	}
}
