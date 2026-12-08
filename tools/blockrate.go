package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/nt-neil/shentu/internal/osutil"
)

// BlockRateLimit: a remote request (a Telegram button) would pass [tools]
// block_max_per_hour or block_max_per_day.
const BlockRateLimit BlockCode = "block_rate_limit"

// The caps on how many addresses Shentu itself blocks: an hour, a day
// ([tools] block_max_per_hour, block_max_per_day; 0 is none). They bound
// Shentu's own blocks, never anyone's traffic. Only remote requests are
// refused at them: root at the server's terminal can change the
// configuration anyway, and in an attack a refusal there only gets in the
// way; its blocks are counted all the same. A block is counted once made,
// never before: a request whose block fails counts nothing.
var (
	blockRateMu     sync.Mutex
	blockMaxPerHour = 30
	blockMaxPerDay  = 200
)

const (
	blockRateFile = "blockrate.json"
	blockRateLock = "blockrate.lock"
	blockRateWait = 30 * time.Second
)

// SetBlockRate sets the caps from the configuration; a negative one is an
// error and nothing is set.
func SetBlockRate(perHour, perDay int) error {
	if perHour < 0 || perDay < 0 {
		return fmt.Errorf("must be 0 (no cap) or more, not %d and %d", perHour, perDay)
	}
	blockRateMu.Lock()
	defer blockRateMu.Unlock()
	blockMaxPerHour, blockMaxPerDay = perHour, perDay
	return nil
}

// ErrBlockCount is in a remote refusal for the count of blocks (its record
// unreadable or unwritable), before anything was changed: unlike the other
// state errors it may pass later, so the button is not spent (S-419-3).
var ErrBlockCount = errors.New("Shentu's count of its blocks")

// blockRateEntry is one address Shentu blocked, and when.
type blockRateEntry struct {
	IP string    `json:"ip"`
	At time.Time `json:"at"`
}

// blockRateRemote holds a remote request's check, its block and its count
// together, one request at a time in this process: two at once could both
// pass the check below the cap. Remote requests come from the bot only.
var blockRateRemote sync.Mutex

// blockRateUnkept are blocks this process made whose count could not be
// written (the directory not writable, the disk full: the old record still
// reads). Each use of the record adds them and must write it; until one
// does, a remote request is refused (N-413-1). Kept by state directory;
// guarded by blockRateMu.
var blockRateUnkept = map[string][]blockRateEntry{}

// recent is the record's entries of the last 24 hours. One dated after now
// (the clock was turned back since) is taken as now, and written so: it
// would otherwise hold remote requests off for hours (S-413-1).
func recent(es []blockRateEntry, now time.Time) (kept []blockRateEntry, changed bool) {
	for _, e := range es {
		if e.At.After(now) {
			e.At, changed = now, true
		}
		if now.Sub(e.At) >= 24*time.Hour {
			changed = true
			continue
		}
		kept = append(kept, e)
	}
	return kept, changed
}

// blockRateCheck refuses a remote request past [tools] block_max_per_hour or
// block_max_per_day (BlockRateLimit), and when the record cannot be read
// or written (BlockStateError, saying how to repair it). It counts
// nothing: the block is counted when it is made (blockRateCount). An
// address blocked in the last 24 hours (blocked again, or its block made
// longer) passes.
func blockRateCheck(ctx context.Context, ip net.IP, now time.Time) error {
	blockRateMu.Lock()
	hourCap, dayCap := blockMaxPerHour, blockMaxPerDay
	blockRateMu.Unlock()
	key := ip.String()
	var refusal error
	err := withBlockRate(ctx, func(es []blockRateEntry) ([]blockRateEntry, bool, error) {
		kept, _ := recent(es, now)
		hour, day := 0, 0
		for _, e := range kept {
			if e.IP == key {
				return kept, true, nil // counted already; written as below
			}
			day++
			if now.Sub(e.At) < time.Hour {
				hour++
			}
		}
		if hourCap > 0 && hour >= hourCap {
			refusal = coded(BlockRateLimit, fmt.Errorf("refusing to block %s: Shentu blocked %d addresses in the last hour, the most [tools] block_max_per_hour allows for a remote request (%d); the next can be blocked from %s, or from the server's terminal now", key, hour, hourCap, nextFree(kept, now, time.Hour, hour-hourCap+1).Format(time.RFC3339)))
		} else if dayCap > 0 && day >= dayCap {
			refusal = coded(BlockRateLimit, fmt.Errorf("refusing to block %s: Shentu blocked %d addresses in the last 24 hours, the most [tools] block_max_per_day allows for a remote request (%d); the next can be blocked from %s, or from the server's terminal now", key, day, dayCap, nextFree(kept, now, 24*time.Hour, day-dayCap+1).Format(time.RFC3339)))
		}
		// written always, as it reads: a count that failed in another
		// process (a terminal's, or before the bot restarted) is held
		// nowhere, and a record that cannot be written refuses (S-413-5)
		return kept, true, nil
	})
	if err != nil {
		return coded(BlockStateError, fmt.Errorf("%w: %v", ErrBlockCount, err))
	}
	return refusal
}

// blockRateCount counts a block just made of ip, from any request: once
// per address in 24 hours. A record that cannot be kept gives a warning for
// the reply; the block stands.
func blockRateCount(ctx context.Context, ip net.IP, now time.Time) (warn string) {
	key := ip.String()
	err := withBlockRate(ctx, func(es []blockRateEntry) ([]blockRateEntry, bool, error) {
		kept, changed := recent(es, now)
		for _, e := range kept {
			if e.IP == key {
				return kept, changed, nil
			}
		}
		return append(kept, blockRateEntry{IP: key, At: now}), true, nil
	})
	if err != nil {
		blockRateMu.Lock()
		blockRateUnkept[attackStateDir] = append(blockRateUnkept[attackStateDir], blockRateEntry{IP: key, At: now})
		blockRateMu.Unlock()
		return "Shentu's count of its blocks could not be kept (" + err.Error() + "): this block is not counted yet; remote requests are refused while it cannot be written"
	}
	return ""
}

// nextFree is when the n-th oldest block in the window leaves it.
func nextFree(es []blockRateEntry, now time.Time, window time.Duration, n int) time.Time {
	var in []time.Time
	for _, e := range es {
		if now.Sub(e.At) < window {
			in = append(in, e.At)
		}
	}
	if n < 1 || n > len(in) {
		return now
	}
	// es is in the order written: oldest first
	return in[n-1].Add(window)
}

// withBlockRate runs change on the record of Shentu's blocks, held
// against this process's other blocks and other Shentu processes' (the
// bot, the terminal); it writes the record back when change says so.
func withBlockRate(ctx context.Context, change func([]blockRateEntry) ([]blockRateEntry, bool, error)) error {
	if attackStateDir == "" {
		return errors.New("shentu's state directory is not set")
	}
	p := filepath.Join(attackStateDir, blockRateFile)
	lf, err := osutil.OpenNoFollow(filepath.Join(attackStateDir, blockRateLock), os.O_RDWR|os.O_CREATE, 0o600, false)
	if err != nil {
		return fmt.Errorf("it could not be locked: %v", err)
	}
	defer lf.Close()
	deadline := time.Now().Add(blockRateWait)
	for {
		err := osutil.TryLock(lf)
		if err == nil {
			break
		}
		if !errors.Is(err, osutil.ErrWouldBlock) {
			return fmt.Errorf("it could not be locked: %v", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("it is held by another shentu process for over %v", blockRateWait)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for it, held by another shentu process: %v", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	defer osutil.Unlock(lf)
	var es []blockRateEntry
	b, err := os.ReadFile(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("%s could not be read: %v", p, err)
	default:
		if err := json.Unmarshal(b, &es); err != nil {
			return fmt.Errorf("%s is damaged (%v); to repair it, move it aside: the count starts again from none", p, err)
		}
	}
	blockRateMu.Lock()
	unkept := blockRateUnkept[attackStateDir]
	blockRateMu.Unlock()
	for _, u := range unkept {
		// only an entry of the day before it is this block (S-413-4: an
		// older one is about to drop out)
		if !slices.ContainsFunc(es, func(e blockRateEntry) bool { return e.IP == u.IP && u.At.Sub(e.At) < 24*time.Hour }) {
			es = append(es, u)
		}
	}
	es, write, err := change(es)
	if err != nil || !write && len(unkept) == 0 {
		return err
	}
	b, _ = json.Marshal(es)
	f, err := os.CreateTemp(attackStateDir, blockRateFile+".*.tmp")
	if err != nil {
		return fmt.Errorf("%s could not be written: %v", p, err)
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = renameRetry(f.Name(), p)
	}
	if err != nil {
		os.Remove(f.Name())
		return fmt.Errorf("%s could not be written: %v", p, err)
	}
	blockRateMu.Lock()
	if rest := blockRateUnkept[attackStateDir][len(unkept):]; len(rest) > 0 {
		blockRateUnkept[attackStateDir] = rest
	} else {
		delete(blockRateUnkept, attackStateDir)
	}
	blockRateMu.Unlock()
	return nil
}

// renameFile and renameBusy are os.Rename and, on Windows, whether its error
// is another program holding the file a moment (S-419-2); tests replace them.
var (
	renameFile = os.Rename
	renameBusy = renameHeld
)

// renameRetry renames, trying again while the file is held a moment by
// another program (an antivirus or the indexer on Windows: every remote
// check writes the record, and a refusal there spends the button): up to 5
// tries within a second; any other error at once.
func renameRetry(from, to string) error {
	var err error
	for i, wait := 0, 50*time.Millisecond; i < 5; i, wait = i+1, wait*2 {
		if err = renameFile(from, to); err == nil || !renameBusy(err) {
			return err
		}
		if i < 4 {
			time.Sleep(min(wait, 300*time.Millisecond))
		}
	}
	return err
}
