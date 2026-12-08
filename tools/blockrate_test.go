package tools

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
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

// The caps: a remote request past one is refused, nothing counted; the
// terminal's blocks are counted and never refused; an address blocked in
// the last day is not counted again; entries older than a day drop out.
func TestBlockRateAdmit(t *testing.T) {
	prevD := attackStateDir
	t.Cleanup(func() { attackStateDir = prevD })
	attackStateDir = t.TempDir()
	rateCaps(t, 2, 3)
	ctx := context.Background()
	now := time.Now()
	admit := func(ip string, remote bool, at time.Time) error {
		_, _, err := blockRateAdmit(ctx, net.ParseIP(ip), remote, at)
		return err
	}
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		if err := admit(ip, true, now); err != nil {
			t.Fatalf("%s: %v", ip, err)
		}
	}
	err := admit("203.0.113.3", true, now)
	if codeOf(err) != BlockRateLimit || !strings.Contains(err.Error(), "block_max_per_hour") || !strings.Contains(err.Error(), now.Add(time.Hour).Format("2006-01-02T15")) {
		t.Fatalf("third remote in the hour: %v", err)
	}
	if err := admit("203.0.113.1", true, now.Add(30*time.Minute)); err != nil { // already blocked: not counted again
		t.Errorf("an address blocked already: %v", err)
	}
	if err := admit("203.0.113.3", false, now); err != nil { // the terminal: counted, not refused
		t.Errorf("terminal past the cap: %v", err)
	}
	later := now.Add(2 * time.Hour) // the hour is free, the day has 3
	if err := admit("203.0.113.4", true, later); codeOf(err) != BlockRateLimit || !strings.Contains(err.Error(), "block_max_per_day") {
		t.Errorf("past the day: %v", err)
	}
	if err := admit("203.0.113.4", true, now.Add(25*time.Hour)); err != nil {
		t.Errorf("a day later: %v", err)
	}
	var es []blockRateEntry
	b, _ := os.ReadFile(filepath.Join(attackStateDir, blockRateFile))
	json.Unmarshal(b, &es)
	if len(es) != 1 || es[0].IP != "203.0.113.4" {
		t.Errorf("record after a day: %+v", es)
	}
	rateCaps(t, 0, 0) // no cap
	for i := 0; i < 5; i++ {
		if err := admit(net.IPv4(198, 51, 100, byte(i)).String(), true, now.Add(26*time.Hour)); err != nil {
			t.Errorf("no cap: %v", err)
		}
	}
	if SetBlockRate(-1, 3) == nil {
		t.Error("a negative cap was taken")
	}
}

// A record that cannot be read: a remote request is refused, saying how to
// repair it; the terminal's block goes on, with a warning.
func TestBlockRateDamaged(t *testing.T) {
	prevD := attackStateDir
	t.Cleanup(func() { attackStateDir = prevD })
	attackStateDir = t.TempDir()
	rateCaps(t, 30, 200)
	os.WriteFile(filepath.Join(attackStateDir, blockRateFile), []byte("{not json"), 0o600)
	ip := net.ParseIP("203.0.113.9")
	if _, _, err := blockRateAdmit(context.Background(), ip, true, time.Now()); codeOf(err) != BlockStateError || !strings.Contains(err.Error(), "move it aside") {
		t.Errorf("remote: %v", err)
	}
	warn, _, err := blockRateAdmit(context.Background(), ip, false, time.Now())
	if err != nil || !strings.Contains(warn, "not counted") || !strings.Contains(warn, "remote requests are refused") {
		t.Errorf("terminal: %q %v", warn, err)
	}
}

// Through block_ip itself (pf, faked): the terminal past the cap blocks,
// a button (Env.Remote, the caller's) past it is refused and pf is not
// touched; a block that fails is not counted.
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
	rateCaps(t, 3, 200) // the hour has 203.0.113.40 and .42
	f.addFail = true
	if _, err := block("203.0.113.44", true); err == nil {
		t.Fatal("pf's add failing still blocked")
	}
	f.addFail = false
	if _, err := block("203.0.113.45", true); err != nil {
		t.Errorf("after a failed block, the hour's third: %v", err)
	}
	// a damaged record: the terminal blocks and is told
	os.WriteFile(filepath.Join(attackStateDir, blockRateFile), []byte("{"), 0o600)
	r, err = block("203.0.113.43", false)
	if m, _ := r.(map[string]any); err != nil || !f.has("203.0.113.43") || !strings.Contains(m["block_count"].(string), "could not be kept") {
		t.Errorf("terminal, damaged record: %v %v", r, err)
	}
}

// A block that then fails is not counted: undo takes it back.
func TestBlockRateUndo(t *testing.T) {
	prevD := attackStateDir
	t.Cleanup(func() { attackStateDir = prevD })
	attackStateDir = t.TempDir()
	rateCaps(t, 1, 200)
	now := time.Now()
	_, undo, err := blockRateAdmit(context.Background(), net.ParseIP("203.0.113.5"), true, now)
	if err != nil {
		t.Fatal(err)
	}
	undo()
	if _, _, err := blockRateAdmit(context.Background(), net.ParseIP("203.0.113.6"), true, now); err != nil {
		t.Errorf("after the undo, the hour is free again: %v", err)
	}
}

// An address blocked again is counted at its first block, not again: its
// time is not moved, so it leaves the hour on time.
func TestBlockRateReblockKeepsTime(t *testing.T) {
	prevD := attackStateDir
	t.Cleanup(func() { attackStateDir = prevD })
	attackStateDir = t.TempDir()
	rateCaps(t, 1, 100)
	now := time.Now()
	for _, c := range []struct {
		ip string
		at time.Duration
	}{{"203.0.113.1", 0}, {"203.0.113.1", 30 * time.Minute}, {"203.0.113.2", 61 * time.Minute}} {
		if _, _, err := blockRateAdmit(context.Background(), net.ParseIP(c.ip), true, now.Add(c.at)); err != nil {
			t.Errorf("%s at +%v: %v", c.ip, c.at, err)
		}
	}
}
