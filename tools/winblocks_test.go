package tools

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nt-neil/shentu/hostenv"
	"github.com/nt-neil/shentu/internal/osutil"
)

// shentu's record of its Windows blocks (winblocks.json) is changed by two
// processes, the patrol service and ShentuBot: these tests run the other
// one as a real second process (this test binary, TestWinBlocksOtherProcess).

// TestWinBlocksOtherProcess is the other process: it records one block in
// the state directory it is given and exits.
func TestWinBlocksOtherProcess(t *testing.T) {
	dir := os.Getenv("SHENTU_WINBLOCKS_DIR")
	if dir == "" {
		t.Skip("the second process of the winblocks.json tests")
	}
	attackStateDir = dir
	os.Stdout.WriteString("recording\n")
	if err := recordWinBlock(context.Background(), os.Getenv("SHENTU_WINBLOCKS_ID"), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

// otherProcessRecords starts the other process recording id; it returns
// once that process is about to change the record, with a channel that
// gets its end.
func otherProcessRecords(t *testing.T, id string) <-chan error {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestWinBlocksOtherProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(), "SHENTU_WINBLOCKS_DIR="+attackStateDir, "SHENTU_WINBLOCKS_ID="+id)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(out)
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			cmd.Wait()
			t.Fatalf("the other process: %v", err)
		}
		if l == "recording\n" {
			break
		}
	}
	done := make(chan error, 1)
	go func() {
		var rest strings.Builder
		bufio.NewReader(r).WriteTo(&rest)
		err := cmd.Wait()
		if err != nil {
			t.Logf("the other process: %s", rest.String())
		}
		done <- err
	}()
	return done
}

// N-366-3 (Q1a): while one process changes the record, the other waits
// for it, and neither change is lost.
func TestWinBlocksTwoProcesses(t *testing.T) {
	onWinFirewall(t)
	var done <-chan error
	t.Cleanup(func() { winBlocksHeld = nil })
	winBlocksHeld = func() {
		winBlocksHeld = nil
		done = otherProcessRecords(t, "Shentu-Block-203.0.113.21")
		select {
		case err := <-done:
			t.Errorf("the other process changed the record while this one held it (%v)", err)
			c := make(chan error, 1)
			c <- err
			done = c
		case <-time.After(500 * time.Millisecond):
		}
	}
	if err := recordWinBlock(context.Background(), "Shentu-Block-203.0.113.22", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the other process: %v", err)
		}
	case <-time.After(time.Minute):
		t.Fatal("the other process still waits after this one let go of the record")
	}
	m, err := winBlocks(context.Background())
	_, a := m["Shentu-Block-203.0.113.21"]
	_, b := m["Shentu-Block-203.0.113.22"]
	if err != nil || !a || !b {
		t.Errorf("record %v %v: the other process's block kept %v, this one's %v", m, err, a, b)
	}
}

// sweepRace runs hook once, right after the sweep read the firewall store.
type sweepRace struct {
	*fwFake
	hook func()
}

func (s *sweepRace) RegValues(key string) (map[string]hostenv.RegValue, error) {
	v, err := s.fwFake.RegValues(key)
	if key == keyFirewallRules && s.hook != nil {
		h := s.hook
		s.hook = nil
		h()
	}
	return v, err
}

// N-366-3 (Q1b): a block another process recorded after the sweep read the
// rules, its rule not written yet, keeps its record: the sweep forgets a
// record only when its rule is gone and its time has passed.
func TestWinSweepKeepsBlockInFlight(t *testing.T) {
	f := onWinFirewall(t)
	id := "Shentu-Block-203.0.113.23"
	h := &sweepRace{fwFake: f}
	h.hook = func() {
		if err := <-otherProcessRecords(t, id); err != nil {
			t.Fatalf("the other process: %v", err)
		}
	}
	hostSource = func() hostenv.Source { return h }
	recordWinBlock(context.Background(), "Shentu-Block-203.0.113.24", time.Now().Add(-time.Minute)) // its task removed it
	if _, err := SweepWinBlocks(context.Background()); err != nil {
		t.Fatal(err)
	}
	m, _ := winBlocks(context.Background())
	if _, ok := m[id]; !ok {
		t.Errorf("the sweep forgot a block in flight: %v", m)
	}
	if _, ok := m["Shentu-Block-203.0.113.24"]; ok {
		t.Errorf("the sweep kept a block that ended: %v", m)
	}
}

// S-366-8: a damaged record stops block_ip, unblock, the sweep and
// uninstall, and the error says where it is and how to repair it.
func TestWinBlocksRecordDamaged(t *testing.T) {
	onWinFirewall(t)
	p, _ := winBlocksPath()
	os.WriteFile(p, []byte("{not json"), 0o600)
	_, err := runBlock(t, `{"ip":"203.0.113.25","reason":"test"}`)
	if err == nil || !strings.Contains(err.Error(), p) || !strings.Contains(err.Error(), "To repair it") || !strings.Contains(err.Error(), "Get-NetFirewallRule -Group Shentu") {
		t.Errorf("block: %v", err)
	}
	if _, err := SweepWinBlocks(context.Background()); err == nil || !strings.Contains(err.Error(), "To repair it") {
		t.Errorf("sweep: %v", err)
	}
}

// S-366-9: uninstall skips, with a warning, a recorded rule of shentu's
// name now in another group, and still removes shentu's own blocks.
func TestRemoveWinBlocksOtherGroup(t *testing.T) {
	f := onWinFirewall(t)
	if _, err := runBlock(t, `{"ip":"203.0.113.26","reason":"test"}`); err != nil {
		t.Fatal(err)
	}
	moved := "Shentu-Block-203.0.113.27"
	f.rules[moved] = strings.Replace(storedRule("", "203.0.113.27", ""), "EmbedCtxt=Shentu", "EmbedCtxt=Admin", 1)
	recordWinBlock(context.Background(), moved, time.Now().Add(time.Hour))
	warn, err := RemoveWinBlocks(context.Background())
	if err != nil || len(warn) != 1 || !strings.Contains(warn[0], moved) {
		t.Errorf("remove all: %v %v", warn, err)
	}
	if f.rules[moved] == "" {
		t.Error("the rule in the other group was removed")
	}
	if _, ok := f.rules["Shentu-Block-203.0.113.26"]; ok {
		t.Error("shentu's own block was not removed")
	}
}

// S-366-10: names in the record are checked before PowerShell sees them
// (-Name and -TaskName take wildcards).
func TestWinBlockRecordNamesChecked(t *testing.T) {
	f := onWinFirewall(t)
	past := winUntilTag + time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	for _, id := range []string{"Shentu-Block-*", "Shentu-Block-203.0.113.2?", "Shentu-Block-1' ;x"} {
		f.rules[id] = storedRule("", "203.0.113.28", "shentu block_ip "+past)
		recordWinBlock(context.Background(), id, time.Now().Add(-time.Hour))
	}
	for _, id := range []string{"Shentu-Block-203.0.113.29", "Shentu-Block-2001-db8--1"} {
		if !winBlockID(id) {
			t.Errorf("%s refused", id)
		}
	}
	if !winBlockID(winRuleID(net.ParseIP("2001:db8::1"))) || !winBlockID(winRuleID(net.ParseIP("203.0.113.29").To4())) {
		t.Error("shentu's own names refused")
	}
	SweepWinBlocks(context.Background())
	RemoveWinBlocks(context.Background())
	for _, s := range f.scripts {
		if strings.Contains(s, "*") || strings.Contains(s, "?") || strings.Contains(s, ";x") {
			t.Errorf("a recorded name went to PowerShell: %.120s", s)
		}
	}
}

// S-366-12: a block renewed after the sweep read the rules (its record now
// ends in the future) is not removed by the sweep: the sweep reads the
// record again, held, right before removing.
func TestWinSweepSkipsRenewed(t *testing.T) {
	f := onWinFirewall(t)
	ip := net.ParseIP("203.0.113.40").To4()
	id := winRuleID(ip)
	f.rules[id] = storedRule(id, ip.String(), "shentu block_ip until=2000-01-01T00:00:00Z") // its task did not run
	recordWinBlock(context.Background(), id, time.Unix(946684800, 0))
	h := &sweepRace{fwFake: f}
	h.hook = func() { // the bot renews it
		hostSource = func() hostenv.Source { return f }
		if _, err := winBlock(context.Background(), ip, time.Hour); err != nil {
			t.Errorf("renew: %v", err)
		}
		hostSource = func() hostenv.Source { return h }
	}
	hostSource = func() hostenv.Source { return h }
	removed, err := SweepWinBlocks(context.Background())
	m, _ := winBlocks(context.Background())
	_, rec := m[id]
	if err != nil || len(removed) != 0 || f.rules[id] == "" || !f.tasks[id] || !rec {
		t.Errorf("sweep removed %v (%v): renewed rule there=%v task=%v record=%v", removed, err, f.rules[id] != "", f.tasks[id], rec)
	}
}

// S-366-13: a record held too long by another process is not waited on
// for ever: block_ip is refused, with nothing written.
func TestWinBlocksLockTimeout(t *testing.T) {
	f := onWinFirewall(t)
	prev := winBlocksLockWait
	winBlocksLockWait = 300 * time.Millisecond
	t.Cleanup(func() { winBlocksLockWait = prev })
	lf, err := os.OpenFile(filepath.Join(attackStateDir, winBlocksLock), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := osutil.Lock(lf); err != nil { // as another process would
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := runBlock(t, `{"ip":"203.0.113.41","reason":"test"}`)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "held by another") || len(f.scripts) != 0 {
			t.Errorf("block while the record is held: %v (scripts %d)", err, len(f.scripts))
		}
	case <-time.After(10 * time.Second):
		osutil.Unlock(lf)
		<-done
		t.Fatal("block_ip still waited for the record after 10s")
	}
}

// lockFromOther is another process's wait for the record's lock, as
// withWinBlocks waits: its own open of the lock file, TryLock every 50ms,
// refused past wait. It says how long it waited and whether it got it.
func lockFromOther(wait time.Duration) (time.Duration, bool) {
	lf, err := os.OpenFile(filepath.Join(attackStateDir, winBlocksLock), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return 0, false
	}
	defer lf.Close()
	start := time.Now()
	for {
		err := osutil.TryLock(lf)
		if err == nil {
			osutil.Unlock(lf)
			return time.Since(start), true
		}
		if !errors.Is(err, osutil.ErrWouldBlock) || time.Since(start) > wait {
			return time.Since(start), false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// N-368-1: the sweep lets go of the record between rules long enough for
// the other process, polling every 50ms, to get it within its time: with
// many rules (L1) and with removals that run to their bound (L2).
func TestWinSweepLetsOtherIn(t *testing.T) {
	for _, c := range []struct {
		name string
		n    int
		ps   time.Duration // one removal's PowerShell
		wait time.Duration // the other process's limit
		hang bool
	}{
		{"L1 twelve rules", 12, 100 * time.Millisecond, 600 * time.Millisecond, false},
		{"L2 two hung removals", 2, 400 * time.Millisecond, 600 * time.Millisecond, true},
	} {
		f := onWinFirewall(t)
		for i := 0; i < c.n; i++ {
			ip := net.IPv4(203, 0, 113, byte(100+i)).To4()
			id := winRuleID(ip)
			f.rules[id] = storedRule(id, ip.String(), "shentu block_ip until=2000-01-01T00:00:00Z")
			recordWinBlock(context.Background(), id, time.Unix(946684800, 0))
		}
		started := make(chan struct{})
		var once sync.Once
		runPowerShell = func(ctx context.Context, s string) ([]byte, error) {
			once.Do(func() { close(started) })
			select {
			case <-time.After(c.ps):
			case <-ctx.Done():
			}
			if c.hang {
				return nil, errors.New("killed: PowerShell ran past its time")
			}
			return f.ps(ctx, s)
		}
		type got struct {
			waited time.Duration
			ok     bool
		}
		res := make(chan got, 1)
		go func() {
			<-started
			time.Sleep(c.ps / 4) // the sweep is in its first rule
			w, ok := lockFromOther(c.wait)
			res <- got{w, ok}
		}()
		SweepWinBlocks(context.Background())
		if r := <-res; !r.ok {
			t.Errorf("%s: the other process waited %v and did not get the record (its limit %v)", c.name, r.waited.Round(time.Millisecond), c.wait)
		}
	}
}

// S-368-2: the sweep, forgetting a block whose rule is gone, removes its
// task too; uninstall removes shentu's tasks left in \Shentu\ without a
// record, so the folder can go.
func TestWinTasksLeftBehind(t *testing.T) {
	f := onWinFirewall(t)
	id := "Shentu-Block-203.0.113.60"
	f.tasks[id] = true // its rule was removed, its PowerShell cut off before the task
	recordWinBlock(context.Background(), id, time.Now().Add(-time.Hour))
	SweepWinBlocks(context.Background())
	m, _ := winBlocks(context.Background())
	if _, ok := m[id]; ok || f.tasks[id] {
		t.Errorf("after the sweep: record %v, task left %v", m, f.tasks[id])
	}
	f.tasks["Shentu-Block-203.0.113.61"] = true // no record
	if _, err := RemoveWinBlocks(context.Background()); err != nil || len(f.tasks) != 0 {
		t.Errorf("uninstall: %v, tasks left %v", err, f.tasks)
	}
}

// S-368-3: waiting for the record ends with the caller's context.
func TestWinBlocksLockWaitCtx(t *testing.T) {
	f := onWinFirewall(t)
	prev := winBlocksLockWait
	winBlocksLockWait = 5 * time.Second
	t.Cleanup(func() { winBlocksLockWait = prev })
	lf, err := os.OpenFile(filepath.Join(attackStateDir, winBlocksLock), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := osutil.Lock(lf); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	_, err = winBlock(ctx, net.ParseIP("203.0.113.62").To4(), time.Hour)
	if d := time.Since(t0); err == nil || d > time.Second || len(f.scripts) != 0 {
		t.Errorf("block with a 50ms context while the record is held: %v after %v (scripts %d)", err, d.Round(time.Millisecond), len(f.scripts))
	}
}

// S-368-5: a record whose rule and task are both gone (the task ran) is
// forgotten without PowerShell.
func TestWinSweepForgetsWithoutPowerShell(t *testing.T) {
	f := onWinFirewall(t)
	recordWinBlock(context.Background(), "Shentu-Block-203.0.113.63", time.Now().Add(-time.Hour))
	if _, err := SweepWinBlocks(context.Background()); err != nil {
		t.Fatal(err)
	}
	m, _ := winBlocks(context.Background())
	if len(m) != 0 || len(f.scripts) != 0 {
		t.Errorf("record %v, PowerShell run %d times", m, len(f.scripts))
	}
}

// S-368-6: uninstall's task pattern is matched case-sensitively, as the
// names shentu gives (PowerShell's -match ignores case).
func TestWinDropTaskFolderCaseSensitive(t *testing.T) {
	if !strings.Contains(winDropTaskFolderScript, "-cmatch '"+reWinBlockID.String()+"'") {
		t.Error(winDropTaskFolderScript)
	}
}
