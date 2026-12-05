package tools

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/nt-neil/shentu/hostenv"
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
	if err := recordWinBlock(os.Getenv("SHENTU_WINBLOCKS_ID"), time.Now().Add(time.Hour)); err != nil {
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
	if err := recordWinBlock("Shentu-Block-203.0.113.22", time.Now().Add(time.Hour)); err != nil {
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
	m, err := winBlocks()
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
	recordWinBlock("Shentu-Block-203.0.113.24", time.Now().Add(-time.Minute)) // its task removed it
	if _, err := SweepWinBlocks(context.Background()); err != nil {
		t.Fatal(err)
	}
	m, _ := winBlocks()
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
	recordWinBlock(moved, time.Now().Add(time.Hour))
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
		recordWinBlock(id, time.Now().Add(-time.Hour))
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
