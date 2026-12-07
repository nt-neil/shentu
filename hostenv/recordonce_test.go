package hostenv

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// movingMac is a Mac whose connections change between two netstat runs:
// every run has one more established connection than the one before.
type movingMac struct {
	fakeMac
	runs *int
}

func (f movingMac) Run(ctx context.Context, argv []string) (CmdResult, error) {
	if strings.Join(argv, " ") != strings.Join(netstatTCPArgv, " ") {
		return f.fakeMac.Run(ctx, argv)
	}
	*f.runs++
	out := netstat15Head
	for i := 0; i < 16+*f.runs; i++ {
		out += "tcp4       0      0  192.0.2.10.22          198.51.100." + strconv.Itoa(100+i) + ".50111     ESTABLISHED     3476         6659  131072  131412    902      0 00102 00000008 00000000000004ad 00000080 04000900      2      0 000001\n"
	}
	return CmdResult{Stdout: []byte(out)}, nil
}

// #371's facts job: netstat is read for the listeners and again for the
// connections; the fixture keeps one answer, so a recording must build its
// facts from that one answer too, or live and replay count differently
// (17 against 18) whenever a connection opens between the two runs.
func TestRecorderOneAnswerPerCommand(t *testing.T) {
	runs := 0
	rec := NewRecorder(movingRoot{movingMac{fakeMac{cmds: map[string]string{}}, &runs}})
	ctx := context.Background()
	if _, err := RunUnmasked(ctx, rec, netstatTCPArgv); err != nil { // the listeners' read
		t.Fatal(err)
	}
	ls := OK([]Listener{{Proto: "tcp", Addr: "0.0.0.0", Port: 22}})
	live := DarwinCollector{}.Connections(ctx, rec, ls)
	if live.Status != StatusOK {
		t.Fatalf("live: %+v", live)
	}
	if runs != 1 {
		t.Errorf("netstat ran %d times", runs)
	}
	dir := filepath.Join(t.TempDir(), "fx")
	if err := rec.Save(dir, &Masker{}); err != nil {
		t.Fatal(err)
	}
	rp, err := LoadReplay(dir)
	if err != nil {
		t.Fatal(err)
	}
	replayed := DarwinCollector{}.Connections(ctx, rp, ls)
	if replayed.Value.Established != live.Value.Established {
		t.Errorf("live %d established, replay %d", live.Value.Established, replayed.Value.Established)
	}
	// A plain Run of the same command is answered once as well.
	a, _ := rec.Run(ctx, netstatTCPArgv)
	b, _ := rec.Run(ctx, netstatTCPArgv)
	if string(a.Stdout) != string(b.Stdout) {
		t.Error("Run answered twice differently")
	}
}

type movingRoot struct{ movingMac }

func (movingRoot) Info() SourceInfo {
	return SourceInfo{GOOS: "darwin", GOARCH: "arm64", Elevated: true}
}

// slowCount answers every command after a pause and counts its runs, so
// callers that ask together all ask before the first answer is back.
type slowCount struct {
	*fakeHost
	runs atomic.Int32
}

func (s *slowCount) Run(ctx context.Context, argv []string) (CmdResult, error) {
	n := s.runs.Add(1)
	time.Sleep(100 * time.Millisecond)
	return CmdResult{Stdout: []byte("run " + strconv.Itoa(int(n)) + "\n")}, nil
}

// S-397-1: callers asking for one command together get the one run, and
// the fixture keeps that run's answer.
func TestRecorderOneRunTogether(t *testing.T) {
	src := &slowCount{fakeHost: newFake(true)}
	rec := NewRecorder(src)
	argv := []string{"/bin/ps", "-ax"}
	got := make([]string, 8)
	var wg sync.WaitGroup
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, _ := RunUnmasked(context.Background(), rec, argv)
			got[i] = string(r.Stdout)
		}()
	}
	wg.Wait()
	if n := src.runs.Load(); n != 1 {
		t.Errorf("ran %d times", n)
	}
	dir := filepath.Join(t.TempDir(), "fx")
	if err := rec.Save(dir, &Masker{}); err != nil {
		t.Fatal(err)
	}
	rp, err := LoadReplay(dir)
	if err != nil {
		t.Fatal(err)
	}
	kept, _ := RunUnmasked(context.Background(), rp, argv)
	for i, g := range got {
		if g != string(kept.Stdout) {
			t.Errorf("caller %d got %q, the fixture keeps %q", i, g, kept.Stdout)
		}
	}
}

// S-397-2: the fixture keeps one answer a command, so a collector must not
// read one command both masked (Run) and as written (RunUnmasked): the two
// are two runs, and the replay gives both the one kept.
func TestCollectorsNoCommandRunBothWays(t *testing.T) {
	hosts := map[string]Source{"linux apt": aptHost(), "linux alpine": alpineHost(), "freebsd": freebsdHost(), "openbsd": openbsdHost()}
	for name, h := range hosts {
		rec := NewRecorder(h)
		Collect(context.Background(), rec)
		ways := map[string]int{}
		for k := range rec.ran {
			raw, argv, _ := strings.Cut(k, "\x00")
			ways[argv]++
			if ways[argv] > 1 {
				t.Errorf("%s: %q read both masked and as written (raw %s)", name, argv, raw)
			}
		}
	}
}
