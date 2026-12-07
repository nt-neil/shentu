package hostenv

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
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
