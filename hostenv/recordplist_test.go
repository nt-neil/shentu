package hostenv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// macPlist is a binary plist {lastUserName: user, CFBundleVersion: version}.
func macPlist(user, version string) []byte {
	str := func(s string) []byte { return append(bplistLen(5, len(s)), s...) }
	return bplistOf([][]byte{
		{0xd2, 0, 1, 0, 2, 0, 3, 0, 4},
		str("lastUserName"), str("CFBundleVersion"), str(user), str(version),
	})
}

// A binary plist is masked string by string and kept as an XML plist: as
// text its length bytes hid the name ("Vrunner") and a longer mask moved
// its offsets, so the replay could not read it.
func TestMaskBinaryPlist(t *testing.T) {
	login := &entry{Op: "file", Path: "/Library/Preferences/com.apple.loginwindow.plist", data: macPlist("runner", "10.1.2.3")}
	info := &entry{Op: "file", Path: "/Applications/Safari.app/Contents/Info.plist", data: macPlist("runner", "20621.1.15.111.4")}
	(&Masker{Users: []string{"runner"}}).apply([]*entry{login, info})
	for _, c := range []struct {
		e             *entry
		user, version string
	}{
		{login, "user1", "10.0.0.1"}, // an address elsewhere is masked
		{info, "user1", "20621.1.15.111.4"},
	} {
		if bytes.Contains(c.e.data, []byte("runner")) {
			t.Errorf("%s keeps the name:\n%s", c.e.Path, c.e.data)
		}
		v, err := ParsePlist(c.e.data)
		if err != nil {
			t.Fatalf("%s: %v\n%q", c.e.Path, err, c.e.data)
		}
		m, _ := v.(map[string]any)
		if PlistString(m, "lastUserName") != c.user || PlistString(m, "CFBundleVersion") != c.version {
			t.Errorf("%s: %v", c.e.Path, m)
		}
	}
}

// Homebrew's kegs are named by version (Cellar/openjdk/27.0.1.1), and
// SystemVersion.plist holds versions: four dotted numbers there are kept.
func TestMaskMacVersionsKept(t *testing.T) {
	keg := &entry{Op: "dir", Path: "/opt/homebrew/Cellar/openjdk", Names: []string{"27.0.1.1"}}
	cask := &entry{Op: "stat", Path: "/opt/homebrew/Caskroom/zulu/21.0.1.1"}
	other := &entry{Op: "dir", Path: "/etc/hosts.d", Names: []string{"10.1.2.3"}}
	sysver := &entry{Op: "file", Path: "/System/Library/CoreServices/SystemVersion.plist", data: []byte("<plist><dict><key>ProductVersion</key><string>15.7.2.1</string></dict></plist>")}
	(&Masker{}).apply([]*entry{keg, cask, other, sysver})
	if keg.Names[0] != "27.0.1.1" || cask.Path != "/opt/homebrew/Caskroom/zulu/21.0.1.1" || !strings.Contains(string(sysver.data), "15.7.2.1") {
		t.Errorf("versions masked: %v %s %s", keg.Names, cask.Path, sysver.data)
	}
	if other.Names[0] == "10.1.2.3" {
		t.Error("an address elsewhere was kept")
	}
}

func TestEncodePlistXMLRoundTrip(t *testing.T) {
	in := map[string]any{
		"s": "a<b&c", "i": int64(-3), "f": 1.5, "t": true, "n": false,
		"d": []byte{0, 1, 2}, "at": time.Date(2026, 12, 6, 1, 2, 3, 0, time.UTC),
		"a": []any{"x", int64(2), map[string]any{"k": "v"}},
	}
	b, err := encodePlistXML(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParsePlist(b)
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if !reflect.DeepEqual(out, in) {
		t.Errorf("round trip:\n%#v\n%#v", out, in)
	}
}

// changing answers what it ran a second time differently.
type changing struct {
	Source
	n int
}

func (c *changing) Run(ctx context.Context, argv []string) (CmdResult, error) {
	c.n++
	return CmdResult{Stdout: []byte(fmt.Sprint(c.n))}, nil
}

// The facts returned from a recording are built from the first answer to a
// request; a later read of the same thing (the survey after Collect) does not
// replace it in the fixture.
func TestRecorderKeepsFirstAnswer(t *testing.T) {
	rec := NewRecorder(&changing{Source: fakeMacDirs{}})
	argv := []string{"/usr/sbin/lsof", "-nP"}
	first, _ := rec.Run(context.Background(), argv)
	rec.Run(context.Background(), argv)
	dir := filepath.Join(t.TempDir(), "fx")
	if err := rec.Save(dir, nil); err != nil {
		t.Fatal(err)
	}
	rp, err := LoadReplay(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := rp.Run(context.Background(), argv); string(got.Stdout) != string(first.Stdout) {
		t.Errorf("replay %q, the facts saw %q", got.Stdout, first.Stdout)
	}
}

// Names found in the entries (Windows) are numbered the same way whatever
// order the recorder holds the entries in.
func TestMaskWindowsNamesStable(t *testing.T) {
	u, _ := json.Marshal([]WinUser{{Name: "alice", SID: "S-1-5-21-1-2-3-1001"}})
	p, _ := json.Marshal([]WinProcess{{User: `WS1\bobby`, SID: "S-1-5-21-1-2-3-1002"}})
	var want string
	for i := 0; i < 2; i++ {
		es := []*entry{
			{Op: "winuser", Path: "users", data: u},
			{Op: "winproc", Path: "procs", data: p},
			{Op: "file", Path: `C:\Users\alice\a.txt`, data: []byte("alice bobby")},
		}
		if i == 1 {
			es[0], es[1] = es[1], es[0]
		}
		(&Masker{}).apply(es)
		for _, e := range es {
			if e.Op == "file" {
				if want == "" {
					want = e.Path + " " + string(e.data)
				} else if got := e.Path + " " + string(e.data); got != want {
					t.Errorf("numbering changed with the entries' order:\n%s\n%s", want, got)
				}
			}
		}
	}
}
