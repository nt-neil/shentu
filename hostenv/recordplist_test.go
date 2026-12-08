package hostenv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

// N-382-1: a binary plist that does not decode, or cannot be written back,
// is not kept: never masked as text, read as not recorded on replay. A
// null object is left out, the rest kept.
func TestMaskBinaryPlistFailClosed(t *testing.T) {
	str := func(s string) []byte { return append(bplistLen(5, len(s)), s...) }
	null := bplistOf([][]byte{{0xd2, 0, 1, 0, 2, 0, 3, 0, 4}, str("lastUserName"), str("x"), str("runner"), {0x00}})
	big := []byte{0xdf, 0x11, byte(8000 >> 8), byte(8000 & 0xff)}
	for i := 0; i < 8000; i++ {
		big = append(big, 0, 1)
	}
	for i := 0; i < 8000; i++ {
		big = append(big, 0, 2)
	}
	over := bplistOf([][]byte{big, str("lastUserName"), str("runner")})
	if _, err := ParsePlist(over); err == nil {
		t.Fatal("the over-budget plist decodes: the test does not test")
	}
	pn := &entry{Op: "file", Path: "/Library/Preferences/null.plist", data: null}
	po := &entry{Op: "file", Path: "/Library/Preferences/over.plist", data: over}
	(&Masker{Users: []string{"runner"}}).apply([]*entry{pn, po})
	for _, e := range []*entry{pn, po} {
		if bytes.Contains(e.data, []byte("runner")) {
			t.Errorf("%s keeps the name", e.Path)
		}
	}
	if v, err := ParsePlist(pn.data); err != nil || PlistString(v.(map[string]any), "lastUserName") != "user1" {
		t.Errorf("null object: %v %v\n%s", v, err, pn.data)
	}
	if po.Err != "unmaskable" || string(po.data) != unmaskable {
		t.Errorf("over budget kept: err %q, %q", po.Err, po.data)
	}
	dir := filepath.Join(t.TempDir(), "fx")
	rec := &Recorder{got: map[string]*entry{po.key(): po}}
	if err := rec.Save(dir, nil); err != nil {
		t.Fatal(err)
	}
	rp, err := LoadReplay(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rp.ReadFile(po.Path); !errors.Is(err, ErrNotRecorded) {
		t.Errorf("replay of an unmaskable plist: %v", err)
	}
}

// S-382-1: only version keys keep four dotted numbers in a version plist,
// XML or binary; Homebrew's folders keep them in paths and names only.
func TestMaskMacVersionsNarrow(t *testing.T) {
	str := func(s string) []byte { return append(bplistLen(5, len(s)), s...) }
	info := &entry{Op: "file", Path: "/Applications/X.app/Contents/Info.plist", data: bplistOf([][]byte{
		{0xd2, 0, 1, 0, 2, 0, 3, 0, 4}, str("CFBundleVersion"), str("ServerAddress"), str("27.0.1.1"), str("203.0.113.45")})}
	xinfo := &entry{Op: "file", Path: "/Applications/Y.app/Contents/Info.plist", data: []byte(
		"<plist><dict><key>CFBundleShortVersionString</key><string>16.4.1.2</string><key>ServerAddress</key><string>203.0.113.45</string></dict></plist>")}
	conf := &entry{Op: "file", Path: "/opt/homebrew/Cellar/nginx/1.27.0/.bottle/etc/nginx/nginx.conf", data: []byte("listen 203.0.113.45:80;\n")}
	(&Masker{}).apply([]*entry{info, xinfo, conf})
	for _, c := range []struct {
		e   *entry
		key string
		ver string
	}{{info, "CFBundleVersion", "27.0.1.1"}, {xinfo, "CFBundleShortVersionString", "16.4.1.2"}} {
		v, err := ParsePlist(c.e.data)
		if err != nil {
			t.Fatalf("%s: %v", c.e.Path, err)
		}
		m := v.(map[string]any)
		if PlistString(m, c.key) != c.ver || PlistString(m, "ServerAddress") == "203.0.113.45" {
			t.Errorf("%s: %v", c.e.Path, m)
		}
	}
	if strings.Contains(string(conf.data), "203.0.113.45") {
		t.Errorf("a file below Cellar keeps an address: %s", conf.data)
	}
}

// S-382-3: of two reads of one file or folder, the fuller is kept: not cut
// short, or with the larger cap; equal ones keep the first.
func TestRecorderKeepsFullerRead(t *testing.T) {
	r := &Recorder{got: map[string]*entry{}}
	r.put(&entry{Op: "file", Path: "/a", data: []byte("head"), limit: 4096})
	r.put(&entry{Op: "file", Path: "/a", data: []byte("whole")})
	r.put(&entry{Op: "file", Path: "/b", data: []byte("whole")})
	r.put(&entry{Op: "file", Path: "/b", data: []byte("head"), limit: 4096})
	r.put(&entry{Op: "file", Path: "/c", Err: "truncated", limit: 1 << 20})
	r.put(&entry{Op: "file", Path: "/c", data: []byte("small"), limit: 4096})
	r.put(&entry{Op: "dir", Path: "/d", Names: []string{"x"}, limit: 1, cut: true})
	r.put(&entry{Op: "dir", Path: "/d", Names: []string{"x", "y"}})
	for k, want := range map[string]string{"/a": "whole", "/b": "whole", "/c": "small"} {
		if got := string(r.got["file\x00"+k].data); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
	if n := r.got["dir\x00/d"].Names; len(n) != 2 {
		t.Errorf("folder: %v", n)
	}
}
