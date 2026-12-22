//go:build !windows

package osutil

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// What from owns under a known name is given, folders with all that is in
// them; a link, what it leads to, a file with a second name and an unknown
// name stay as they are. (The test's own user is both from and to: a file
// given is a new inode.)
func TestGiveFiles(t *testing.T) {
	d, out := t.TempDir(), t.TempDir()
	write := func(p, s string) os.FileInfo {
		t.Helper()
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return fi
	}
	link := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	log := write(filepath.Join(d, "log.jsonl"), "a line\n")
	rep := write(filepath.Join(d, "reports", "a.txt"), "report")
	other := write(filepath.Join(d, "mine.txt"), "not Shentu's")
	target := write(filepath.Join(out, "passwd"), "root")
	inOut := write(filepath.Join(out, "dir", "x"), "x")
	two := write(filepath.Join(out, "two"), "two names")
	link(os.Symlink(filepath.Join(out, "passwd"), filepath.Join(d, "bot.json")))
	link(os.Symlink(filepath.Join(out, "dir"), filepath.Join(d, "cache")))
	link(os.Link(filepath.Join(out, "two"), filepath.Join(d, "state.json")))

	known := func(n string) bool { return n != "mine.txt" }
	given, err := GiveFiles(d, known, os.Getuid(), os.Getuid(), os.Getgid())
	if err != nil || !slices.Equal(given, []string{"log.jsonl", "reports/a.txt", "reports"}) {
		t.Fatalf("given %q %v", given, err)
	}
	same := func(p string, was os.FileInfo) bool {
		fi, err := os.Stat(p)
		return err == nil && os.SameFile(fi, was)
	}
	if b, _ := os.ReadFile(filepath.Join(d, "log.jsonl")); string(b) != "a line\n" || same(filepath.Join(d, "log.jsonl"), log) || same(filepath.Join(d, "reports", "a.txt"), rep) {
		t.Errorf("not a new file with what the old one held: %q", b)
	}
	if fi, _ := os.Stat(filepath.Join(d, "log.jsonl")); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if !same(filepath.Join(d, "mine.txt"), other) || !same(filepath.Join(out, "passwd"), target) || !same(filepath.Join(out, "dir", "x"), inOut) || !same(filepath.Join(d, "state.json"), two) {
		t.Error("a link's target, a second name or an unknown name was changed")
	}
	es, _ := os.ReadDir(d)
	for _, e := range es {
		if strings.Contains(e.Name(), ".give-") {
			t.Errorf("left behind: %s", e.Name())
		}
	}
	// Nothing from does not own is given; a link for the folder is refused.
	if given, err := GiveFiles(d, known, os.Getuid()+1, os.Getuid(), os.Getgid()); err != nil || len(given) != 0 {
		t.Errorf("another's: %q %v", given, err)
	}
	link(os.Symlink(d, filepath.Join(out, "state")))
	if _, err := GiveFiles(filepath.Join(out, "state"), known, os.Getuid(), os.Getuid(), os.Getgid()); err == nil {
		t.Error("a link for the folder was followed")
	}
}
