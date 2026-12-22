//go:build !windows

package osutil

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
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
	// Gone between the listing and the open, a file and a folder: passed over.
	write(filepath.Join(d, "gone.tmp"), "x")
	os.Mkdir(filepath.Join(d, "gonedir"), 0o700)
	giveListed = func(p string) {
		if strings.HasPrefix(p, "gone") {
			os.Remove(filepath.Join(d, p))
		}
	}
	given, err = GiveFiles(d, func(n string) bool { return strings.HasPrefix(n, "gone") || n == "log.jsonl" }, os.Getuid(), os.Getuid(), os.Getgid())
	giveListed = func(string) {}
	if err != nil || !slices.Equal(given, []string{"log.jsonl"}) {
		t.Errorf("gone before the open: %q %v", given, err)
	}
	// from below 0: whoever's it is, and its time is kept.
	old := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(filepath.Join(d, "reports", "a.txt"), old, old); err != nil {
		t.Fatal(err)
	}
	given, err = GiveFiles(d, nil, -1, os.Getuid(), os.Getgid())
	if err != nil || !slices.Equal(given, []string{"log.jsonl", "mine.txt", "reports/a.txt", "reports"}) {
		t.Errorf("anyone's: %q %v", given, err)
	}
	if fi, err := os.Stat(filepath.Join(d, "reports", "a.txt")); err != nil || !fi.ModTime().Equal(old) {
		t.Errorf("its time: %v %v", fi, err)
	}
	if !same(filepath.Join(out, "passwd"), target) || !same(filepath.Join(out, "dir", "x"), inOut) || !same(filepath.Join(d, "state.json"), two) {
		t.Error("anyone's: a link's target or a second name was changed")
	}
	// Errors quote the names the account chose.
	if err := (&giver{dir: d}).fail("open", "a\x1b[2Jb", os.ErrPermission); strings.ContainsRune(err.Error(), 0x1b) || !strings.Contains(err.Error(), `a\x1b[2Jb`) {
		t.Errorf("not quoted: %q", err)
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

// Root's reads in the account's folder: a regular file of a bounded size,
// not a link, a FIFO (with or without a writer that says nothing) or a
// folder, and never a wait.
func TestOpenRegular(t *testing.T) {
	d := t.TempDir()
	p := func(n string) string { return filepath.Join(d, n) }
	if err := os.WriteFile(p("log"), []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p("log"), p("link")); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"fifo", "held"} {
		if err := syscall.Mkfifo(p(n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w, err := os.OpenFile(p("held"), os.O_RDWR, 0) // a writer that writes nothing
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if f, err := OpenRegular(p("log"), 5); err != nil {
		t.Error(err)
	} else {
		f.Close()
	}
	if _, err := OpenRegular(p("none"), 5); !os.IsNotExist(err) {
		t.Errorf("none: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, n := range []string{"link", "fifo", "held", "."} {
			if f, err := OpenRegular(p(n), 5); err == nil {
				f.Close()
				t.Errorf("%s was opened", n)
			}
		}
		if f, err := OpenRegular(p("log"), 4); err == nil {
			f.Close()
			t.Error("larger than max was opened")
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("it waited")
	}
}
