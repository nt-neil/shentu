package detect

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/nt-neil/shentu/hostenv"
)

// A log with an owner set (Homebrew on macOS, read as root) is read only
// when the file opened is a regular file of that owner's with one link: a
// hard link, or a folder swapped for a link to another owner's file, is
// refused, as is a log whose owner could not be told.
func TestReadLogOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("owners and links are Unix's")
	}
	if os.Getuid() == 0 {
		t.Skip("as root the test's file is root's, which is never read this way")
	}
	dir := t.TempDir()
	logs := filepath.Join(dir, "logs")
	os.Mkdir(logs, 0o755)
	os.WriteFile(filepath.Join(logs, "access.log"), []byte("line\n"), 0o644)
	src := &hostenv.Live{Remap: map[string]string{"/logs": logs}}
	me := os.Getuid()
	read := func(p string, owner int) error {
		var n int
		_, _, err := ReadLog(src, p, nil, NewBudget(DefaultBudgetBytes, time.Minute), ReadOpts{Want: &hostenv.LogSource{Path: p, OwnerUID: &owner}}, func(Line) { n++ })
		if err == nil && n != 1 {
			t.Errorf("%s: %d lines", p, n)
		}
		return err
	}
	if err := read("/logs/access.log", me); err != nil {
		t.Errorf("own file: %v", err)
	}
	if err := read("/logs/access.log", me+1); !errors.Is(err, errNotOwned) {
		t.Errorf("another owner: %v", err)
	}
	if err := read("/logs/access.log", 0); !errors.Is(err, errNotOwned) {
		t.Errorf("root as the owner: %v", err)
	}
	// F4: root meant (FreeBSD's logs): still the file must be root's
	var n int
	root := 0
	if _, _, err := ReadLog(src, "/logs/access.log", nil, NewBudget(DefaultBudgetBytes, time.Minute), ReadOpts{Want: &hostenv.LogSource{Path: "/logs/access.log", OwnerUID: &root, OwnerRoot: true}}, func(Line) { n++ }); !errors.Is(err, errNotOwned) || n != 0 {
		t.Errorf("root meant, the file a user's: %v %d", err, n)
	}
	if err := read("/logs/access.log", -1); !errors.Is(err, errNotOwned) {
		t.Errorf("owner not told: %v", err)
	}
	os.Link(filepath.Join(logs, "access.log"), filepath.Join(dir, "elsewhere"))
	if err := read("/logs/access.log", me); !errors.Is(err, errNotOwned) {
		t.Errorf("hard link: %v", err)
	}
	// S-387-2: a link, even to the owner's own file, is not read
	os.Remove(filepath.Join(dir, "elsewhere"))
	os.WriteFile(filepath.Join(dir, "own"), []byte("own\n"), 0o644)
	os.Symlink(filepath.Join(dir, "own"), filepath.Join(logs, "linked.log"))
	if err := read("/logs/linked.log", me); err == nil {
		t.Errorf("a link to the owner's own file was read")
	}
	// no owner set (Linux's logs): not checked here
	if _, _, err := ReadLog(src, "/logs/access.log", nil, NewBudget(DefaultBudgetBytes, time.Minute), ReadOpts{Want: &hostenv.LogSource{Path: "/logs/access.log"}}, func(Line) {}); err != nil {
		t.Errorf("no owner set: %v", err)
	}
}
