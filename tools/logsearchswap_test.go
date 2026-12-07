package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// N-387-2: the file log_search judged is the file it reads. Swapped after
// the path's check for a hard link or a link to a root file, it reads
// nothing of it; the log itself, untouched, is read.
func TestLogSearchSwapAfterCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("winLogSearch reads Windows hosts")
	}
	const target = "/etc/hosts" // root's, readable, has "localhost"
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	logs := filepath.Join(base, "logs")
	os.Mkdir(logs, 0o755)
	log := filepath.Join(logs, "app.log")
	withHost(t, &hostenv.Live{})
	env := &Env{LogPaths: []string{filepath.Join(logs, "*.log")}}
	run := func() (any, error) {
		os.Remove(log)
		os.WriteFile(log, []byte("a localhost line of the log\n"), 0o644)
		return logSearch.Run(context.Background(), env, json.RawMessage(`{"path":"`+log+`","pattern":"localhost"}`))
	}
	prev := logSearchChecked
	t.Cleanup(func() { logSearchChecked = prev })

	if r, err := run(); err != nil || !strings.Contains(asJSON(r), "of the log") {
		t.Fatalf("the log itself: %v %v", asJSON(r), err)
	}
	for name, swap := range map[string]func() error{
		"hard link": func() error { os.Remove(log); return os.Link(target, log) },
		"link":      func() error { os.Remove(log); return os.Symlink(target, log) },
	} {
		var serr error
		logSearchChecked = func(string) { serr = swap() }
		r, err := run()
		logSearchChecked = func(string) {}
		if serr != nil {
			t.Logf("%s: could not be made here (%v)", name, serr)
			continue
		}
		if err == nil || strings.Contains(asJSON(r), "localhost") && !strings.Contains(asJSON(r), "of the log") {
			t.Errorf("%s after the check: %s %v", name, asJSON(r), err)
		}
		if err != nil && strings.Contains(err.Error(), "127.0.0.1") {
			t.Errorf("%s: the error quotes the file: %v", name, err)
		}
	}
}

func asJSON(v any) string { b, _ := json.Marshal(v); return string(b) }
