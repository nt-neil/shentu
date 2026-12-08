package tools

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// S-408-4: log_search on a gzip file cut at MaxGunzipBytes gives no half
// line as a match.
func TestLogSearchGzipCutLine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("winLogSearch reads Windows hosts")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	line := "GET /wp-login.php?from=203.0.113.99 HTTP/1.1 404\n"
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	for i := 0; i < 400; i++ {
		zw.Write([]byte(line))
	}
	zw.Close()
	log := filepath.Join(base, "access.log.1.gz")
	os.WriteFile(log, b.Bytes(), 0o644)
	old := hostenv.MaxGunzipBytes
	t.Cleanup(func() { hostenv.MaxGunzipBytes = old })
	hostenv.MaxGunzipBytes = int64(10*len(line) + strings.Index(line, "203.0.113.99") + len("203.0.113.9"))
	withHost(t, &hostenv.Live{})
	env := &Env{LogPaths: []string{filepath.Join(base, "*.gz")}}
	r, err := logSearch.Run(context.Background(), env, json.RawMessage(`{"path":"`+log+`","pattern":"wp-login","limit":100}`))
	out := asJSON(r)
	if err != nil || strings.Count(out, "wp-login") != 10 || strings.Count(out, "203.0.113.99") != 10 || !strings.Contains(out, `"partial"`) {
		t.Errorf("%s %v", out, err)
	}
}
