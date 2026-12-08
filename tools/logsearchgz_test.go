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

// N-408-1: a gzip log unpacking past MaxGunzipBytes gives the matches
// found before the cut, said partial (the rest was not searched), never
// an error with none of them.
func TestLogSearchGzipCut(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("winLogSearch reads Windows hosts")
	}
	old := hostenv.MaxGunzipBytes
	hostenv.MaxGunzipBytes = 4096
	t.Cleanup(func() { hostenv.MaxGunzipBytes = old })
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	logs := filepath.Join(base, "logs")
	os.Mkdir(logs, 0o755)
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	for i := 0; i < 400; i++ { // about 20 KB unpacked
		zw.Write([]byte("GET /wp-login.php HTTP/1.1 404 from a scanner\n"))
	}
	zw.Close()
	log := filepath.Join(logs, "access.log.1.gz")
	os.WriteFile(log, b.Bytes(), 0o644)
	withHost(t, &hostenv.Live{})
	env := &Env{LogPaths: []string{filepath.Join(logs, "*.gz")}}
	r, err := logSearch.Run(context.Background(), env, json.RawMessage(`{"path":"`+log+`","pattern":"wp-login","limit":3}`))
	out := asJSON(r)
	if err != nil || strings.Count(out, "wp-login") != 3 || !strings.Contains(out, `"partial":"only the first 4096 bytes of this file, unpacked, were read`) {
		t.Fatalf("%s %v", out, err)
	}
	hostenv.MaxGunzipBytes = old // whole: no partial
	if r, err := logSearch.Run(context.Background(), env, json.RawMessage(`{"path":"`+log+`","pattern":"wp-login","limit":3}`)); err != nil || strings.Contains(asJSON(r), "partial") {
		t.Errorf("whole file: %s %v", asJSON(r), err)
	}
}
