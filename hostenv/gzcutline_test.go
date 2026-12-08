package hostenv

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// S-408-4: a gzip file cut at MaxGunzipBytes ends in the middle of a line;
// that half line is dropped, never read as a line: cut right after
// "from 203.0.113.9" of "from 203.0.113.99", a log_search match or a
// parser would see an address that never tried; cut inside the port
// number, sshd's failure would be counted from half a line.
func TestGunzipCapDropsCutLine(t *testing.T) {
	now := time.Now()
	dir := authlogDir(t, now, 2*time.Hour, 200*time.Hour)
	line := now.Add(-3*time.Hour).Format(time.Stamp) + " openbsd sshd[4242]: Failed password for invalid user nosuch from 203.0.113.99 port 50000 ssh2\n"
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	for i := 0; i < 200; i++ {
		zw.Write([]byte(line))
	}
	zw.Close()
	p := filepath.Join(dir, "authlog.0.gz")
	os.WriteFile(p, b.Bytes(), 0o600)
	os.Chtimes(p, now.Add(-2*time.Hour), now.Add(-2*time.Hour))
	old := MaxGunzipBytes
	t.Cleanup(func() { MaxGunzipBytes = old })
	MaxGunzipBytes = int64(30*len(line) + strings.Index(line, "203.0.113.99") + len("203.0.113.9"))

	for name, scan := range map[string]func(func(string)) error{
		"ScanLines":  func(fn func(string)) error { return ScanLines(&Live{}, p, fn) },
		"ScanOpened": func(fn func(string)) error { return ScanOpened(bytes.NewReader(b.Bytes()), true, fn) },
	} {
		n, bad := 0, ""
		err := scan(func(l string) {
			n++
			if l+"\n" != line {
				bad = l
			}
		})
		if !errors.Is(err, ErrTruncated) || n != 30 || bad != "" {
			t.Errorf("%s: %d lines, %v, half line %q", name, n, err, bad)
		}
	}
	// sshd's lines parse only with "port N" after the address, so the half
	// line above is not counted; one cut inside the port number would be
	MaxGunzipBytes = int64(30*len(line) + strings.Index(line, "port 50000") + len("port 5"))
	got := (OpenBSDCollector{}).AuthEvents(context.Background(), &Live{Remap: map[string]string{"/var/log": dir}}, now, nil)
	if got.Value.FailedBySrc["203.0.113.99"] != 30 || got.Status != StatusPartial {
		t.Errorf("AuthEvents: %v %s %q", got.Value.FailedBySrc, got.Status, got.Detail)
	}
	// a whole file whose last line has no newline still gives that line
	MaxGunzipBytes = old
	b.Reset()
	zw = gzip.NewWriter(&b)
	zw.Write([]byte(line + strings.TrimSuffix(line, "\n")))
	zw.Close()
	n := 0
	if err := ScanOpened(bytes.NewReader(b.Bytes()), true, func(l string) {
		if l+"\n" == line {
			n++
		}
	}); err != nil || n != 2 {
		t.Errorf("whole file, no newline at its end: %d lines, %v", n, err)
	}
	b.Reset() // one line, no newline at all
	zw = gzip.NewWriter(&b)
	zw.Write([]byte(strings.TrimSuffix(line, "\n")))
	zw.Close()
	n = 0
	if err := ScanOpened(bytes.NewReader(b.Bytes()), true, func(l string) {
		if l+"\n" == line {
			n++
		}
	}); err != nil || n != 1 {
		t.Errorf("one line, no newline: %d lines, %v", n, err)
	}
}

// A gzip file recorded for a fixture keeps at most MaxFileBytes of its
// text; cut there, it keeps whole lines only, so the replay reads no half
// line either.
func TestGunzipTextWholeLines(t *testing.T) {
	line := "Dec  8 06:41:10 openbsd sshd[4242]: Failed password for invalid user nosuch from 203.0.113.99 port 50000 ssh2\n"
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	for i := 0; i <= MaxFileBytes/len(line)+1; i++ {
		zw.Write([]byte(line))
	}
	zw.Close()
	text, err := gunzipText(b.Bytes(), nil)
	if !errors.Is(err, ErrTruncated) || len(text) != MaxFileBytes/len(line)*len(line) {
		t.Errorf("%d bytes kept (%d whole lines are %d), %v", len(text), MaxFileBytes/len(line), MaxFileBytes/len(line)*len(line), err)
	}
}
