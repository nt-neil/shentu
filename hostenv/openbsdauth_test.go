package hostenv

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// authlogDir writes authlog (one failed login an hour ago from 203.0.113.10)
// and, as newsyslog leaves them (.agent-team probes bsd-openbsd-o2c),
// authlog.0.gz (one from 203.0.113.9 three hours ago, then newsyslog's
// line, RFC3339) with mtime turned, and authlog.1.gz with mtime older.
func authlogDir(t *testing.T, now time.Time, turned, older time.Duration) string {
	t.Helper()
	dir := t.TempDir()
	stamp := func(d time.Duration) string { return now.Add(-d).Format(time.Stamp) }
	write := func(name string, gz bool, text string, age time.Duration) {
		var b bytes.Buffer
		if gz {
			zw := gzip.NewWriter(&b)
			zw.Write([]byte(text))
			zw.Close()
		} else {
			b.WriteString(text)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		m := now.Add(-age)
		if err := os.Chtimes(p, m, m); err != nil {
			t.Fatal(err)
		}
	}
	turnover := now.Add(-turned).UTC().Format("2006-01-02T15:04:05.000Z") + " openbsd newsyslog[42825]: logfile turned over\n"
	write("authlog", false, turnover+stamp(time.Hour)+" openbsd sshd[4243]: Failed password for invalid user second from 203.0.113.10 port 50001 ssh2\n", time.Hour)
	write("authlog.0.gz", true, stamp(3*time.Hour)+" openbsd sshd[4242]: Failed password for invalid user nosuch from 203.0.113.9 port 50000 ssh2\n"+turnover, turned)
	write("authlog.1.gz", true, stamp(older)+" openbsd sshd[4241]: Failed password for invalid user old from 203.0.113.8 port 50002 ssh2\n", older)
	return dir
}

func TestOpenBSDAuthTurnedOver(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		turned, older time.Duration
		want          []string // sources counted
		partial       string   // in the detail, or "" for none
	}{
		// turned over 2h ago: authlog.0.gz holds the window's first hours
		"turned over in the window": {2 * time.Hour, 200 * time.Hour, []string{"203.0.113.9", "203.0.113.10"}, ""},
		// turned over 30h ago: nothing of the window in it, not read
		"turned over before the window": {30 * time.Hour, 200 * time.Hour, []string{"203.0.113.10"}, ""},
		// turned over twice in the window: authlog.1.gz not read, partial
		"two turnovers in the window": {2 * time.Hour, 20 * time.Hour, []string{"203.0.113.9", "203.0.113.10"}, "authlog.1.gz also in the window, not read"},
	} {
		dir := authlogDir(t, now, c.turned, c.older)
		got := (OpenBSDCollector{}).AuthEvents(context.Background(), &Live{Remap: map[string]string{"/var/log": dir}}, now, nil)
		for _, ip := range []string{"203.0.113.8", "203.0.113.9", "203.0.113.10"} {
			want := 0
			for _, w := range c.want {
				if w == ip {
					want = 1
				}
			}
			if got.Value.FailedBySrc[ip] != want {
				t.Errorf("%s: %s counted %d, want %d (%s %q)", name, ip, got.Value.FailedBySrc[ip], want, got.Status, got.Detail)
			}
		}
		if got.Reason != ReasonUnverified || (c.partial == "") != !strings.Contains(got.Detail, "not read") ||
			(c.partial != "" && !strings.Contains(got.Detail, c.partial)) || (len(c.want) == 2) != strings.Contains(got.Detail, "/var/log/authlog.0.gz") {
			t.Errorf("%s: %s %s %q", name, got.Status, got.Reason, got.Detail)
		}
	}
}

// A gzip file unpacking past MaxGunzipBytes is read up to it: the lines
// before count, the result says it was cut (partial), never complete.
func TestGunzipCap(t *testing.T) {
	old := MaxGunzipBytes
	MaxGunzipBytes = 4096
	t.Cleanup(func() { MaxGunzipBytes = old })
	now := time.Now()
	dir := authlogDir(t, now, 2*time.Hour, 200*time.Hour)
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	line := now.Add(-3*time.Hour).Format(time.Stamp) + " openbsd sshd[4242]: Failed password for invalid user nosuch from 203.0.113.9 port 50000 ssh2\n"
	for i := 0; i < 200; i++ { // about 20 KB unpacked, under 1 KB packed
		zw.Write([]byte(line))
	}
	zw.Close()
	p := filepath.Join(dir, "authlog.0.gz")
	os.WriteFile(p, b.Bytes(), 0o600)
	os.Chtimes(p, now.Add(-2*time.Hour), now.Add(-2*time.Hour))
	n := 0
	err := ScanLines(&Live{}, p, func(string) { n++ })
	if !errors.Is(err, ErrTruncated) || n == 0 || n >= 200 {
		t.Errorf("ScanLines: %d lines, %v", n, err)
	}
	n = 0 // ScanOpened (tools' log reads) is bound the same
	if err := ScanOpened(bytes.NewReader(b.Bytes()), true, func(string) { n++ }); !errors.Is(err, ErrTruncated) || n == 0 || n >= 200 {
		t.Errorf("ScanOpened: %d lines, %v", n, err)
	}
	got := (OpenBSDCollector{}).AuthEvents(context.Background(), &Live{Remap: map[string]string{"/var/log": dir}}, now, nil)
	if c := got.Value.FailedBySrc["203.0.113.9"]; c == 0 || c >= 200 || got.Status != StatusPartial || !strings.Contains(got.Detail, "authlog.0.gz (cut short)") {
		t.Errorf("AuthEvents: %d counted, %s %q", c, got.Status, got.Detail)
	}
}

// A recorded gzip file is kept as its text, masked (op gunzip): never its
// compressed bytes, which no mask can reach. Its replay reads as the live
// host did, the addresses masked.
func TestRecordGunzipMasked(t *testing.T) {
	now := time.Now()
	dir := authlogDir(t, now, 2*time.Hour, 200*time.Hour)
	live := &Live{Remap: map[string]string{"/var/log": dir}}
	rec := NewRecorder(live)
	want := (OpenBSDCollector{}).AuthEvents(context.Background(), rec, now, nil)
	fx := filepath.Join(t.TempDir(), "fx")
	if err := rec.Save(fx, &Masker{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(fx, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m fixture
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	ops := map[string]bool{}
	for _, e := range m.Entries {
		if strings.HasSuffix(e.Path, ".gz") && e.Op != "stat" {
			ops[e.Op] = true
		}
	}
	if !ops["gunzip"] || ops["file"] {
		t.Errorf("gz entries recorded as %v, want gunzip only", ops)
	}
	rp, err := LoadReplay(fx)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	if err := ScanLinesUnmasked(rp, "/var/log/authlog.0.gz", func(l string) { lines = append(lines, l) }); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(lines, "\n")
	if len(lines) != 2 || strings.Contains(all, "203.0.113.9") || !strings.Contains(all, "Failed password for invalid user nosuch from 198.51.100.") {
		t.Errorf("replayed authlog.0.gz: %q", lines)
	}
	got := (OpenBSDCollector{}).AuthEvents(context.Background(), rp, now, nil)
	if want.Value.FailedBySrc["203.0.113.9"] != 1 || len(got.Value.FailedBySrc) != len(want.Value.FailedBySrc) || got.Status != want.Status {
		t.Errorf("live %v %s, replay %v %s", want.Value.FailedBySrc, want.Status, got.Value.FailedBySrc, got.Status)
	}
	// every blob unpacked: no address, no gzip (its magic bytes 1f 8b)
	f, err := os.Open(filepath.Join(fx, "blobs.tgz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	n := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(tr)
		n++
		if bytes.Contains(body, []byte("203.0.113.")) || bytes.HasPrefix(body, []byte{0x1f, 0x8b}) {
			t.Errorf("blob %s: %q", h.Name, body)
		}
	}
	if n == 0 {
		t.Error("no blob read")
	}
}

// Any gzip file a scan opens through a Recorder (not only authlog's) is
// kept as masked text, not its compressed bytes.
func TestRecorderOpenGzipKeepsText(t *testing.T) {
	dir := t.TempDir()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte("Dec  7 22:36:56 openbsd sshd[4242]: Failed password for invalid user nosuch from 203.0.113.9 port 50000 ssh2\n"))
	zw.Close()
	os.WriteFile(filepath.Join(dir, "secure.1.gz"), b.Bytes(), 0o600)
	// a host path (remapped), as the collectors read: a temp dir path is
	// masked as a user path on Windows
	p := "/var/log/secure.1.gz"
	rec := NewRecorder(&Live{Remap: map[string]string{"/var/log": dir}})
	n := 0
	if err := ScanLines(rec, p, func(string) { n++ }); err != nil || n != 1 {
		t.Fatalf("live through the recorder: %d lines, %v", n, err)
	}
	fx := filepath.Join(t.TempDir(), "fx")
	if err := rec.Save(fx, &Masker{}); err != nil {
		t.Fatal(err)
	}
	rp, err := LoadReplay(fx)
	if err != nil {
		t.Fatal(err)
	}
	var gz, raw *entry
	for _, e := range rp.byK {
		if strings.HasSuffix(e.Path, "secure.1.gz") {
			switch e.Op {
			case "gunzip":
				gz = e
			case "file":
				raw = e
			}
		}
	}
	if gz == nil || !strings.Contains(string(gz.data), "from 198.51.100.") || strings.Contains(string(gz.data), "203.0.113.9") {
		t.Errorf("kept: %+v", gz)
	}
	if raw != nil {
		t.Errorf("compressed bytes kept: % x", raw.data[:min(len(raw.data), 8)])
	}
}

// S-408-1: a turned-over authlog that cannot be looked at (a link to
// itself: stat fails with ELOOP) is said unreadable, never skipped.
func TestOpenBSDAuthTurnedOverUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("link loops are a Unix host's")
	}
	now := time.Now()
	for name, only := range map[string]bool{"authlog in the window too": false, "only the turned-over file": true} {
		dir := authlogDir(t, now, 2*time.Hour, 200*time.Hour)
		p := filepath.Join(dir, "authlog.0.gz")
		os.Remove(p)
		if err := os.Symlink(p, p); err != nil {
			t.Fatal(err)
		}
		if only {
			os.Remove(filepath.Join(dir, "authlog"))
		}
		got := (OpenBSDCollector{}).AuthEvents(context.Background(), &Live{Remap: map[string]string{"/var/log": dir}}, now, nil)
		if !strings.Contains(got.Detail, "authlog.0.gz (") || !strings.Contains(got.Detail, "unreadable") || got.Status == StatusOK ||
			(!only && got.Value.FailedBySrc["203.0.113.10"] != 1) {
			t.Errorf("%s: %s %s %q %v", name, got.Status, got.Reason, got.Detail, got.Value.FailedBySrc)
		}
	}
}
