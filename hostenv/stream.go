package hostenv

// Streaming reads for logs and command output that can be far larger than
// the memory Shentu may use (it must run on a 512 MB VPS): lines are
// handed to a callback one at a time, so memory stays flat whatever the
// size of the file.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// MaxLineBytes is the longest line a scan accepts; a longer one ends the
// scan with bufio.ErrTooLong, as tools' readLines did.
const MaxLineBytes = 1 << 20

// Opener is implemented by Sources that can stream a file.
type Opener interface {
	Open(path string) (io.ReadCloser, error)
}

// LineRunner is implemented by Sources that can stream a command's stdout.
type LineRunner interface {
	RunLines(ctx context.Context, argv []string, fn func(line string)) (CmdResult, error)
}

// ScanLines calls fn for each line of path (gunzipped when it ends in
// .gz), secret-masked, without holding the file in memory. Sources that
// cannot stream fall back to ReadFile (bounded by MaxFileBytes).
func ScanLines(src Source, path string, fn func(line string)) error {
	return scanFile(src, path, true, fn)
}

// scanFile streams path's lines; masked says whether each is secret-masked.
// Only tables that hold numbers (/proc/net) skip it, for speed.
func scanFile(src Source, path string, masked bool, fn func(line string)) error {
	return scanFileUntil(src, path, masked, func(l string) bool { fn(l); return true })
}

// scanFileUntil is scanFile whose fn can stop the scan by returning false
// (the scan then ends without error).
func scanFileUntil(src Source, path string, masked bool, fn func(line string) bool) error {
	var r io.Reader
	var cut error // a ReadFile fallback that was cut short: the lines read count, the scan is not complete
	if o, ok := src.(Opener); ok {
		f, err := o.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	} else {
		b, err := src.ReadFile(path)
		if err != nil && !errors.Is(err, ErrTruncated) {
			return err
		}
		cut = err
		r = bytes.NewReader(b)
	}
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gunzipCap(gz)
	}
	var err error
	if masked {
		err = scanUntil(r, fn)
	} else {
		err = scanPlainUntil(r, fn)
	}
	if err == errStopScan {
		return nil // stopped by fn: what it wanted was found
	}
	if err == nil {
		err = cut
	}
	return err
}

var errStopScan = errors.New("scan stopped")

// A private key block spans lines, so line-by-line masking alone would
// let its body through. A BEGIN ... PRIVATE KEY marker anywhere in a line
// opens a block (the rest of that line is masked); the block then swallows
// PEM-shaped lines only (base64, optionally quoted or ending in "\n", a
// "Name: value" header, blank) until its END line. The first line that is
// not PEM-shaped ends it and is passed on, masked: a log line always has a
// time stamp and spaces, so a marker an attacker writes into a log message
// cannot hide the lines after it.
var (
	pemBegin = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	pemEnd   = regexp.MustCompile(`-----END [A-Z ]*PRIVATE KEY-----`)
	pemBody  = regexp.MustCompile(`^(?:["']?[A-Za-z0-9+/=]*(?:\\n)?["']?,?|[A-Za-z-]+: .*)$`)
)

// keyMasker is the line state machine shared by scans and recordings.
type keyMasker struct{ inKey bool }

// line returns what to pass on for l, and false to pass nothing.
func (k *keyMasker) line(l string) (string, bool) {
	if k.inKey {
		if loc := pemEnd.FindStringIndex(l); loc != nil {
			k.inKey = false
			if rest := strings.TrimSpace(l[loc[1]:]); rest != "" {
				return k.line(l[loc[1]:])
			}
			return "", false
		}
		if pemBody.MatchString(strings.TrimSpace(l)) {
			return "", false // the key body never leaves
		}
		k.inKey = false // not a key after all: back to normal lines
	}
	if loc := pemBegin.FindStringIndex(l); loc != nil && pemEnd.FindStringIndex(l[loc[1]:]) == nil {
		k.inKey = true
		return MaskSecrets(l[:loc[0]]) + "[REDACTED PRIVATE KEY]", true
	}
	return MaskSecrets(l), true
}

// ScanLinesUnmasked is ScanLines without masking, for parsers that match
// the text as written (sshd's log lines: a mask must not change a count)
// and mask only what they output.
func ScanLinesUnmasked(src Source, path string, fn func(line string)) error {
	return scanFile(src, path, false, fn)
}

func scanPlain(r io.Reader, fn func(string)) error {
	return scanPlainUntil(r, func(l string) bool { fn(l); return true })
}

func scanPlainUntil(r io.Reader, fn func(string) bool) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), MaxLineBytes)
	for sc.Scan() {
		if !fn(sc.Text()) {
			return errStopScan
		}
	}
	return sc.Err()
}

func scan(r io.Reader, fn func(string)) error {
	return scanUntil(r, func(l string) bool { fn(l); return true })
}

func scanUntil(r io.Reader, fn func(string) bool) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), MaxLineBytes)
	var km keyMasker
	for sc.Scan() {
		if out, ok := km.line(sc.Text()); ok && !fn(out) {
			return errStopScan
		}
	}
	return sc.Err()
}

// maskLines masks a whole buffer with the same line rules as scan, with no
// line length limit, keeping the buffer's own line ends. Every Source uses
// it for whole files, so a BEGIN marker planted at the top of a file the
// attacker can write (a crontab, authorized_keys) hides only a bounded,
// PEM-shaped block, never the rest of the file.
func maskLines(b []byte) []byte {
	var km keyMasker
	lines := strings.SplitAfter(string(b), "\n")
	var out strings.Builder
	out.Grow(len(b))
	for _, l := range lines {
		if l == "" {
			continue
		}
		body := strings.TrimRight(l, "\n")
		end := l[len(body):]
		if masked, ok := km.line(body); ok {
			out.WriteString(masked)
			out.WriteString(end)
		}
	}
	return []byte(out.String())
}

// RawLineRunner is implemented by Sources that can stream a command's
// stdout unmasked.
type RawLineRunner interface {
	RunLinesUnmasked(ctx context.Context, argv []string, fn func(line string)) (CmdResult, error)
}

// RunLinesUnmasked is RunLines without masking (see ScanLinesUnmasked).
// A Source that cannot give the text unmasked (a replayed fixture, already
// masked) gives what it has.
func RunLinesUnmasked(ctx context.Context, src Source, argv []string, fn func(line string)) (CmdResult, error) {
	if lr, ok := src.(RawLineRunner); ok {
		return lr.RunLinesUnmasked(ctx, argv, fn)
	}
	if lr, ok := src.(LineRunner); ok {
		return lr.RunLines(ctx, argv, fn)
	}
	res, err := src.Run(ctx, argv)
	if err == nil || errors.Is(err, ErrTruncated) {
		if serr := scanPlain(bytes.NewReader(res.Stdout), fn); serr != nil && err == nil {
			err = serr
		}
	}
	res.Stdout = nil
	return res, err
}

// RunLines streams argv's stdout to fn line by line through src; Sources
// that cannot stream fall back to Run.
func RunLines(ctx context.Context, src Source, argv []string, fn func(line string)) (CmdResult, error) {
	if lr, ok := src.(LineRunner); ok {
		return lr.RunLines(ctx, argv, fn)
	}
	res, err := src.Run(ctx, argv)
	if err == nil || errors.Is(err, ErrTruncated) {
		if serr := scan(bytes.NewReader(res.Stdout), fn); serr != nil && err == nil {
			err = serr
		}
	}
	res.Stdout = nil
	return res, err
}

// Open streams a regular file (no size cap; callers scan it).
func (l *Live) Open(path string) (io.ReadCloser, error) {
	f, err := openRead(l.path(path), false)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, &os.PathError{Op: "read", Path: path, Err: notRegular("not a regular file")}
	}
	return f, nil
}

// RunLines streams an allowlisted command's stdout (Runner.RunLines).
func (l *Live) RunLines(ctx context.Context, argv []string, fn func(line string)) (CmdResult, error) {
	return l.Runner.RunLines(ctx, argv, fn)
}

// RunLinesUnmasked streams an allowlisted command's stdout as written.
func (l *Live) RunLinesUnmasked(ctx context.Context, argv []string, fn func(line string)) (CmdResult, error) {
	return l.Runner.RunLinesUnmasked(ctx, argv, fn)
}

// MaxGunzipBytes bounds what one gzip file unpacks to: past it the scan
// ends with ErrTruncated (its lines so far count, the result is partial),
// so a small file that unpacks huge cannot run the scan on. Plain logs of
// 200 MB are streamed (TestAuthLogStreamsInFlatMemory): the bound is above
// that, not a cut of real logs. A var for the tests.
var MaxGunzipBytes int64 = 256 << 20

func gunzipCap(z io.Reader) io.Reader {
	return &capReader{r: z, left: MaxGunzipBytes, max: MaxGunzipBytes}
}

// capReader passes on whole lines only: the text after the last newline
// waits until the file is known to end there (EOF). A cut, or any other
// error, drops it: half a line cut at the bound (S-408-4) could read as
// another address, or count an event from half its line. A line longer
// than MaxLineBytes is passed on as is, for the scanner to refuse.
type capReader struct {
	r         io.Reader
	left, max int64
	pend, buf []byte
	err       error
}

func (c *capReader) Read(p []byte) (int, error) {
	for {
		if i := bytes.LastIndexByte(c.pend, '\n'); i >= 0 || len(c.pend) > MaxLineBytes || c.err == io.EOF && len(c.pend) > 0 {
			if i < 0 || len(c.pend) > MaxLineBytes || c.err == io.EOF {
				i = len(c.pend) - 1
			}
			n := copy(p, c.pend[:i+1])
			c.pend = c.pend[n:]
			return n, nil
		}
		if c.err != nil {
			c.pend = nil // the half line before a cut or an error
			return 0, c.err
		}
		if c.left <= 0 {
			c.err = io.EOF
			if n, _ := io.ReadFull(c.r, make([]byte, 1)); n > 0 {
				c.err = fmt.Errorf("%w: unpacks to more than %d bytes", ErrTruncated, c.max)
			}
			continue
		}
		if c.buf == nil {
			c.buf = make([]byte, 32<<10)
		}
		n, err := c.r.Read(c.buf[:min(int64(len(c.buf)), c.left)])
		c.left -= int64(n)
		c.pend = append(c.pend, c.buf[:n]...)
		if err != nil {
			c.err = err
		}
	}
}

// Recorder streams through the inner Source and keeps at most
// MaxFileBytes of what passed, for the fixture. A gzip file is kept as
// its text, unpacked and masked line by line (op gunzip): compressed bytes
// cannot be masked, so they never go into a fixture.
func (r *Recorder) Open(path string) (io.ReadCloser, error) {
	var buf bytes.Buffer
	err := ScanLinesRaw(r.Inner, path, &buf)
	data := buf.Bytes()
	if strings.HasSuffix(path, ".gz") {
		text, terr := gunzipText(data, err)
		r.put(&entry{Op: "gunzip", Path: path, Err: errCode(terr), data: maskLines(text)})
		return cutReader(data, err)
	}
	data = maskLines(data) // the scan's own bounded rules, line by line
	r.put(&entry{Op: "file", Path: path, Err: errCode(err), data: data})
	return cutReader(data, err)
}

// gunzipText unpacks at most MaxFileBytes of a gzip file read whole or
// cut (rerr ErrTruncated); more, or a cut file, is ErrTruncated.
func gunzipText(gz []byte, rerr error) ([]byte, error) {
	if rerr != nil && !errors.Is(rerr, ErrTruncated) {
		return nil, rerr
	}
	z, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	_, err = io.Copy(&out, io.LimitReader(z, MaxFileBytes))
	// cut: whole lines only (S-408-4), the replay reads no half line
	whole := func() []byte { b := out.Bytes(); return b[:bytes.LastIndexByte(b, '\n')+1] }
	switch {
	case err != nil && rerr == nil:
		return whole(), err
	case rerr != nil:
		return whole(), ErrTruncated
	}
	if n, _ := io.ReadFull(z, make([]byte, 1)); n > 0 {
		return whole(), ErrTruncated
	}
	return out.Bytes(), nil
}

// cutReader reads data; a file kept only in part (ErrTruncated) gives its
// first MaxFileBytes and then ErrTruncated instead of EOF, so the lines
// before the cut count and the scan says it was cut.
func cutReader(data []byte, err error) (io.ReadCloser, error) {
	switch {
	case err == nil:
		return io.NopCloser(bytes.NewReader(data)), nil
	case errors.Is(err, ErrTruncated):
		return io.NopCloser(io.MultiReader(bytes.NewReader(data), errReader{err})), nil
	}
	return nil, err
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// ScanLinesRaw copies at most MaxFileBytes of path (not gunzipped) to w.
func ScanLinesRaw(src Source, path string, w io.Writer) error {
	if o, ok := src.(Opener); ok {
		f, err := o.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err = io.Copy(w, io.LimitReader(f, MaxFileBytes)); err != nil {
			return err
		}
		if n, _ := f.Read(make([]byte, 1)); n > 0 { // more than a fixture keeps: say so, never cut silently
			return ErrTruncated
		}
		return nil
	}
	b, err := src.ReadFile(path)
	w.Write(b)
	return err
}

// RunLinesUnmasked passes the text as written to fn and keeps it masked
// for the fixture.
func (r *Recorder) RunLinesUnmasked(ctx context.Context, argv []string, fn func(line string)) (CmdResult, error) {
	var buf bytes.Buffer
	var km keyMasker
	cut := false
	res, err := RunLinesUnmasked(ctx, r.Inner, argv, func(l string) {
		if m, ok := km.line(l); ok {
			if buf.Len() < MaxFileBytes {
				buf.WriteString(m)
				buf.WriteByte('\n')
			} else {
				cut = true
			}
		}
		fn(l)
	})
	r.put(&entry{Op: "cmd", Argv: append([]string(nil), argv...), Err: errCode(err), data: buf.Bytes(),
		ExitCode: res.ExitCode, Stderr: res.Stderr, Truncated: res.Truncated || cut})
	return res, err
}

func (r *Recorder) RunLines(ctx context.Context, argv []string, fn func(line string)) (CmdResult, error) {
	var buf bytes.Buffer
	cut := false
	res, err := RunLines(ctx, r.Inner, argv, func(l string) {
		if buf.Len() < MaxFileBytes {
			buf.WriteString(l)
			buf.WriteByte('\n')
		} else {
			cut = true
		}
		fn(l)
	})
	r.put(&entry{Op: "cmd", Argv: append([]string(nil), argv...), Err: errCode(err), data: buf.Bytes(),
		ExitCode: res.ExitCode, Stderr: res.Stderr, Truncated: res.Truncated || cut})
	return res, err
}

func (rp *Replay) Open(path string) (io.ReadCloser, error) {
	if strings.HasSuffix(path, ".gz") {
		if e := rp.byK[(&entry{Op: "gunzip", Path: path}).key()]; e != nil {
			// the text kept, packed again for the reader that unpacks it
			err := codeErr(e.Err, path)
			if err != nil && !errors.Is(err, ErrTruncated) {
				return nil, err
			}
			var z bytes.Buffer
			zw := gzip.NewWriter(&z)
			zw.Write(e.data)
			zw.Close()
			return cutReader(z.Bytes(), err)
		}
	}
	return cutReader(rp.ReadFile(path))
}

// ScanOpened streams the lines of a file already opened and checked
// (gunzipped when gz), secret-masked: the caller reads the very file it
// judged, not the path again (N-387-2).
func ScanOpened(r io.Reader, gz bool, fn func(line string)) error {
	if gz {
		z, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		defer z.Close()
		r = gunzipCap(z)
	}
	return scanUntil(r, func(l string) bool { fn(l); return true })
}
