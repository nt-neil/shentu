package hostenv

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode"
)

// FixtureFormat names the on-disk layout written by Recorder.Save:
//
//	<dir>/manifest.json   info + one entry per request, sorted
//	<dir>/blobs.tgz       file contents and command stdout, by content hash
//	                      (blobs/<sha16> inside; a plain blobs/ folder is
//	                      read too)
const FixtureFormat = "hostenv-fixture/1"

type fixture struct {
	Format  string     `json:"format"`
	Info    SourceInfo `json:"info"`
	Entries []*entry   `json:"entries"`
}

type entry struct {
	Op        string    `json:"op"` // file, gunzip (a gzip file's text), dir, link, stat, lstat, cmd
	Path      string    `json:"path,omitempty"`
	Argv      []string  `json:"argv,omitempty"`
	Err       string    `json:"err,omitempty"` // not_exist, permission, truncated, timeout, not_allowed, other:<text>
	Blob      string    `json:"blob,omitempty"`
	Names     []string  `json:"names,omitempty"`
	Target    string    `json:"target,omitempty"`
	ExitCode  int       `json:"exit_code,omitempty"`
	Stderr    string    `json:"stderr,omitempty"`
	Truncated bool      `json:"truncated,omitempty"`
	Stat      *FileStat `json:"stat,omitempty"`

	data []byte // blob contents while in memory
	// How fully it was read, while recording (put keeps the fuller of two
	// reads of one key): limit is the cap asked for (0: none), cut that
	// the answer was cut short.
	limit int64
	cut   bool
}

func (e *entry) key() string {
	if e.Op == "cmd" {
		return "cmd\x00" + argvKey(e.Argv)
	}
	return e.Op + "\x00" + e.Path
}

func errCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, fs.ErrNotExist):
		return "not_exist"
	case errors.Is(err, fs.ErrPermission):
		return "permission"
	case errors.Is(err, ErrTruncated):
		return "truncated"
	case errors.Is(err, ErrTimeout):
		return "timeout"
	case errors.Is(err, ErrNotAllowed):
		return "not_allowed"
	case errors.Is(err, ErrSymlink):
		return "symlink"
	case errors.Is(err, ErrNotRegular):
		return "not_regular"
	case errors.Is(err, ErrNoStat):
		return "no_stat"
	}
	return "other:" + MaskSecrets(err.Error())
}

func codeErr(code, path string) error {
	switch {
	case code == "":
		return nil
	case code == "not_exist":
		return &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	case code == "permission":
		return &fs.PathError{Op: "open", Path: path, Err: fs.ErrPermission}
	case code == "truncated":
		return ErrTruncated
	case code == "timeout":
		return ErrTimeout
	case code == "not_allowed":
		return ErrNotAllowed
	case code == "symlink":
		return ErrSymlink
	case code == "not_regular":
		return ErrNotRegular
	case code == "no_stat":
		return ErrNoStat
	case code == "unmaskable":
		return fmt.Errorf("%w: %s (a binary plist that could not be masked)", ErrNotRecorded, path)
	}
	return errors.New(strings.TrimPrefix(code, "other:"))
}

// Recorder passes every request through to Inner and remembers the answer.
// Its Info is taken once, when it is made, so the time a collector reads
// (the auth window, CollectedAt) is the time the fixture replays.
type Recorder struct {
	Inner Source
	info  SourceInfo
	mu    sync.Mutex
	got   map[string]*entry
	ran   map[string]*ranCall // a command's one run, as returned
}

// ranCall is a command's one run: callers that come while it runs wait
// for it (S-397-1), so the fixture keeps the answer every caller got.
type ranCall struct {
	done chan struct{}
	res  CmdResult
	err  error
}

func NewRecorder(inner Source) *Recorder {
	return &Recorder{Inner: inner, info: inner.Info(), got: map[string]*entry{}, ran: map[string]*ranCall{}}
}

// put keeps the first answer to a request: the facts returned from a
// recording are built from it, and a later read of the same thing (the
// survey after Collect) must not replace what they saw. A fuller read of
// the same file or folder (not cut short, or a larger cap: ReadFile after
// ReadFileMax(p, 4096)) does replace it, since a replay answers both from
// one entry. Of a process's environment and command line it keeps what
// keepProc does.
func (r *Recorder) put(e *entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e.cut = e.cut || e.Truncated || e.Err == "truncated"
	keepProc(e)
	if old, ok := r.got[e.key()]; !ok || fuller(e, old) {
		r.got[e.key()] = e
	}
}

func fuller(e, old *entry) bool {
	if e.cut != old.cut {
		return old.cut
	}
	capOf := func(x *entry) int64 {
		if x.limit <= 0 {
			return math.MaxInt64
		}
		return x.limit
	}
	return capOf(e) > capOf(old)
}

func (r *Recorder) Info() SourceInfo { return r.info }

func (r *Recorder) ReadFile(path string) ([]byte, error) {
	b, err := r.Inner.ReadFile(path)
	r.put(&entry{Op: "file", Path: path, Err: errCode(err), data: b})
	return b, err
}

func (r *Recorder) Stat(path string) (FileStat, error) {
	st, err := Stat(r.Inner, path)
	e := &entry{Op: "stat", Path: path, Err: errCode(err)}
	if err == nil {
		kept := st
		kept.ID = "" // device and inode, or volume serial and file index: not for a fixture
		e.Stat = &kept
	}
	r.put(e)
	return st, err
}

// Lstat records under its own op: a fixture made before it has none, and
// its replay says such a path was not recorded (never "not there").
func (r *Recorder) Lstat(path string) (FileStat, error) {
	st, err := Lstat(r.Inner, path)
	e := &entry{Op: "lstat", Path: path, Err: errCode(err)}
	if err == nil {
		kept := st
		kept.ID = "" // device and inode: not for a fixture
		e.Stat = &kept
	}
	r.put(e)
	return st, err
}

// ReadFileNoFollowMax records under the same key as ReadFile.
func (r *Recorder) ReadFileNoFollowMax(path string, max int64) ([]byte, error) {
	b, err := ReadFileNoFollowMax(r.Inner, path, max)
	r.put(&entry{Op: "file", Path: path, Err: errCode(err), data: b, limit: max})
	return b, err
}

// ReadFileIfSameMax passes the comparison to Inner and records under the
// same key as ReadFile.
func (r *Recorder) ReadFileIfSameMax(path string, want FileStat, max int64) ([]byte, error) {
	b, err := ReadFileIfSameMax(r.Inner, path, want, max)
	r.put(&entry{Op: "file", Path: path, Err: errCode(err), data: b, limit: max})
	return b, err
}

// ReadFileMax records under the same key as ReadFile.
func (r *Recorder) ReadFileMax(path string, max int64) ([]byte, error) {
	b, err := ReadFileMax(r.Inner, path, max)
	r.put(&entry{Op: "file", Path: path, Err: errCode(err), data: b, limit: max})
	return b, err
}

// ReadFileNoFollow records under the same key as ReadFile, so a replay of
// the fixture answers both.
func (r *Recorder) ReadFileNoFollow(path string) ([]byte, error) {
	b, err := ReadFileNoFollow(r.Inner, path)
	r.put(&entry{Op: "file", Path: path, Err: errCode(err), data: b})
	return b, err
}

func (r *Recorder) ReadDir(path string) ([]string, error) {
	n, err := r.Inner.ReadDir(path)
	r.put(&entry{Op: "dir", Path: path, Err: errCode(err), Names: n})
	return n, err
}

// ReadDirMax records the names read under the dir key: a replay gives
// those (it cannot tell there were more).
func (r *Recorder) ReadDirMax(path string, n int) ([]string, bool, error) {
	names, more, err := ReadDirMax(r.Inner, path, n)
	r.put(&entry{Op: "dir", Path: path, Err: errCode(err), Names: names, limit: int64(n), cut: more})
	return names, more, err
}

func (r *Recorder) Readlink(path string) (string, error) {
	t, err := r.Inner.Readlink(path)
	r.put(&entry{Op: "link", Path: path, Err: errCode(err), Target: t})
	return t, err
}

// once runs a command the first time it is asked for (raw: unmasked) and
// answers later asks from that first answer, as a replay does: the facts
// of a recording are then built from the one output the fixture keeps
// (netstat read for the listeners and again for the connections gave two
// counts, and the replay the first one's).
func (r *Recorder) once(ctx context.Context, argv []string, raw bool, run func() (CmdResult, error), keep func(CmdResult, error)) (CmdResult, error) {
	k := fmt.Sprint(raw, "\x00", (&entry{Op: "cmd", Argv: argv}).key())
	r.mu.Lock()
	if c, ok := r.ran[k]; ok {
		r.mu.Unlock()
		<-c.done
		return c.res, c.err
	}
	c := &ranCall{done: make(chan struct{})}
	r.ran[k] = c
	r.mu.Unlock()
	defer close(c.done)
	c.res, c.err = run()
	keep(c.res, c.err)
	return c.res, c.err
}

func (r *Recorder) Run(ctx context.Context, argv []string) (CmdResult, error) {
	return r.once(ctx, argv, false, func() (CmdResult, error) { return r.Inner.Run(ctx, argv) }, func(res CmdResult, err error) { r.keepRun(argv, res, err) })
}

func (r *Recorder) keepRun(argv []string, res CmdResult, err error) {
	r.put(&entry{Op: "cmd", Argv: append([]string(nil), argv...), Err: errCode(err), data: res.Stdout,
		ExitCode: res.ExitCode, Stderr: res.Stderr, Truncated: res.Truncated})
}

// RunUnmasked passes the output as written on and keeps it masked, line by
// line, for the fixture.
func (r *Recorder) RunUnmasked(ctx context.Context, argv []string) (CmdResult, error) {
	return r.once(ctx, argv, true, func() (CmdResult, error) { return RunUnmasked(ctx, r.Inner, argv) }, func(res CmdResult, err error) {
		r.put(&entry{Op: "cmd", Argv: append([]string(nil), argv...), Err: errCode(err), data: maskLines(res.Stdout),
			ExitCode: res.ExitCode, Stderr: MaskSecrets(res.Stderr), Truncated: res.Truncated})
	})
}

// Save writes the recording after passing it through m (nil: secrets only,
// which every Source already did). It creates dir itself (0700, files 0600)
// and fails if dir already exists, so it never writes into a directory
// someone else prepared.
func (r *Recorder) Save(dir string, m *Masker) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return fmt.Errorf("hostenv: fixture dir: %w", err)
	}
	r.mu.Lock()
	entries := make([]*entry, 0, len(r.got))
	for _, e := range r.got {
		entries = append(entries, e)
	}
	r.mu.Unlock()
	info := r.info
	if m != nil {
		entries = m.apply(entries)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].key() < entries[j].key() })
	var tgz bytes.Buffer
	zw := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(zw)
	written := map[string]bool{}
	for _, e := range entries {
		if e.data == nil {
			continue
		}
		sum := sha256.Sum256(e.data)
		e.Blob = "blobs/" + hex.EncodeToString(sum[:8])
		if written[e.Blob] {
			continue
		}
		written[e.Blob] = true
		if err := tw.WriteHeader(&tar.Header{Name: e.Blob, Mode: 0o600, Size: int64(len(e.data)), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		if _, err := tw.Write(e.data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, "blobs.tgz"), tgz.Bytes()); err != nil {
		return err
	}
	b, err := json.MarshalIndent(fixture{Format: FixtureFormat, Info: info, Entries: entries}, "", "  ")
	if err != nil {
		return err
	}
	return writeNew(filepath.Join(dir, "manifest.json"), append(b, '\n'))
}

// writeNew creates a file that must not exist yet, readable only by us.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Replay answers from a fixture written by Recorder.Save. Anything the
// fixture does not hold fails with ErrNotRecorded, so a collector change that
// asks for new data shows up as "unknown/not_recorded", never as "absent".
type Replay struct {
	info   SourceInfo
	byK    map[string]*entry
	mu     sync.Mutex
	miss   []string // the requests answered ErrNotRecorded, in order, up to maxMissed
	missed int      // all of them, those past maxMissed too
}

// maxMissed bounds Replay.Missed: a check reading a large tree a fixture
// lacks asks for one entry per file (S-305-3).
const maxMissed = 1000

// Missed is every request the fixture did not hold, as "op path argv":
// what a check read that the recording left out.
func (rp *Replay) Missed() []string {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	out := append([]string(nil), rp.miss...)
	if n := rp.missed - len(rp.miss); n > 0 {
		out = append(out, fmt.Sprintf("... and %d more", n))
	}
	return out
}

func LoadReplay(dir string) (*Replay, error) {
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var fx fixture
	if err := json.Unmarshal(b, &fx); err != nil {
		return nil, err
	}
	if fx.Format != FixtureFormat {
		return nil, fmt.Errorf("hostenv: fixture format %q, want %q", fx.Format, FixtureFormat)
	}
	blobs, err := loadBlobs(dir)
	if err != nil {
		return nil, err
	}
	rp := &Replay{info: fx.Info, byK: map[string]*entry{}}
	for _, e := range fx.Entries {
		if e.Blob != "" {
			if strings.Contains(e.Blob, "..") {
				return nil, fmt.Errorf("hostenv: bad blob path %q", e.Blob)
			}
			if blobs != nil {
				var ok bool
				if e.data, ok = blobs[e.Blob]; !ok {
					return nil, fmt.Errorf("hostenv: %s missing from blobs.tgz", e.Blob)
				}
			} else if e.data, err = os.ReadFile(filepath.Join(dir, filepath.FromSlash(e.Blob))); err != nil {
				return nil, err
			}
		}
		rp.byK[e.key()] = e
	}
	return rp, nil
}

// loadBlobs reads blobs.tgz (nil, nil when the fixture has a blobs folder).
func loadBlobs(dir string) (map[string][]byte, error) {
	f, err := os.Open(filepath.Join(dir, "blobs.tgz"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(tr, 1<<30))
		if err != nil {
			return nil, err
		}
		out[h.Name] = b
	}
}

func (rp *Replay) Info() SourceInfo { return rp.info }

func (rp *Replay) find(op, path string, argv []string) (*entry, error) {
	e := rp.byK[(&entry{Op: op, Path: path, Argv: argv}).key()]
	if e == nil {
		k := op + " " + path + strings.Join(argv, " ")
		rp.mu.Lock()
		if rp.missed++; len(rp.miss) < maxMissed {
			rp.miss = append(rp.miss, k)
		}
		rp.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrNotRecorded, oneLine(k))
	}
	return e, nil
}

func (rp *Replay) ReadFile(path string) ([]byte, error) {
	e, err := rp.find("file", path, nil)
	if err != nil {
		return nil, err
	}
	return e.data, codeErr(e.Err, path)
}

func (rp *Replay) Stat(path string) (FileStat, error) {
	e, err := rp.find("stat", path, nil)
	if err != nil {
		return FileStat{}, err
	}
	if e.Stat == nil {
		return FileStat{}, codeErr(e.Err, path)
	}
	return *e.Stat, codeErr(e.Err, path)
}

// Lstat answers what was recorded; a path not recorded (a fixture made
// before lstat was, or one the collector never asked) is ErrNotRecorded:
// unread, not "not there".
func (rp *Replay) Lstat(path string) (FileStat, error) {
	e, err := rp.find("lstat", path, nil)
	if err != nil {
		return FileStat{}, err
	}
	if e.Stat == nil {
		return FileStat{}, codeErr(e.Err, path)
	}
	return *e.Stat, codeErr(e.Err, path)
}

func (rp *Replay) ReadDir(path string) ([]string, error) {
	e, err := rp.find("dir", path, nil)
	if err != nil {
		return nil, err
	}
	return e.Names, codeErr(e.Err, path)
}

func (rp *Replay) Readlink(path string) (string, error) {
	e, err := rp.find("link", path, nil)
	if err != nil {
		return "", err
	}
	return e.Target, codeErr(e.Err, path)
}

func (rp *Replay) Run(_ context.Context, argv []string) (CmdResult, error) {
	e, err := rp.find("cmd", "", argv)
	if err != nil {
		return CmdResult{}, err
	}
	return CmdResult{Stdout: e.data, Stderr: e.Stderr, ExitCode: e.ExitCode, Truncated: e.Truncated}, codeErr(e.Err, argv[0])
}

// oneLine is s with its control characters escaped (\t, \n, \xNN), so a
// request's argv (dpkg-query's -f format) reads on one line (S-483-2).
func oneLine(s string) string {
	if !strings.ContainsFunc(s, unicode.IsControl) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case unicode.IsControl(r):
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
