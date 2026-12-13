package hostenv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	ErrNotAllowed = errors.New("hostenv: command not in allowlist")
	ErrTimeout    = errors.New("hostenv: command timed out")
	ErrTruncated  = errors.New("hostenv: output truncated")
)

// CmdResult is what a command produced. A non-zero exit is not an error: the
// caller decides what it means.
type CmdResult struct {
	Stdout    []byte `json:"-"`
	Stderr    string `json:"stderr,omitempty"`
	ExitCode  int    `json:"exit_code"`
	Truncated bool   `json:"truncated,omitempty"`
}

// Runner runs allowlisted, read-only commands. The zero value refuses
// everything; build one with NewRunner.
type Runner struct {
	allow     map[string]bool
	patterns  [][]string    // allowlist entries with slots
	Timeout   time.Duration // per command; default 10s, never above MaxTimeout
	MaxStdout int           // bytes kept; default 4 MiB
	MaxStderr int           // bytes kept; default 64 KiB
}

const (
	DefaultTimeout   = 10 * time.Second
	MaxTimeout       = 60 * time.Second
	DefaultMaxStdout = 4 << 20
	DefaultMaxStderr = 64 << 10
)

// bigCommands are allowlisted commands known to need more than the
// defaults: a full rpm file list runs to tens of MiB on a large host.
// Keyed by argvKey; registered by collectors next to their argv.
var bigCommands = map[string]struct {
	maxStdout int
	timeout   time.Duration
}{}

type bigLimits = struct {
	maxStdout int
	timeout   time.Duration
}

// bigPatterns are registered commands with argument slots.
var bigPatterns = map[string][]string{}

// bigFor finds argv's limits, matching slot patterns as Allowed does.
func bigFor(argv []string) (bigLimits, bool) {
	if b, ok := bigCommands[argvKey(argv)]; ok {
		return b, true
	}
	for k, p := range bigPatterns {
		if matchSlots(p, argv) {
			return bigCommands[k], true
		}
	}
	return bigLimits{}, false
}

func registerBig(argv []string, maxStdout int, timeout time.Duration) {
	if hasSlot(argv) {
		bigPatterns[argvKey(argv)] = argv
	}
	bigCommands[argvKey(argv)] = struct {
		maxStdout int
		timeout   time.Duration
	}{maxStdout, timeout}
}

// shells and script hosts are refused even if someone allowlists them: an
// allowlisted shell would turn the exact-argv rule into "anything".
var interpreters = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "csh": true, "tcsh": true, "fish": true,
	"busybox": true, "env": true, "xargs": true, "sudo": true, "su": true, "doas": true,
	"python": true, "python3": true, "perl": true, "ruby": true, "node": true, "php": true,
	"cmd": true, "powershell": true, "pwsh": true, "wscript": true, "cscript": true, "mshta": true, "rundll32": true,
}

// NewRunner allows exactly the given argv lists. Each argv[0] must be an
// absolute path and must not be a shell or script interpreter.
func NewRunner(allow [][]string) (*Runner, error) {
	r := &Runner{allow: map[string]bool{}}
	for _, argv := range allow {
		if err := checkArgv(argv); err != nil {
			return nil, err
		}
		if hasSlot(argv) {
			r.patterns = append(r.patterns, argv)
		} else {
			r.allow[argvKey(argv)] = true
		}
	}
	return r, nil
}

func hasSlot(argv []string) bool {
	for _, a := range argv {
		if _, ok := slotShapes[a]; ok {
			return true
		}
	}
	return false
}

// A slot is an allowlist argument that stands for one value of a fixed
// shape, not for any text: it lets "journalctl --since <time>" be allowed
// without allowing every argument. Slots are only matched, never split.
const (
	// SlotTime is "2006-01-02 15:04:05", optionally followed by " UTC" or
	// "+0000".
	SlotTime = "\x00slot:time"
	// SlotPath is an absolute path of plain components (a file whose owning
	// package is asked): it starts with "/", so it is never an option.
	SlotPath = "\x00slot:path"
	// SlotPkg is a package name: it starts with a letter or digit, so it is
	// never an option.
	SlotPkg = "\x00slot:pkg"
	// SlotIface is a network interface name as FreeBSD and OpenBSD name
	// one (tun0, em0): a lowercase letter, then letters and digits, 15 at
	// most, so it is never an option.
	SlotIface = "\x00slot:iface"
)

var slotShapes = map[string]*regexp.Regexp{
	SlotTime:  regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?: UTC|\+0000)?$`),
	SlotPath:  regexp.MustCompile(`^(/[A-Za-z0-9_+@][A-Za-z0-9._+@-]*)+$`),
	SlotPkg:   regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}(:[a-z0-9]+)?$`),
	SlotIface: regexp.MustCompile(`^[a-z][a-z0-9]{0,14}$`),
}

// matchSlots reports whether argv equals pattern, slot arguments matched
// by shape.
func matchSlots(pattern, argv []string) bool {
	if len(pattern) != len(argv) {
		return false
	}
	for i, p := range pattern {
		if re, ok := slotShapes[p]; ok {
			if !re.MatchString(argv[i]) {
				return false
			}
		} else if p != argv[i] {
			return false
		}
	}
	return true
}

func checkArgv(argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("%w: empty argv", ErrNotAllowed)
	}
	if !isAbs(argv[0]) {
		return fmt.Errorf("%w: %q is not an absolute path", ErrNotAllowed, argv[0])
	}
	base := strings.ToLower(baseName(argv[0]))
	base = strings.TrimSuffix(base, ".exe")
	if interpreters[base] || strings.HasPrefix(base, "python") {
		return fmt.Errorf("%w: %q is an interpreter", ErrNotAllowed, argv[0])
	}
	return nil
}

// isAbs accepts both "/usr/bin/x" and "C:\Windows\x.exe" whatever the build OS,
// so allowlists for every platform are checked by the same tests.
func isAbs(p string) bool {
	if strings.HasPrefix(p, "/") {
		return true
	}
	return len(p) > 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') &&
		(p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z')
}

func baseName(p string) string {
	return path.Base(filepath.ToSlash(strings.ReplaceAll(p, `\`, "/")))
}

// argvKey joins argv with NUL, which cannot appear inside an argument.
func argvKey(argv []string) string { return strings.Join(argv, "\x00") }

// Allowed reports whether argv is on the list.
func (r *Runner) Allowed(argv []string) bool {
	if r == nil || checkArgv(argv) != nil {
		return false
	}
	if r.allow[argvKey(argv)] {
		return true
	}
	for _, p := range r.patterns {
		if matchSlots(p, argv) {
			return true
		}
	}
	return false
}

// Run executes argv with no shell, no stdin, a fixed environment, a timeout
// and capped output. Stdout and stderr are secret-masked before returning.
func (r *Runner) Run(ctx context.Context, argv []string) (CmdResult, error) {
	return r.run(ctx, argv, true)
}

// RunUnmasked is Run with the output as written, for parsers that match the
// text and mask only what they output (N-286-1: a mask must not hide from a
// check what an attacker wrote into a command line).
func (r *Runner) RunUnmasked(ctx context.Context, argv []string) (CmdResult, error) {
	return r.run(ctx, argv, false)
}

func (r *Runner) run(ctx context.Context, argv []string, masked bool) (CmdResult, error) {
	if !r.Allowed(argv) {
		return CmdResult{}, fmt.Errorf("%w: %q", ErrNotAllowed, argv)
	}
	timeout, maxOut := r.Timeout, orDefault(r.MaxStdout, DefaultMaxStdout)
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if big, ok := bigFor(argv); ok {
		timeout, maxOut = max(timeout, big.timeout), max(maxOut, big.maxStdout)
	}
	timeout = min(timeout, MaxTimeout)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = fixedEnv()
	cmd.Stdin = nil
	cmd.WaitDelay = 2 * time.Second // do not hang on a child that keeps our pipes open
	stdout := &capBuffer{max: maxOut}
	stderr := &capBuffer{max: orDefault(r.MaxStderr, DefaultMaxStderr)}
	cmd.Stdout, cmd.Stderr = stdout, stderr

	err := cmd.Run()
	res := CmdResult{Stdout: []byte(stdout.String()), Stderr: stderr.String(), Truncated: stdout.over || stderr.over}
	if masked {
		res.Stdout, res.Stderr = []byte(MaskSecrets(string(res.Stdout))), MaskSecrets(res.Stderr)
	}
	if ctx.Err() == context.DeadlineExceeded {
		return res, ErrTimeout
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		res.ExitCode = exit.ExitCode()
	default:
		return res, err // not found, permission: the caller classifies it
	}
	if res.Truncated {
		return res, ErrTruncated
	}
	return res, nil
}

func orDefault(v, d int) int {
	if v <= 0 {
		return d
	}
	return v
}

// capBuffer keeps the first max bytes and quietly drains the rest, so the
// child never blocks on a full pipe.
// It must not embed bytes.Buffer: exec copies with io.Copy, which would use
// the promoted ReadFrom and bypass the cap.
type capBuffer struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (b *capBuffer) String() string { return b.buf.String() }

func (b *capBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
			b.over = true
		} else {
			b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.over = true
	}
	return len(p), nil
}

// RunLines runs an allowlisted command and streams its stdout, with the
// same rules as Run (no shell, fixed environment, timeout) and no stdout
// cap: memory is the callback's business.
func (r *Runner) RunLines(ctx context.Context, argv []string, fn func(line string)) (CmdResult, error) {
	return r.runLines(ctx, argv, true, fn)
}

// RunLinesUnmasked is RunLines with each line as written (ScanLinesUnmasked).
func (r *Runner) RunLinesUnmasked(ctx context.Context, argv []string, fn func(line string)) (CmdResult, error) {
	return r.runLines(ctx, argv, false, fn)
}

func (r *Runner) runLines(ctx context.Context, argv []string, masked bool, fn func(line string)) (CmdResult, error) {
	return r.runStream(ctx, argv, func(out io.Reader) error {
		if masked {
			return scan(out, fn)
		}
		return scanPlain(out, fn)
	})
}

// runStream runs an allowed argv, handing its stdout to read as it comes.
func (r *Runner) runStream(ctx context.Context, argv []string, read func(io.Reader) error) (CmdResult, error) {
	if !r.Allowed(argv) {
		return CmdResult{}, fmt.Errorf("%w: %q", ErrNotAllowed, argv)
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	timeout = min(timeout, MaxTimeout)
	if big, ok := bigFor(argv); ok {
		timeout = max(timeout, big.timeout) // a registered stream may outlast MaxTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = fixedEnv()
	cmd.WaitDelay = 2 * time.Second
	stderr := &capBuffer{max: orDefault(r.MaxStderr, DefaultMaxStderr)}
	cmd.Stderr = stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return CmdResult{}, err
	}
	if err := cmd.Start(); err != nil {
		return CmdResult{}, err
	}
	serr := read(out)
	if serr != nil {
		io.Copy(io.Discard, out) // let the command finish
	}
	err = cmd.Wait()
	res := CmdResult{Stderr: MaskSecrets(stderr.String())}
	if ctx.Err() == context.DeadlineExceeded {
		return res, ErrTimeout
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		res.ExitCode = exit.ExitCode()
	default:
		return res, err
	}
	return res, serr
}

// RawRunner is implemented by Sources that can give a command's output
// unmasked.
type RawRunner interface {
	RunUnmasked(ctx context.Context, argv []string) (CmdResult, error)
}

// RunUnmasked runs argv through src with the output as written. A Source
// that cannot give it unmasked (a replayed fixture, already masked) gives
// what it has; a Recorder keeps it masked for the fixture.
func RunUnmasked(ctx context.Context, src Source, argv []string) (CmdResult, error) {
	if rr, ok := src.(RawRunner); ok {
		return rr.RunUnmasked(ctx, argv)
	}
	return src.Run(ctx, argv)
}
