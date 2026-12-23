package hostenv

import (
	"errors"
	"io/fs"
	"strings"
	"syscall"
	"testing"
)

// procErrs is a fakeHost whose reads of a path give an error instead; a
// process in gone has ended by the second read of its status.
type procErrs struct {
	*fakeHost
	errs map[string]error
	gone map[string]bool
	seen map[string]int
}

func (h procErrs) ReadFile(p string) ([]byte, error) {
	if h.seen[p]++; h.seen[p] > 1 && h.gone[p] {
		return nil, fs.ErrNotExist
	}
	if e := h.errs[p]; e != nil {
		return nil, e
	}
	return h.fakeHost.ReadFile(p)
}

func (h procErrs) ReadDir(p string) ([]string, error) {
	if e := h.errs[p]; e != nil {
		return nil, e
	}
	return h.fakeHost.ReadDir(p)
}

func (h procErrs) Readlink(p string) (string, error) {
	if e := h.errs[p]; e != nil {
		return "", e
	}
	return h.fakeHost.Readlink(p)
}

// The process list is partial only for a process that is there and refused:
// one that ended while we looked, and a kernel thread, leave it complete, or
// an ordinary host's would be partial at every run.
func TestLinuxProcessesComplete(t *testing.T) {
	const p = "/proc/42/"
	for _, c := range []struct {
		name    string
		errs    map[string]error
		gone    bool
		partial string // in the detail; "" for a complete list
	}{
		{"all read", nil, false, ""},
		{"ended before its status: ENOENT", map[string]error{p + "status": fs.ErrNotExist}, false, ""},
		{"ended before its status: ESRCH", map[string]error{p + "status": syscall.ESRCH}, false, ""},
		{"ended before its executable: ENOENT", map[string]error{p + "exe": fs.ErrNotExist, p + "fd": fs.ErrNotExist}, false, ""},
		{"ended before its executable: ESRCH", map[string]error{p + "exe": syscall.ESRCH, p + "fd": syscall.ESRCH}, false, ""},
		{"ended before its executable: EACCES", map[string]error{p + "exe": syscall.EACCES, p + "fd": fs.ErrNotExist}, true, ""},
		{"ended before its open files: ENOENT", map[string]error{p + "fd": fs.ErrNotExist}, false, ""},
		{"ended before its open files: ESRCH", map[string]error{p + "fd": syscall.ESRCH}, false, ""},
		{"ended before its open files: EACCES", map[string]error{p + "fd": syscall.EACCES}, true, ""},
		{"a file closed: ENOENT", map[string]error{p + "fd/3": fs.ErrNotExist}, false, ""},
		{"ended at a file: EACCES", map[string]error{p + "fd/3": syscall.EACCES}, true, ""},
		{"status refused", map[string]error{p + "status": syscall.EPERM}, false, "1 processes' status or open files"},
		{"executable refused", map[string]error{p + "exe": syscall.EACCES}, false, "1 processes' executables"},
		{"executable and open files refused: counted once", map[string]error{p + "exe": syscall.EACCES, p + "fd": syscall.EACCES}, false, "1 processes' executables"},
		{"open files refused", map[string]error{p + "fd": syscall.EACCES}, false, "1 processes' status or open files"},
		{"one open file refused", map[string]error{p + "fd/3": syscall.EACCES}, false, "1 processes' status or open files"},
	} {
		h := newFake(true)
		h.files["/proc/2/status"] = "Name:\tkthreadd\nPPid:\t0\nUid:\t0\t0\t0\t0\n" // a kernel thread: no cmdline, exe or files
		h.files["/proc/2/comm"] = "kthreadd\n"
		h.files[p+"status"] = "Name:\tsshd\nPPid:\t1\nUid:\t0\t0\t0\t0\n"
		h.links[p+"exe"], h.links[p+"fd/3"] = "/usr/sbin/sshd", "socket:[7]"
		src := procErrs{h, c.errs, map[string]bool{p + "status": c.gone}, map[string]int{}}
		o, owners := LinuxCollector{}.Processes(src, nil)
		if c.partial == "" && o.Status != StatusOK || c.partial != "" && (o.Status != StatusPartial || !strings.HasPrefix(o.Detail, c.partial)) {
			t.Errorf("%s: %s %q", c.name, o.Status, o.Detail)
		}
		if len(o.Value) == 0 || o.Value[0].PID != 2 {
			t.Errorf("%s: the kernel thread is not listed: %+v", c.name, o.Value)
		}
		if c.errs == nil && owners["7"] != 42 {
			t.Errorf("%s: owners %v", c.name, owners)
		}
	}
	if !errors.Is(syscall.EACCES, fs.ErrPermission) {
		t.Error("EACCES is no refusal here: the cases above test nothing")
	}
}
