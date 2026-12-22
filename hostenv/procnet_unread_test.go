package hostenv

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A /proc/net table that cannot be read is said by name; only IPv6's may be
// missing.
func TestListenersTableUnread(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs files that refuse to be read")
	}
	const hdr = "  sl  local_address rem_address   st\n"
	const mysql = "   0: 00000000:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   33        0 7 1\n"
	run := func(tables map[string]string, denied ...string) Obs[[]Listener] {
		t.Helper()
		dir := t.TempDir()
		os.MkdirAll(filepath.Join(dir, "net"), 0o755)
		for n, c := range tables {
			os.WriteFile(filepath.Join(dir, "net", n), []byte(c), 0o644)
		}
		for _, n := range denied {
			os.Chmod(filepath.Join(dir, "net", n), 0)
		}
		return LinuxCollector{}.Listeners(&Live{Remap: map[string]string{"/proc": dir}}, map[string]int{"7": 42})
	}
	all := map[string]string{"tcp": hdr + mysql, "tcp6": hdr, "udp": hdr, "udp6": hdr}
	if o := run(all); o.Status != StatusOK || len(o.Value) != 1 {
		t.Errorf("all read: %+v", o)
	}
	if o := run(map[string]string{"tcp": hdr + mysql, "udp": hdr}); o.Status != StatusOK {
		t.Errorf("no IPv6: %+v", o)
	}
	o := run(all, "tcp6", "udp6")
	if o.Status != StatusPartial || o.Reason != ReasonPermission || len(o.Value) != 1 || !strings.HasPrefix(o.Detail, ProcNetUnread+" (tcp6, udp6): ") {
		t.Errorf("IPv6 tables denied: %+v", o)
	}
	if o := run(map[string]string{"tcp6": hdr, "udp": hdr, "udp6": hdr}); o.Status != StatusPartial || !strings.HasPrefix(o.Detail, ProcNetUnread+" (tcp): ") {
		t.Errorf("no tcp table: %+v", o)
	}
	if o := run(all, "tcp", "tcp6", "udp", "udp6"); o.Status != StatusUnknown || o.Reason != ReasonPermission {
		t.Errorf("all denied: %+v", o)
	}
	if o := run(nil); o.Status != StatusUnknown || o.Reason != ReasonNotInstalled {
		t.Errorf("no tables: %+v", o)
	}
}
