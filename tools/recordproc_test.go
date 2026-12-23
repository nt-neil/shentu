package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// The checks that read a process's environment and options say the same of
// a host and of its recording, which holds none of the keys.
func TestRecordedKeysSameRisks(t *testing.T) {
	key := strings.Repeat("Zq", 6)
	h := rootTree{treeHost{files: map[string]string{
		"/proc/net/tcp6": procTCPHeader, "/proc/net/udp": procTCPHeader, "/proc/net/udp6": procTCPHeader,
	}, links: map[string]string{}}}
	tcp := procTCPHeader
	const p = "/opt/m/bin/python3"
	for i, c := range []struct{ port, env, args string }{
		{"0539", "G4F_API_KEY=" + key, p + " /opt/m/bin/g4f api"},                              // 1337, a key
		{"053A", "DB_PASS=" + key, p + " /opt/m/bin/g4f api"},                                  // 1338, none
		{"053B", "HOME=/", p + " /opt/m/bin/g4f api --g4f-api-key " + key},                     // 1339, a key as an option
		{"223D", "MCP_API_KEY=" + key + "\x00MCP_SSE_MODE=1", p + " /opt/m/bin/memory server"}, // 8765, SSE, a key before it
		{"223E", "MCP_API_KEY=" + key, p + " /opt/m/bin/memory server --streamable-http"},      // 8766, a key
		{"223F", "MCP_ALLOW_ANONYMOUS_ACCESS=yes", p + " /opt/m/bin/memory server --http"},     // 8767
	} {
		pid, inode := string(rune('1'+i))+"0", string(rune('1'+i))
		tcp += "   " + inode + ": 00000000:" + c.port + " 00000000:0000 0A 00000000:00000000 00:00000000 00000000   33        0 " + inode + " 1\n"
		h.files["/proc/"+pid+"/comm"] = "python3\n"
		h.files["/proc/"+pid+"/cmdline"] = strings.ReplaceAll(c.args, " ", "\x00") + "\x00"
		h.files["/proc/"+pid+"/status"] = "Name:\tpython3\nPPid:\t1\nUid:\t33\t33\t33\t33\n"
		h.files["/proc/"+pid+"/environ"] = c.env + "\x00"
		h.links["/proc/"+pid+"/fd/3"] = "socket:[" + inode + "]"
		h.links["/proc/"+pid+"/exe"] = "/usr/bin/python3.12"
	}
	h.files["/proc/net/tcp"] = tcp
	meta, body := mcpMemoryMeta("/opt/m", "11.10.0")
	h.files[meta] = body
	dir := filepath.Join(t.TempDir(), "fx")
	if _, err := RecordHost(context.Background(), h, dir, func(*hostenv.Facts) *hostenv.Masker { return &hostenv.Masker{} }); err != nil {
		t.Fatal(err)
	}
	rp, err := hostenv.LoadReplay(dir)
	if err != nil {
		t.Fatal(err)
	}
	risks := func(src hostenv.Source) (out []string) {
		withHost(t, src)
		for _, r := range Survey(context.Background(), &Env{}).Risks {
			if strings.Contains(r.Key, "exposed:noauth") {
				out = append(out, r.Severity+" "+r.Key+" "+r.Summary)
			}
		}
		return out
	}
	live, again := risks(h), risks(rp)
	if len(live) != 3 || strings.Join(live, "\n") != strings.Join(again, "\n") {
		t.Errorf("live:\n%s\nreplayed:\n%s", strings.Join(live, "\n"), strings.Join(again, "\n"))
	}
	for i := range 6 {
		pid := string(rune('1'+i)) + "0"
		for _, f := range []string{"environ", "cmdline"} {
			if pid == "30" && f == "environ" {
				continue // the key is on its command line: not read
			}
			if b, err := rp.ReadFile("/proc/" + pid + "/" + f); err != nil || strings.Contains(string(b), key) {
				t.Errorf("/proc/%s/%s of the recording: a key in it, or %v", pid, f, err)
			}
		}
	}
}

// A process's environment is read in one place, which keeps only what
// checks look at (hostenv.ProcEnviron).
func TestEnvironReadInOnePlace(t *testing.T) {
	for _, dir := range []string{".", "../checks", "../hostenv", ".."} {
		names, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(names) == 0 {
			t.Fatal(dir, err)
		}
		for _, n := range names {
			if strings.HasSuffix(n, "_test.go") || filepath.Base(n) == "recordproc.go" {
				continue
			}
			b, err := os.ReadFile(n)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), `/environ"`) {
				t.Errorf("%s reads an environment itself: use hostenv.ProcEnviron", n)
			}
		}
	}
}
