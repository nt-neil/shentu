package hostenv

import (
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// recorded is all the text of a fixture: its manifest and its blobs.
func recorded(t *testing.T, r *Recorder) (dir, text string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "fx")
	if err := r.Save(dir, &Masker{}); err != nil {
		t.Fatal(err)
	}
	m, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(dir, "blobs.tgz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return dir, string(m) + string(b)
}

// rawHost is a Source that masks nothing itself, so what a fixture lacks was
// left out by the recorder.
type rawHost struct{ *fakeHost }

func (h rawHost) ReadFile(p string) ([]byte, error) {
	if s, ok := h.files[p]; ok {
		return []byte(s), nil
	}
	return nil, h.err("open", p)
}

func (h rawHost) ReadFileNoFollow(p string) ([]byte, error) { return h.ReadFile(p) }

// A recording holds of an environment only what checks look at, however the
// file is read.
func TestRecordEnviron(t *testing.T) {
	made := strings.Repeat("Zq", 6)
	env := "PATH=/usr/bin\x00DB_PASS=" + made + "\x00NOTE=a\nMCP_API_KEY=" + made + "\x00BIN=\xff\xfe" + made +
		"\x00MCP_API_KEY=" + made + "\x00G4F_API_KEY=\x00MCP_SSE_MODE=true\x00MCP_STREAMABLE_HTTP_MODE=1\x00MCP_OAUTH_ENABLED= Yes\x00MCP_ALLOW_ANONYMOUS_ACCESS=" + made + "\x00"
	const kept = "MCP_API_KEY=set\x00G4F_API_KEY=\x00MCP_SSE_MODE=0\x00MCP_STREAMABLE_HTTP_MODE=1\x00MCP_OAUTH_ENABLED=1\x00MCP_ALLOW_ANONYMOUS_ACCESS=0\x00"
	const p = "/proc/7/environ"
	h := rawHost{newFake(true)}
	h.files[p] = env
	for name, read := range map[string]func(Source) ([]byte, error){
		"ReadFile":            func(s Source) ([]byte, error) { return s.ReadFile(p) },
		"ReadFileMax":         func(s Source) ([]byte, error) { return ReadFileMax(s, p, 1<<20) },
		"ReadFileNoFollow":    func(s Source) ([]byte, error) { return ReadFileNoFollow(s, p) },
		"ReadFileNoFollowMax": func(s Source) ([]byte, error) { return ReadFileNoFollowMax(s, p, 1<<20) },
	} {
		rec := NewRecorder(h)
		if b, err := read(rec); err != nil || string(b) != env {
			t.Errorf("%s: the reader got %q, %v", name, b, err)
		}
		dir, text := recorded(t, rec)
		if strings.Contains(text, made) || strings.Contains(text, "DB_PASS") || strings.Contains(text, "PATH") {
			t.Errorf("%s: the fixture holds more than what checks look at", name)
		}
		rp, err := LoadReplay(dir)
		if err != nil {
			t.Fatal(err)
		}
		live, _ := ProcEnviron(h, 7)
		again, err := ProcEnviron(rp, 7)
		if err != nil || string(live) != kept || string(again) != kept {
			t.Errorf("%s: live %q, replayed %q, %v", name, live, again, err)
		}
	}
	// Cut short: the last variable may be cut too.
	if got := string(keepEnviron([]byte("MCP_API_KEY=x\x00MCP_OAUTH_ENABLED=o"), true)); got != "MCP_API_KEY=set\x00" {
		t.Errorf("cut short: %q", got)
	}
	if _, err := ProcEnviron(h, 8); err == nil {
		t.Error("no error for a process that is not there")
	}
}

// The secrets of a command line, and what is none.
func TestHideArgs(t *testing.T) {
	v := strings.Repeat("Zq", 6)
	const r = "[REDACTED]"
	for _, c := range []struct{ in, want []string }{
		{[]string{"g4f", "api", "--g4f-api-key", v, "--port", "1337"}, []string{"g4f", "api", "--g4f-api-key", r, "--port", "1337"}},
		{[]string{"a", "--API-Key=" + v, "x"}, []string{"a", "--API-Key=" + r, "x"}},
		{[]string{"a", "--client-secret", v, "--db-passphrase", v, "--db-pass", v}, []string{"a", "--client-secret", r, "--db-passphrase", r, "--db-pass", r}},
		{[]string{"a", "--token:" + v}, []string{"a", "--token:" + r}},
		{[]string{"env", "APP_TOKEN=" + v, "a"}, []string{"env", "APP_TOKEN=" + r, "a"}},
		{[]string{"a", "--token", "--port", "80"}, []string{"a", "--token", "--port", "80"}}, // no value was given
		{[]string{"a", "--token="}, []string{"a", "--token="}},
		{[]string{"a", "-H", "Authorization: Custom " + v, "http://h/"}, []string{"a", "-H", "Authorization: " + r, "http://h/"}},
		{[]string{"a", "--header=X-Api-Key:" + v}, []string{"a", "--header=X-Api-Key:" + r}},
		{[]string{"a", "-H", "X-Api-Key:", v, "http://h/"}, []string{"a", "-H", "X-Api-Key:", r, "http://h/"}},                      // as ps gives it
		{[]string{"a", "-H", "Authorization:", "Custom", v, "http://h/"}, []string{"a", "-H", "Authorization:", r, r, "http://h/"}}, // likewise
		{[]string{"a", "redis://:" + v + "@h:6379/0", "https://u:" + v + "@h/p", "https://" + v + "@h/p"}, []string{"a", "redis://" + r + "@h:6379/0", "https://" + r + "@h/p", "https://" + r + "@h/p"}},
		{[]string{"a", "https://h/p?x=1&access_token=" + v + "&y=2"}, []string{"a", "https://h/p?x=1&access_token=" + r + "&y=2"}},
		{[]string{"sh", "-c", "exec a --api-key " + v + " --port 80"}, []string{"sh", "-c", "exec a --api-key " + r + " --port 80"}},
		{[]string{"sh", "-c", "K_TOKEN='" + v + " x' a; curl -H 'X-Api-Key: " + v + "' http://h/"}, []string{"sh", "-c", "K_TOKEN=" + r + " a; curl -H 'X-Api-Key: " + r + "' http://h/"}},
		{[]string{"sh", "-c", "DB_PASS=" + v + " a --db-pass " + v}, []string{"sh", "-c", "DB_PASS=" + r + " a --db-pass " + r}},
		{[]string{"a", "--env=DB_PASS=" + v, "http://h/?x=1&pass=" + v}, []string{"a", "--env=DB_PASS=" + r, "http://h/?x=1&pass=" + r}},
		{[]string{"a", "--api-key", "it's " + v}, []string{"a", "--api-key", r}},
		{[]string{"a", "http://h/?user[password]=" + v + "&token[]=" + v + "&u%5Bpass%5D=" + v + "&y=2"}, []string{"a", "http://h/?user[password]=" + r + "&token[]=" + r + "&u%5Bpass%5D=" + r + "&y=2"}},
		{[]string{"sh", "-c", `a -H X-Api-Key:\ ` + v + " http://h/ && b --port 80"}, []string{"sh", "-c", "a -H X-Api-Key:" + r + " " + r + " http://h/ && b --port 80"}},
		{[]string{"sh", "-c", "a -H X-Api-Key: " + v + " && b --port 80"}, []string{"sh", "-c", "a -H X-Api-Key: " + r + " && b --port 80"}},
		// Nothing in these is a secret: they stay, and so does what checks read in them.
		{[]string{"dockerd", "-H", "tcp://0.0.0.0:2375", "-H", "unix:///var/run/docker.sock"}, nil},
		{[]string{"a", "-H", "localhost:8080", "--host", "0.0.0.0"}, nil},
		{[]string{"python3", "-m", "uvicorn", "mcp_memory_service.web.app:app", "--host", "0.0.0.0"}, nil},
		{[]string{"python3", "-c", "from multiprocessing.spawn import spawn_main; spawn_main(tracker_fd=5, pipe_handle=7)", "--multiprocessing-fork"}, nil},
		{[]string{"qemu", "-vnc", ":0,password=on"}, []string{"qemu", "-vnc", ":0,password=" + r}}, // no check reads it
		{[]string{"nginx: master process /usr/sbin/nginx -g daemon on;", "", ""}, nil},
		{[]string{"monkey", "keys", "/etc/keys"}, nil},
	} {
		want := c.want
		if want == nil {
			want = c.in
		}
		if got := strings.Join(hideArgs(c.in, asIs), "\n"); got != strings.Join(want, "\n") {
			t.Errorf("%q\n got %q\nwant %q", c.in, got, want)
		}
	}
}

// A line of ps: the arguments' limits are gone, the quotes of a shell's
// text are not.
func TestHidePsLine(t *testing.T) {
	v := strings.Repeat("Zq", 6)
	const r = "[REDACTED]"
	for _, c := range [][2]string{
		{"  7 a -H Cookie: x=" + v + "; y=" + v + " http://h/ --port 80", "  7 a -H Cookie: " + r + " " + r + " http://h/ --port 80"},
		{"  7 a -H Authorization: Digest u=" + v + ", r=" + v + " --port 80", "  7 a -H Authorization: " + r + " " + r + " " + r + " --port 80"},
		{"  7 a -H Cookie: next=https://h/" + v + "; https://h/" + v + " http://h/ --port 80", "  7 a -H Cookie: " + r + " " + r + " http://h/ --port 80"},
		{"  7 a -H Authorization: Digest uri=\"https://h/" + v + "\", r=" + v + " http://h/", "  7 a -H Authorization: " + r + " " + r + " " + r + " http://h/"},
		{"  7 a -HCookie:x=" + v + "; y=" + v + " --port 80", "  7 a -HCookie:" + r + " " + r + " --port 80"},
		{"  7 sh -c a -H 'X-Api-Key: " + v + " " + v + "' --port 80", "  7 sh -c a -H 'X-Api-Key: " + r + "' --port 80"},
		{"  7 sh -c a --token \"" + v + " it's " + v + "\" --port 80", "  7 sh -c a --token " + r + " --port 80"},
		{"  7 sh -c APP_PASS='" + v + " " + v + "' a", "  7 sh -c APP_PASS=" + r + " a"},
		{"  7 /usr/bin/dockerd -H tcp://0.0.0.0:2375 --port 80", "  7 /usr/bin/dockerd -H tcp://0.0.0.0:2375 --port 80"},
		{"  7 a -H Content-Type: text/plain http://h/", "  7 a -H Content-Type: text/plain http://h/"},
	} {
		if got := hidePsLine(c[0]); got != c[1] {
			t.Errorf("%q\n got %q\nwant %q", c[0], got, c[1])
		}
	}
}

// Recorded command lines: /proc's, ps's and a Windows process's are without
// their secrets, and the caller gets them as they are.
func TestRecordCmdline(t *testing.T) {
	v := strings.Repeat("Zq", 6)
	h := rawHost{newFake(true)}
	line := "/usr/bin/python3\x00/usr/bin/g4f\x00api\x00--g4f-api-key\x00" + v + "\x00--g4f-api-key=" + v + "\x00--port\x001337\x00"
	h.files["/proc/7/cmdline"] = line
	ps := "    7 /usr/bin/g4f api --g4f-api-key " + v + " --port 1337\n   70 /sbin/init\n"
	h.cmds[strings.Join(macPsArgsArgv, " ")] = CmdResult{Stdout: []byte(ps)}
	rec := NewRecorder(h)
	if b, _ := rec.ReadFile("/proc/7/cmdline"); string(b) != line {
		t.Errorf("the reader got %q", b)
	}
	rec.put(&entry{Op: "cmd", Argv: macPsArgsArgv, data: []byte(ps)})
	rec.putJSON("winproc", "", []WinProcess{{PID: 7, Name: "a.exe", Cmdline: `"C:\Program Files\a\a.exe" --api-key "` + v + ` x" --port 80`}}, nil)
	dir, text := recorded(t, rec)
	if strings.Contains(text, v) {
		t.Error("the fixture holds the value")
	}
	rp, err := LoadReplay(dir)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := rp.ReadFile("/proc/7/cmdline"); string(b) != strings.ReplaceAll(line, v, "[REDACTED]") {
		t.Errorf("/proc: %q", b)
	}
	if res, err := rp.Run(context.Background(), macPsArgsArgv); err != nil || string(res.Stdout) != strings.ReplaceAll(ps, v, "[REDACTED]") {
		t.Errorf("ps: %q, %v", res.Stdout, err)
	}
	if w, err := rp.Processes(); err != nil || len(w) != 1 || w[0].Cmdline != `"C:\Program Files\a\a.exe" --api-key [REDACTED] --port 80` {
		t.Errorf("Windows: %+v, %v", w, err)
	}
}
