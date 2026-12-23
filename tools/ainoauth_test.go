package tools

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

func TestProgOf(t *testing.T) {
	for in, want := range map[string]struct {
		prog   string
		module bool
		rest   string
	}{
		"/usr/local/bin/g4f api":                   {"/usr/local/bin/g4f", false, "api"},
		"/usr/bin/python3 /usr/local/bin/g4f api":  {"/usr/local/bin/g4f", false, "api"},
		"python3 -m g4f --port 8080":               {"g4f", true, "--port 8080"},
		"python3.15 -I -u -W ignore -X dev -m g4f": {"g4f", true, ""},
		"python -Im g4f.cli gui":                   {"g4f.cli", true, "gui"},
		"python -mg4f mcp":                         {"g4f", true, "mcp"},
		"python3 -Wignore /srv/app.py -m g4f":      {"/srv/app.py", false, "-m g4f"},
		"python3 -c import g4f":                    {"", false, ""},
		"python3 -m":                               {"", true, ""},
		"python3":                                  {"", false, ""},
		"":                                         {"", false, ""},
	} {
		prog, module, rest := progOf(strings.Fields(in))
		if prog != want.prog || module != want.module || strings.Join(rest, " ") != want.rest {
			t.Errorf("%q: %q %v %q", in, prog, module, rest)
		}
	}
}

// Every mode of gpt4free 9.2.8's command line, and its official images'
// commands (docker/Dockerfile-slim's CMD, docker/supervisor-api.conf).
func TestG4FModes(t *testing.T) {
	const key, none, off = "key", "no key", ""
	for cmd, want := range map[string]string{
		"python3 -m g4f --port 8080":             key, // Dockerfile-slim
		"python -m g4f api --port 8080 --debug":  key, // supervisor-api.conf
		"/usr/local/bin/g4f":                     key,
		"g4f 8080":                               key,
		"g4f :8080":                              key,
		"g4f --debug --port 8080":                key,
		"g4f --provider gui --port 8080":         key, // a value, not a mode
		"g4f --model=x api":                      key,
		"g4f dev":                                key,
		"python3 -m g4f.api.run":                 key,
		"g4f tray":                               key,
		"g4f systray --port 1337":                key,
		"g4f-tray":                               key,
		"g4f gui --port 8080":                    none,
		"python3 -m g4f.cli gui":                 none,
		"g4f mcp --http":                         none,
		"g4f client":                             off,
		"g4f auth gemini-cli login":              off,
		"g4f pa download":                        off,
		"g4f harness":                            off,
		"g4f test Provider":                      off,
		"g4f version":                            off,
		"python3 -m g4f.mcp":                     off, // stdio only
		"python3 -m http.server --directory g4f": off,
		"vim /usr/local/bin/g4f":                 off,
	} {
		prog, module, args := progOf(strings.Fields(cmd))
		got := off
		if s := g4fServer(prog, module, args); s != nil {
			if got = none; s.keyEnv != "" {
				got = key
			}
		}
		if got != want {
			t.Errorf("%s: %q, want %q", cmd, got, want)
		}
	}
}

func TestAINoAuthRisks(t *testing.T) {
	// A key, put together at run time: it may not reach any risk.
	secret := "sk" + "-" + strings.Repeat("K", 24)
	cmd := map[int]string{
		20: "/usr/bin/python3 -m mcp_python_interpreter.main --dir /srv/work",
		21: "/opt/venv/bin/python3 /opt/venv/bin/mcp-python-interpreter",
		22: "/usr/bin/python3 /srv/mcp_python_interpreter/server.py",
		30: "/usr/local/bin/g4f api --port 8080 --debug",
		31: "/usr/bin/python3 -m g4f.cli api --g4f-api-key " + secret,
		32: "/usr/local/bin/g4f --g4f-api-key=" + secret,
		33: "/usr/local/bin/g4f mcp --http --port 8765",
		34: "/usr/local/bin/g4f gui",
		38: "/usr/local/bin/g4f tray --api-key " + secret,
		39: "/usr/local/bin/g4f gui --g4f-api-key " + secret,
		40: "/usr/bin/python3 -m http.server 8000",
		41: "/usr/bin/python3 -m http.server --directory /srv/mcp_python_interpreter",
		42: "/usr/bin/nginx -p /srv/mcp-python-interpreter",
	}
	env := map[int]string{
		30: "PATH=/usr/bin\x00HOME=/root\x00",
		34: "G4F_API_KEY=" + secret + "\x00", // gui looks at no key
		35: "PATH=/usr/bin\x00G4F_API_KEY=" + secret + "\x00",
		36: "G4F_API_KEY=\x00",
		38: "PATH=/usr/bin\x00",
	}
	cmd[35], cmd[36], cmd[37] = cmd[30], cmd[30], cmd[30]
	look := func(pid int) string { return cmd[pid] }
	environ := func(pid int) ([]byte, error) {
		if e, ok := env[pid]; ok {
			return []byte(e), nil
		}
		return nil, errors.New("permission denied: " + secret) // a reason may not leak through either
	}
	run := func(ports []Port, fw string) []Risk {
		t.Helper()
		r := aiNoAuthRisks(ports, look, environ, true, fw)
		for _, x := range r {
			if strings.Contains(x.Key+x.Summary, secret) || strings.Contains(x.Summary, strings.Repeat("K", 24)) || strings.Contains(x.Summary, "permission denied") {
				t.Errorf("a key or a read error in the risk: %+v", x)
			}
		}
		return r
	}
	at := func(pid, port int, addr string) Port {
		return Port{Proto: "tcp", Addr: addr, Port: port, PID: pid, Process: "python3"}
	}

	r := run([]Port{at(20, 8000, "0.0.0.0"), at(21, 8001, "127.0.0.1")}, "nftables")
	if len(r) != 1 || r[0].Key != "exposed:noauth:mcp-python-interpreter:0.0.0.0:8000" || r[0].Severity != "warning" ||
		!strings.Contains(r[0].Summary, "(process 20) listens on all interfaces (tcp/8000)") || !strings.Contains(r[0].Summary, "it has no authentication") ||
		!strings.Contains(r[0].Summary, "CVE-2026-155815") || !strings.Contains(r[0].Summary, "which this check does not look at") {
		t.Errorf("mcp-python-interpreter on 0.0.0.0, another on loopback: %+v", r)
	}
	if r := run([]Port{at(21, 8000, "10.1.2.3")}, "none detected"); len(r) != 1 || r[0].Severity != "info" ||
		!strings.Contains(r[0].Summary, "the local network address 10.1.2.3") || !strings.Contains(r[0].Summary, "no host firewall was detected") ||
		!strings.Contains(r[0].Summary, "anyone on that network who can reach it") {
		t.Errorf("console script on a LAN address: %+v", r)
	}
	if r := run([]Port{at(21, 8000, "100.101.1.2")}, "nftables"); len(r) != 1 || r[0].Severity != "info" || strings.Contains(r[0].Summary, "public address") {
		t.Errorf("console script on a Tailscale address: %+v", r)
	}
	if r := run([]Port{at(22, 8000, "0.0.0.0")}, "nftables"); len(r) != 1 {
		t.Errorf("its server.py: %+v", r)
	}
	r = run([]Port{at(30, 8080, "0.0.0.0"), at(30, 8080, "::")}, "nftables")
	if len(r) != 1 || r[0].Key != "exposed:noauth:gpt4free:0.0.0.0:8080,[::]:8080" || r[0].Severity != "warning" ||
		!strings.Contains(r[0].Summary, "no key is seen on its command line or in its environment (G4F_API_KEY or --g4f-api-key; the .env file in its cookies folder") ||
		!strings.Contains(r[0].Summary, "without a key, anyone who can reach it can call its API") || !strings.Contains(r[0].Summary, "upstream has not confirmed it") {
		t.Errorf("g4f api, no key: %+v", r)
	}
	for _, pid := range []int{31, 32, 35} {
		if r := run([]Port{at(pid, 8080, "0.0.0.0")}, "nftables"); len(r) != 0 {
			t.Errorf("g4f %d with a key: %+v", pid, r)
		}
	}
	if r := run([]Port{at(36, 8080, "0.0.0.0")}, "nftables"); len(r) != 1 || r[0].Severity != "warning" {
		t.Errorf("G4F_API_KEY empty is no key: %+v", r)
	}
	if r := run([]Port{at(37, 8080, "0.0.0.0")}, "nftables"); len(r) != 1 || r[0].Key != uncheckedPrefix+"exposed:noauth:gpt4free:0.0.0.0:8080" ||
		!strings.Contains(r[0].Summary, "its environment could not be read") {
		t.Errorf("environment unreadable: %+v", r)
	}
	for _, pid := range []int{33, 34, 39} {
		if r := run([]Port{at(pid, 8765, "0.0.0.0")}, "nftables"); len(r) != 1 || !strings.Contains(r[0].Summary, "it has no authentication") {
			t.Errorf("g4f %d has no key to set: %+v", pid, r)
		}
	}
	if r := run([]Port{at(38, 1337, "0.0.0.0")}, "nftables"); len(r) != 1 || !strings.Contains(r[0].Summary, "Its --api-key does not protect it") {
		t.Errorf("g4f tray serving by itself: %+v", r)
	}
	if r := run([]Port{at(40, 8000, "0.0.0.0"), at(41, 8001, "0.0.0.0"), at(42, 8002, "0.0.0.0")}, "nftables"); len(r) != 0 {
		t.Errorf("not these tools: %+v", r)
	}

	// Two processes of one tool: two risks, whose keys a restart keeps.
	keys := func(a, b int) (k []string) {
		cmd[a], cmd[b], env[a], env[b] = cmd[30], cmd[30], "", ""
		for _, x := range run([]Port{at(a, 8080, "0.0.0.0"), at(b, 8081, "0.0.0.0")}, "nftables") {
			k = append(k, x.Key)
		}
		slices.Sort(k)
		return k
	}
	if k, k2 := keys(50, 51), keys(61, 60); !slices.Equal(k, []string{"exposed:noauth:gpt4free:0.0.0.0:8080", "exposed:noauth:gpt4free:0.0.0.0:8081"}) || !slices.Equal(k, k2) {
		t.Errorf("two g4f: %v, after a restart %v", k, k2)
	}
}

// What could not be looked at is said, once for all the ports.
func TestAINoAuthUnread(t *testing.T) {
	ports := []Port{
		{Proto: "tcp", Addr: "0.0.0.0", Port: 8000}, {Proto: "tcp", Addr: "127.0.0.1", Port: 8001}, {Proto: "udp", Addr: "0.0.0.0", Port: 53},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 8002, PID: 9, Process: "python3"},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 22, PID: 10, Process: "sshd"},
	}
	look := func(pid int) string { return map[int]string{10: "sshd: /usr/sbin/sshd -D"}[pid] }
	none := func(int) ([]byte, error) { return nil, errors.New("no") }
	r := aiNoAuthRisks(ports, look, none, false, "nftables")
	if len(r) != 1 || r[0].Key != "unchecked:exposed:noauth" || r[0].Severity != "info" || !strings.Contains(r[0].Summary, "(tcp/8000), all interfaces (tcp/8002) was not checked") ||
		!strings.Contains(r[0].Summary, "as root (sudo)") {
		t.Errorf("without root: %+v", r)
	}
	// As root with the processes listed, a socket without one is the kernel's.
	r = aiNoAuthRisks(ports, look, none, true, "nftables")
	if len(r) != 1 || strings.Contains(r[0].Summary, "8000") || !strings.Contains(r[0].Summary, "(tcp/8002)") || strings.Contains(r[0].Summary, "sudo") {
		t.Errorf("as root: %+v", r)
	}

	ports = nil
	for i := range 12 {
		ports = append(ports, Port{Proto: "tcp", Addr: "0.0.0.0", Port: 9010 + i, PID: 70 + i, Process: "docker-proxy"})
	}
	ports = append(ports, Port{Proto: "tcp", Addr: "127.0.0.1", Port: 9100, PID: 99, Process: "docker-proxy"})
	r = aiNoAuthRisks(ports, look, none, true, "nftables")
	if len(r) != 1 || r[0].Key != "unchecked:exposed:noauth:containers" || r[0].Severity != "info" || !strings.Contains(r[0].Summary, "(tcp/9010)") ||
		!strings.Contains(r[0].Summary, "and 2 more; whether") || strings.Contains(r[0].Summary, "9100") {
		t.Errorf("containers: %+v", r)
	}
}

// The listening socket of uvicorn's workers is theirs: they are looked up
// as the server that started them.
func TestServerCmdlines(t *testing.T) {
	const spawn = "/usr/bin/python3 -c from multiprocessing.spawn import spawn_main; spawn_main(tracker_fd=5, pipe_handle=7) --multiprocessing-fork"
	by := serverCmdlines([]hostenv.Process{
		{PID: 1, RawCmdline: "/sbin/init"},
		{PID: 5, PPID: 1, RawCmdline: "/usr/bin/python3 /usr/local/bin/g4f dev"},
		{PID: 6, PPID: 5, RawCmdline: spawn},
		{PID: 7, PPID: 5, Cmdline: "/bin/sh -c x"},
		{PID: 8, PPID: 6, RawCmdline: spawn}, // a worker's own worker
		{PID: 9, PPID: 1, RawCmdline: spawn}, // its server is gone: not seen, never init's
		{PID: 10, PPID: 9, RawCmdline: spawn},
		{PID: 11, PPID: 99, RawCmdline: spawn},
	})
	if by[5] != "/usr/bin/python3 /usr/local/bin/g4f dev" || by[6] != by[5] || by[7] != "/bin/sh -c x" || by[8] != by[5] {
		t.Errorf("%v", by)
	}
	if by[1] != "/sbin/init" || by[9] != "" || by[10] != "" || by[11] != "" {
		t.Errorf("workers whose server is not seen: %v", by)
	}
}

// macAIHost is a macOS host, not root, that answers netstat and ps only.
type macAIHost struct{ scriptHost }

func (macAIHost) Info() hostenv.SourceInfo { return hostenv.SourceInfo{GOOS: "darwin"} }

// On macOS the processes come from ps, wherever this runs: the tools and
// QEMU's VNC are found, other listeners are not said to be unread, and only
// a key that may be in the environment, which is not read there, is unknown.
func TestAINoAuthMac(t *testing.T) {
	const py = "/opt/homebrew/Cellar/python@3.14/3.14.7/Frameworks/Python.framework/Versions/3.14/Resources/Python.app/Contents/MacOS/Python"
	var tcp, ps, args string
	add := func(pid int, local, name, exe, cmd string) {
		if local != "" {
			tcp += fmt.Sprintf("tcp4       0      0  %s  *.*  LISTEN  0  0  131072  131072  %s:%d  00100 00000006 00000000\n", local, name, pid)
		}
		ps += fmt.Sprintf("%5d     1   501 alice    01:00:00 %s\n", pid, exe)
		args += fmt.Sprintf("%5d %s\n", pid, cmd)
	}
	add(1, "*.22", "launchd", "/sbin/launchd", "/sbin/launchd")
	add(600, "*.7000", "ControlCenter", "/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter", "/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter")
	add(700, "*.8000", "Python", py, py+" /opt/homebrew/bin/mcp-python-interpreter --dir /tmp/w")
	add(701, "*.1337", "Python", py, py+" -m g4f api")
	add(702, "*.8080", "Python", py, py+" /opt/homebrew/bin/g4f gui")
	add(703, "127.0.0.1.8765", "Python", py, py+" /opt/homebrew/bin/g4f mcp --http")
	add(704, "*.5901", "qemu-system-aarc", "/opt/homebrew/bin/qemu-system-aarch64", "/opt/homebrew/bin/qemu-system-aarch64 -vnc :1")
	out := func(s string) hostenv.CmdResult { return hostenv.CmdResult{Stdout: []byte(s)} }
	cmds := map[string]hostenv.CmdResult{
		"/usr/sbin/netstat -anv -p tcp":                       out(tcp),
		"/usr/sbin/netstat -anv -p udp":                       out(""),
		"/bin/ps -axww -o pid=,ppid=,uid=,user=,etime=,comm=": out(ps),
		"/bin/ps -axww -o pid=,args=":                         out(args),
	}
	exposed := func() map[string]string {
		withHost(t, macAIHost{scriptHost{memHost: memHost{}, cmds: cmds}})
		m := map[string]string{}
		for _, r := range Survey(context.Background(), &Env{}).Risks {
			if strings.HasPrefix(strings.TrimPrefix(r.Key, uncheckedPrefix), "exposed:") {
				m[r.Key] = r.Summary
			}
		}
		return m
	}
	m := exposed()
	for key, has := range map[string]string{
		"exposed:noauth:mcp-python-interpreter:0.0.0.0:8000":     "it has no authentication",
		"exposed:noauth:gpt4free:0.0.0.0:8080":                   "it has no authentication",
		uncheckedPrefix + "exposed:noauth:gpt4free:0.0.0.0:1337": "whether it requires a key (G4F_API_KEY or --g4f-api-key) is unknown: its environment could not be read",
		"exposed:vnc:qemu": "all interfaces (tcp/5901)",
	} {
		if !strings.Contains(m[key], has) {
			t.Errorf("%s: %q", key, m[key])
		}
	}
	if len(m) != 4 {
		t.Errorf("other lines on macOS: %v", m)
	}

	// ps failing is said, once.
	delete(cmds, "/bin/ps -axww -o pid=,ppid=,uid=,user=,etime=,comm=")
	if m := exposed(); len(m) != 2 || !strings.Contains(m[uncheckedPrefix+"exposed:noauth"], "could not be read") || !strings.Contains(m[uncheckedPrefix+"exposed:vnc"], "could not be read") {
		t.Errorf("without ps: %v", m)
	}
}
