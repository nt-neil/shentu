package tools

import (
	"errors"
	"strings"
	"testing"
)

func TestAINoAuthRisks(t *testing.T) {
	// A key, put together at run time: it may not reach any risk.
	secret := "sk" + "-" + strings.Repeat("K", 24)
	cmd := map[int]string{
		20: "/usr/bin/python3 -m mcp_python_interpreter --dir /srv/work",
		21: "/opt/venv/bin/mcp-python-interpreter",
		30: "/usr/local/bin/g4f api --port 8080 --debug",
		31: "/usr/bin/python3 -m g4f.cli api --g4f-api-key " + secret,
		32: "/usr/local/bin/g4f api --api-key=" + secret,
		33: "/usr/local/bin/g4f mcp --http --port 8765",
		34: "/usr/local/bin/g4f gui",
		40: "/usr/bin/python3 -m http.server 8000",
	}
	env := map[int]string{
		30: "PATH=/usr/bin\x00HOME=/root\x00",
		35: "PATH=/usr/bin\x00G4F_API_KEY=" + secret + "\x00",
		36: "G4F_API_KEY=\x00",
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
		r := aiNoAuthRisks(ports, look, environ, fw)
		for _, x := range r {
			if strings.Contains(x.Summary, secret) || strings.Contains(x.Summary, strings.Repeat("K", 24)) || strings.Contains(x.Summary, "permission denied") {
				t.Errorf("a key or a read error in the risk: %+v", x)
			}
		}
		return r
	}
	at := func(pid, port int, addr string) Port {
		return Port{Proto: "tcp", Addr: addr, Port: port, PID: pid, Process: "python3"}
	}

	r := run([]Port{at(20, 8000, "0.0.0.0"), at(21, 8001, "127.0.0.1")}, "nftables")
	if len(r) != 1 || r[0].Key != "exposed:noauth:mcp-python-interpreter" || r[0].Severity != "warning" ||
		!strings.Contains(r[0].Summary, "(process 20) listens on all interfaces (tcp/8000)") || !strings.Contains(r[0].Summary, "it has no authentication") ||
		!strings.Contains(r[0].Summary, "CVE-2026-155815") || !strings.Contains(r[0].Summary, "which this check does not look at") {
		t.Errorf("mcp-python-interpreter on 0.0.0.0, another on loopback: %+v", r)
	}
	if r := run([]Port{at(21, 8000, "10.1.2.3")}, "none detected"); len(r) != 1 || r[0].Severity != "info" ||
		!strings.Contains(r[0].Summary, "the local network address 10.1.2.3") || !strings.Contains(r[0].Summary, "no host firewall was detected") {
		t.Errorf("console script on a LAN address: %+v", r)
	}
	r = run([]Port{at(30, 8080, "0.0.0.0"), at(30, 8080, "::")}, "nftables")
	if len(r) != 1 || r[0].Key != "exposed:noauth:gpt4free" || r[0].Severity != "warning" || !strings.Contains(r[0].Summary, "no key is set (G4F_API_KEY") ||
		!strings.Contains(r[0].Summary, "upstream has not confirmed it") {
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
	if r := run([]Port{at(37, 8080, "0.0.0.0")}, "nftables"); len(r) != 1 || r[0].Key != uncheckedPrefix+"exposed:noauth:gpt4free" ||
		!strings.Contains(r[0].Summary, "its environment could not be read") {
		t.Errorf("environment unreadable: %+v", r)
	}
	if r := run([]Port{at(33, 8765, "0.0.0.0")}, "nftables"); len(r) != 1 || !strings.Contains(r[0].Summary, "it has no authentication") {
		t.Errorf("g4f mcp --http: %+v", r)
	}
	if r := run([]Port{at(34, 8080, "0.0.0.0"), at(40, 8000, "0.0.0.0")}, "nftables"); len(r) != 0 {
		t.Errorf("not checked servers: %+v", r)
	}
}
