package tools

import (
	"strings"
	"testing"
)

func TestVNCRisks(t *testing.T) {
	cmd := map[int]string{
		10: "/usr/bin/docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port 5900 -container-ip 172.17.0.2 -container-port 5900 -use-listen-fd",
		11: "/usr/bin/docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port 8080 -container-ip 172.17.0.3 -container-port 80",
		12: "/usr/bin/docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port 15900 -container-ip 172.17.0.4 -container-port 5901",
		13: "/usr/bin/docker-proxy -proto tcp -host-ip 127.0.0.1 -host-port 5900 -container-ip 172.17.0.5 -container-port 5900",
	}
	look := func(pid int) string { return cmd[pid] }
	one := func(name string, ports []Port, fw string) []Risk {
		t.Helper()
		return vncRisks(ports, look, fw)
	}

	if r := one("loopback only", []Port{
		{Proto: "tcp", Addr: "127.0.0.1", Port: 5900, Process: "x11vnc"}, {Proto: "tcp6", Addr: "::1", Port: 5900, Process: "x11vnc"},
		{Proto: "tcp", Addr: "127.0.0.1", Port: 5900, PID: 13, Process: "docker-proxy"},
	}, "nftables"); len(r) != 0 {
		t.Errorf("loopback only: %+v", r)
	}
	r := one("all interfaces", []Port{
		{Proto: "tcp", Addr: "0.0.0.0", Port: 5901, Process: "Xtigervnc"}, {Proto: "tcp6", Addr: "::", Port: 5901, Process: "Xtigervnc"},
	}, "nftables")
	if len(r) != 1 || r[0].Key != "exposed:vnc:Xtigervnc" || r[0].Severity != "warning" ||
		!strings.Contains(r[0].Summary, "all interfaces (tcp/5901), all interfaces (tcp6/5901)") ||
		!strings.Contains(r[0].Summary, "unless a firewall blocks it, which this check does not look at") ||
		!strings.Contains(r[0].Summary, "127.0.0.1") {
		t.Errorf("all interfaces: %+v", r)
	}
	r = one("LAN", []Port{{Proto: "tcp", Addr: "192.168.1.20", Port: 5900, Process: "x11vnc"}}, "nftables")
	if len(r) != 1 || r[0].Severity != "info" || !strings.Contains(r[0].Summary, "the local network address 192.168.1.20 (tcp/5900)") ||
		!strings.Contains(r[0].Summary, "machines on that network can reach it") {
		t.Errorf("LAN address: %+v", r)
	}
	r = one("LAN and public", []Port{
		{Proto: "tcp", Addr: "10.0.0.5", Port: 5900, Process: "x11vnc"}, {Proto: "tcp", Addr: "203.0.113.7", Port: 5900, Process: "x11vnc"},
	}, "none detected")
	if len(r) != 1 || r[0].Severity != "warning" || !strings.Contains(r[0].Summary, "the public address 203.0.113.7") ||
		!strings.Contains(r[0].Summary, "no host firewall was detected") || strings.Contains(r[0].Summary, "which this check does not look at") {
		t.Errorf("a LAN and a public address, no firewall: %+v", r)
	}
	r = one("docker", []Port{
		{Proto: "tcp", Addr: "0.0.0.0", Port: 5900, PID: 10, Process: "docker-proxy"},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 8080, PID: 11, Process: "docker-proxy"},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 15900, PID: 12, Process: "docker-proxy"},
	}, "nftables")
	if len(r) != 1 || r[0].Key != "exposed:vnc:docker" || r[0].Severity != "warning" ||
		!strings.Contains(r[0].Summary, "all interfaces (tcp/15900), all interfaces (tcp/5900)") || strings.Contains(r[0].Summary, "8080") ||
		!strings.Contains(r[0].Summary, "not filtered by INPUT rules") || !strings.Contains(r[0].Summary, `"127.0.0.1:5900:5900"`) ||
		!strings.Contains(r[0].Summary, "CVE-2026-156964") {
		t.Errorf("docker: %+v", r)
	}
	if r := one("not VNC", []Port{
		{Proto: "tcp", Addr: "0.0.0.0", Port: 5900, Process: "nginx"}, {Proto: "udp", Addr: "0.0.0.0", Port: 5900, Process: "x11vnc"},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 5900, Process: "docker-proxy"}, // no PID: its command line is unknown
	}, "nftables"); len(r) != 0 {
		t.Errorf("not VNC: %+v", r)
	}
}
