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
		{Proto: "tcp", Addr: "0.0.0.0", Port: 3389, Process: "gnome-remote-de"}, // RDP, its default
		{Proto: "tcp", Addr: "0.0.0.0", Port: 8080},                             // unowned, not a VNC port
		{Proto: "tcp", Addr: "127.0.0.1", Port: 5900},                           // unowned, this machine only
	}, "nftables"); len(r) != 0 {
		t.Errorf("not VNC: %+v", r)
	}
}

// What cannot be read is said: another user's listener without root, and a
// docker-proxy or QEMU whose command line is unknown.
func TestVNCRisksUnread(t *testing.T) {
	none := func(int) string { return "" }
	r := vncRisks([]Port{
		{Proto: "tcp", Addr: "0.0.0.0", Port: 5901}, {Proto: "tcp6", Addr: "::", Port: 5901},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 15900, PID: 7, Process: "docker-proxy"},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 5902, Process: "docker-proxy"},
		{Proto: "tcp", Addr: "10.0.0.5", Port: 5903, PID: 8, Process: "qemu-system-x86"},
	}, none, "nftables")
	if len(r) != 1 || r[0].Key != "unchecked:exposed:vnc" || r[0].Severity != "info" || !strings.Contains(r[0].Summary, "was not checked") ||
		!strings.Contains(r[0].Summary, "as root (sudo)") {
		t.Fatalf("unread: %+v", r)
	}
	for _, s := range []string{"(tcp/5901)", "(tcp6/5901)", "(tcp/15900)", "(tcp/5902)", "10.0.0.5 (tcp/5903)"} {
		if !strings.Contains(r[0].Summary, s) {
			t.Errorf("no %s in %q", s, r[0].Summary)
		}
	}
}

func TestVNCServers(t *testing.T) {
	for name, c := range map[string]struct {
		port      Port
		cmd       string
		key, text string // key "" when it is no VNC server's port
	}{
		"krfb":                 {Port{Port: 5900, Process: "krfb"}, "", "krfb", "no setting to listen on 127.0.0.1"},
		"GNOME's VNC":          {Port{Port: 5900, Process: "gnome-remote-de"}, "", "gnome-remote-desktop", "no setting to listen on 127.0.0.1"},
		"GNOME's RDP":          {Port{Port: 3389, Process: "gnome-remote-de"}, "", "", ""},
		"KasmVNC":              {Port{Port: 8444, Process: "Xvnc", Exe: "/usr/bin/Xkasmvnc"}, "", "KasmVNC", "network.interface"},
		"KasmVNC, by its name": {Port{Port: 8444, Process: "Xkasmvnc"}, "", "KasmVNC", "network.interface"},
		"QEMU -vnc":            {Port{Port: 5901, Process: "qemu-system-x86"}, "/usr/bin/qemu-system-x86_64 -m 512 -vnc :1", "qemu", "-vnc 127.0.0.1"},
		"QEMU, libvirt":        {Port{Port: 5900, Process: "qemu-kvm"}, "/usr/libexec/qemu-kvm -vnc 0.0.0.0:0,audiodev=audio1 -device x", "qemu", ""},
		"QEMU -display":        {Port{Port: 5902, Process: "kvm"}, "kvm -display vnc=[::]:2,password=on", "qemu", ""},
		"QEMU to=":             {Port{Port: 5907, Process: "qemu-system-x86"}, "qemu-system-x86_64 -vnc :1,to=9", "qemu", ""},
		"QEMU, renamed":        {Port{Port: 5900, Process: "guest1", Exe: "/usr/bin/qemu-system-x86_64"}, "qemu -name x,process=guest1 -vnc :0", "qemu", ""},
		"QEMU without VNC":     {Port{Port: 5900, Process: "qemu-system-x86"}, "qemu-system-x86_64 -spice port=5900", "", ""},
		"QEMU's other port":    {Port{Port: 2222, Process: "qemu-system-x86"}, "qemu-system-x86_64 -vnc :1 -nic user,hostfwd=tcp::2222-:22", "", ""},
		"QEMU, a socket file":  {Port{Port: 5900, Process: "kvm"}, "kvm -vnc unix:/run/vm:0 -spice port=5900", "", ""},
	} {
		p := c.port
		p.Proto, p.Addr, p.PID = "tcp", "0.0.0.0", 9
		r := vncRisks([]Port{p}, func(int) string { return c.cmd }, "nftables")
		switch {
		case c.key == "" && len(r) != 0:
			t.Errorf("%s: %+v", name, r)
		case c.key != "" && (len(r) != 1 || r[0].Key != "exposed:vnc:"+c.key || r[0].Severity != "warning" || !strings.Contains(r[0].Summary, c.text)):
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestReach(t *testing.T) {
	for addr, want := range map[string]struct {
		where string
		wide  bool
	}{
		"127.0.0.1": {"", false}, "::1": {"", false}, "::1%lo": {"", false},
		"0.0.0.0": {"all interfaces", true}, "::": {"all interfaces", true},
		"192.168.1.20":       {"the local network address 192.168.1.20", false},
		"fe80::1%eth0":       {"the local network address fe80::1%eth0", false},
		"203.0.113.7":        {"the public address 203.0.113.7", true},
		"100.63.255.255":     {"the public address 100.63.255.255", true},
		"100.64.0.1":         {"100.64.0.1, a carrier-grade NAT address (100.64.0.0/10), which Tailscale and carriers' own networks use", false},
		"::ffff:100.101.1.2": {"::ffff:100.101.1.2, a carrier-grade NAT address (100.64.0.0/10), which Tailscale and carriers' own networks use", false},
		"100.128.0.1":        {"the public address 100.128.0.1", true},
		"2001:db8::1%en0":    {"the public address 2001:db8::1%en0", true},
	} {
		if where, wide := reach(addr); where != want.where || wide != want.wide {
			t.Errorf("%s: %q %v", addr, where, wide)
		}
	}
	r := vncRisks([]Port{{Proto: "tcp", Addr: "100.101.1.2", Port: 5900, Process: "x11vnc"}}, func(int) string { return "" }, "nftables")
	if len(r) != 1 || r[0].Severity != "info" || strings.Contains(r[0].Summary, "public address") || !strings.Contains(r[0].Summary, "machines on that network can reach it") {
		t.Errorf("a Tailscale address: %+v", r)
	}
}
