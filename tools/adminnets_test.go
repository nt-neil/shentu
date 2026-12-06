package tools

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
)

func withAdminNets(t *testing.T, list ...string) {
	t.Helper()
	if err := SetAdminNetworks(list); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { SetAdminNetworks(nil) })
}

func TestSetAdminNetworks(t *testing.T) {
	t.Cleanup(func() { SetAdminNetworks(nil) })
	for _, bad := range []string{"203.0.113.0/33", "not-a-net", "fe80::1%eth0", "203.0.113.0/24,198.51.100.0/24", "::ffff:198.51.100.0/64", "::ffff:0.0.0.0/95"} {
		if err := SetAdminNetworks([]string{"192.0.2.0/24", bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := SetAdminNetworks([]string{" 203.0.113.9/24 ", "198.51.100.7", "2001:db8::/32", "::ffff:192.0.2.0/120"}); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"203.0.113.200": true, "198.51.100.7": true, "198.51.100.8": false,
		"2001:db8:1::5": true, "2001:db9::1": false, "192.0.2.77": true, "::ffff:203.0.113.1": true, "192.0.3.1": false} {
		if _, ok := inAdminNets(parseIP(t, ip)); ok != want {
			t.Errorf("%s in admin networks: %v, want %v", ip, ok, want)
		}
	}
}

// S-374-3: a /0 loads with a warning naming its family; ::/0 does not cover
// IPv4 (nor 0.0.0.0/0 IPv6); a narrower network warns nothing.
func TestAdminNetworkWarnings(t *testing.T) {
	w := AdminNetworkWarnings([]string{"203.0.113.0/24", " 0.0.0.0/0 ", "::/0", "198.51.100.7"})
	// S-374-8: the mapped form of 0.0.0.0/0 is warned about as IPv4; a
	// mapped /104 is not.
	if m := AdminNetworkWarnings([]string{"::ffff:0:0/96", "::ffff:0.0.0.0/96", "::ffff:10.0.0.0/104"}); len(m) != 2 || !strings.Contains(m[0], "covers every IPv4") || !strings.Contains(m[1], "covers every IPv4") {
		t.Errorf("mapped warnings: %q", m)
	}
	if len(w) != 2 || !strings.Contains(w[0], `"0.0.0.0/0" covers every IPv4`) || !strings.Contains(w[1], `"::/0" covers every IPv6`) || !strings.Contains(w[1], "does not cover IPv4") {
		t.Errorf("warnings: %q", w)
	}
	withAdminNets(t, "::/0")
	if _, ok := inAdminNets(parseIP(t, "192.0.2.1")); ok {
		t.Error("::/0 holds an IPv4 address")
	}
	if _, ok := inAdminNets(parseIP(t, "2001:db8::1")); !ok {
		t.Error("::/0 does not hold an IPv6 address")
	}
}

func parseIP(t *testing.T, s string) []byte {
	t.Helper()
	ip := net.ParseIP(s)
	if ip == nil {
		t.Fatalf("bad test address %s", s)
	}
	return ip
}

// 1d: an address in admin_networks is refused on Linux and on Windows,
// with one message; with the list empty (the default) Linux decides as
// before: the same addresses blocked, the same refused.
func TestAdminNetworksBlock(t *testing.T) {
	block := func(ip string) error {
		args, _ := json.Marshal(map[string]string{"ip": ip, "reason": "test"})
		_, _, _, err := checkBlock(args)
		return err
	}
	linux := func(t *testing.T) {
		onBlockPlatform(t, "linux")
		withHost(t, memHost{"/etc/resolv.conf": "nameserver 192.0.2.53\n"})
		t.Setenv("SSH_CLIENT", "198.51.100.10 50000 22")
	}
	// The default: nothing changes on Linux.
	t.Run("linux, empty", func(t *testing.T) {
		linux(t)
		withAdminNets(t)
		for ip, want := range map[string]string{"203.0.113.77": "", "192.0.2.53": "default gateway or DNS", "198.51.100.10": "SSH session", "127.0.0.1": "loopback"} {
			err := block(ip)
			if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v, want %q", ip, err, want)
			}
		}
	})
	var msgs []string
	t.Run("linux", func(t *testing.T) {
		linux(t)
		withAdminNets(t, "203.0.113.0/24")
		err := block("203.0.113.77")
		if codeOf(err) != BlockLockout || !strings.Contains(err.Error(), "admin_networks") {
			t.Fatalf("in admin_networks: %v (code %v)", err, codeOf(err))
		}
		msgs = append(msgs, err.Error())
		if err := block("198.51.100.99"); err != nil {
			t.Errorf("outside: %v", err)
		}
	})
	t.Run("windows", func(t *testing.T) {
		f := onWinFirewall(t)
		withAdminNets(t, "203.0.113.0/24")
		_, err := runBlock(t, `{"ip":"203.0.113.77","reason":"test"}`)
		if codeOf(err) != BlockLockout {
			t.Fatalf("in admin_networks: %v (code %v)", err, codeOf(err))
		}
		msgs = append(msgs, err.Error())
		if len(f.scripts) != 0 || len(f.rules) != 0 {
			t.Errorf("the firewall changed: %v", f.scripts)
		}
	})
	if len(msgs) == 2 && msgs[0] != msgs[1] {
		t.Errorf("messages differ:\n linux:   %s\n windows: %s", msgs[0], msgs[1])
	}
}
