//go:build freebsd || openbsd

package tools

import (
	"context"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// TestBSDPortsLive reads this host's listening ports and pf's state, in the
// freebsd and openbsd workflows' throwaway VMs only (SHENTU_BSD_PORTS=1, as
// root), with "my daemon" on tcp 4446.
func TestBSDPortsLive(t *testing.T) {
	if os.Getenv("SHENTU_BSD_PORTS") != "1" {
		t.Skip("the BSD workflows' VMs only")
	}
	if os.Geteuid() != 0 {
		t.Fatal("run as root")
	}
	// A socket not bound to a port must not make the list partial.
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	mine := l.Addr().(*net.TCPAddr).Port

	ports, err := ListeningPorts()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%+v", ports)
	has := func(what string, ok func(Port) bool) {
		if !slices.ContainsFunc(ports, ok) {
			t.Errorf("not listed: %s", what)
		}
	}
	has("sshd on 22", func(p Port) bool { return p.Port == 22 && p.Process == "sshd" && p.PID > 0 && p.UID == "0" })
	has("my daemon on 4446", func(p Port) bool { return p.Port == 4446 && p.Process == "my daemon" && p.PID > 0 })
	has("this test's own port", func(p Port) bool { return p.Port == mine && p.Addr == "127.0.0.1" && p.PID == os.Getpid() })

	s := Survey(context.Background(), &Env{})
	for _, r := range s.Risks {
		if strings.Contains(r.Key, "services") {
			t.Errorf("%+v", r)
		}
	}
	out, _ := exec.Command("/sbin/pfctl", "-s", "info").CombinedOutput()
	if on := strings.Contains(string(out), "Status: Enabled"); on != (s.Firewall == "pf (enabled)") || strings.HasPrefix(s.Firewall, "unknown") {
		t.Errorf("firewall %q, pfctl says %.200s", s.Firewall, out)
	}
}
