//go:build freebsd || openbsd

package tools

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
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

	// An IPv6 address of more than 16 characters, whole and with its program.
	const long = "2001:db8:1234:5678::10"
	if out, err := exec.Command("/sbin/ifconfig", "lo0", "inet6", long, "prefixlen", "128", "alias").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	defer exec.Command("/sbin/ifconfig", "lo0", "inet6", long, "delete").Run()
	l6, err := net.Listen("tcp6", "["+long+"]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l6.Close()
	mine = l6.Addr().(*net.TCPAddr).Port
	if ports, err = ListeningPorts(); err != nil {
		t.Fatal(err)
	}
	has("this test's own port on "+long, func(p Port) bool { return p.Port == mine && p.Addr == long && p.PID == os.Getpid() })

	// OpenBSD: a UDP socket with no peer, relayed to one that has (SO_SPLICE),
	// still takes anyone's packets.
	if runtime.GOOS == "openbsd" {
		udp := func() int {
			fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { syscall.Close(fd) })
			return fd
		}
		from, to := udp(), udp()
		if err := syscall.Bind(from, &syscall.SockaddrInet4{Port: 4453}); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Connect(to, &syscall.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			t.Fatal(err)
		}
		if err := syscall.SetsockoptInt(from, syscall.SOL_SOCKET, 0x1023, to); err != nil { // SO_SPLICE
			t.Fatal(err)
		}
		out, _ := exec.Command("/usr/bin/fstat", "-n", "-p", strconv.Itoa(os.Getpid())).CombinedOutput()
		relayed := slices.ContainsFunc(strings.Split(string(out), "\n"), func(l string) bool {
			return strings.Contains(l, ":4453") && strings.Contains(l, "==>")
		})
		if !relayed {
			t.Errorf("fstat does not say that the socket is relayed: %s", out)
		}
		if ports, err = ListeningPorts(); err != nil {
			t.Fatal(err)
		}
		has("a relayed UDP socket on 4453", func(p Port) bool { return p.Proto == "udp" && p.Port == 4453 && p.PID == os.Getpid() })
	}

	// A program with a line break in its name: its port is listed, and as
	// root the list may still make the patrol's first baseline.
	nc, err := os.ReadFile("/usr/bin/nc")
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"a\nb", "\nUSER CMD"} {
		prog := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(prog, nc, 0o755); err != nil {
			t.Fatal(err)
		}
		port := 4451 + i
		cmd := exec.Command(prog, "-d", "-u", "-l", strconv.Itoa(port))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { cmd.Process.Kill(); cmd.Wait() }()
		listed, inPart := false, false
		for range 20 {
			time.Sleep(250 * time.Millisecond)
			if ports, inPart, err = PatrolPorts(); err != nil {
				t.Fatal(err)
			}
			if listed = slices.ContainsFunc(ports, func(p Port) bool { return p.Port == port }); listed {
				break
			}
		}
		_, whole := ListeningPorts()
		if !listed || inPart || whole == nil {
			t.Errorf("%q: listed %v, in part %v, %v: %+v", name, listed, inPart, whole, ports)
		}
	}
}
