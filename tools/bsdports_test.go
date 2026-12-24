package tools

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// bsdRecorded is a recorded FreeBSD or OpenBSD host, with pf's state as
// given: the recordings hold no pfctl.
type bsdRecorded struct {
	hostenv.Source
	pf   *hostenv.CmdResult
	user bool // not run as root
}

func (h bsdRecorded) Info() hostenv.SourceInfo {
	i := h.Source.Info()
	i.Elevated = !h.user
	return i
}

func (h bsdRecorded) Run(ctx context.Context, argv []string) (hostenv.CmdResult, error) {
	if strings.Join(argv, " ") == "/sbin/pfctl -s info" {
		if h.pf == nil {
			return hostenv.CmdResult{}, os.ErrNotExist
		}
		return *h.pf, nil
	}
	return h.Source.Run(ctx, argv)
}

// Stat and Lstat: the embedded Source has neither.
func (h bsdRecorded) Stat(p string) (hostenv.FileStat, error)  { return hostenv.Stat(h.Source, p) }
func (h bsdRecorded) Lstat(p string) (hostenv.FileStat, error) { return hostenv.Lstat(h.Source, p) }

func bsdRecording(t *testing.T, dir string) hostenv.Source {
	t.Helper()
	rp, err := hostenv.LoadReplay("../hostenv/testdata/" + dir)
	if err != nil {
		t.Fatal(err)
	}
	return rp
}

const (
	freebsdRec = "freebsd/freebsd14-runner-root"
	openbsdRec = "openbsd/openbsd79-runner-root"
)

var pfOnInfo = &hostenv.CmdResult{Stdout: []byte("Status: Enabled for 0 days 00:01:02           Debug: Urgent\n")}

// On the recorded FreeBSD 14.5 and OpenBSD 7.9 hosts the tool, the patrol's
// baseline and the survey have the listening ports, each with its program.
func TestBSDListeningPorts(t *testing.T) {
	for _, c := range []struct {
		dir   string
		ports int
		want  []Port
	}{
		{freebsdRec, 11, []Port{
			{Proto: "tcp", Addr: "0.0.0.0", Port: 22, PID: 846, Process: "sshd", UID: "0"},
			{Proto: "tcp6", Addr: "::", Port: 4446, PID: 931, Process: "my daemon", UID: "0"},
			{Proto: "udp", Addr: "127.0.0.1", Port: 123, PID: 795, Process: "ntpd", UID: "123"}}},
		{openbsdRec, 9, []Port{
			{Proto: "tcp", Addr: "0.0.0.0", Port: 22, PID: 83588, Process: "sshd", UID: "0"},
			{Proto: "tcp", Addr: "127.0.0.1", Port: 25, PID: 45576, Process: "smtpd", UID: "95"},
			{Proto: "udp", Addr: "0.0.0.0", Port: 4448, PID: 85704, Process: "my daemon", UID: "0"}}},
	} {
		withHost(t, bsdRecorded{Source: bsdRecording(t, c.dir), pf: pfOnInfo})
		out, err := runTool(t, "listening_ports", `{}`)
		ports, ok := out.([]Port)
		if err != nil || !ok || len(ports) != c.ports {
			t.Fatalf("%s: %v %v", c.dir, out, err)
		}
		for _, w := range c.want {
			if !slices.Contains(ports, w) {
				t.Errorf("%s: no %+v in %+v", c.dir, w, ports)
			}
		}
		if base, err := ListeningPorts(); err != nil || !slices.Equal(base, ports) {
			t.Errorf("%s: the baseline: %v %v", c.dir, base, err)
		}

		p := Survey(context.Background(), &Env{})
		i := slices.IndexFunc(p.Services, func(s Service) bool { return s.Name == "sshd" })
		if i < 0 || !p.Services[i].Public || p.Services[i].Role != "SSH" {
			t.Errorf("%s: services %+v", c.dir, p.Services)
		}
		if p.Firewall != "pf (enabled)" {
			t.Errorf("%s: firewall %q", c.dir, p.Firewall)
		}
		for _, r := range p.Risks {
			if strings.Contains(r.Key, "services") || strings.Contains(r.Key, "exposed") || r.Key == "firewall:none" {
				t.Errorf("%s: %+v", c.dir, r)
			}
		}
	}
}

// Without root FreeBSD may hide other users' sockets: the tool gives what it
// sees and says so, and the patrol makes no baseline of it. OpenBSD hides
// none.
func TestBSDPortsNotRoot(t *testing.T) {
	withHost(t, bsdRecorded{Source: bsdRecording(t, freebsdRec), user: true})
	out, err := runTool(t, "listening_ports", `{}`)
	m, ok := out.(map[string]any)
	if err != nil || !ok || !strings.Contains(m["partial"].(string), "not run as root") || len(m["ports"].([]Port)) != 11 {
		t.Errorf("FreeBSD: %v %v", out, err)
	}
	if ports, err := ListeningPorts(); err == nil {
		t.Errorf("FreeBSD: a baseline of %v", ports)
	}
	_, unread := surveyPorts()
	if !strings.Contains(unread, "only in part") {
		t.Errorf("FreeBSD: the survey says %q", unread)
	}

	withHost(t, bsdRecorded{Source: bsdRecording(t, openbsdRec), user: true})
	if ports, err := ListeningPorts(); err != nil || len(ports) != 9 {
		t.Errorf("OpenBSD: %v %v", ports, err)
	}
	if _, unread := surveyPorts(); unread != "" {
		t.Errorf("OpenBSD: the survey says %q", unread)
	}
}

const freebsdSockstatHead = "USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS\n"

// freebsdPortsHost is a FreeBSD host with these sockstat lines (made up
// from the recorded ones).
func freebsdPortsHost(t *testing.T, sockstat string) {
	withHost(t, bsdHost{scriptHost{memHost: memHost{"/etc/passwd": "root:*:0:0:Charlie &:/root:/bin/sh\nredis:*:535:535::/nonexistent:/usr/sbin/nologin\n"}, cmds: map[string]hostenv.CmdResult{
		"/usr/bin/sockstat -46l": {Stdout: []byte(freebsdSockstatHead + sockstat)},
		"/bin/ps -axww -o pid= -o ppid= -o uid= -o user= -o etime= -o comm=": {Stdout: []byte("  812     1     0 root       01:00 sshd\n  901     1   535 redis      01:00 redis-server\n  950     1     0 root       01:00 Xvnc\n")},
		"/bin/ps -axww -o pid= -o args=":                                     {Stdout: []byte("  812 /usr/sbin/sshd\n  901 redis-server: /usr/local/bin/redis-server *:6379\n  950 /usr/local/bin/Xvnc :1\n")},
	}}, "freebsd"})
}

// The survey judges the ports there: a database and a VNC server open to the
// network are reported, one on 127.0.0.1 is not, and a socket no process has
// is the kernel's own (NFS), as root.
func TestBSDExposed(t *testing.T) {
	risks := func() (keys []string) {
		for _, r := range Survey(context.Background(), &Env{}).Risks {
			if strings.Contains(r.Key, "exposed:") || strings.Contains(r.Key, "services") {
				keys = append(keys, r.Key)
			}
		}
		slices.Sort(keys)
		return keys
	}
	kernel := "?        ?          ?     ?  tcp4   *:2049                *:*\n"
	freebsdPortsHost(t, "redis    redis-serv 901   6  tcp4   *:6379                *:*\nroot     Xvnc       950   5  tcp4   *:5901                *:*\n"+kernel)
	if got := risks(); !slices.Equal(got, []string{"exposed:redis-server", "exposed:vnc:Xvnc"}) {
		t.Errorf("open to the network: %v", got)
	}
	freebsdPortsHost(t, "root     sshd       812   6  tcp4   *:6379                *:*\nredis    redis-serv 901   6  tcp4   *:6379                *:*\n")
	if got := risks(); !slices.Equal(got, []string{"exposed:redis-server"}) {
		t.Errorf("two programs on one port: %v", got)
	}
	freebsdPortsHost(t, "redis    redis-serv 901   6  tcp4   127.0.0.1:6379        *:*\nroot     Xvnc       950   5  tcp4   127.0.0.1:5901        *:*\n"+kernel)
	if got := risks(); len(got) != 0 {
		t.Errorf("on 127.0.0.1: %v", got)
	}
}

// A port's program is the one of that name when ps lists its pid twice.
func TestBSDPortPidTwice(t *testing.T) {
	freebsdPortsHost(t, "redis    redis-serv 901   6  tcp4   *:6379                *:*\n")
	h := hostSource().(bsdHost)
	const ps = "/bin/ps -axww -o pid= -o ppid= -o uid= -o user= -o etime= -o comm="
	h.cmds[ps] = hostenv.CmdResult{Stdout: append(h.cmds[ps].Stdout, "  901     1     0 r          01:00 /x\n"...)}
	if ports, err := ListeningPorts(); err != nil || len(ports) != 1 || ports[0].Process != "redis-server" || ports[0].Exe != "" {
		t.Errorf("%+v %v", ports, err)
	}
}

// A socket not bound to a port (sockstat's "*:*") is no listening port, and
// does not make the list partial; a line not understood does.
func TestFreeBSDUnboundSocket(t *testing.T) {
	const ssh = "root     sshd       812   4  tcp4   *:22                  *:*\n"
	freebsdPortsHost(t, ssh+"root     sshd       812   7  udp4   *:*                   *:*\nroot     sshd       812   8  udp6   *:*                   *:*\n")
	if ports, err := ListeningPorts(); err != nil || len(ports) != 1 || ports[0].Port != 22 {
		t.Errorf("unbound sockets: %v %v", ports, err)
	}
	freebsdPortsHost(t, ssh+"root     sshd       812   7  udp4   *:what                *:*\n")
	if ports, err := ListeningPorts(); err == nil {
		t.Errorf("a line not understood: a baseline of %v", ports)
	}
}

// What the survey says of pf: on, off or not known. Only OpenBSD's pf off
// is "no firewall": FreeBSD has two more, not looked at.
func TestBSDFirewallSaid(t *testing.T) {
	off := &hostenv.CmdResult{Stdout: []byte("Status: Disabled for 0 days 00:01:02          Debug: Urgent\n")}
	noModule := &hostenv.CmdResult{ExitCode: 1, Stderr: "pfctl: /dev/pf: No such file or directory\n"}
	denied := &hostenv.CmdResult{ExitCode: 1, Stderr: "pfctl: /dev/pf: Permission denied\n"}
	for _, c := range []struct {
		name, dir string
		pf        *hostenv.CmdResult
		says      string
		risk      bool
	}{
		{"FreeBSD, on", freebsdRec, pfOnInfo, "pf (enabled)", false},
		{"FreeBSD, off", freebsdRec, off, "pf is off (ipfw and ipfilter are not checked)", false},
		{"FreeBSD, not loaded", freebsdRec, noModule, "pf is off (ipfw and ipfilter are not checked)", false},
		{"FreeBSD, denied", freebsdRec, denied, "unknown (pf's state could not be read; run as root)", false},
		{"OpenBSD, on", openbsdRec, pfOnInfo, "pf (enabled)", false},
		{"OpenBSD, off", openbsdRec, off, "none detected", true},
		{"OpenBSD, denied", openbsdRec, denied, "unknown (pf's state could not be read; run as root)", false},
		{"OpenBSD, no pfctl", openbsdRec, nil, "unknown (pf's state could not be read; run as root)", false},
	} {
		withHost(t, bsdRecorded{Source: bsdRecording(t, c.dir), pf: c.pf})
		p := Survey(context.Background(), &Env{})
		i := slices.IndexFunc(p.Risks, func(r Risk) bool { return r.Key == "firewall:none" })
		if p.Firewall != c.says || (i >= 0) != c.risk {
			t.Errorf("%s: %q, risk %v", c.name, p.Firewall, i >= 0)
		}
		if i >= 0 && !strings.Contains(p.Risks[i].Summary, "(pf is off)") {
			t.Errorf("%s: %s", c.name, p.Risks[i].Summary)
		}
	}
}

// With a line not understood the ports read are still there for the patrol,
// and may make its first baseline;
// a TCP socket not known to listen is not, and does not hide the others.
func TestBSDPatrolPorts(t *testing.T) {
	has := func(name string, first bool, want ...string) {
		t.Helper()
		ports, inPart, err := PatrolPorts()
		var got []string
		for _, p := range ports {
			got = append(got, fmt.Sprintf("%s:%d", p.Proto, p.Port))
		}
		if err != nil || inPart == first || !slices.Equal(got, want) {
			t.Errorf("%s: %v in part %v %v, want %v", name, got, inPart, err, want)
		}
	}
	freebsdPortsHost(t, "root     sshd       812   3   tcp4   *:22                  *:*\nodd line\n")
	if _, err := ListeningPorts(); err == nil {
		t.Error("a list in part taken as whole")
	}
	has("a line not understood", true, "tcp:22")
	if _, unread := surveyPorts(); !strings.Contains(unread, "new listening ports are checked only in part") {
		t.Errorf("the survey says %q", unread)
	}
	if _, _, kernel, _ := linuxPorts(); kernel {
		t.Error("a port with no process taken as the kernel's while a line was not understood")
	}

	const head = "Proto   Recv-Q Send-Q  Local Address          Foreign Address        TCP-State\n"
	cmds := map[string]hostenv.CmdResult{
		"/usr/bin/fstat -n": {Stdout: []byte("USER     CMD          PID   FD  DEV      INUM        MODE    R/W    SZ|DV\n" +
			"root     sshd        4264    6* internet stream tcp 0xffff800000c0eb80 *:22\n" +
			"mal      client       600    3* internet6 stream tcp 0xffff800000c0d000 *:5000\n" +
			"mal      client       600    4* internet dgram udp *:5001\n")},
		"/usr/bin/netstat -an -f inet":  {Stdout: []byte(head + "tcp          0      0  *.22                   *.*                    LISTEN\n")},
		"/usr/bin/netstat -an -f inet6": {Stdout: []byte(head)},
	}
	withHost(t, bsdHost{scriptHost{memHost: memHost{}, cmds: cmds}, "openbsd"})
	has("an IPv6 socket bound and not listening", false, "tcp:22", "udp:5001")
	delete(cmds, "/usr/bin/netstat -an -f inet")
	has("without netstat", false, "udp:5001")
}
