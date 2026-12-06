package hostenv

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// rootMac is fakeMac run as root (the launchd daemons).
type rootMac struct{ fakeMac }

func (rootMac) Info() SourceInfo { return SourceInfo{GOOS: "darwin", GOARCH: "arm64", Elevated: true} }

// logMac answers log show (any --start) with out.
type logMac struct {
	fakeMac
	out string
}

func (f logMac) Run(ctx context.Context, argv []string) (CmdResult, error) {
	if argv[0] == "/usr/bin/log" {
		return CmdResult{Stdout: []byte(f.out)}, nil
	}
	return f.fakeMac.Run(ctx, argv)
}

// M2: established TCP connections are counted by remote address and local
// port from netstat (macOS 15 layout; made-up addresses), listeners and
// other states left out; nothing about the process is kept.
func TestDarwinConnections(t *testing.T) {
	tcp := netstat15Head +
		"tcp4       0      0  *.22                   *.*                    LISTEN             0            0  131072  131072      1      0 00100 00000006 00000000000004ac 00000000 00000800      1      0 000001\n" +
		"tcp4       0      0  192.0.2.10.22          198.51.100.7.50111     ESTABLISHED     3476         6659  131072  131412    902      0 00102 00000008 00000000000004ad 00000080 04000900      2      0 000001\n" +
		"tcp4       0      0  192.0.2.10.22          198.51.100.7.50112     ESTABLISHED     3476         6659  131072  131412    903      0 00102 00000008 00000000000004ae 00000080 04000900      2      0 000001\n" +
		"tcp6       0      0  2001:db8::10.51000     2001:db8::7.443        ESTABLISHED     3476         6659  131072  131412    904      0 00102 00000008 00000000000004af 00000080 04000900      2      0 000001\n" +
		"tcp4       0      0  192.0.2.10.51001       203.0.113.9.443        TIME_WAIT          0            0  131072  131412      0      0 00102 00000008 00000000000004b0 00000080 04000900      2      0 000001\n"
	got := DarwinCollector{}.Connections(context.Background(), fakeMac{cmds: map[string]string{key(netstatTCPArgv): tcp}})
	want := Connections{Established: 3, ByRemote: map[string]int{"198.51.100.7": 2, "2001:db8::7": 1}, ByLocalPort: map[string]int{"22": 2, "51000": 1}}
	if got.Status != StatusOK || !reflect.DeepEqual(got.Value, want) {
		t.Errorf("netstat: %+v", got)
	}

	// netstat hides every socket: lsof's own connections, partial unless root.
	hidden := fakeMac{cmds: map[string]string{key(netstatTCPArgv): netstat15Head,
		key(lsofEstablishedArgv): "p902\nf7\nn192.0.2.10:52000->198.51.100.8:443\nf8\nn[2001:db8::10]:52001->[2001:db8::8]:443\n"}}
	got = DarwinCollector{}.Connections(context.Background(), hidden)
	want = Connections{Established: 2, ByRemote: map[string]int{"198.51.100.8": 1, "2001:db8::8": 1}, ByLocalPort: map[string]int{"52000": 1, "52001": 1}}
	if got.Status != StatusPartial || got.Reason != ReasonPermission || !reflect.DeepEqual(got.Value, want) {
		t.Errorf("lsof, not root: %+v", got)
	}
	if got = (DarwinCollector{}).Connections(context.Background(), rootMac{hidden}); got.Status != StatusOK || got.Value.Established != 2 {
		t.Errorf("lsof as root: %+v", got)
	}
	if got = (DarwinCollector{}).Connections(context.Background(), fakeMac{}); got.Known() {
		t.Errorf("no netstat: %+v", got)
	}
}

// Past MaxConnRemotes addresses, the rest are counted, not named.
func TestCountConnsCapped(t *testing.T) {
	var pairs [][2]string
	for i := 0; i < MaxConnRemotes+5; i++ {
		pairs = append(pairs, [2]string{"192.0.2.10.22", "198.51.100." + strconv.Itoa(i) + ".50000"})
	}
	pairs = append(pairs, [2]string{"192.0.2.10.22", "198.51.100.1.50001"}) // .1 twice: named first
	c := countConns(pairs, '.')
	if c.Established != MaxConnRemotes+6 || len(c.ByRemote) != MaxConnRemotes || c.OtherRemote != 5 || c.ByRemote["198.51.100.1"] != 2 {
		t.Errorf("%d named, %d other, .1 %d", len(c.ByRemote), c.OtherRemote, c.ByRemote["198.51.100.1"])
	}
}

// Screen Sharing (launchd's tcp 5900) and Remote Management (ARDAgent, 3283).
func TestScreenSharing(t *testing.T) {
	ls := OK([]Listener{{Proto: "tcp6", Addr: "::", Port: 5900, PID: 1}, {Proto: "tcp", Addr: "0.0.0.0", Port: 22, PID: 1}})
	ps := OK([]Process{{PID: 1, Name: "launchd"}})
	if s := screenSharing(ls, ps); s.Status != StatusOK || !s.Value.ScreenSharing || s.Value.RemoteManagement {
		t.Errorf("screen sharing: %+v", s)
	}
	ps = OK([]Process{{PID: 300, Name: "ARDAgent"}})
	if s := screenSharing(OK([]Listener(nil)), ps); s.Status != StatusOK || s.Value.ScreenSharing || !s.Value.RemoteManagement {
		t.Errorf("remote management: %+v", s)
	}
	if s := screenSharing(Partial([]Listener(nil), ReasonPermission, "lsof"), ps); s.Status != StatusPartial {
		t.Errorf("partial listeners: %+v", s)
	}
	if s := screenSharing(Unknown[[]Listener](ReasonTimeout, ""), ps); s.Known() {
		t.Errorf("unknown listeners: %+v", s)
	}
}

// M2: as root, lsof sees every process's listeners: the list is all there is.
func TestDarwinListenersLsofAsRoot(t *testing.T) {
	src := fakeMac{cmds: map[string]string{key(netstatTCPArgv): netstat15Head, key(netstatUDPArgv): netstat15Head,
		key(lsofListenArgv): "p1\nclaunchd\nf5\ntIPv4\nPTCP\nn*:22\n"}}
	if got := (DarwinCollector{}).Listeners(context.Background(), src); got.Status != StatusPartial {
		t.Errorf("not root: %+v", got)
	}
	if got := (DarwinCollector{}).Listeners(context.Background(), rootMac{src}); got.Status != StatusOK || len(got.Value) != 1 || got.Value[0].Port != 22 {
		t.Errorf("root: %+v", got)
	}
}

// M2: auth_events on macOS counts the last 24 hours of failed sshd logins
// by source from the unified log (root's sshd only), as on Linux.
func TestDarwinAuthEvents(t *testing.T) {
	at := time.Date(2026, 12, 6, 12, 0, 0, 0, time.Local)
	ts := func(d time.Duration) string { return at.Add(-d).Format("2006-01-02 15:04:05.000000-0700") }
	lines := []string{
		unifiedEvent(ts(time.Hour), "/usr/libexec/sshd-session", "/usr/libexec/sshd-session", "Failed password for root from 198.51.100.7 port 50111 ssh2", 900, 0),
		unifiedEvent(ts(2*time.Hour), "/usr/libexec/sshd-session", "/usr/libexec/sshd-session", "Invalid user admin from 198.51.100.7 port 50112", 901, 0),
		unifiedEvent(ts(3*time.Hour), "/usr/libexec/sshd-session", "/usr/libexec/sshd-session", "Failed password for root from 203.0.113.9 port 50113 ssh2", 902, 501), // a user's own sshd
		unifiedEvent(ts(30*time.Hour), "/usr/libexec/sshd-session", "/usr/libexec/sshd-session", "Failed password for root from 203.0.113.10 port 50114 ssh2", 903, 0), // before the window
		`{"count":4,"finished":1}`,
	}
	got := DarwinCollector{}.AuthEvents(context.Background(), logMac{out: strings.Join(lines, "\n") + "\n"}, at)
	if got.Status != StatusOK || got.Value.WindowHours != 24 || !reflect.DeepEqual(got.Value.FailedBySrc, map[string]int{"198.51.100.7": 2}) {
		t.Errorf("%+v", got)
	}
	// no closing line: the counts are a lower bound, and said so.
	got = DarwinCollector{}.AuthEvents(context.Background(), logMac{out: lines[0] + "\n"}, at)
	if got.Status != StatusPartial || got.Reason != ReasonTruncated || got.Value.FailedBySrc["198.51.100.7"] != 1 {
		t.Errorf("cut: %+v", got)
	}
}
