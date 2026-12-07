package hostenv

import (
	"context"
	"testing"
)

func freebsdHost() *fakeHost {
	h := newFake(true)
	h.info.GOOS, h.info.GOARCH = "freebsd", "amd64"
	h.files["/etc/passwd"] = "root:*:0:0:Charlie &:/root:/bin/sh\nwww:*:80:80:World Wide Web Owner:/nonexistent:/usr/sbin/nologin\nops:*:1001:1001:ops:/home/ops:/bin/sh\n"
	h.files["/etc/group"] = "wheel:*:0:root,ops\n"
	h.files[FreeBSDPkg] = ""
	h.cmds[argvKey(freebsdSysctlArgv)] = CmdResult{Stdout: []byte("14.3-RELEASE-p2\n4252819456\n{ 0.12 0.08 0.05 }\n")}
	h.cmds[argvKey(freebsdVersionArgv)] = CmdResult{Stdout: []byte("14.3-RELEASE-p2\n14.3-RELEASE-p3\n")}
	h.cmds[argvKey(pkgQueryArgv)] = CmdResult{Stdout: []byte("pkg 2.1.2\nnginx 1.28.0_1,3\n")}
	// Made up from sockstat(1): the "?" line (a socket no process owns)
	// was not seen on the CI runner; the spaced name and tcp46 were
	// recorded there too (freebsd workflow, port 4446).
	h.cmds[argvKey(sockstatListenArgv)] = CmdResult{Stdout: []byte(`USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS
root     sshd        812   4  tcp6   *:22                  *:*
root     sshd        812   5  tcp4   *:22                  *:*
www      nginx       901   6  tcp4   127.0.0.1:8080        *:*
root     syslogd     600   7  udp6   ::1:514               *:*
root     my daemon   700   3  udp4   10.0.0.5:53           *:*
?        ?          ?     ?  tcp4   *:111                 *:*
root     ntpd        650   8  sctp4  *:9                   *:*
`)}
	h.cmds[argvKey(freebsdPsArgv)] = CmdResult{Stdout: []byte("  812     1     0 root       01:00 sshd\n  901     1    80 www        01:00 nginx\n")}
	h.cmds[argvKey(freebsdPsArgsArgv)] = CmdResult{Stdout: []byte("  812 /usr/sbin/sshd\n  901 nginx: master process /usr/local/sbin/nginx\n")}
	return h
}

func TestFreeBSDCollector(t *testing.T) {
	f := Collect(context.Background(), freebsdHost())
	if f.Collector.Name != "freebsd" {
		t.Fatalf("collector %q", f.Collector)
	}
	p := f.Platform.Value
	if f.Platform.Status != StatusOK || p.Version != "14.3" || p.Build != "14.3-RELEASE-p3" || p.Kernel != "14.3-RELEASE-p2" || p.PrettyName != "FreeBSD 14.3-RELEASE-p3" {
		t.Errorf("platform %+v", f.Platform)
	}
	if r := f.Resources.Value; r.MemTotalBytes != 4252819456 || r.Load1 != 0.12 {
		t.Errorf("resources %+v", f.Resources)
	}
	if pk := f.Packages.Value; f.Packages.Status != StatusOK || len(pk.Items) != 2 || pk.Items[1].Name != "nginx" || pk.Items[1].Version != "1.28.0_1,3" {
		t.Errorf("packages %+v", f.Packages)
	}
	admins := 0
	for _, a := range f.Accounts.Value {
		if a.IsAdmin {
			admins++
		}
	}
	if len(f.Accounts.Value) != 3 || admins != 2 {
		t.Errorf("accounts %+v", f.Accounts)
	}
	want := []Listener{
		{Proto: "tcp6", Addr: "::", Port: 22, PID: 812, Process: "sshd", UID: "0"},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 22, PID: 812, Process: "sshd", UID: "0"},
		{Proto: "tcp", Addr: "127.0.0.1", Port: 8080, PID: 901, Process: "nginx", UID: "80"},
		{Proto: "udp6", Addr: "::1", Port: 514, PID: 600, Process: "syslogd", UID: "0"},
		{Proto: "udp", Addr: "10.0.0.5", Port: 53, PID: 700, Process: "my daemon", UID: "0"},
		{Proto: "tcp", Addr: "0.0.0.0", Port: 111},
	}
	got := f.Listeners.Value
	if f.Listeners.Status != StatusOK || len(got) != len(want) {
		t.Fatalf("listeners %+v", f.Listeners)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("listener %d: %+v, want %+v", i, got[i], want[i])
		}
	}
	if f.Processes.Status != StatusOK || len(f.Processes.Value) != 2 {
		t.Errorf("processes %+v", f.Processes)
	}
	if f.Patches.Reason != ReasonNotCollected || f.Firewall.Reason != ReasonNotCollected || f.AuthEvents.Reason == ReasonNotCollected {
		t.Errorf("later steps: %+v %+v %+v", f.Patches, f.Firewall, f.AuthEvents)
	}
}

// Without pkg (only the bootstrap) packages are not installed, and the
// bootstrap is never run.
func TestFreeBSDNoPkg(t *testing.T) {
	h := freebsdHost()
	delete(h.files, FreeBSDPkg)
	f := Collect(context.Background(), h)
	if f.Packages.Status != StatusUnknown || f.Packages.Reason != ReasonNotInstalled {
		t.Errorf("packages %+v", f.Packages)
	}
}
