package hostenv

import (
	"context"
	"testing"
)

// sockstat and fstat cut a long program name short; the facts give ps's.
func TestBSDFactsNames(t *testing.T) {
	const ps = "  901     1     0 root       01:00 example-daemon\n"
	freebsd := freebsdHost()
	freebsd.cmds[argvKey(sockstatListenArgv)] = CmdResult{Stdout: []byte("USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS\nroot     example-da 901   6  udp4   *:7000                *:*\n")}
	freebsd.cmds[argvKey(freebsdPsArgv)] = CmdResult{Stdout: []byte(ps)}
	openbsd := openbsdHost()
	openbsd.cmds[argvKey(fstatArgv)] = CmdResult{Stdout: []byte("USER     CMD          PID   FD  DEV      INUM        MODE    R/W    SZ|DV\nroot     example-da   901    6* internet dgram udp *:7000\n")}
	openbsd.cmds[argvKey(openbsdPsArgv)] = CmdResult{Stdout: []byte(ps)}
	for _, h := range []*fakeHost{freebsd, openbsd} {
		l := Collect(context.Background(), h).Listeners.Value
		if len(l) == 0 || l[0].Port != 7000 || l[0].Process != "example-daemon" {
			t.Errorf("%s: %+v", h.info.GOOS, l)
		}
	}
}
