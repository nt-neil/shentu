package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// bsdPortsHost is a FreeBSD host of which only the sockets and the
// processes can be read.
type bsdPortsHost struct {
	hostenv.Source
	sockstat string
	user     bool // not run as root
}

func (h bsdPortsHost) Info() hostenv.SourceInfo {
	i := h.Source.Info()
	i.Elevated = !h.user
	return i
}

func (h bsdPortsHost) Run(ctx context.Context, argv []string) (hostenv.CmdResult, error) {
	switch strings.Join(argv, " ") {
	case "/usr/bin/sockstat -46l":
		return hostenv.CmdResult{Stdout: []byte("USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS\n" + h.sockstat)}, nil
	case "/bin/ps -axww -o pid= -o ppid= -o uid= -o user= -o etime= -o comm=":
		return hostenv.CmdResult{Stdout: []byte("  812     1     0 root       01:00 sshd\n  900     1     0 root       01:00 newd\n")}, nil
	}
	return h.Source.Run(ctx, argv)
}

// The patrol's own entry on FreeBSD: a list with a line not understood is
// said to be in part and is still compared with the ports known, and as
// root it makes the first list of them; without root it makes none.
func TestChecksBSDPortsInPart(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"format":"`+hostenv.FixtureFormat+`","info":{"goos":"freebsd","goarch":"amd64"},"entries":[]}`), 0o600)
	os.Mkdir(filepath.Join(dir, "blobs"), 0o700)
	rp, err := hostenv.LoadReplay(dir)
	if err != nil {
		t.Fatal(err)
	}
	const ssh, odd = "root     sshd       812   4   tcp4   *:22                  *:*\n", "odd line\n"
	const newd = "root     newd       900   4   tcp4   *:7000                *:*\n"
	run := func(st *state, h bsdPortsHost) (keys []string) {
		h.Source = rp
		out, unchecked := checksOn(t, h, st)
		for _, f := range out {
			if strings.HasPrefix(f.Key, "port:") {
				keys = append(keys, f.Key)
			}
		}
		if !strings.Contains(unchecked, "only in part") {
			t.Errorf("not said to be in part:\n%s", unchecked)
		}
		return keys
	}

	st := &state{}
	if keys := run(st, bsdPortsHost{sockstat: ssh, user: true}); len(keys) != 0 || st.Ports != nil {
		t.Errorf("not root: %v, a baseline of %v", keys, st.Ports)
	}
	if keys := run(st, bsdPortsHost{sockstat: ssh + odd}); len(keys) != 0 || len(st.Ports) != 1 || !st.Ports["tcp:22"] {
		t.Errorf("root, first run: %v, a baseline of %v", keys, st.Ports)
	}
	if keys := run(st, bsdPortsHost{sockstat: ssh + newd + odd}); !slices.Equal(keys, []string{"port:tcp:7000"}) {
		t.Errorf("a port opened since: %v", keys)
	}
}
