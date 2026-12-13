package hostenv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// What block_ip on OpenBSD (pf, O3c of plan 743e09) must never block, as
// on FreeBSD: the default gateways and DNS servers, and the addresses SSH
// sessions come from. OpenBSD has no sockstat: the sessions come from
// fstat.

// fstatRootArgv is fstat -n of root's processes.
var fstatRootArgv = []string{"/usr/bin/fstat", "-n", "-u", "root"}

// OpenBSDGatewaysDNS is FreeBSDGatewaysDNS on OpenBSD: route -n get prints
// the same gateway line; with no default route of a family it says "get
// net default: not in table" (OpenBSD 7.9 and 7.8 VMs, O3c).
func OpenBSDGatewaysDNS(ctx context.Context, src Source) (map[string]bool, error) {
	return bsdGatewaysDNS(ctx, src, [2][]string{openbsdRoutes4Argv, openbsdRoutes6Argv}, "get net default: not in table", 1)
}

// OpenBSDSessionPeers is the remote address of every connected TCP socket
// on one of ports, from fstat -n (O1 recorded its lines in OpenBSD 7.9 and
// 7.8 VMs), which writes addresses in full:
//
//	root     sshd-session 54669    7* internet stream tcp 0xffff800000c0e000 10.0.2.15:22 <-- 10.0.2.2:42768
//
// netstat is not read: it cuts a long IPv6 address to its column, which
// may read as another address. Only root's processes are read (-u root):
// a command name and a unix socket's path are free text another user
// could write to look like a TCP socket (and keep an address of theirs
// from being blocked, or fail the read); sshd's privileged process,
// root's, holds every SSH session's socket. A TCP socket line not
// understood is an error, as is an answer with no header: a session must
// not be missed.
func OpenBSDSessionPeers(ctx context.Context, src Source, ports map[int]bool) (map[string]bool, error) {
	r, err := RunUnmasked(ctx, src, fstatRootArgv)
	if err != nil || r.ExitCode != 0 {
		return nil, fmt.Errorf("fstat: %w", cmdErr(err, r))
	}
	peers := map[string]bool{}
	header := false
	for _, l := range strings.Split(string(r.Stdout), "\n") {
		f := strings.Fields(l)
		if len(f) > 2 && f[0] == "USER" && f[1] == "CMD" {
			header = true
			continue
		}
		// Read from the right: a command name may hold spaces, and any word
		// (internet, tcp, an arrow, an address), root's alone here; the
		// socket's fields are the line's last ones. Connected: internet[6] stream tcp 0x… local arrow
		// peer; listening or bound: internet[6] stream tcp 0x… local.
		n := len(f)
		tcpAt := func(i int) bool {
			return i >= 2 && i+2 < n && (f[i] == "internet" || f[i] == "internet6") && f[i+1] == "stream" && f[i+2] == "tcp"
		}
		var rest []string
		v6 := false
		switch {
		case tcpAt(n-7) && strings.HasPrefix(f[n-4], "0x") && (f[n-2] == "<--" || f[n-2] == "-->" || f[n-2] == "<->"):
			rest, v6 = f[n-4:], f[n-7] == "internet6"
		case tcpAt(n-5) && strings.HasPrefix(f[n-2], "0x"):
			continue // listening or bound: no peer
		default:
			// a TCP socket's words after a PID and a descriptor number, as
			// fstat writes them, followed by fields in neither form (more
			// of them at the end, S-445-2): not guessed
			for i := 2; i+2 < n; i++ {
				_, perr := strconv.Atoi(f[i-2])
				_, ferr := strconv.Atoi(strings.TrimSuffix(f[i-1], "*"))
				if tcpAt(i) && perr == nil && ferr == nil {
					return nil, fmt.Errorf("fstat wrote a TCP socket line not understood: %.100q", l)
				}
			}
			continue // files, pipes, other sockets; UDP: no session
		}
		_, lport, ok1 := splitHostPort(rest[1], v6)
		raddr, _, ok2 := splitHostPort(rest[3], v6)
		if z := strings.IndexByte(raddr, '%'); z >= 0 {
			raddr = raddr[:z]
		}
		ip := net.ParseIP(raddr)
		if !ok1 || !ok2 || ip == nil {
			return nil, fmt.Errorf("fstat wrote an address not understood: %.100q", l)
		}
		if ports[lport] {
			peers[canonIP(ip)] = true
		}
	}
	if !header {
		return nil, errors.New("fstat's answer not understood (no header)")
	}
	return peers, nil
}
