package hostenv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
)

// What block_ip on OpenBSD (pf, O3c of plan 743e09) must never block, as
// on FreeBSD: the default gateways and DNS servers, and the addresses SSH
// sessions come from. OpenBSD has no sockstat: the sessions come from
// fstat.

// OpenBSDGatewaysDNS is FreeBSDGatewaysDNS on OpenBSD: route -n get prints
// the same gateway line; with no default route of a family it says the
// route is not in its table (No such process).
func OpenBSDGatewaysDNS(ctx context.Context, src Source) (map[string]bool, error) {
	return bsdGatewaysDNS(ctx, src, "not in table", "No such process")
}

// OpenBSDSessionPeers is the remote address of every connected TCP socket
// on one of ports, from fstat -n (O1 recorded its lines in OpenBSD 7.9 and
// 7.8 VMs), which writes addresses in full:
//
//	root     sshd-session 54669    7* internet stream tcp 0xffff800000c0e000 10.0.2.15:22 <-- 10.0.2.2:42768
//
// netstat is not read: it cuts a long IPv6 address to its column, which
// may read as another address. fstat run as root lists every process's
// sockets (the caller runs as root). A TCP socket line not understood is
// an error, as is an answer with no header: a session must not be missed.
func OpenBSDSessionPeers(ctx context.Context, src Source, ports map[int]bool) (map[string]bool, error) {
	r, err := RunUnmasked(ctx, src, fstatArgv)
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
		at := slices.IndexFunc(f, func(w string) bool { return w == "internet" || w == "internet6" })
		if at < 0 || len(f) < at+3 || f[at+1] != "stream" || f[at+2] != "tcp" {
			continue // files, pipes, other sockets; UDP: no session
		}
		rest := f[at+3:]
		v6 := f[at] == "internet6"
		switch {
		case len(rest) == 2 && strings.HasPrefix(rest[0], "0x"):
			continue // listening or bound: no peer
		case len(rest) != 4 || !strings.HasPrefix(rest[0], "0x") || (rest[2] != "<--" && rest[2] != "-->" && rest[2] != "<->"):
			return nil, fmt.Errorf("fstat wrote a TCP socket line not understood: %.100q", l)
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
