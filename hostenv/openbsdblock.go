package hostenv

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// What block_ip on OpenBSD (pf, O3c of plan 743e09) must never block, as
// on FreeBSD: the default gateways and DNS servers, and the addresses SSH
// sessions come from. OpenBSD has no sockstat: the sessions come from
// netstat, whose lines were read from OpenBSD 7.9 and 7.8 VMs (O1).

// OpenBSDGatewaysDNS is FreeBSDGatewaysDNS on OpenBSD: route -n get prints
// the same gateway line; with no default route of a family it says the
// route is not in its table (No such process).
func OpenBSDGatewaysDNS(ctx context.Context, src Source) (map[string]bool, error) {
	return bsdGatewaysDNS(ctx, src, "not in table", "No such process")
}

// OpenBSDSessionPeers is the remote address of every connected TCP socket
// on one of ports, from netstat -an -f inet and -f inet6:
//
//	Proto   Recv-Q Send-Q  Local Address          Foreign Address        TCP-State
//	tcp          0      0  10.0.2.15.22           10.0.2.2.42768         ESTABLISHED
//
// netstat run as root lists every user's sockets (the caller runs as
// root). A TCP line not understood is an error, as is an answer with no
// header: a session must not be missed.
func OpenBSDSessionPeers(ctx context.Context, src Source, ports map[int]bool) (map[string]bool, error) {
	peers := map[string]bool{}
	for _, argv := range [][]string{netstatInet4Argv, netstatInet6Argv} {
		r, err := RunUnmasked(ctx, src, argv)
		if err != nil || r.ExitCode != 0 {
			return nil, fmt.Errorf("%s: %w", strings.Join(argv, " "), cmdErr(err, r))
		}
		header := false
		for _, l := range strings.Split(string(r.Stdout), "\n") {
			f := strings.Fields(l)
			switch {
			case len(f) == 0 || f[0] == "Active":
				continue
			case f[0] == "Proto":
				header = true
				continue
			case f[0] != "tcp" && f[0] != "tcp6":
				continue // udp, and the other protocols: no session
			case len(f) != 6:
				return nil, fmt.Errorf("netstat wrote a line not understood: %.80q", l)
			case f[4] == "*.*":
				continue // listening: no peer
			}
			_, lport, ok1 := dotAddrPort(f[3])
			raddr, _, ok2 := dotAddrPort(f[4])
			if !ok1 || !ok2 {
				return nil, fmt.Errorf("netstat wrote an address not understood: %.80q", l)
			}
			if ports[lport] {
				peers[raddr] = true
			}
		}
		if !header {
			return nil, errors.New("netstat's answer not understood (no header)")
		}
	}
	return peers, nil
}
