package hostenv

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"slices"
	"strings"
)

// What block_ip on FreeBSD (pf, F4 of plan 743e09) must never block: the
// default gateways and DNS servers, and the addresses SSH sessions come
// from.

var (
	bsdRouteDefault4Argv = []string{"/sbin/route", "-n", "get", "default"}
	bsdRouteDefault6Argv = []string{"/sbin/route", "-n", "get", "-inet6", "default"}
	sockstatConnArgv     = []string{"/usr/bin/sockstat", "-46c", "-P", "tcp"}
)

// FreeBSDGatewaysDNS is the default gateways (route -n get default, for
// each family) and the nameservers in /etc/resolv.conf. No default route
// of a family is none; a route that cannot be read, or a resolv.conf
// there but unreadable, is an error.
func FreeBSDGatewaysDNS(ctx context.Context, src Source) (map[string]bool, error) {
	return bsdGatewaysDNS(ctx, src, "not in table", "has not been found")
}

// bsdGatewaysDNS is FreeBSDGatewaysDNS and OpenBSDGatewaysDNS: noRoute
// are what route writes when a family has no default route.
func bsdGatewaysDNS(ctx context.Context, src Source, noRoute ...string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, argv := range [][]string{bsdRouteDefault4Argv, bsdRouteDefault6Argv} {
		r, err := RunUnmasked(ctx, src, argv)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", strings.Join(argv, " "), err)
		}
		if r.ExitCode != 0 {
			if slices.ContainsFunc(noRoute, func(m string) bool { return strings.Contains(r.Stderr+string(r.Stdout), m) }) {
				continue // no default route of this family
			}
			return nil, fmt.Errorf("%s exited %d", strings.Join(argv, " "), r.ExitCode)
		}
		found, iface := false, ""
		for _, l := range strings.Split(string(r.Stdout), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
			if ok && k == "interface" {
				iface = strings.TrimSpace(v)
			}
			if !ok || k != "gateway" {
				continue
			}
			v = strings.TrimSpace(v)
			if z := strings.IndexByte(v, '%'); z >= 0 {
				v = v[:z]
			}
			if ip := net.ParseIP(v); ip != nil {
				out[canonIP(ip)], found = true, true
			}
		}
		if !found { // S-445-1, S-447-2: a default route whose gateway is not an address read is not guessed
			return nil, noGatewayErr(argv, iface)
		}
	}
	b, err := src.ReadFile("/etc/resolv.conf")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("/etc/resolv.conf could not be read: %w", err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		v := f[1]
		if z := strings.IndexByte(v, '%'); z >= 0 {
			v = v[:z]
		}
		ip := net.ParseIP(v)
		if ip == nil {
			return nil, fmt.Errorf("/etc/resolv.conf names a nameserver not understood: %.80q", l)
		}
		out[canonIP(ip)] = true
	}
	return out, nil
}

// noGatewayErr is the refusal when a default route names no gateway
// address (FreeBSD, OpenBSD, macOS): its far side is not guessed.
func noGatewayErr(argv []string, iface string) error {
	if iface == "" {
		iface = "not named"
	}
	return fmt.Errorf("%s printed no gateway address (interface %.40q): the default route goes straight out of an interface, as over a point-to-point link (a VPN tunnel, PPP), so which address on its far side must never be blocked is not known and nothing is blocked; block the address by hand with pfctl if you are sure it is not that link's far end or the VPN server",
		strings.Join(argv, " "), iface)
}

// FreeBSDSessionPeers is the remote address of every connected TCP socket
// on one of ports, from sockstat -46c -P tcp (read from the right: a
// command name may hold spaces):
//
//	USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS     FOREIGN ADDRESS
//	root     sshd       901   4   tcp4   10.0.2.15:22      10.0.2.2:51234
//
// Without root sockstat may show only this user's sockets
// (security.bsd.see_other_uids): the caller runs as root. A line not
// understood is an error: a session must not be missed.
func FreeBSDSessionPeers(ctx context.Context, src Source, ports map[int]bool) (map[string]bool, error) {
	r, err := RunUnmasked(ctx, src, sockstatConnArgv)
	if err != nil || r.ExitCode != 0 {
		return nil, fmt.Errorf("sockstat: %w", cmdErr(err, r))
	}
	peers := map[string]bool{}
	header := false
	for _, l := range strings.Split(string(r.Stdout), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		if f[0] == "USER" {
			header = true
			continue
		}
		n := len(f)
		if n < 7 {
			return nil, fmt.Errorf("sockstat wrote a line not understood: %.80q", l)
		}
		_, lport, ok1 := colonAddrPort(f[n-2])
		raddr, _, ok2 := colonAddrPort(f[n-1])
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("sockstat wrote an address not understood: %.80q", l)
		}
		if ports[lport] {
			peers[raddr] = true
		}
	}
	if !header {
		return nil, errors.New("sockstat's answer not understood (no header)")
	}
	return peers, nil
}

// colonAddrPort splits sockstat's "addr:port" ("[addr]:port" too; a zone
// "%em0" dropped); the address is returned normalised.
func colonAddrPort(s string) (string, int, bool) {
	i := strings.LastIndexByte(s, ':')
	if i <= 0 {
		return "", 0, false
	}
	port := 0
	if _, err := fmt.Sscanf(s[i+1:], "%d", &port); err != nil || fmt.Sprint(port) != s[i+1:] {
		return "", 0, false
	}
	addr := strings.Trim(s[:i], "[]")
	if z := strings.IndexByte(addr, '%'); z >= 0 {
		addr = addr[:z]
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		return "", 0, false
	}
	return canonIP(ip), port, true
}
