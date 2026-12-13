package hostenv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// What block_ip on macOS (pf, M3 of plan 743e09) must never block: this
// Mac's default gateways and DNS servers, and the addresses its remote
// sessions come from.

var (
	routeDefault4Argv = []string{"/sbin/route", "-n", "get", "default"}
	routeDefault6Argv = []string{"/sbin/route", "-n", "get", "-inet6", "default"}
	scutilDNSArgv     = []string{"/usr/sbin/scutil", "--dns"}
)

// DarwinGatewaysDNS is the default gateways (route) and the DNS servers
// of every resolver macOS uses, the scoped ones of a VPN and split DNS
// included (scutil --dns; /etc/resolv.conf has only the default's, S-384-3).
// No default route is none; a route or a resolver list that cannot be read,
// or a default route with no gateway address (a VPN's utun), is an error.
func DarwinGatewaysDNS(ctx context.Context, src Source) (map[string]bool, error) {
	out := map[string]bool{}
	for _, argv := range [][]string{routeDefault4Argv, routeDefault6Argv} {
		r, err := RunUnmasked(ctx, src, argv)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", strings.Join(argv, " "), err)
		}
		// No default route of this family: route says so in a line of its
		// own, and exits 0 as often as not (a GitHub macOS runner with no
		// IPv6 route, 2026-12-13). That line beside a route's, or beside
		// any other line (S-497-1), is not understood.
		noRoute, routeLines, other := false, false, ""
		for _, l := range strings.Split(r.Stderr+"\n"+string(r.Stdout), "\n") {
			l = strings.TrimSpace(l)
			k, _, _ := strings.Cut(l, ":")
			switch {
			case l == "route: writing to routing socket: not in table":
				noRoute = true
			case k == "gateway" || k == "interface":
				routeLines = true
			case l != "" && other == "":
				other = l
			}
		}
		if noRoute && routeLines {
			return nil, fmt.Errorf("%s printed both no route and a route: not understood, nothing is blocked", strings.Join(argv, " "))
		}
		if noRoute && other != "" {
			return nil, notInTableWithErr(argv, other)
		}
		if noRoute {
			continue
		}
		if r.ExitCode != 0 {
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
		if !found { // as on FreeBSD and OpenBSD: a VPN's utun default route's far side is not guessed
			return nil, noGatewayErr(argv, iface)
		}
	}
	r, err := RunUnmasked(ctx, src, scutilDNSArgv)
	if err != nil || r.ExitCode != 0 {
		return nil, fmt.Errorf("scutil --dns: %w", cmdErr(err, r))
	}
	resolvers := 0
	for _, l := range strings.Split(string(r.Stdout), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		k = strings.TrimSpace(k)
		if strings.HasPrefix(k, "resolver #") {
			resolvers++
		}
		if !ok || !strings.HasPrefix(k, "nameserver[") {
			continue
		}
		v = strings.TrimSpace(v)
		if z := strings.IndexByte(v, '%'); z >= 0 {
			v = v[:z]
		}
		ip := net.ParseIP(v)
		if ip == nil {
			return nil, fmt.Errorf("scutil --dns wrote a nameserver not understood: %.80q", l)
		}
		out[canonIP(ip)] = true
	}
	if resolvers == 0 {
		return nil, errors.New("scutil --dns listed no resolver")
	}
	return out, nil
}

// DarwinSessionPeers is the remote address of every established TCP
// connection to one of ports on this Mac (SSH 22, Screen Sharing 5900,
// Remote Management 3283), from netstat, which sees every process's
// sockets only as root: when it shows none at all, they are not known.
func DarwinSessionPeers(ctx context.Context, src Source, ports map[int]bool) (map[string]bool, error) {
	r, err := RunUnmasked(ctx, src, netstatTCPArgv)
	if err != nil || r.ExitCode != 0 {
		return nil, fmt.Errorf("netstat: %w", cmdErr(err, r))
	}
	peers := map[string]bool{}
	sockets := 0
	for _, l := range strings.Split(string(r.Stdout), "\n") {
		if !strings.HasPrefix(l, "tcp") {
			continue
		}
		sockets++
		m := netstatLine.FindStringSubmatch(l)
		if m == nil {
			return nil, fmt.Errorf("netstat wrote a tcp line in a layout not understood: %.80q", l)
		}
		if m[4] != "ESTABLISHED" {
			continue
		}
		_, lport, ok1 := dotAddrPort(m[2])
		raddr, _, ok2 := dotAddrPort(m[3])
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("netstat wrote an address not understood: %.80q", l)
		}
		if ports[lport] {
			peers[raddr] = true
		}
	}
	if sockets == 0 {
		return nil, errors.New("netstat showed no TCP sockets (macOS shows them all to root only)")
	}
	return peers, nil
}

// dotAddrPort splits netstat's "addr.port" (IPv6 too: "2001:db8::1.22",
// a zone "%en0" dropped); the address is returned normalised.
func dotAddrPort(s string) (string, int, bool) {
	i := strings.LastIndexByte(s, '.')
	if i <= 0 {
		return "", 0, false
	}
	port, err := strconv.Atoi(s[i+1:])
	addr := s[:i]
	if z := strings.IndexByte(addr, '%'); z >= 0 {
		addr = addr[:z]
	}
	ip := net.ParseIP(addr)
	if err != nil || ip == nil {
		return "", 0, false
	}
	return canonIP(ip), port, true
}

// canonIP writes an IPv4 address in its 4-byte form ("::ffff:a.b.c.d" as
// "a.b.c.d"), as block_ip compares them.
func canonIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}
