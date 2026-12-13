package hostenv

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"slices"
	"strconv"
	"strings"
)

// What block_ip on FreeBSD (pf, F4 of plan 743e09) must never block: the
// default gateways and DNS servers, and the addresses SSH sessions come
// from.

var (
	bsdRouteDefault4Argv = []string{"/sbin/route", "-n", "get", "default"}
	bsdRouteDefault6Argv = []string{"/sbin/route", "-n", "get", "-inet6", "default"}
	sockstatConnArgv     = []string{"/usr/bin/sockstat", "-46c", "-P", "tcp"}
	// A point-to-point link's far end, and the routing tables (S-447-2):
	// FreeBSD's netstat cuts a long address to its column unless -W.
	bsdIfconfigArgv    = []string{"/sbin/ifconfig", SlotIface}
	freebsdRoutes4Argv = []string{"/usr/bin/netstat", "-rnW", "-f", "inet"}
	freebsdRoutes6Argv = []string{"/usr/bin/netstat", "-rnW", "-f", "inet6"}
	openbsdRoutes4Argv = []string{"/usr/bin/netstat", "-rn", "-f", "inet"}
	openbsdRoutes6Argv = []string{"/usr/bin/netstat", "-rn", "-f", "inet6"}
	maxP2PKept         = 64
)

// FreeBSDGatewaysDNS is the default gateways (route -n get default, for
// each family) and the nameservers in /etc/resolv.conf. No default route
// of a family is none; a route that cannot be read, or a resolv.conf
// there but unreadable, is an error.
func FreeBSDGatewaysDNS(ctx context.Context, src Source) (map[string]bool, error) {
	return bsdGatewaysDNS(ctx, src, [2][]string{freebsdRoutes4Argv, freebsdRoutes6Argv}, "route: route has not been found", 255)
}

// bsdGatewaysDNS is FreeBSDGatewaysDNS and OpenBSDGatewaysDNS: noRoute is
// the whole line route writes when a family has no default route, and
// noRouteExit the code it exits with then, as recorded (testdata/*/noroute,
// S-501-1, S-504-1; FreeBSD 14.5 alone, OpenBSD 7.8 and 7.9).
//
// A default route out of a point-to-point interface with no gateway line
// (a tun link: PPP, OpenVPN) keeps its far end, from ifconfig's "inet A
// --> B", and every route to one address through a gateway address on
// another interface (a VPN client's route to its server), from routes (netstat -rn
// of both families). WireGuard, a link with no far end of that family,
// or ifconfig or either table not read or not understood: refused, as
// before (S-447-2).
func bsdGatewaysDNS(ctx context.Context, src Source, routes [2][]string, noRoute string, noRouteExit int) (map[string]bool, error) {
	out := map[string]bool{}
	p2p := map[string]bool{}
	for fam, argv := range [][]string{bsdRouteDefault4Argv, bsdRouteDefault6Argv} {
		r, err := RunUnmasked(ctx, src, argv)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", strings.Join(argv, " "), err)
		}
		// No default route of this family: route says so in a line of its
		// own, noRoute, the whole line as recorded (S-501-1), and exits
		// noRouteExit (S-504-1). Beside any other line it is not understood
		// (S-497-1), beside a route's too, whatever the exit (S-504-2).
		said, routeLines, other := false, false, ""
		for _, l := range strings.Split(r.Stderr+"\n"+string(r.Stdout), "\n") {
			l = strings.TrimSpace(l)
			k, _, _ := strings.Cut(l, ":")
			switch {
			case l == noRoute:
				said = true
			case l != "":
				routeLines = routeLines || k == "gateway" || k == "interface"
				if other == "" {
					other = l
				}
			}
		}
		switch {
		case said && routeLines && r.ExitCode == 0:
			return nil, fmt.Errorf("%s printed both no route and a route: not understood, nothing is blocked", strings.Join(argv, " "))
		case said && other != "":
			return nil, notInTableWithErr(argv, other)
		case said && r.ExitCode == noRouteExit:
			continue
		case said || r.ExitCode != 0:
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
			peers := p2pPeers(ctx, src, iface, fam == 1)
			if len(peers) == 0 {
				return nil, noGatewayErr(argv, iface)
			}
			for _, p := range peers {
				out[p] = true
			}
			p2p[iface] = true
		}
	}
	if len(p2p) > 0 {
		kept := 0
		for _, argv := range routes {
			r, err := RunUnmasked(ctx, src, argv)
			if err != nil || r.ExitCode != 0 {
				return nil, fmt.Errorf("the default route goes out of a point-to-point link, and the routing table could not be read to keep the VPN server's address (%s: %w), so nothing is blocked", strings.Join(argv, " "), cmdErr(err, r))
			}
			hosts, err := bsdHostRoutes(string(r.Stdout), p2p)
			if err != nil {
				return nil, fmt.Errorf("the default route goes out of a point-to-point link, and %s printed %w, so nothing is blocked", strings.Join(argv, " "), err)
			}
			for _, h := range hosts {
				if !out[h] {
					out[h] = true
					kept++
				}
			}
		}
		if kept > maxP2PKept {
			return nil, fmt.Errorf("the default route goes out of a point-to-point link, and %d host routes go through another gateway (more than %d, not what a VPN client adds), so which is the VPN server is not known and nothing is blocked", kept, maxP2PKept)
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

// p2pPeers is the far end of a point-to-point interface, of one family
// (inet6 or inet), from ifconfig: "inet 10.8.0.2 --> 10.8.0.1". None when
// the interface is WireGuard, not point-to-point, has no far end of that
// family, or ifconfig fails or prints what is not understood.
func p2pPeers(ctx context.Context, src Source, iface string, v6 bool) []string {
	if !slotShapes[SlotIface].MatchString(iface) || strings.HasPrefix(iface, "wg") {
		return nil
	}
	r, err := RunUnmasked(ctx, src, []string{"/sbin/ifconfig", iface})
	if err != nil || r.ExitCode != 0 {
		return nil
	}
	lines := strings.Split(string(r.Stdout), "\n")
	head, flags, ok := strings.Cut(lines[0], ": flags=")
	_, flags, _ = strings.Cut(flags, "<")
	flags, _, _ = strings.Cut(flags, ">")
	if !ok || head != iface || !slices.Contains(strings.Split(flags, ","), "POINTOPOINT") {
		return nil
	}
	word := "inet"
	if v6 {
		word = "inet6"
	}
	var peers []string
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		if len(f) == 0 || f[0] != word {
			continue
		}
		if len(f) < 4 || f[2] != "-->" {
			return nil // an address of that family with no far end: not guessed
		}
		v := f[3]
		if z := strings.IndexByte(v, '%'); z >= 0 {
			v = v[:z]
		}
		ip := net.ParseIP(v)
		if ip == nil || (ip.To4() == nil) != v6 {
			return nil
		}
		peers = append(peers, canonIP(ip))
	}
	return peers
}

// bsdHostRoutes is the destination of every route to one address through
// a gateway (flag G, its gateway an address) on an interface other than
// skip's and not tun or wg, from netstat -rn: a VPN client's route to its
// server through the real gateway. One address is flag H (FreeBSD prints
// OpenVPN's -net 198.51.100.9/32 so: 198.51.100.9 UGHS) or /32, /128
// (OpenBSD prints OpenVPN's -net -netmask 255.255.255.255 as
// 198.51.100.9/32 UGS, no H). A network (203.0.113/24) is left out; G
// leaves out OpenBSD's own, local and broadcast addresses (127.0.0.1
// 127.0.0.1 UHhl, 10.9.0.255 10.9.0.2 UHb), whose gateway column is an
// address too. Columns are found by name (FreeBSD: Netif, OpenBSD:
// Iface). A row with fewer, or such a route whose destination is not
// understood, is an error; so is no header at all.
func bsdHostRoutes(out string, skip map[string]bool) ([]string, error) {
	var hosts []string
	col := map[string]int{}
	seen := false
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			col = map[string]int{}
			continue
		}
		if f[0] == "Destination" {
			col, seen = map[string]int{}, true
			for i, h := range f {
				col[h] = i
			}
			if _, ok := col["Netif"]; ok {
				col["Iface"] = col["Netif"]
			}
			for _, h := range []string{"Gateway", "Flags", "Iface"} {
				if _, ok := col[h]; !ok {
					return nil, fmt.Errorf("a header not understood: %.120q", l)
				}
			}
			continue
		}
		if len(col) == 0 {
			continue // "Routing tables", "Internet:"
		}
		last := max(col["Gateway"], col["Flags"], col["Iface"])
		if len(f) <= last {
			return nil, fmt.Errorf("a route not understood: %.120q", l)
		}
		ifc, fl := f[col["Iface"]], f[col["Flags"]]
		if !strings.Contains(fl, "G") || f[0] == "default" || skip[ifc] || strings.HasPrefix(ifc, "tun") || strings.HasPrefix(ifc, "wg") {
			continue
		}
		gw := f[col["Gateway"]]
		if z := strings.IndexByte(gw, '%'); z >= 0 {
			gw = gw[:z]
		}
		if net.ParseIP(gw) == nil {
			continue // link#2, a MAC address: on the link, no gateway
		}
		d, bits, masked := strings.Cut(f[0], "/")
		if z := strings.IndexByte(d, '%'); z >= 0 {
			d = d[:z]
		}
		if masked {
			full := 32
			if strings.Contains(d, ":") {
				full = 128
			}
			n, err := strconv.Atoi(bits)
			if err != nil || n < 0 || n > full {
				return nil, fmt.Errorf("a route not understood: %.120q", l)
			}
			if n < full {
				continue // a network (OpenBSD may write it short: 203.0.113/24)
			}
		} else if !strings.Contains(fl, "H") {
			return nil, fmt.Errorf("a route not understood: %.120q", l)
		}
		ip := net.ParseIP(d)
		if ip == nil {
			return nil, fmt.Errorf("a host route to what is not an address: %.120q", l)
		}
		hosts = append(hosts, canonIP(ip))
	}
	if !seen {
		return nil, errors.New("no routing table")
	}
	return hosts, nil
}

// notInTableWithErr is the refusal when route says a family has no
// default route and prints another line beside it (other, the first):
// what it means is not known (FreeBSD, OpenBSD, macOS).
func notInTableWithErr(argv []string, other string) error {
	return fmt.Errorf("%s printed \"not in table\" with other lines not understood (%.80q), so nothing is blocked", strings.Join(argv, " "), other)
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
