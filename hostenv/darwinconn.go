package hostenv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// M2 (plan 743e09 item 3): what is connected now, and whether the screen
// can be reached from outside. Counts and addresses only: no process, no
// command line, no user.

// lsofEstablishedArgv lists established TCP connections ("n" lines,
// local->remote) when netstat shows none; this user's own only, unless root.
var lsofEstablishedArgv = []string{"/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fn"}

// Connections counts established TCP connections from netstat (every
// process's), or lsof when netstat shows no socket at all (macOS hides
// them from programs), as Listeners does. A connection whose local port is
// a TCP listener's came in; any other was made from this Mac.
func (c DarwinCollector) Connections(ctx context.Context, src Source, ls Obs[[]Listener]) Obs[Connections] {
	r, err := RunUnmasked(ctx, src, netstatTCPArgv)
	cut := errors.Is(err, ErrTruncated)
	if err != nil && !cut || err == nil && r.ExitCode != 0 {
		return unknownFrom[Connections]("netstat", cmdErr(err, r))
	}
	var pairs [][2]string // local, remote: "addr.port" as netstat writes them
	sockets, unread := 0, 0
	for _, l := range strings.Split(string(r.Stdout), "\n") {
		if !strings.HasPrefix(l, "tcp") {
			continue
		}
		sockets++
		m := netstatLine.FindStringSubmatch(l)
		if m == nil {
			unread++
			continue
		}
		if m[4] == "ESTABLISHED" {
			pairs = append(pairs, [2]string{m[2], m[3]})
		}
	}
	if sockets == 0 {
		return withListeners(c.lsofConnections(ctx, src, ls), ls)
	}
	conn := countConns(pairs, '.', listenPorts(ls))
	switch {
	case cut:
		return withListeners(Partial(conn, ReasonTruncated, "netstat's output cut short"), ls)
	case unread > 0:
		return withListeners(Partial(conn, ReasonCommandFailed, fmt.Sprintf("netstat wrote %d tcp line(s) in a layout not understood", unread)), ls)
	}
	return withListeners(OK(conn), ls)
}

// listenPorts are the TCP listeners' ports (nil when the listeners are
// unknown).
func listenPorts(ls Obs[[]Listener]) map[string]bool {
	if !ls.Known() {
		return nil
	}
	ports := map[string]bool{}
	for _, l := range ls.Value {
		if strings.HasPrefix(l.Proto, "tcp") {
			ports[strconv.Itoa(l.Port)] = true
		}
	}
	return ports
}

// withListeners marks connections partial when the listeners they are told
// apart by are: an inbound connection may be counted as outbound.
func withListeners(o Obs[Connections], ls Obs[[]Listener]) Obs[Connections] {
	if !o.Known() || ls.Status == StatusOK {
		return o
	}
	why := "listeners incomplete"
	if !ls.Known() {
		why = "listeners unknown"
	}
	why += ": a connection to a listener may be counted as outbound"
	if o.Status == StatusPartial {
		o.Detail += "; " + why
		return o
	}
	return Partial(o.Value, ls.Reason, why)
}

// lsofConnections reads lsof's "n<local>-><remote>" lines.
func (DarwinCollector) lsofConnections(ctx context.Context, src Source, ls Obs[[]Listener]) Obs[Connections] {
	const why = "netstat showed no Internet sockets (macOS hides them from programs)"
	r, err := RunUnmasked(ctx, src, lsofEstablishedArgv)
	if err != nil || r.ExitCode > 1 { // 1: nothing matched
		return unknownFrom[Connections](why+", and lsof", cmdErr(err, r))
	}
	var pairs [][2]string
	unread := 0
	for _, l := range strings.Split(string(r.Stdout), "\n") {
		if !strings.HasPrefix(l, "n") {
			continue
		}
		a, b, ok := strings.Cut(l[1:], "->")
		if _, _, okA := splitAddrPort(a, ':'); !ok || !okA {
			unread++
			continue
		}
		if _, _, okB := splitAddrPort(b, ':'); !okB {
			unread++
			continue
		}
		pairs = append(pairs, [2]string{a, b})
	}
	conn := countConns(pairs, ':', listenPorts(ls))
	if src.Info().Elevated {
		if bad := lsofTrouble(r, unread); bad != "" {
			return Partial(conn, ReasonCommandFailed, why+"; from lsof, run as root, "+bad)
		}
		return Obs[Connections]{Status: StatusOK, Detail: why + "; from lsof, run as root", Value: conn}
	}
	return Partial(conn, ReasonPermission, why+"; lsof lists only this user's connections")
}

// countConns counts local/remote "addr<sep>port" pairs (netstat: '.',
// lsof: ':', IPv6 in brackets): by remote address, and, for a local port
// in listen (a listener's), by that port; the rest are outbound. Each
// names its MaxConnRemotes busiest and counts the rest.
func countConns(pairs [][2]string, sep byte, listen map[string]bool) Connections {
	c := Connections{Established: len(pairs)}
	remotes := map[string]int{}
	ports := map[string]int{}
	for _, p := range pairs {
		if _, port, ok := splitAddrPort(p[0], sep); ok && listen[port] {
			ports[port]++
		} else {
			c.Outbound++
		}
		if addr, _, ok := splitAddrPort(p[1], sep); ok {
			remotes[addr]++
		}
	}
	c.ByRemote, c.OtherRemote = topCounts(remotes)
	c.ByLocalPort, c.OtherLocalPort = topCounts(ports)
	return c
}

// topCounts keeps the MaxConnRemotes largest counts (ties by key) and sums
// the rest.
func topCounts(n map[string]int) (map[string]int, int) {
	keys := make([]string, 0, len(n))
	for k := range n {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if n[keys[i]] != n[keys[j]] {
			return n[keys[i]] > n[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) == 0 {
		return nil, 0
	}
	named, other := map[string]int{}, 0
	for i, k := range keys {
		if i < MaxConnRemotes {
			named[k] = n[k]
		} else {
			other += n[k]
		}
	}
	return named, other
}

// splitAddrPort splits at the last sep; the address must be an IP (a
// zone, "%en0", is dropped), the port a number.
func splitAddrPort(s string, sep byte) (addr, port string, ok bool) {
	i := strings.LastIndexByte(s, sep)
	if i <= 0 {
		return "", "", false
	}
	addr, port = strings.Trim(s[:i], "[]"), s[i+1:]
	if z := strings.IndexByte(addr, '%'); z >= 0 {
		addr = addr[:z]
	}
	if _, err := strconv.Atoi(port); err != nil || net.ParseIP(addr) == nil {
		return "", "", false
	}
	return addr, port, true
}

// screenSharing reads Screen Sharing and Remote Management from the
// listeners and processes already collected: launchd holds tcp 5900 while
// Screen Sharing is on; ARDAgent runs, or 3283 listens, while Remote
// Management is on.
func screenSharing(ls Obs[[]Listener], ps Obs[[]Process]) Obs[ScreenSharing] {
	if !ls.Known() {
		return Unknown[ScreenSharing](ls.Reason, "listeners unknown")
	}
	var s ScreenSharing
	for _, l := range ls.Value {
		switch {
		case strings.HasPrefix(l.Proto, "tcp") && l.Port == 5900:
			s.ScreenSharing = true
		case l.Port == 3283:
			s.RemoteManagement = true
		}
	}
	for _, p := range ps.Value {
		if p.Name == "ARDAgent" {
			s.RemoteManagement = true
		}
	}
	switch {
	case ls.Status == StatusPartial:
		return Partial(s, ls.Reason, "listeners incomplete: off may be on")
	case !ps.Known():
		return Partial(s, ps.Reason, "processes unknown: Remote Management judged by its port alone")
	}
	return OK(s)
}
