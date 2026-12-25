package hostenv

import (
	"context"
	"slices"
	"strconv"
	"strings"
)

const bsdOwnOnly = "not run as root: other users' processes and sockets may be hidden (security.bsd.see_other_uids)"

// BSDProcesses are a FreeBSD or OpenBSD host's processes (ps).
func BSDProcesses(ctx context.Context, src Source) Obs[[]Process] {
	info := src.Info()
	if info.GOOS == "openbsd" { // every user sees every process and socket there (no see_other_uids)
		return bsdProcesses(ctx, src, info.RecordedAt, openbsdPsArgv, openbsdPsArgsArgv)
	}
	procs := bsdProcesses(ctx, src, info.RecordedAt, freebsdPsArgv, freebsdPsArgsArgv)
	if !info.Elevated && procs.Status == StatusOK { // N-388-2: with security.bsd.see_other_uids=0 ps and sockstat show this user's own only
		procs = Partial(procs.Value, ReasonPermission, bsdOwnOnly)
	}
	return procs
}

// BSDSockets are a FreeBSD or OpenBSD host's processes and its listening
// sockets, each with its owner. names maps uid to account name.
func BSDSockets(ctx context.Context, src Source, names map[string]string) (Obs[[]Process], Obs[[]Listener]) {
	info := src.Info()
	procs := BSDProcesses(ctx, src)
	var ps bsdProcs
	if procs.Known() {
		ps = bsdProcs{}
		for _, p := range procs.Value {
			ps[p.PID] = append(ps[p.PID], p)
		}
	}
	var ls Obs[[]Listener]
	if info.GOOS == "openbsd" {
		ls = OpenBSDCollector{}.listeners(ctx, src, names, ps)
	} else {
		ls = FreeBSDCollector{}.listeners(ctx, src, names, ps)
		if !info.Elevated && ls.Status == StatusOK {
			ls = Partial(ls.Value, ReasonPermission, bsdOwnOnly)
		}
	}
	return procs, ls
}

// bsdSocket is a socket sockstat or fstat listed.
type bsdSocket struct {
	Listener
	otherTable bool // OpenBSD: in a routing table netstat does not tell
}

func (s bsdSocket) key() string { return s.Proto + " " + s.Addr + " " + strconv.Itoa(s.Port) }

// bsdProcs are ps's processes by pid; nil when they are not known. A pid may
// be there more than once: FreeBSD's ps prints a name's line break as it is.
type bsdProcs map[int][]Process

// owners gives each socket ps's name for its program, in full (sockstat and
// fstat cut them short), and on OpenBSD, whose fstat cuts the account's too,
// its uid. A socket whose program ps knows by another name gets no owner,
// and is left out when a program ps does know has the same port; unowned
// counts those kept.
func (ps bsdProcs) owners(socks []bsdSocket, uid bool) (out []bsdSocket, unowned int) {
	if ps == nil {
		return socks, 0
	}
	known := map[string]bool{}
	sure := make([]bool, len(socks))
	wrong := make([]bool, len(socks))
	for i := range socks {
		s := &socks[i]
		if s.PID == 0 {
			continue
		}
		list := ps[s.PID]
		j := slices.IndexFunc(list, func(p Process) bool { return sameBSDName(p.Name, s.Process) })
		switch {
		case j >= 0:
			s.Process = list[j].Name
			if uid {
				s.UID = list[j].UID
			}
			sure[i], known[s.key()] = true, true
		case len(list) > 0:
			s.PID, s.Process, s.UID = 0, "", ""
			wrong[i] = true
		} // not in ps's list, as it may have started since: as listed
	}
	for i, s := range socks {
		if (wrong[i] || s.PID != 0) && !sure[i] && known[s.key()] {
			continue
		}
		if wrong[i] {
			unowned++
		}
		out = append(out, s)
	}
	return out, unowned
}

// sameBSDName is whether sockstat's or fstat's name of a program, which may
// be cut after ten characters, is ps's. ps writes characters that cannot be
// printed its own way: such names are compared up to the first.
func sameBSDName(ps, name string) bool {
	ps, name = strings.Join(strings.Fields(ps), " "), strings.Join(strings.Fields(name), " ")
	if name == "" {
		return false
	}
	if ps == name || len(name) >= 9 && strings.HasPrefix(ps, name) {
		return true
	}
	odd := func(r rune) bool { return r < ' ' || r > '~' || r == '\\' }
	i, j := strings.IndexFunc(ps, odd), strings.IndexFunc(name, odd)
	return i >= 0 && i == j && ps[:i] == name[:j]
}

// notUnderstood says what a list of sockets lacks ("" when nothing).
func notUnderstood(bad int, lines string, unowned int) string {
	var why []string
	if bad > 0 {
		why = append(why, strconv.Itoa(bad)+" "+lines+" not understood")
	}
	if unowned > 0 {
		n := strconv.Itoa(unowned) + " listening sockets"
		if unowned == 1 {
			n = "1 listening socket"
		}
		why = append(why, n+" without a known program")
	}
	return strings.Join(why, "; ")
}

// BSDFirewall says in one line whether pf is on (pfctl -s info; root only).
// "none detected" is OpenBSD's pf off, the only filter it has; FreeBSD has
// two more, which are not looked at.
func BSDFirewall(ctx context.Context, src Source) string {
	r, err := RunUnmasked(ctx, src, pfInfoArgv)
	out := string(r.Stdout)
	freebsd := src.Info().GOOS == "freebsd"
	switch {
	case err == nil && r.ExitCode == 0 && strings.Contains(out, "Status: Enabled"):
		return "pf (enabled)"
	case err == nil && r.ExitCode == 0 && strings.Contains(out, "Status: Disabled"):
		if !freebsd {
			return "none detected"
		}
	case freebsd && err == nil && strings.Contains(r.Stderr, "/dev/pf: No such file or directory"): // pf's module is not loaded
	default:
		return "unknown (pf's state could not be read; run as root)"
	}
	return "pf is off (ipfw and ipfilter are not checked)"
}
