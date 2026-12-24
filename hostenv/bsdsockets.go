package hostenv

import (
	"context"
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
	var ls Obs[[]Listener]
	if info.GOOS == "openbsd" {
		ls = OpenBSDCollector{}.Listeners(ctx, src, names)
	} else {
		ls = FreeBSDCollector{}.Listeners(ctx, src, names)
		if !info.Elevated && ls.Status == StatusOK {
			ls = Partial(ls.Value, ReasonPermission, bsdOwnOnly)
		}
	}
	if !procs.Known() {
		return procs, ls
	}
	byPID := map[int]Process{}
	for _, p := range procs.Value {
		byPID[p.PID] = p
	}
	for i, l := range ls.Value { // ps's names in full: sockstat and fstat cut them short
		p, ok := byPID[l.PID]
		if !ok || l.PID == 0 {
			continue
		}
		if p.Name != "" {
			ls.Value[i].Process = p.Name
		}
		if info.GOOS == "openbsd" { // fstat cuts the account's name short too
			ls.Value[i].UID = p.UID
		}
	}
	return procs, ls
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
