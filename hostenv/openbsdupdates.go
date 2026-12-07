package hostenv

// OpenBSD O2: the base system's errata (syspatch) and the packages with a
// newer build out (pkg_add -u -n). OpenBSD publishes no vulnerability list
// a package version can be matched against, so a package is reported by
// version only: installed, and the newer one -stable offers. Every format
// here is as OpenBSD 7.9 and 7.8 answered in CI VMs (.agent-team probes
// bsd-openbsd-o2, runs 47877385196, 47878207701, 47878897796).

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

var (
	syspatchListArgv  = []string{"/usr/sbin/syspatch", "-l"}
	syspatchCheckArgv = []string{"/usr/sbin/syspatch", "-c"}
	// Without -v pkg_add -n names no update it would make.
	pkgUpdateArgv = []string{"/usr/sbin/pkg_add", "-u", "-n", "-v"}
)

// Both ask the mirror: past the 10 seconds a local command gets.
func init() {
	registerBig(syspatchCheckArgv, 0, MaxTimeout)
	registerBig(pkgUpdateArgv, 0, MaxTimeout)
}

// Syspatch is the base system's errata: installed (syspatch -l) and out
// but not installed (syspatch -c), as "040_dbupdate".
type Syspatch struct {
	Installed []string
	Missing   []string
}

// reErratum is one syspatch line: the erratum's number, then its name.
var reErratum = regexp.MustCompile(`^[0-9]{3}_[A-Za-z0-9_+-]+$`)

// OpenBSDSyspatch lists the errata. syspatch -c asks the mirror
// (/etc/installurl) and needs root; it fails with exit 1 and a message when
// the mirror cannot be reached or has no such release, and lists nothing
// when every erratum is in. Anything but a list of errata is an error,
// never "nothing missing".
func OpenBSDSyspatch(ctx context.Context, src Source) (Syspatch, error) {
	var s Syspatch
	if !exists(src, syspatchListArgv[0]) {
		return s, errors.New("syspatch is not installed")
	}
	var err error
	if s.Installed, err = syspatchLines(ctx, src, syspatchListArgv); err != nil {
		return s, err
	}
	if s.Missing, err = syspatchLines(ctx, src, syspatchCheckArgv); err != nil {
		return s, err
	}
	for _, m := range s.Missing {
		if slices.Contains(s.Installed, m) {
			return s, fmt.Errorf("syspatch's answer does not add up: %s both installed and missing", m)
		}
	}
	return s, nil
}

func syspatchLines(ctx context.Context, src Source, argv []string) ([]string, error) {
	r, err := RunUnmasked(ctx, src, argv)
	if err != nil || r.ExitCode != 0 {
		return nil, fmt.Errorf("%s: %w", strings.Join(argv, " "), cmdErr(err, r))
	}
	if e := strings.TrimSpace(r.Stderr); e != "" { // syspatch lists errata quietly
		return nil, fmt.Errorf("%s: %s", strings.Join(argv, " "), CutString(MaskSecrets(e), 200)) // run unmasked: masked for the message
	}
	out := []string{}
	for _, l := range strings.Split(string(r.Stdout), "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		if !reErratum.MatchString(l) {
			return nil, fmt.Errorf("%s: answer not understood: %q", strings.Join(argv, " "), CutString(MaskSecrets(l), 200))
		}
		out = append(out, l)
	}
	return out, nil
}

// PkgUpdate is an installed package with a newer build out.
type PkgUpdate struct {
	Name, Version, Available string
}

// PkgUpdates is pkg_add -u -n's dry run: how many installed packages it
// was asked about, and those with a newer build.
type PkgUpdates struct {
	Checked int
	Updates []PkgUpdate
}

// OpenBSDPkgUpdates reads pkg_add -u -n -v: one "Update candidates: a-1 ->
// a-2" line for each installed package (firmware aside: fw_update keeps
// it), the same version twice when there is no update. pkg_add exits 0
// with the updates gone when one package directory fails and the other
// answers (packages-stable refused or missing: only its "<url>: ..." line
// tells), so any line naming a directory, any "Couldn't", a package not
// asked about, or an answer not run as root is an error, never "up to
// date".
func OpenBSDPkgUpdates(ctx context.Context, src Source) (PkgUpdates, error) {
	var u PkgUpdates
	installed := OpenBSDCollector{}.Packages(ctx, src)
	if installed.Status != StatusOK {
		return u, fmt.Errorf("the installed packages could not be listed: %s", installed.Detail)
	}
	r, err := RunUnmasked(ctx, src, pkgUpdateArgv)
	if err != nil || r.ExitCode != 0 {
		return u, fmt.Errorf("pkg_add -u -n: %w", cmdErr(err, r))
	}
	asked := map[string]bool{}
	signed := false
	// Both streams: which one a directory's failure goes to is not
	// relied on.
	for _, l := range strings.Split(string(r.Stdout)+"\n"+r.Stderr, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case reURLLine.MatchString(l), strings.HasPrefix(l, "Couldn't"),
			// S-403-1: failures written another way than the ones measured
			strings.HasSuffix(l, ": no such dir"), strings.HasSuffix(l, ": empty"),
			strings.HasPrefix(l, "signify:"),
			// S-403-4: a dry run's progress line ("ErrorProne-0.62->0.62
			// (processing)(pretending)") is no failure; any other line
			// starting "Error" still is, a package's own message too
			strings.HasPrefix(l, "Error") && !strings.HasSuffix(l, "(pretending)"):
			return u, fmt.Errorf("pkg_add could not read every package directory: %s", CutString(MaskSecrets(l), 200))
		case strings.Contains(l, "should be run as root"):
			return u, errors.New("pkg_add -u -n needs root")
		case strings.HasPrefix(l, "quirks-") && strings.Contains(l, " signed on "):
			signed = true
		case strings.HasPrefix(l, "Update candidates:"):
			f := strings.Fields(l)
			if len(f) != 5 || f[3] != "->" {
				return u, fmt.Errorf("pkg_add's answer not understood: %q", CutString(MaskSecrets(l), 200))
			}
			n, v, ok := splitOpenBSDPkg(f[2])
			n2, v2, ok2 := splitOpenBSDPkg(f[4])
			if !ok || !ok2 || n != n2 {
				return u, fmt.Errorf("pkg_add's answer not understood: %q", CutString(MaskSecrets(l), 200))
			}
			asked[f[2]] = true
			if v != v2 {
				u.Updates = append(u.Updates, PkgUpdate{Name: n, Version: v, Available: v2})
			}
		}
	}
	if !signed { // the package index's signature line: absent, nothing was read
		return u, errors.New("pkg_add read no package index (no quirks signature line)")
	}
	var missed []string
	for _, p := range installed.Value.Items {
		full := p.Name + "-" + p.Version
		if p.Name == "quirks" || strings.HasSuffix(p.Name, "-firmware") {
			continue // quirks: the signature line; firmware: fw_update's
		}
		if !asked[full] {
			missed = append(missed, full)
		}
		u.Checked++
	}
	if len(missed) > 0 {
		return u, fmt.Errorf("pkg_add named no candidate for %d installed packages (%s)", len(missed), strings.Join(missed[:min(5, len(missed))], ", "))
	}
	slices.SortFunc(u.Updates, func(a, b PkgUpdate) int { return strings.Compare(a.Name, b.Name) })
	return u, nil
}

// reURLLine: pkg_add's line about one package directory ("https://.../:
// no such dir", ": empty", ": ftp: connect: ...").
var reURLLine = regexp.MustCompile(`^[a-z]+://\S*: `)

// OpenBSDRelease is kern.osrelease ("7.9"), or "" when not read.
func OpenBSDRelease(ctx context.Context, src Source) string {
	r, err := RunUnmasked(ctx, src, openbsdSysctlArgv)
	if err != nil || r.ExitCode != 0 {
		return ""
	}
	rel, _, _ := strings.Cut(string(r.Stdout), "\n")
	if rel = strings.TrimSpace(rel); !reOpenBSDRelease.MatchString(rel) {
		return ""
	}
	return rel
}
