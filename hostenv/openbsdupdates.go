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
	"time"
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

// kernOSVersionArgv names the running kernel's configuration
// ("GENERIC.MP#19"): its relink objects are under
// /usr/share/relink/kernel/GENERIC.MP.
var kernOSVersionArgv = []string{"/sbin/sysctl", "-n", "kern.osversion"}

var reKernOSVersion = regexp.MustCompile(`^([A-Z0-9_.]+)#[0-9]+$`)

// KernelErratum says whether the kernel errata changed after the last
// boot (syspatch installed one, or syspatch -r took one out), so the
// running kernel is not the one on disk until a reboot. As OpenBSD 7.9 and
// 7.8 VMs showed (.agent-team probes bsd-openbsd-o2b, runs 47896833330 and
// 47927279030):
//   - every kernel erratum, in or out, rewrites vers.o among the relink
//     objects, and syspatch sets /var/syspatch's mtime in the same second;
//   - the relink KARL makes at boot touches neither;
//   - the first boot after an install or sysupgrade unpacks every relink
//     object again (reorder_kernel, from kernel.tgz): vers.o's ctime is
//     then after the boot, but so is the Makefile's, which no erratum
//     changes (none of 7.8's 75 or 7.9's 39). In the release's own
//     kernel.tgz (base79.tgz, base78.tgz) the Makefile comes near the end
//     and vers.o half way (members 4956 and 2388 of 4960 in 7.9), so tar
//     gives vers.o the earlier ctime however slow the disk (S-404-3, run
//     47937035933: 2 and 3 seconds earlier).
//
// So the errata changed when vers.o's ctime is later than both the boot
// and the Makefile's ctime, and /var/syspatch changed after the boot too;
// vers.o changed without /var/syspatch is cannot tell. The boot is PID 1's
// start, from ps.
type KernelErratum struct {
	Pending   bool
	ChangedAt time.Time // vers.o's ctime
	Booted    time.Time
}

// kernelSlack: ps gives init's age to the second, stat to the second here.
const kernelSlack = 2 * time.Second

func OpenBSDKernelErratum(ctx context.Context, src Source) (KernelErratum, error) {
	var k KernelErratum
	r, err := RunUnmasked(ctx, src, kernOSVersionArgv)
	if err != nil || r.ExitCode != 0 {
		return k, fmt.Errorf("kern.osversion: %w", cmdErr(err, r))
	}
	m := reKernOSVersion.FindStringSubmatch(strings.TrimSpace(string(r.Stdout)))
	if m == nil {
		return k, fmt.Errorf("kern.osversion not understood: %q", CutString(strings.TrimSpace(string(r.Stdout)), 80))
	}
	dir := "/usr/share/relink/kernel/" + m[1]
	ctime := func(p string) (time.Time, error) {
		st, err := Stat(src, p)
		if err != nil {
			return time.Time{}, fmt.Errorf("%s: %w", p, err)
		}
		if st.CTime == nil {
			return time.Time{}, fmt.Errorf("%s: status-change time not read", p)
		}
		return *st.CTime, nil
	}
	if k.ChangedAt, err = ctime(dir + "/vers.o"); err != nil {
		return k, err
	}
	unpacked, err := ctime(dir + "/Makefile")
	if err != nil {
		return k, err
	}
	if k.Booted, err = bootFromInit(bsdProcesses(ctx, src, src.Info().RecordedAt, openbsdPsArgv, openbsdPsArgsArgv)); err != nil {
		return k, err
	}
	if !k.ChangedAt.After(k.Booted.Add(kernelSlack)) || !k.ChangedAt.After(unpacked.Add(kernelSlack)) {
		return k, nil // not since the boot, or the relink objects unpacked whole (first boot)
	}
	st, err := Stat(src, "/var/syspatch")
	if err != nil {
		return k, fmt.Errorf("/var/syspatch: %w", err)
	}
	if !st.ModTime.After(k.Booted.Add(kernelSlack)) {
		return k, fmt.Errorf("%s/vers.o changed at %s, after the last boot, but /var/syspatch did not: not syspatch's doing", dir, k.ChangedAt.UTC().Format(time.RFC3339))
	}
	k.Pending = true
	return k, nil
}

// bootFromInit is the last boot: init's start, as ps gave it.
func bootFromInit(ps Obs[[]Process]) (time.Time, error) {
	for _, p := range ps.Value {
		if p.PID == 1 && p.Started != "" {
			t, err := time.Parse(time.RFC3339, p.Started)
			if err != nil {
				return time.Time{}, fmt.Errorf("init's start not understood: %q", p.Started)
			}
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("the last boot not known: init's start not read (%s)", ps.Detail)
}
