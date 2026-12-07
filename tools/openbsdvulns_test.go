package tools

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nt-neil/shentu/hostenv"
)

type openbsdScript struct{ scriptHost }

var obsdNow = time.Date(2026, 12, 7, 19, 0, 0, 0, time.UTC) // init up 60s

func (openbsdScript) Info() hostenv.SourceInfo {
	return hostenv.SourceInfo{GOOS: "openbsd", GOARCH: "amd64", RecordedAt: obsdNow}
}

// Stat gives vers.o's ctime and /var/syspatch's mtime: kernel errata
// changed a month before the boot, or (kernelAfterBoot) 30 seconds after
// it; the relink objects unpacked two months before.
func (h openbsdScript) Stat(p string) (hostenv.FileStat, error) {
	changed := obsdNow.Add(-30 * 24 * time.Hour)
	if h.stat["kernelAfterBoot"] {
		changed = obsdNow.Add(-30 * time.Second)
	}
	unpacked := obsdNow.Add(-60 * 24 * time.Hour)
	switch p {
	case "/usr/share/relink/kernel/GENERIC.MP/vers.o":
		return hostenv.FileStat{Mode: 0o640, CTime: &changed}, nil
	case "/usr/share/relink/kernel/GENERIC.MP/Makefile":
		return hostenv.FileStat{Mode: 0o640, CTime: &unpacked}, nil
	case "/var/syspatch":
		return hostenv.FileStat{Mode: fs.ModeDir | 0o755, ModTime: changed}, nil
	}
	return h.scriptHost.Stat(p)
}

// recorded reads an output recorded in the OpenBSD CI VMs (hostenv's
// testdata/openbsd/o2-formats), its stderr merged in.
func recorded(t *testing.T, name string) hostenv.CmdResult {
	t.Helper()
	b, err := os.ReadFile("../hostenv/testdata/openbsd/o2-formats/" + name + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	out := strings.Join(lines[1:len(lines)-1], "\n") + "\n"
	if lines[len(lines)-1] != "exit=0" {
		return hostenv.CmdResult{Stderr: out, ExitCode: 1}
	}
	return hostenv.CmdResult{Stdout: []byte(out)}
}

func openbsdUpdatesHost(t *testing.T, check, update string) openbsdScript {
	return openbsdScript{scriptHost{memHost: memHost{"/usr/sbin/syspatch": ""}, stat: map[string]bool{}, cmds: map[string]hostenv.CmdResult{
		"/sbin/sysctl -n kern.osversion":                                     {Stdout: []byte("GENERIC.MP#19\n")},
		"/bin/ps -axww -o pid= -o ppid= -o uid= -o user= -o etime= -o comm=": {Stdout: []byte("    1     0     0 root            01:00 init\n")},
		"/bin/ps -axww -o pid= -o args=":                                     {Stdout: []byte("    1 /sbin/init\n")},
		"/sbin/sysctl -n kern.osrelease hw.physmem vm.loadavg":               {Stdout: []byte("7.9\n6425522176\n0.76 0.18 0.06\n")},
		"/usr/sbin/syspatch -l":                                              recorded(t, "79-syspatch-l"),
		"/usr/sbin/syspatch -c":                                              recorded(t, check),
		"/usr/sbin/pkg_info -q":                                              recorded(t, "78-pkg_info-q"),
		"/usr/sbin/pkg_add -u -n -v":                                         recorded(t, update),
	}}}
}

func TestOpenBSDVulns(t *testing.T) {
	withHost(t, openbsdUpdatesHost(t, "79-syspatch-c", "78-pkg_add-u-n-v"))
	out, err := PackageVulns(context.Background(), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if out["os"] != "OpenBSD 7.9" || out["errata_installed"] != 39 || out["errata_missing"] != 26 || out["errata_page"] != "https://www.openbsd.org/errata79.html" ||
		!strings.HasPrefix(out["base_system"].(string), "26 errata out") {
		t.Errorf("base system: %v", out)
	}
	if out["partial"] != nil {
		t.Errorf("partial: %v", out["partial"])
	}
	if out["packages_checked"] != 18 || out["outdated_packages"] != 1 || fmt.Sprint(out["outdated"]) != "[{anubis 1.22.0v0 1.24.0v0}]" {
		t.Errorf("packages: %v", out)
	}
	// N-404-2: with errata missing, nothing reads as all installed
	if out["kernel_reboot_needed"] != false || out["kernel"] != "no kernel erratum changed since the last boot" {
		t.Errorf("kernel: %v", out["kernel"])
	}
	h := openbsdUpdatesHost(t, "79-syspatch-c", "78-pkg_add-u-n-v")
	h.stat["kernelAfterBoot"] = true
	withHost(t, h)
	if out, _ := PackageVulns(context.Background(), nil, ""); out["kernel_reboot_needed"] != true || !strings.Contains(fmt.Sprint(out["kernel"]), "not the one on disk until a reboot") {
		t.Errorf("kernel after boot: %v", out["kernel"])
	}
	if !SupportedOn("package_vulns", "openbsd") {
		t.Error("package_vulns not marked supported on OpenBSD")
	}
}

func TestOpenBSDVulnsCannotTell(t *testing.T) {
	ctx := context.Background()
	// syspatch -c refused (not root): the base system cannot be told, the
	// packages still are
	withHost(t, openbsdUpdatesHost(t, "79-user-syspatch-c", "78-pkg_add-u-n-v"))
	out, err := PackageVulns(ctx, nil, "")
	if err != nil || !strings.HasPrefix(out["base_system"].(string), "cannot tell: ") || out["errata_missing"] != nil || out["outdated_packages"] != 1 ||
		!strings.HasPrefix(fmt.Sprint(out["partial"]), "base system errata (syspatch) not checked: ") {
		t.Errorf("syspatch refused: %v %v", err, out)
	}
	// -stable refused: the packages cannot be told (not "none outdated")
	withHost(t, openbsdUpdatesHost(t, "79-syspatch-c", "78-pkg_add-stable-refused"))
	out, err = PackageVulns(ctx, nil, "")
	if err != nil || !strings.HasPrefix(out["packages"].(string), "cannot tell: ") || out["outdated_packages"] != nil || out["errata_missing"] != 26 ||
		!strings.HasPrefix(fmt.Sprint(out["partial"]), "packages not checked: ") {
		t.Errorf("stable refused: %v %v", err, out)
	}
	// both: the tool cannot tell at all
	withHost(t, openbsdUpdatesHost(t, "79-off-syspatch-c", "78-pkg_add-installurl-404"))
	if out, err := PackageVulns(ctx, nil, ""); err == nil || !strings.HasPrefix(err.Error(), "cannot tell: ") {
		t.Errorf("both failed: %v %v", err, out)
	}
}

// The recorded OpenBSD 7.9 runner (run 47881762596): errata 001 to 039 in,
// 040 to 065 out; png 1.6.58 from the release directory, 1.6.59 in -stable;
// the firmware and quirks not asked about.
func TestOpenBSDVulnsReplay(t *testing.T) {
	rp, err := hostenv.LoadReplay("../hostenv/testdata/openbsd/openbsd79-runner-root")
	if err != nil {
		t.Fatal(err)
	}
	withHost(t, rp)
	out, surface, err := packageVulnsAll(context.Background(), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if out["os"] != "OpenBSD 7.9" || out["errata_installed"] != 39 || out["errata_missing"] != 26 || out["partial"] != nil ||
		fmt.Sprint(out["outdated"]) != "[{png 1.6.58 1.6.59}]" || out["packages_checked"] != 18 || len(surface) != 0 {
		t.Errorf("replay: %v, %d surface entries", out, len(surface))
	}
}
