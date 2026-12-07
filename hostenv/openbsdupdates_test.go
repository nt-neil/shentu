package hostenv

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// o2Output reads one output recorded in OpenBSD 7.9 and 7.8 CI VMs
// (testdata/openbsd/o2-formats: "$ command", the output with stderr merged
// in, "exit=N").
func o2Output(t *testing.T, name string) CmdResult {
	t.Helper()
	b, err := os.ReadFile("testdata/openbsd/o2-formats/" + name + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	last := lines[len(lines)-1]
	code, err := strconv.Atoi(strings.TrimPrefix(last, "exit="))
	if !strings.HasPrefix(last, "exit=") || err != nil || !strings.HasPrefix(lines[0], "$ ") {
		t.Fatalf("%s: not a recorded output", name)
	}
	out := strings.Join(lines[1:len(lines)-1], "\n")
	if out != "" {
		out += "\n"
	}
	if code != 0 { // the failures' messages are syspatch's and pkg_add's stderr
		return CmdResult{Stderr: out, ExitCode: code}
	}
	return CmdResult{Stdout: []byte(out)}
}

func o2Host(t *testing.T, list, check, pkgInfo, update string) *fakeHost {
	h := openbsdHost()
	h.files[syspatchListArgv[0]] = ""
	h.cmds[argvKey(syspatchListArgv)] = o2Output(t, list)
	h.cmds[argvKey(syspatchCheckArgv)] = o2Output(t, check)
	h.cmds[argvKey(pkgInfoArgv)] = o2Output(t, pkgInfo)
	h.cmds[argvKey(pkgUpdateArgv)] = o2Output(t, update)
	return h
}

func TestOpenBSDSyspatch(t *testing.T) {
	ctx := context.Background()
	// 7.9's image: 39 errata in, 040 to 065 out
	s, err := OpenBSDSyspatch(ctx, o2Host(t, "79-syspatch-l", "79-syspatch-c", "78-pkg_info-q", "78-pkg_add-u-n-v"))
	if err != nil || len(s.Installed) != 39 || len(s.Missing) != 26 || s.Missing[0] != "040_dbupdate" || s.Missing[25] != "065_pfkeyunref" {
		t.Errorf("7.9: %v, %d in, %d missing %v", err, len(s.Installed), len(s.Missing), s.Missing)
	}
	// 7.8's image: every erratum in; syspatch -c lists nothing
	s, err = OpenBSDSyspatch(ctx, o2Host(t, "78-syspatch-l", "78-syspatch-c", "78-pkg_info-q", "78-pkg_add-u-n-v"))
	if err != nil || len(s.Installed) != 75 || len(s.Missing) != 0 {
		t.Errorf("7.8: %v, %d in, %d missing", err, len(s.Installed), len(s.Missing))
	}
	// what syspatch -c answers when it cannot tell: never "nothing missing"
	for _, c := range []string{"79-user-syspatch-c", "79-off-syspatch-c", "79-bad-syspatch-c"} {
		if _, err := OpenBSDSyspatch(ctx, o2Host(t, "79-syspatch-l", c, "78-pkg_info-q", "78-pkg_add-u-n-v")); err == nil {
			t.Errorf("%s: taken", c)
		}
	}
}

func TestOpenBSDSyspatchNotUnderstood(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]CmdResult{
		"other line":       {Stdout: []byte("040_dbupdate\nsyspatch: something new\n")},
		"no number":        {Stdout: []byte("dbupdate\n")},
		"warning, exit 0":  {Stdout: []byte("040_dbupdate\n"), Stderr: "syspatch: warning\n"},
		"installed twice":  {Stdout: []byte("001_xserver\n")},
		"exit 0, cut off":  {Stdout: []byte("040_dbup date\n")},
		"two on one line":  {Stdout: []byte("040_dbupdate 041_isakmpd\n")},
		"windows newlines": {Stdout: []byte("040_dbupdate\r\n041_isak\rmpd\r\n")},
	} {
		h := o2Host(t, "79-syspatch-l", "79-syspatch-c", "78-pkg_info-q", "78-pkg_add-u-n-v")
		h.cmds[argvKey(syspatchCheckArgv)] = c
		if s, err := OpenBSDSyspatch(ctx, h); err == nil {
			t.Errorf("%s: taken: %v", name, s.Missing)
		}
	}
	h := o2Host(t, "79-syspatch-l", "79-syspatch-c", "78-pkg_info-q", "78-pkg_add-u-n-v")
	delete(h.files, syspatchListArgv[0])
	if _, err := OpenBSDSyspatch(ctx, h); err == nil {
		t.Error("no syspatch: taken")
	}
}

func TestOpenBSDPkgUpdates(t *testing.T) {
	ctx := context.Background()
	// 7.8 with anubis 1.22.0v0 from the release directory, 1.24.0v0 in -stable
	u, err := OpenBSDPkgUpdates(ctx, o2Host(t, "78-syspatch-l", "78-syspatch-c", "78-pkg_info-q", "78-pkg_add-u-n-v"))
	if err != nil || u.Checked != 18 || len(u.Updates) != 1 || u.Updates[0] != (PkgUpdate{"anubis", "1.22.0v0", "1.24.0v0"}) {
		t.Errorf("7.8: %v, %d checked, %+v", err, u.Checked, u.Updates)
	}
	// One package directory failing: -stable refused or missing exits 0
	// with anubis' update gone; the release directory refused, or the
	// mirror wrong, exits 1.
	for _, c := range []string{"78-pkg_add-stable-refused", "78-pkg_add-stable-404", "78-pkg_add-release-refused", "78-pkg_add-installurl-404"} {
		if u, err := OpenBSDPkgUpdates(ctx, o2Host(t, "78-syspatch-l", "78-syspatch-c", "78-pkg_info-q", c)); err == nil {
			t.Errorf("%s: taken: %+v", c, u.Updates)
		}
	}
}

func TestOpenBSDPkgUpdatesNotUnderstood(t *testing.T) {
	ctx := context.Background()
	whole := string(o2Output(t, "78-pkg_add-u-n-v").Stdout)
	// as the stable-refused answer would read had every installed package
	// still been named: only the directory's line tells
	noStable := strings.Replace(whole, "anubis-1.22.0v0 -> anubis-1.24.0v0", "anubis-1.22.0v0 -> anubis-1.22.0v0", 1)
	for name, c := range map[string]CmdResult{
		"directory refused, on stdout": {Stdout: []byte("http://127.0.0.1:9/pub/OpenBSD/7.8/packages-stable/amd64/: ftp: connect: Connection refused\n" + noStable)},
		"directory refused, on stderr": {Stdout: []byte(noStable), Stderr: "http://127.0.0.1:9/pub/OpenBSD/7.8/packages-stable/amd64/: empty\n"},
		"directory missing":            {Stdout: []byte(noStable), Stderr: "https://cdn.openbsd.org/pub/OpenBSD/7.8/packages-nosuch/amd64/: no such dir\n"},
		"couldn't, exit 0":             {Stdout: []byte(noStable + "Couldn't find updates for tree-0.62\n")},
		"not root":                     {Stdout: []byte(noStable), Stderr: "pkg_add should be run as root\n"},
		"no index read":                {Stdout: []byte(strings.ReplaceAll(noStable, " signed on ", " "))},
		"a package not named":          {Stdout: []byte(strings.Replace(noStable, "Update candidates: tree-0.62 -> tree-0.62\n", "", 1))},
		"two candidates":               {Stdout: []byte(strings.Replace(noStable, "tree-0.62 -> tree-0.62", "tree-0.62 -> tree-0.62 tree-0.63", 1))},
		"another package offered":      {Stdout: []byte(strings.Replace(noStable, "tree-0.62 -> tree-0.62", "tree-0.62 -> bush-0.63", 1))},
		"nothing":                      {},
		// S-403-1: failures written without a URL in front
		"path, no such dir":      {Stdout: []byte(noStable), Stderr: "/usr/ports/packages/amd64/all/: no such dir\n"},
		"mirror, empty":          {Stdout: []byte(noStable), Stderr: "mirror.example/pub/OpenBSD/7.8/packages-stable/amd64/: empty\n"},
		"signify":                {Stdout: []byte(noStable), Stderr: "signify: signature verification failed\n"},
		"Error":                  {Stdout: []byte(noStable), Stderr: "Error from cdn.openbsd.org: 503 Service Unavailable\n"},
		"exit 1, updates listed": {Stdout: []byte(whole), ExitCode: 1},
	} {
		h := o2Host(t, "78-syspatch-l", "78-syspatch-c", "78-pkg_info-q", "78-pkg_add-u-n-v")
		h.cmds[argvKey(pkgUpdateArgv)] = c
		if u, err := OpenBSDPkgUpdates(ctx, h); err == nil {
			t.Errorf("%s: taken: %d checked, %+v", name, u.Checked, u.Updates)
		}
	}
	// S-403-4: a package whose name starts with "Error" is no failure in
	// its dry-run progress lines; a line of its own starting "Error" is
	// still taken as one (cannot tell: the safe side)
	for _, extra := range []string{"ErrorProne-0.62->0.62 (processing)(pretending) \n", "ErrorProne-0.62 (extracting)(pretending)\n"} {
		h := o2Host(t, "78-syspatch-l", "78-syspatch-c", "78-pkg_info-q", "78-pkg_add-u-n-v")
		h.cmds[argvKey(pkgUpdateArgv)] = CmdResult{Stdout: []byte(whole + extra)}
		if u, err := OpenBSDPkgUpdates(ctx, h); err != nil || len(u.Updates) != 1 {
			t.Errorf("progress %q: %v %+v", extra, err, u.Updates)
		}
	}
	h1 := o2Host(t, "78-syspatch-l", "78-syspatch-c", "78-pkg_info-q", "78-pkg_add-u-n-v")
	h1.cmds[argvKey(pkgUpdateArgv)] = CmdResult{Stdout: []byte(whole + "Errors are logged to /var/log/errorprone.log\n")}
	if _, err := OpenBSDPkgUpdates(ctx, h1); err == nil {
		t.Error("a line starting Errors: taken")
	}
	// a mirror URL with credentials in it is not repeated in the error
	pw := "mirror" + "pass" + "word" // made at run time: no secret-looking literal
	h0 := o2Host(t, "78-syspatch-l", "78-syspatch-c", "78-pkg_info-q", "78-pkg_add-u-n-v")
	h0.cmds[argvKey(pkgUpdateArgv)] = CmdResult{Stdout: []byte(noStable), Stderr: "https://user:" + pw + "@mirror.example/pub/OpenBSD/7.8/packages-stable/amd64/: empty\n"}
	if _, err := OpenBSDPkgUpdates(ctx, h0); err == nil || strings.Contains(err.Error(), pw) {
		t.Errorf("credentials in the error: %v", err)
	}
	h0 = o2Host(t, "78-syspatch-l", "78-syspatch-c", "78-pkg_info-q", "78-pkg_add-u-n-v")
	h0.files[syspatchListArgv[0]] = ""
	h0.cmds[argvKey(syspatchCheckArgv)] = CmdResult{Stdout: []byte("040_dbupdate\n"), Stderr: "syspatch: https://user:" + pw + "@mirror.example/x: slow\n"}
	if _, err := OpenBSDSyspatch(ctx, h0); err == nil || strings.Contains(err.Error(), pw) {
		t.Errorf("credentials in the syspatch error: %v", err)
	}
	// pkg_info not read: nothing to hold the candidates to
	h := o2Host(t, "78-syspatch-l", "78-syspatch-c", "78-pkg_info-q", "78-pkg_add-u-n-v")
	h.cmds[argvKey(pkgInfoArgv)] = CmdResult{ExitCode: 1, Stderr: "pkg_info: failed\n"}
	if _, err := OpenBSDPkgUpdates(ctx, h); err == nil {
		t.Error("pkg_info failed: taken")
	}
}

func TestOpenBSDRelease(t *testing.T) {
	ctx := context.Background()
	h := openbsdHost()
	if r := OpenBSDRelease(ctx, h); r != "7.9" {
		t.Errorf("release %q", r)
	}
	h.cmds[argvKey(openbsdSysctlArgv)] = CmdResult{Stdout: []byte("7.9-current\n")}
	if r := OpenBSDRelease(ctx, h); r != "" {
		t.Errorf("not a release: %q", r)
	}
}

// kernelHost: openbsdHost (init up 22 seconds at 2026-11-12 03:00:00 UTC)
// with kern.osversion and vers.o's ctime.
func kernelHost(ctime *time.Time) statHost {
	h := openbsdHost()
	h.cmds[argvKey(kernOSVersionArgv)] = CmdResult{Stdout: []byte("GENERIC.MP#19\n")}
	st := map[string]FileStat{}
	if ctime != nil {
		st["/usr/share/relink/kernel/GENERIC.MP/vers.o"] = FileStat{Mode: 0o640, CTime: ctime}
	}
	return statHost{fakeHost: h, st: st}
}

func TestOpenBSDKernelErratum(t *testing.T) {
	ctx := context.Background()
	boot := time.Date(2026, 11, 12, 2, 59, 38, 0, time.UTC)
	for name, c := range map[string]struct {
		ctime   time.Time
		pending bool
	}{
		"installed after the boot":       {boot.Add(15 * time.Second), true},
		"installed before the boot":      {boot.Add(-30 * 24 * time.Hour), false},
		"within ps's second of the boot": {boot.Add(time.Second), false},
	} {
		ct := c.ctime
		k, err := OpenBSDKernelErratum(ctx, kernelHost(&ct))
		if err != nil || k.Pending != c.pending || !k.Booted.Equal(boot) || !k.InstalledAt.Equal(ct) {
			t.Errorf("%s: %v %+v", name, err, k)
		}
	}
}

func TestOpenBSDKernelErratumCannotTell(t *testing.T) {
	ctx := context.Background()
	ct := time.Date(2026, 11, 12, 2, 59, 50, 0, time.UTC)
	for name, h := range map[string]statHost{
		"vers.o missing": kernelHost(nil),
		"no ctime": func() statHost {
			h := kernelHost(&ct)
			h.st["/usr/share/relink/kernel/GENERIC.MP/vers.o"] = FileStat{Mode: 0o640}
			return h
		}(),
		"osversion odd": func() statHost {
			h := kernelHost(&ct)
			h.cmds[argvKey(kernOSVersionArgv)] = CmdResult{Stdout: []byte("GENERIC.MP/../../x#1\n")}
			return h
		}(),
		"sysctl failed": func() statHost {
			h := kernelHost(&ct)
			h.cmds[argvKey(kernOSVersionArgv)] = CmdResult{ExitCode: 1, Stderr: "no\n"}
			return h
		}(),
		"no init in ps": func() statHost {
			h := kernelHost(&ct)
			h.cmds[argvKey(openbsdPsArgv)] = CmdResult{Stdout: []byte(" 4264     1     0 root            00:15 sshd\n")}
			return h
		}(),
		"ps failed": func() statHost {
			h := kernelHost(&ct)
			h.cmds[argvKey(openbsdPsArgv)] = CmdResult{ExitCode: 1, Stderr: "ps: no\n"}
			return h
		}(),
	} {
		if k, err := OpenBSDKernelErratum(ctx, h); err == nil {
			t.Errorf("%s: taken: %+v", name, k)
		}
	}
}
