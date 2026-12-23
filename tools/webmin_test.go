package tools

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWebminNum(t *testing.T) {
	for v, want := range map[string]int{
		"2.680": 2680, "2.680\n": 2680, "2.105": 2105, "2.1": 2100, "1.994": 1994, "2.68": 2680, "3.000": 3000,
		"": -1, "2": -1, "2.6800": -1, "2.680.1": -1, "x.680": -1, "+2.680": -1, "2.-68": -1,
	} {
		if got, ok := webminNum(v); ok != (want >= 0) || ok && got != want {
			t.Errorf("%q: %v %v, want %v", v, got, ok, want)
		}
	}
}

func TestWebminRisk(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Webmin's Unix layout: files only root (here: this user) owns")
	}
	etc, _ := filepath.EvalSymlinks(t.TempDir())
	dir := filepath.Join(etc, "webmin")
	os.MkdirAll(dir, 0o755)
	root, owner, dirs := webConfRoot, webConfOwner, webminDirs
	defer func() { webConfRoot, webConfOwner, webminDirs = root, owner, dirs }()
	webConfRoot, webConfOwner, webminDirs = etc, uint32(os.Getuid()), []string{dir, filepath.Join(etc, "none")}

	const cve, old = "webmin:CVE-2026-156569", "webmin:pam-conversation-root"
	write := func(name, s string) { os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600) }
	// There is no miniserv.users: the check does not read it.
	risk := func(version, conf string) []Risk {
		write("version", version)
		write("miniserv.conf", conf)
		return webminRisk()
	}
	one := func(what string, r []Risk, key, sev string, has ...string) {
		t.Helper()
		if len(r) != 1 || r[0].Key != key || r[0].Severity != sev {
			t.Errorf("%s: %+v", what, r)
			return
		}
		for _, s := range has {
			if !strings.Contains(r[0].Summary, s) {
				t.Errorf("%s: no %q in %q", what, s, r[0].Summary)
			}
		}
	}
	base := "port=10000\nsession=1\n"
	on := base + "pam_conv=1\npamany=root\n"

	r := risk("2.680\n", on)
	one("2.680, pam_conv and pamany", r, cve, "warning", "No release fixes it yet", "turn off pamany", "pam_conv", "allow=")
	if len(r) == 1 && strings.Contains(strings.ToLower(r[0].Summary), "upgrade") {
		t.Errorf("no release fixes it, yet the advice is to upgrade: %+v", r)
	}
	for name, conf := range map[string]string{
		"assume_pam overrides no_pam, as miniserv does": on + "no_pam=1\nassume_pam=1\n",
		"whitespace around names and values":            " session = 1 \r\n\tpam_conv =\t1\r\npamany = guest \r\n",
		"the last line of a name counts":                "pam_conv=0\n" + on,
		"after a line of 100 KiB":                       "x=" + strings.Repeat("y", 100<<10) + "\n" + on,
	} {
		one(name, risk("2.680", conf), cve, "warning")
	}
	for name, c := range map[string]struct{ conf, why string }{
		"pam_conv not set":    {base + "pamany=root\n", "pam_conv is off"},
		"pam_conv=0":          {on + "pam_conv=0\n", "pam_conv is off"},
		"pam_conv = 0":        {on + "pam_conv = 0 \n", "pam_conv is off"},
		"pam_conv in comment": {base + "pamany=root\n#pam_conv=1\n", "pam_conv is off"},
		"no_pam":              {on + "no_pam=1\n", "no_pam is set"},
		"session=0":           {on + "session=0\n", "session is off"},
		"session not set":     {"pam_conv=1\npamany=root\n", "session is off"},
		"no pamany":           {base + "pam_conv=1\n", "pamany is not set"},
		"pamany empty":        {base + "pam_conv=1\npamany= \n", "pamany is not set"},
	} {
		one(name, risk("2.680", c.conf), cve, "info", "does not use what it needs", c.why)
	}

	// Before 2.680: pam_conv alone gives root, and that has a fixed release.
	r = risk("2.670", on)
	if len(r) != 2 || r[0].Key != old || r[0].Severity != "warning" || r[1].Key != cve || r[1].Severity != "warning" ||
		!strings.Contains(r[0].Summary, "Upgrade to 2.680 first") || !strings.Contains(r[0].Summary, "2.680 does not fix CVE-2026-156569") {
		t.Errorf("2.670, pam_conv and pamany: %+v", r)
	}
	r = risk("2.105", base+"pam_conv=1\n")
	if len(r) != 2 || r[0].Key != old || r[0].Severity != "warning" || r[1].Key != cve || r[1].Severity != "info" {
		t.Errorf("2.105, pam_conv without pamany: %+v", r)
	}
	one("2.670, pam_conv off", risk("2.670", base), cve, "info", "pam_conv is off")
	one("2.670, session off", risk("2.670", on+"session=0\n"), cve, "info", "session is off")

	if r := risk("2.690", on); len(r) != 0 {
		t.Errorf("2.690 is past the range: %+v", r)
	}
	for _, v := range []string{"", "\n", "2.680.1", "2.6800", "devel"} {
		one("version "+v, risk(v, on), uncheckedPrefix+cve, "info", "version is unknown", "states no version this check can read")
	}
	risk("2.680", on)
	os.Remove(filepath.Join(dir, "version"))
	one("no version file", webminRisk(), uncheckedPrefix+cve, "info", "version is unknown", "could not be read")

	risk("2.680", on)
	if os.Getuid() != 0 { // root reads a mode-0 file, and looks into a mode-0 folder
		os.Chmod(filepath.Join(dir, "miniserv.conf"), 0)
		one("miniserv.conf unreadable", webminRisk(), uncheckedPrefix+cve, "info", "miniserv.conf could not be read")
		os.Chmod(filepath.Join(dir, "miniserv.conf"), 0o600)
		os.Chmod(dir, 0)
		one("the folder closed", webminRisk(), uncheckedPrefix+cve, "info", "whether Webmin is installed", "could not be looked at")
		os.Chmod(dir, 0o755)
	}
	os.Remove(filepath.Join(dir, "miniserv.conf"))
	if r := webminRisk(); len(r) != 0 {
		t.Errorf("no Webmin: %+v", r)
	}
}
