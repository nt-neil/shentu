package tools

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWebminAffected(t *testing.T) {
	for v, want := range map[string]bool{
		"2.680": true, "2.680\n": true, "2.105": true, "2.1": true, "1.994": true, "2.68": true,
		"2.681": false, "2.690": false, "3.000": false, "": false, "2": false, "2.6800": false, "x.680": false,
	} {
		if got := webminAffected(v); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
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

	// A password hash, put together at run time: none of it may reach a risk.
	hash := "$" + "6$" + strings.Repeat("s", 8) + "$" + strings.Repeat("H", 40)
	write := func(name, s string) { os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600) }
	risk := func(version, conf, users string) []Risk {
		os.Remove(filepath.Join(dir, "version"))
		os.Remove(filepath.Join(dir, "miniserv.users"))
		if version != "" {
			write("version", version)
		}
		write("miniserv.conf", conf)
		if users != "" {
			write("miniserv.users", users)
		}
		r := webminRisk()
		for _, x := range r {
			if strings.Contains(x.Summary, hash) || strings.Contains(x.Summary, strings.Repeat("H", 40)) || strings.Contains(x.Summary, "$6$") {
				t.Errorf("a password hash in the risk: %+v", x)
			}
		}
		return r
	}
	pamRoot := "root:x:0\n"
	hashed := "admin:" + hash + ":0\n"
	on := "port=10000\npam_conv=1\n"

	if r := risk("2.680\n", on, hashed+pamRoot); len(r) != 1 || r[0].Severity != "warning" || r[0].Key != "webmin:CVE-2026-156569" ||
		!strings.Contains(r[0].Summary, "No release fixes it yet") || !strings.Contains(r[0].Summary, "pam_conv") ||
		!strings.Contains(r[0].Summary, "allow=") || strings.Contains(r[0].Summary, "upgrade") {
		t.Errorf("2.680, pam_conv on, a PAM user: %+v", r)
	}
	if r := risk("2.105", "pam_conv=1\nuserfile="+filepath.Join(dir, "users2")+"\n", ""); len(r) != 1 || r[0].Key != uncheckedPrefix+"webmin:CVE-2026-156569" ||
		!strings.Contains(r[0].Summary, "users2 could not be read") {
		t.Errorf("userfile= names a missing file: %+v", r)
	}
	write("users2", pamRoot)
	if r := risk("2.105", "pam_conv=1\nuserfile="+filepath.Join(dir, "users2")+"\n", ""); len(r) != 1 || r[0].Severity != "warning" {
		t.Errorf("userfile= read: %+v", r)
	}
	for name, c := range map[string]struct{ conf, users, why string }{
		"pam_conv off":       {"port=10000\n", pamRoot, "pam_conv is off"},
		"pam_conv=0":         {"pam_conv=0\n", pamRoot, "pam_conv is off"},
		"no_pam":             {on + "no_pam=1\n", pamRoot, "no_pam is set"},
		"no PAM user":        {on, hashed, "no Webmin user in"},
		"x only in the hash": {on, "admin:" + hash + "x:0\n", "no Webmin user in"},
		"a user named x":     {on, "x:" + hash + ":0\n", "no Webmin user in"},
	} {
		if r := risk("2.680", c.conf, c.users); len(r) != 1 || r[0].Severity != "info" || r[0].Key != "webmin:CVE-2026-156569" ||
			!strings.Contains(r[0].Summary, "does not use what it needs") || !strings.Contains(r[0].Summary, c.why) {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if r := risk("2.680", on+"no_pam=1\nassume_pam=1\n", pamRoot); len(r) != 1 || r[0].Severity != "warning" {
		t.Errorf("assume_pam overrides no_pam, as miniserv does: %+v", r)
	}
	if r := risk("2.690", on, pamRoot); len(r) != 0 {
		t.Errorf("2.690 is past the range: %+v", r)
	}
	if r := risk("", on, pamRoot); len(r) != 1 || r[0].Key != uncheckedPrefix+"webmin:CVE-2026-156569" || !strings.Contains(r[0].Summary, "version is unknown") {
		t.Errorf("no version file: %+v", r)
	}
	risk("2.680", on, pamRoot)
	os.Chmod(filepath.Join(dir, "miniserv.conf"), 0)
	if os.Getuid() != 0 { // root reads a mode-0 file
		if r := webminRisk(); len(r) != 1 || r[0].Key != uncheckedPrefix+"webmin:CVE-2026-156569" || !strings.Contains(r[0].Summary, "miniserv.conf could not be read") {
			t.Errorf("miniserv.conf unreadable: %+v", r)
		}
	}
	os.Remove(filepath.Join(dir, "miniserv.conf"))
	if r := webminRisk(); len(r) != 0 {
		t.Errorf("no Webmin: %+v", r)
	}
}
