package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// bsdPfFiles is bsdFiles with pf.conf in the temporary folder and pf's
// state stubbed: on says pf is on before install, sysrc answers pf_enable
// with enable ("" unset: set by /etc/defaults/rc.conf only), and pfctl
// -n fails when badConf.
func bsdPfFiles(t *testing.T, on bool, enable string, badConf bool) (ran *[]string) {
	t.Helper()
	dir, ran := bsdFiles(t)
	prevConf, prevOn, prevCheck, prevRemove := bsdPfConf, bsdPfEnabled, bsdPfCheck, bsdPfRemove
	t.Cleanup(func() { bsdPfConf, bsdPfEnabled, bsdPfCheck, bsdPfRemove = prevConf, prevOn, prevCheck, prevRemove })
	bsdPfConf = filepath.Join(dir, "pf.conf")
	bsdPfEnabled = func(context.Context) (bool, error) { return on, nil }
	bsdPfCheck = func() error { return nil }
	bsdPfRemove = func(context.Context) error { *ran = append(*ran, "flush anchor"); return nil }
	bsdRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		c := strings.Join(append([]string{filepath.Base(name)}, args...), " ")
		*ran = append(*ran, c)
		switch {
		case c == "sysrc -n -F -i pf_enable" && enable == "":
			return []byte("/etc/defaults/rc.conf\n"), nil
		case c == "sysrc -n -F -i pf_enable":
			return []byte("/etc/rc.conf\n"), nil
		case c == "sysrc -n -i pf_enable":
			return []byte(enable + "\n"), nil
		case strings.HasPrefix(c, "pfctl -n -f") && badConf:
			return []byte("pf.conf:3: syntax error"), errors.New("exit status 1")
		}
		return nil, nil
	}
	return ran
}

func pfRun(t *testing.T, args ...string) {
	t.Helper()
	if err := serviceCommand(context.Background(), nil, nil, args); err != nil {
		t.Fatalf("%v: %v", args, err)
	}
}

// F4: no pf.conf: install --pf makes one of shentu's anchor line, sets
// pf_enable and starts pf; uninstall --pf removes the file, pf_enable
// (unset before) and stops pf, and the state.
func TestFreeBSDPfNoConf(t *testing.T) {
	ran := bsdPfFiles(t, false, "", false)
	pfRun(t, "install", "--pf")
	if b, _ := os.ReadFile(bsdPfConf); string(b) != "anchor \"shentu\"\n" {
		t.Errorf("pf.conf %q", b)
	}
	if got := strings.Join(*ran, "|"); got != "sysrc -n -F -i pf_enable|pfctl -n -f "+bsdPfConf+"|sysrc pf_enable=YES|service pf start" {
		t.Errorf("install ran %q", got)
	}
	*ran = nil
	pfRun(t, "uninstall", "--pf")
	if got := strings.Join(*ran, "|"); got != "flush anchor|sysrc -ix pf_enable|service pf onestop" {
		t.Errorf("uninstall ran %q", got)
	}
	for _, p := range []string{bsdPfConf, bsdPfState()} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s left", p)
		}
	}
}

// F4: a pf.conf of the user's, pf on, pf_enable=YES: two lines added at
// its end, pf reloaded; uninstall leaves the file as it was, byte for byte
// and mode, pf_enable as it was, pf reloaded (not stopped).
func TestFreeBSDPfUserConf(t *testing.T) {
	ran := bsdPfFiles(t, true, "YES", false)
	orig := "set skip on lo0\npass all\n"
	if err := os.WriteFile(bsdPfConf, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	pfRun(t, "install", "--pf")
	if b, _ := os.ReadFile(bsdPfConf); string(b) != orig+bsdPfAdded {
		t.Errorf("pf.conf %q", b)
	}
	if !strings.Contains(strings.Join(*ran, "|"), "pfctl -f "+bsdPfConf) || strings.Contains(strings.Join(*ran, "|"), "service pf start") {
		t.Errorf("install ran %v", *ran)
	}
	*ran = nil
	pfRun(t, "uninstall") // the patrol's uninstall puts pf back too
	b, _ := os.ReadFile(bsdPfConf)
	fi, _ := os.Stat(bsdPfConf)
	if string(b) != orig || fi.Mode().Perm() != 0o600 {
		t.Errorf("pf.conf after uninstall %q %v", b, fi.Mode())
	}
	if got := strings.Join(*ran, "|"); got != "flush anchor|sysrc pf_enable=YES|pfctl -f "+bsdPfConf {
		t.Errorf("uninstall ran %q", got)
	}
}

// F4: a pf.conf that already names the anchor is not changed; one that
// does not load with it is put back and nothing else is done.
func TestFreeBSDPfConfNamedOrBad(t *testing.T) {
	ran := bsdPfFiles(t, false, "NO", false)
	named := "anchor \"shentu\"\npass all\n"
	os.WriteFile(bsdPfConf, []byte(named), 0o644)
	pfRun(t, "install", "--pf")
	pfRun(t, "uninstall", "--pf")
	if b, _ := os.ReadFile(bsdPfConf); string(b) != named {
		t.Errorf("named: %q", b)
	}
	if !strings.Contains(strings.Join(*ran, "|"), "sysrc pf_enable=NO") {
		t.Errorf("pf_enable not put back: %v", *ran)
	}
	ran = bsdPfFiles(t, false, "", true)
	orig := "pass all\n"
	os.WriteFile(bsdPfConf, []byte(orig), 0o644)
	if err := serviceCommand(context.Background(), nil, nil, []string{"install", "--pf"}); err == nil || !strings.Contains(err.Error(), "left as it was") {
		t.Errorf("bad conf: %v", err)
	}
	if b, _ := os.ReadFile(bsdPfConf); string(b) != orig {
		t.Errorf("bad conf left %q", b)
	}
	if _, err := os.Lstat(bsdPfState()); err == nil || strings.Contains(strings.Join(*ran, "|"), "pf_enable=YES") {
		t.Errorf("went on: %v", *ran)
	}
}
