//go:build darwin || freebsd || openbsd

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// OpenBSD 7.9's /etc/pf.conf as installed (mode 0600).
const obsdDefaultPfConf = "#\t$OpenBSD: pf.conf,v 1.55 2017/12/03 20:40:04 sthen Exp $\n#\n# See pf.conf(5) and /etc/examples/pf.conf\n\nset skip on lo\n\nblock return\t# block stateless traffic\npass\t\t# establish keep-state\n\n# By default, do not permit remote connections to X11\nblock return in on ! lo0 proto tcp to port 6000:6010\n\n# Port build user does not need network\nblock return out log proto {tcp udp} user _pbuild\n"

// obsdPfFake is obsdFake with /etc/pf.conf and pf's state in a temporary
// folder: on says pf is on, answer is what the user types, and pfctl -n
// fails when badConf.
func obsdPfFake(t *testing.T, on bool, answer string, badConf bool) *obsdHost {
	t.Helper()
	h := &obsdHost{crontab: obsdRootCrontab, fail: map[string]bool{}}
	obsdFake(t, h)
	dir, err := filepath.EvalSymlinks(t.TempDir()) // macOS: /var is a link to /private/var
	if err != nil {
		t.Fatal(err)
	}
	prevConf, prevOn, prevCheck, prevRemove, prevAnswer := obsdPfConf, obsdPfEnabled, obsdPfCheck, obsdPfRemove, obsdPfAnswer
	t.Cleanup(func() {
		obsdPfConf, obsdPfEnabled, obsdPfCheck, obsdPfRemove, obsdPfAnswer = prevConf, prevOn, prevCheck, prevRemove, prevAnswer
	})
	obsdPfConf = filepath.Join(dir, "pf.conf")
	if err := os.WriteFile(obsdPfConf, []byte(obsdDefaultPfConf), 0o600); err != nil {
		t.Fatal(err)
	}
	obsdPfEnabled = func(context.Context) (bool, error) { return on, nil }
	obsdPfCheck = func() error { return nil }
	obsdPfRemove = func(context.Context) error { h.ran = append(h.ran, "flush anchor"); return nil }
	obsdPfAnswer = strings.NewReader(answer)
	if badConf {
		h.fail["/sbin/pfctl -n -f "+obsdPfConf] = true
	}
	return h
}

func obsdPfRun(t *testing.T, args ...string) error {
	t.Helper()
	return obsdService(context.Background(), nil, args)
}

// O3c: install --pf shows the lines and, when the user types yes, adds them
// at /etc/pf.conf's end, checks the file with pfctl -n and loads it;
// install again changes nothing; uninstall --pf removes the blocks, then
// the lines, loads the file again, and leaves it byte for byte as it was,
// its mode too.
func TestOpenBSDPfInstallUninstall(t *testing.T) {
	h := obsdPfFake(t, true, "yes\n", false)
	if err := obsdPfRun(t, "install", "--pf"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(obsdPfConf)
	if string(b) != obsdDefaultPfConf+bsdPfAdded {
		t.Fatalf("pf.conf %q", b)
	}
	if !slices.Equal(h.ran, []string{"/sbin/pfctl -n -f " + obsdPfConf, "/sbin/pfctl -f " + obsdPfConf}) {
		t.Errorf("ran %q", h.ran)
	}
	obsdPfAnswer = strings.NewReader("") // installed: no question, nothing added
	if err := obsdPfRun(t, "install", "--pf"); err != nil {
		t.Fatal(err)
	}
	if b2, _ := os.ReadFile(obsdPfConf); string(b2) != string(b) {
		t.Errorf("a second install changed pf.conf: %q", b2)
	}
	h.ran = nil
	if err := obsdPfRun(t, "uninstall", "--pf"); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(obsdPfConf)
	fi, _ := os.Stat(obsdPfConf)
	if string(b) != obsdDefaultPfConf || fi.Mode().Perm() != 0o600 {
		t.Errorf("pf.conf after uninstall %v %q", fi.Mode().Perm(), b)
	}
	if !slices.Equal(h.ran, []string{"flush anchor", "/sbin/pfctl -f " + obsdPfConf}) {
		t.Errorf("uninstall ran %q", h.ran)
	}
	if _, err := os.Stat(obsdPfState); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("state left: %v", err)
	}
}

// O3c: what is not a typed yes changes nothing; pf off is refused, saying
// how to turn it on, and shentu does not turn it on; no pf.conf with pf on
// is refused; a pf.conf that does not load with the anchor is put back.
func TestOpenBSDPfRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		on      bool
		answer  string
		bad     bool
		noConf  bool
		wantErr string
	}{
		"no answer": {on: true, answer: "", wantErr: "nothing was changed"},
		"y":         {on: true, answer: "y\n", wantErr: "nothing was changed"},
		"no, yes":   {on: true, answer: "no\nyes\n", wantErr: "nothing was changed"},
		"pf off":    {on: false, answer: "yes\n", wantErr: "doas pfctl -e"},
		"no conf":   {on: true, answer: "yes\n", noConf: true, wantErr: "is not there"},
		"bad conf":  {on: true, answer: "yes\n", bad: true, wantErr: "does not load with shentu's anchor"},
	} {
		h := obsdPfFake(t, c.on, c.answer, c.bad)
		if c.noConf {
			os.Remove(obsdPfConf)
		}
		err := obsdPfRun(t, "install", "--pf")
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%s: %v", name, err)
		}
		b, _ := os.ReadFile(obsdPfConf)
		if want := map[bool]string{true: "", false: obsdDefaultPfConf}[c.noConf]; string(b) != want {
			t.Errorf("%s: pf.conf changed: %q", name, b)
		}
		if _, err := os.Stat(obsdPfState); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: state written", name)
		}
		for _, r := range h.ran {
			if r == "/sbin/pfctl -f "+obsdPfConf || r == "/sbin/pfctl -e" {
				t.Errorf("%s: ran %s", name, r)
			}
		}
	}
}

// O3c: a pf.conf that is a symbolic link is refused, as on FreeBSD; one
// that names the anchor already is not asked about or changed, and
// uninstall leaves its line; plain uninstall (the patrol's) removes pf's
// part too, as the patrol ends its blocks.
func TestOpenBSDPfLinkNamedUninstall(t *testing.T) {
	obsdPfFake(t, true, "yes\n", false)
	real := obsdPfConf + ".real"
	os.Rename(obsdPfConf, real)
	os.Symlink(real, obsdPfConf)
	if err := obsdPfRun(t, "install", "--pf"); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("link: %v", err)
	}
	if b, _ := os.ReadFile(real); string(b) != obsdDefaultPfConf {
		t.Errorf("link followed: %q", b)
	}

	obsdPfFake(t, true, "", false)
	named := obsdDefaultPfConf + bsdPfAnchorLine + "\n"
	os.WriteFile(obsdPfConf, []byte(named), 0o600)
	if err := obsdPfRun(t, "install", "--pf"); err != nil {
		t.Fatal(err)
	}
	if err := obsdPfRun(t, "uninstall"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(obsdPfConf); string(b) != named {
		t.Errorf("the user's own anchor line changed: %q", b)
	}
	if _, err := os.Stat(obsdPfState); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("plain uninstall left pf's state: %v", err)
	}
}

// O3c: status --pf says whether it is installed; --pf with start or stop,
// or without root, is refused.
func TestOpenBSDPfStatusUsage(t *testing.T) {
	obsdPfFake(t, true, "yes\n", false)
	if s := obsdPfStatus(); !strings.Contains(s, "not installed") {
		t.Errorf("status before: %s", s)
	}
	if err := obsdPfRun(t, "install", "--pf"); err != nil {
		t.Fatal(err)
	}
	if s := obsdPfStatus(); !strings.Contains(s, `installed, on, with anchor "shentu"`) {
		t.Errorf("status after: %s", s)
	}
	for _, args := range [][]string{{"start", "--pf"}, {"stop", "--pf"}} {
		if err := obsdPfRun(t, args...); err == nil || !strings.Contains(err.Error(), "--pf") {
			t.Errorf("%v: %v", args, err)
		}
	}
	obsdServiceRoot = func() bool { return false }
	if err := obsdPfRun(t, "uninstall", "--pf"); err == nil || !strings.Contains(err.Error(), "pf.conf") {
		t.Errorf("not root: %v", err)
	}
}

// S-445-3: when pf.conf does not load with the anchor and cannot be put
// back (changed meanwhile), the error says so rather than "left as it was".
func TestOpenBSDPfRestoreFails(t *testing.T) {
	obsdPfFake(t, true, "yes\n", true)
	run := obsdRun
	obsdRun = func(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
		if name == "/sbin/pfctl" && len(args) > 0 && args[0] == "-n" { // someone edits shentu's lines meanwhile
			b, err := os.ReadFile(obsdPfConf)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(obsdPfConf, []byte(strings.Replace(string(b), bsdPfAdded, "\n"+bsdPfAnchorLine+"\n", 1)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return run(ctx, stdin, name, args...)
	}
	err := obsdPfRun(t, "install", "--pf")
	if err == nil || !strings.Contains(err.Error(), "does not load with shentu's anchor") || !strings.Contains(err.Error(), "back as it was failed") || strings.Contains(err.Error(), "left as it was") {
		t.Fatal(err)
	}
}
