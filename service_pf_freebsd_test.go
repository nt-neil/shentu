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
	prevOn, prevCheck, prevRemove := bsdPfEnabled, bsdPfCheck, bsdPfRemove
	t.Cleanup(func() { bsdPfEnabled, bsdPfCheck, bsdPfRemove = prevOn, prevCheck, prevRemove })
	real, err := filepath.EvalSymlinks(dir) // macOS: /var is a link to /private/var
	if err != nil {
		t.Fatal(err)
	}
	pfRules, pfFlags = filepath.Join(real, "pf.conf"), ""
	bsdPfEnabled = func(context.Context) (bool, error) { return on, nil }
	bsdPfCheck = func() error { return nil }
	bsdPfRemove = func(context.Context) error { *ran = append(*ran, "flush anchor"); return nil }
	bsdRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		c := strings.Join(append([]string{filepath.Base(name)}, args...), " ")
		*ran = append(*ran, c)
		switch {
		case failOnce[c]:
			delete(failOnce, c)
			return []byte("failed"), errors.New("exit status 1")
		case c == "sysrc -n pf_rules":
			return []byte(pfRules + "\n"), nil
		case c == "sysrc -n -i pf_flags":
			return []byte(pfFlags + "\n"), nil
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

// pfRules and pfFlags are what the fake sysrc answers for pf_rules and
// pf_flags.
var pfRules, pfFlags string

// failOnce makes the fake bsdRun fail each of these commands once.
var failOnce = map[string]bool{}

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
	if b, _ := os.ReadFile(pfRules); string(b) != "anchor \"shentu\"\n" {
		t.Errorf("pf.conf %q", b)
	}
	if got := strings.Join(*ran, "|"); got != "sysrc -n pf_rules|sysrc -n -i pf_flags|sysrc -n -F -i pf_enable|pfctl -n -f "+pfRules+"|sysrc pf_enable=YES|service pf start" {
		t.Errorf("install ran %q", got)
	}
	*ran = nil
	pfRun(t, "uninstall", "--pf")
	if got := strings.Join(*ran, "|"); got != "flush anchor|sysrc -ix pf_enable|service pf onestop" {
		t.Errorf("uninstall ran %q", got)
	}
	for _, p := range []string{pfRules, bsdPfState()} {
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
	if err := os.WriteFile(pfRules, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	pfRun(t, "install", "--pf")
	if b, _ := os.ReadFile(pfRules); string(b) != orig+bsdPfAdded {
		t.Errorf("pf.conf %q", b)
	}
	if !strings.Contains(strings.Join(*ran, "|"), "pfctl -f "+pfRules) || strings.Contains(strings.Join(*ran, "|"), "service pf start") {
		t.Errorf("install ran %v", *ran)
	}
	*ran = nil
	pfRun(t, "uninstall") // the patrol's uninstall puts pf back too
	b, _ := os.ReadFile(pfRules)
	fi, _ := os.Stat(pfRules)
	if string(b) != orig || fi.Mode().Perm() != 0o600 {
		t.Errorf("pf.conf after uninstall %q %v", b, fi.Mode())
	}
	if got := strings.Join(*ran, "|"); got != "flush anchor|sysrc pf_enable=YES|pfctl -f "+pfRules {
		t.Errorf("uninstall ran %q", got)
	}
}

// F4: a pf.conf that already names the anchor is not changed; one that
// does not load with it is put back and nothing else is done.
func TestFreeBSDPfConfNamedOrBad(t *testing.T) {
	ran := bsdPfFiles(t, false, "NO", false)
	named := "anchor \"shentu\"\npass all\n"
	os.WriteFile(pfRules, []byte(named), 0o644)
	pfRun(t, "install", "--pf")
	pfRun(t, "uninstall", "--pf")
	if b, _ := os.ReadFile(pfRules); string(b) != named {
		t.Errorf("named: %q", b)
	}
	if !strings.Contains(strings.Join(*ran, "|"), "sysrc pf_enable=NO") {
		t.Errorf("pf_enable not put back: %v", *ran)
	}
	ran = bsdPfFiles(t, false, "", true)
	orig := "pass all\n"
	os.WriteFile(pfRules, []byte(orig), 0o644)
	if err := serviceCommand(context.Background(), nil, nil, []string{"install", "--pf"}); err == nil || !strings.Contains(err.Error(), "left as it was") {
		t.Errorf("bad conf: %v", err)
	}
	if b, _ := os.ReadFile(pfRules); string(b) != orig {
		t.Errorf("bad conf left %q", b)
	}
	if _, err := os.Lstat(bsdPfState()); err == nil || strings.Contains(strings.Join(*ran, "|"), "pf_enable=YES") {
		t.Errorf("went on: %v", *ran)
	}
}

// N-396-1: pf on, its rules file (pf_rules) not there: refused, nothing
// made or changed; pf_flags go with every load, as rc.d's.
func TestFreeBSDPfRulesFile(t *testing.T) {
	ran := bsdPfFiles(t, true, "YES", false)
	pfRules = filepath.Join(filepath.Dir(pfRules), "elsewhere.conf")
	err := serviceCommand(context.Background(), nil, nil, []string{"install", "--pf"})
	if err == nil || !strings.Contains(err.Error(), "pf_rules") {
		t.Errorf("rules file missing, pf on: %v", err)
	}
	if _, e := os.Lstat(pfRules); e == nil || strings.Contains(strings.Join(*ran, "|"), "pfctl") {
		t.Errorf("went on: %v", *ran)
	}
	if _, e := os.Lstat(bsdLogDir); e == nil { // S-396-9
		t.Error("log folder made, state written")
	}
	orig := "pass all\n"
	os.WriteFile(pfRules, []byte(orig), 0o644)
	pfFlags = "-o basic"
	*ran = nil
	pfRun(t, "install", "--pf")
	if b, _ := os.ReadFile(pfRules); string(b) != orig+bsdPfAdded {
		t.Errorf("%s: %q", pfRules, b)
	}
	got := strings.Join(*ran, "|")
	if !strings.Contains(got, "pfctl -n -f "+pfRules+" -o basic") || !strings.Contains(got, "pfctl -f "+pfRules+" -o basic") {
		t.Errorf("install ran %q", got)
	}
	pfRun(t, "uninstall", "--pf")
	if b, _ := os.ReadFile(pfRules); string(b) != orig {
		t.Errorf("after uninstall %q", b)
	}
	if !strings.Contains(strings.Join(*ran, "|"), "pfctl -f "+pfRules+" -o basic|") && !strings.HasSuffix(strings.Join(*ran, "|"), "pfctl -f "+pfRules+" -o basic") {
		t.Errorf("uninstall ran %v", *ran)
	}
	*ran = nil
	failOnce["sysrc -n pf_rules"] = true
	if err := serviceCommand(context.Background(), nil, nil, []string{"install", "--pf"}); err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Errorf("pf_rules unread: %v", err)
	}
}

// N-396-2: uninstall --pf can be run again after a step failed, and after
// the user removed shentu's line or lines themselves; plain uninstall
// removes the patrol's cron file even when putting pf back fails.
func TestFreeBSDPfUninstallAgain(t *testing.T) {
	for name, edit := range map[string]func(string) string{
		"as added":         func(s string) string { return s },
		"line removed":     func(s string) string { return strings.Replace(s, bsdPfAnchorLine+"\n", "", 1) },
		"lines removed":    func(s string) string { return strings.Replace(s, bsdPfAdded, "", 1) },
		"rule added after": func(s string) string { return s + "pass in proto tcp to port 80\n" },
	} {
		t.Run(name, func(t *testing.T) {
			bsdPfFiles(t, true, "YES", false)
			orig := "pass all\n"
			os.WriteFile(pfRules, []byte(orig), 0o644)
			pfRun(t, "install", "--pf")
			b, _ := os.ReadFile(pfRules)
			os.WriteFile(pfRules, []byte(edit(string(b))), 0o644)
			failOnce["sysrc pf_enable=YES"] = true // the first uninstall fails a step
			if err := serviceCommand(context.Background(), nil, nil, []string{"uninstall", "--pf"}); err == nil {
				t.Fatal("first uninstall did not fail")
			}
			if _, err := os.Lstat(bsdPfState()); err != nil {
				t.Fatal("state not kept for the second run")
			}
			pfRun(t, "uninstall", "--pf")
			b, _ = os.ReadFile(pfRules)
			if hasLine(string(b), bsdPfAnchorLine) || !strings.HasPrefix(string(b), orig) {
				t.Errorf("after: %q", b)
			}
			if _, err := os.Lstat(bsdPfState()); err == nil {
				t.Error("state left")
			}
		})
	}
	// changed lines with the anchor line still there: said, state kept
	bsdPfFiles(t, true, "YES", false)
	os.WriteFile(pfRules, []byte("pass all\n"), 0o644)
	pfRun(t, "install", "--pf")
	b, _ := os.ReadFile(pfRules)
	os.WriteFile(pfRules, []byte(strings.Replace(string(b), "# shentu:", "# mine:", 1)), 0o644)
	if err := serviceCommand(context.Background(), nil, nil, []string{"uninstall", "--pf"}); err == nil || !strings.Contains(err.Error(), "remove the line") {
		t.Errorf("changed lines: %v", err)
	}
	// plain uninstall: the cron file goes, the pf error is told
	pfRun(t, "install")
	if err := serviceCommand(context.Background(), nil, nil, []string{"uninstall"}); err == nil || !strings.Contains(err.Error(), "remove the line") {
		t.Errorf("uninstall: %v", err)
	}
	if _, err := os.Lstat(bsdCronFile); err == nil {
		t.Error("cron file kept after pf failed")
	}
}

// S-396-5: a state left by an install that did not finish says to run
// uninstall --pf; S-396-2: the rules of an existing file are counted.
func TestFreeBSDPfUnfinishedAndCount(t *testing.T) {
	bsdPfFiles(t, false, "", false)
	failOnce["service pf start"] = true
	if err := serviceCommand(context.Background(), nil, nil, []string{"install", "--pf"}); err == nil || !strings.Contains(err.Error(), "uninstall --pf") {
		t.Errorf("start failing: %v", err)
	}
	bsdPfCheck = func() error { return errors.New(`pf's rules do not name the anchor "shentu"`) }
	if err := serviceCommand(context.Background(), nil, nil, []string{"install", "--pf"}); err == nil || !strings.Contains(err.Error(), "uninstall --pf, then install --pf again") {
		t.Errorf("again: %v", err)
	}
	if n := pfRuleCount([]byte("# mine\nset skip on lo0\n\nblock in all \\\n  label x\npass out all\nanchor \"shentu\"\n")); n != 3 {
		t.Errorf("count %d", n)
	}
}

// N-396-3: a rules file that is a symbolic link, or below one, is refused
// before anything is changed; one made a link after install is not
// restored over (the link and the file it names are left as they are).
func TestFreeBSDPfRulesLink(t *testing.T) {
	ran := bsdPfFiles(t, true, "YES", false)
	dir := filepath.Dir(pfRules)
	own := filepath.Join(dir, "own.conf")
	os.WriteFile(own, []byte("pass all\n"), 0o600)
	os.Symlink(own, pfRules)
	os.Mkdir(filepath.Join(dir, "real"), 0o755)
	os.WriteFile(filepath.Join(dir, "real", "pf.conf"), []byte("pass all\n"), 0o600)
	os.Symlink(filepath.Join(dir, "real"), filepath.Join(dir, "linked"))
	for name, rules := range map[string]string{"file a link": pfRules, "folder a link": filepath.Join(dir, "linked", "pf.conf")} {
		pfRules = rules
		*ran = nil
		err := serviceCommand(context.Background(), nil, nil, []string{"install", "--pf"})
		if err == nil || !strings.Contains(err.Error(), "symbolic link") || !strings.Contains(err.Error(), "nothing was changed") {
			t.Errorf("%s: %v", name, err)
		}
		if strings.Contains(strings.Join(*ran, "|"), "pfctl") || strings.Contains(strings.Join(*ran, "|"), "pf_enable=YES") {
			t.Errorf("%s: went on %v", name, *ran)
		}
		if _, e := os.Lstat(bsdLogDir); e == nil {
			t.Errorf("%s: log folder made", name)
		}
	}
	for _, p := range []string{own, filepath.Join(dir, "real", "pf.conf")} {
		if b, _ := os.ReadFile(p); string(b) != "pass all\n" {
			t.Errorf("%s changed: %q", p, b)
		}
	}
	// installed on a file, which is then made a link to another
	pfRules = filepath.Join(dir, "plain.conf")
	os.WriteFile(pfRules, []byte("pass all\n"), 0o600)
	pfRun(t, "install", "--pf")
	b, _ := os.ReadFile(pfRules)
	os.WriteFile(own, b, 0o600)
	os.Remove(pfRules)
	os.Symlink(own, pfRules)
	err := serviceCommand(context.Background(), nil, nil, []string{"uninstall", "--pf"})
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("uninstall over a link: %v", err)
	}
	if fi, _ := os.Lstat(pfRules); fi == nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Error("the link was replaced")
	}
	if b2, _ := os.ReadFile(own); string(b2) != string(b) {
		t.Errorf("the linked file changed: %q", b2)
	}
	if _, e := os.Lstat(bsdPfState()); e != nil {
		t.Error("state removed though nothing was restored")
	}
}

// S-447-3: when pf.conf does not load with the anchor and cannot be put
// back (shentu's lines changed meanwhile), the error says so rather than
// "left as it was", and install goes no further.
func TestFreeBSDPfRestoreFails(t *testing.T) {
	ran := bsdPfFiles(t, false, "", true)
	os.WriteFile(pfRules, []byte("pass all\n"), 0o644)
	run := bsdRun
	bsdRun = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if filepath.Base(name) == "pfctl" && len(args) > 0 && args[0] == "-n" { // someone edits shentu's lines meanwhile
			b, err := os.ReadFile(pfRules)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pfRules, []byte(strings.Replace(string(b), bsdPfAdded, "\n"+bsdPfAnchorLine+"\n", 1)), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return run(ctx, name, args...)
	}
	err := serviceCommand(context.Background(), nil, nil, []string{"install", "--pf"})
	if err == nil || !strings.Contains(err.Error(), "does not load with shentu's anchor") || !strings.Contains(err.Error(), "back as it was failed") || strings.Contains(err.Error(), "left as it was") {
		t.Fatal(err)
	}
	if _, err := os.Lstat(bsdPfState()); err == nil || strings.Contains(strings.Join(*ran, "|"), "pf_enable=YES") {
		t.Errorf("went on: %v", *ran)
	}
}
