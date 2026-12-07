package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/nt-neil/shentu/tools"
)

// block_ip on FreeBSD blocks in pf's anchor "shentu" (F4 of plan 743e09).
// pf is the user's to turn on: `shentu service install --pf` is the
// consent. It names the anchor in pf's rules file, the one rc.d loads
// (pf_rules, /etc/pf.conf by default; a file of that one line when there
// is none and pf is off, else two lines added at its end), checks the
// file with pfctl -n, sets pf_enable=YES with sysrc and starts pf (or
// reloads it, with pf_flags, when on). What it found is kept in
// bsdPfState, and uninstall --pf puts it back: the lines or the file
// removed, pf_enable as it was, pf stopped if it was off. Nothing else of
// the rules file is changed.

const (
	bsdPfAnchorLine = `anchor "shentu"`
	bsdPfAdded      = "\n# shentu: block_ip's anchor (shentu service install --pf; uninstall --pf removes these lines)\n" + bsdPfAnchorLine + "\n"
)

var (
	bsdPfEnabled = tools.PFEnabled
	bsdPfCheck   = func() error { return tools.PFCheck() }
	bsdPfRemove  = tools.RemovePfBlocks
)

func bsdPfState() string { return filepath.Join(bsdLogDir, ".pf-state") }

// pfState is what install --pf found, for uninstall --pf.
type pfState struct {
	EnableSet   bool   `json:"pf_enable_set"`   // pf_enable was in rc.conf
	EnableValue string `json:"pf_enable_value"` // and its value
	Conf        string `json:"pf_conf"`         // "created", "appended" or "" (named already)
	WasOn       bool   `json:"pf_was_on"`
	Rules       string `json:"pf_rules"` // the rules file (rc.conf's pf_rules)
	Flags       string `json:"pf_flags"` // and pf_flags, as rc.d loads it
}

// bsdPfRules is the rules file rc.d loads and the flags it loads it with
// (N-396-1): sysrc answers pf_rules from rc.conf or its default.
func bsdPfRules(ctx context.Context) (rules, flags string, err error) {
	out, err := bsdRun(ctx, "/usr/sbin/sysrc", "-n", "pf_rules")
	rules = strings.TrimSpace(string(out))
	if err != nil || !filepath.IsAbs(rules) || strings.ContainsAny(rules, "\n\x00") {
		return "", "", fmt.Errorf("pf's rules file (sysrc -n pf_rules) could not be read: %v %q", err, rules)
	}
	out, err = bsdRun(ctx, "/usr/sbin/sysrc", "-n", "-i", "pf_flags")
	if err != nil {
		return "", "", fmt.Errorf("sysrc -n pf_flags: %v %s", err, strings.TrimSpace(string(out)))
	}
	return rules, strings.TrimSpace(string(out)), nil
}

// pfLoad is pfctl -f rules with pf_flags (-n: only checked), as rc.d does.
func pfLoad(ctx context.Context, st *pfState, check bool) error {
	args := []string{"-f", st.Rules}
	if check {
		args = append([]string{"-n"}, args...)
	}
	return bsdRunErr(ctx, "/sbin/pfctl", append(args, strings.Fields(st.Flags)...)...)
}

func readPfState() (*pfState, error) {
	b, err := os.ReadFile(bsdPfState())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st pfState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s not understood: %v", bsdPfState(), err)
	}
	return &st, nil
}

func bsdRunErr(ctx context.Context, name string, args ...string) error {
	if out, err := bsdRun(ctx, name, args...); err != nil {
		return fmt.Errorf("%s %s: %v %s", filepath.Base(name), strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installBSDPf(ctx context.Context) error {
	if st, err := readPfState(); err != nil {
		return err
	} else if st != nil { // installed: check it is still so
		if err := bsdPfCheck(); err != nil { // S-396-5: an install that did not finish
			return fmt.Errorf("%v\nan earlier install --pf did not finish or pf was changed since: run %s service uninstall --pf, then install --pf again", err, freebsdShentu)
		}
		return nil
	}
	var st pfState
	rules, flags, err := bsdPfRules(ctx)
	if err != nil {
		return err
	}
	if err := noLinkPath(rules); err != nil {
		return fmt.Errorf("%v; nothing was changed", err)
	}
	st.Rules, st.Flags = rules, flags
	// pf_enable is "set" only when an rc.conf file sets it: sysrc -n
	// alone answers /etc/defaults/rc.conf's NO too, which uninstall must
	// not write into rc.conf (seen in the F4 VM).
	where, err := bsdRun(ctx, "/usr/sbin/sysrc", "-n", "-F", "-i", "pf_enable")
	if err != nil {
		return fmt.Errorf("sysrc -F pf_enable: %v %s", err, strings.TrimSpace(string(where)))
	}
	if w := strings.TrimSpace(string(where)); w != "" && w != "/etc/defaults/rc.conf" {
		out, err := bsdRun(ctx, "/usr/sbin/sysrc", "-n", "-i", "pf_enable")
		if err != nil {
			return fmt.Errorf("sysrc -n pf_enable: %v %s", err, strings.TrimSpace(string(out)))
		}
		st.EnableValue, st.EnableSet = strings.TrimSpace(string(out)), true
	}
	if on, err := bsdPfEnabled(ctx); err == nil {
		st.WasOn = on
	} else if _, serr := os.Stat("/dev/pf"); !errors.Is(serr, fs.ErrNotExist) {
		return fmt.Errorf("whether pf is on could not be read: %v", err)
	} // no /dev/pf: pf's module is not loaded, so pf is off
	conf, err := os.ReadFile(st.Rules)
	switch {
	case errors.Is(err, fs.ErrNotExist) && st.WasOn:
		// pf runs rules from somewhere else: a file of the anchor alone,
		// loaded, would replace them all (N-396-1)
		return fmt.Errorf("pf is on but its rules file %s (pf_rules) is not there, so the rules it runs were not loaded from it; nothing was changed: set pf_rules to the file pf loads, or add the line %s to it and reload pf", st.Rules, bsdPfAnchorLine)
	case errors.Is(err, fs.ErrNotExist):
		if err := writeRootFile(st.Rules, []byte(bsdPfAnchorLine+"\n")); err != nil {
			return err
		}
		st.Conf = "created"
	case err != nil:
		return err
	case !hasLine(string(conf), bsdPfAnchorLine):
		f, err := os.OpenFile(st.Rules, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			return err
		}
		_, err = f.WriteString(bsdPfAdded)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		st.Conf = "appended"
	}
	undoConf := func() { restorePfConf(&st) }
	if err := pfLoad(ctx, &st, true); err != nil {
		undoConf()
		return fmt.Errorf("%s does not load with shentu's anchor, so it was left as it was: %v", st.Rules, err)
	}
	if !st.WasOn && st.Conf != "created" { // S-396-2: its rules start applying too
		fmt.Printf("pf was off: the %d lines of settings already in %s apply from now on too, as well as block_ip's anchor\n", pfRuleCount(conf), st.Rules)
	}
	if err := bsdLogFolder(); err != nil { // S-396-9: made once every check passed
		undoConf()
		return err
	}
	b, _ := json.Marshal(st)
	if err := writeRootFile(bsdPfState(), b); err != nil {
		undoConf()
		return err
	}
	if err := bsdRunErr(ctx, "/usr/sbin/sysrc", "pf_enable=YES"); err != nil {
		return err
	}
	if st.WasOn {
		err = pfLoad(ctx, &st, false)
	} else {
		err = bsdRunErr(ctx, "/usr/sbin/service", "pf", "start")
	}
	if err != nil {
		return fmt.Errorf("%v\nrun %s service uninstall --pf to put pf back as it was", err, freebsdShentu)
	}
	return bsdPfCheck()
}

// noLinkPath refuses a rules file that is a symbolic link, or is in a
// folder that is one or is below one (N-396-3): appending follows a link,
// a rewrite replaces it, so the file changed and the file restored would
// not be the same; as M4's NoFollow reads, links are not followed.
func noLinkPath(p string) error {
	p = filepath.Clean(p)
	for q := p; ; q = filepath.Dir(q) {
		fi, err := os.Lstat(q)
		switch {
		case err == nil && fi.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("pf's rules file %s is a symbolic link or below one (%s), which is not supported", p, q)
		case err != nil && !(q == p && errors.Is(err, fs.ErrNotExist)):
			return fmt.Errorf("pf's rules file %s: %v", p, err)
		}
		if q == filepath.Dir(q) {
			return nil
		}
	}
}

// pfRuleCount counts the lines of a rules file that are not blank or a
// comment (a rule continued with \ counts once).
func pfRuleCount(conf []byte) int {
	n, cont := 0, false
	for _, l := range strings.Split(string(conf), "\n") {
		l = strings.TrimSpace(l)
		if !cont && l != "" && !strings.HasPrefix(l, "#") && l != bsdPfAnchorLine {
			n++
		}
		cont = strings.HasSuffix(l, "\\")
	}
	return n
}

func uninstallBSDPf(ctx context.Context) error {
	st, err := readPfState()
	if err != nil || st == nil {
		return err // not installed: nothing to put back
	}
	var errs []error
	if err := bsdPfRemove(ctx); err != nil {
		errs = append(errs, err)
	}
	if st.Rules == "" { // a state written before pf_rules was kept
		st.Rules = "/etc/pf.conf"
	}
	if err := restorePfConf(st); err != nil {
		errs = append(errs, err)
	}
	if st.EnableSet {
		err = bsdRunErr(ctx, "/usr/sbin/sysrc", "pf_enable="+st.EnableValue)
	} else {
		err = bsdRunErr(ctx, "/usr/sbin/sysrc", "-ix", "pf_enable")
	}
	if err != nil {
		errs = append(errs, err)
	}
	if st.WasOn {
		err = pfLoad(ctx, st, false)
	} else {
		err = bsdRunErr(ctx, "/usr/sbin/service", "pf", "onestop")
	}
	if err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 { // the state stays: uninstall --pf can be run again
		return errors.Join(errs...)
	}
	if err := os.Remove(bsdPfState()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// restorePfConf undoes what install did to the rules file: the file it
// made, if it is still that one line; else only its lines. Run again, or
// after the user removed them, it finds nothing to undo (N-396-2): only
// shentu's anchor line still there, its lines changed, is an error.
func restorePfConf(st *pfState) error {
	if err := noLinkPath(st.Rules); err != nil { // replaced by a link since install
		return fmt.Errorf("%v since install --pf; shentu's lines were left in place: make it a file again, or remove the line %s yourself, then run uninstall --pf again", err, bsdPfAnchorLine)
	}
	b, err := os.ReadFile(st.Rules)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	s := string(b)
	switch st.Conf {
	case "created":
		if s == bsdPfAnchorLine+"\n" {
			return os.Remove(st.Rules)
		}
		if !strings.Contains(s, bsdPfAnchorLine+"\n") {
			return nil // removed already
		}
		s = strings.Replace(s, bsdPfAnchorLine+"\n", "", 1)
	case "appended":
		switch {
		case strings.Contains(s, bsdPfAdded):
			s = strings.Replace(s, bsdPfAdded, "", 1)
		case !hasLine(s, bsdPfAnchorLine):
			return nil // removed already, by an earlier uninstall or the user
		default:
			return fmt.Errorf("the lines shentu added to %s were changed; remove the line %s yourself, then run uninstall --pf again", st.Rules, bsdPfAnchorLine)
		}
	default:
		return nil
	}
	fi, err := os.Stat(st.Rules)
	if err != nil {
		return err
	}
	if err := writeRootFile(st.Rules, []byte(s)); err != nil {
		return err
	}
	return os.Chmod(st.Rules, fi.Mode().Perm()) // as it was
}

func hasLine(s, line string) bool {
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) == line {
			return true
		}
	}
	return false
}

func bsdPfStatus() string {
	st, err := readPfState()
	switch {
	case err != nil:
		return "pf: " + err.Error()
	case st == nil:
		return "pf: not installed (block_ip needs " + freebsdShentu + " service install --pf)"
	}
	if err := bsdPfCheck(); err != nil {
		return "pf: installed, but " + err.Error()
	}
	return "pf: installed, on, with anchor \"shentu\" in " + st.Rules
}
