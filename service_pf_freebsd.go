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
// consent. It names the anchor in /etc/pf.conf (a file of that one line
// when there is none, else two lines added at its end), checks the file
// with pfctl -n, sets pf_enable=YES with sysrc and starts pf (or reloads
// it when on). What it found is kept in bsdPfState, and uninstall --pf
// puts it back: the lines or the file removed, pf_enable as it was, pf
// stopped if it was off. Nothing else of pf.conf is changed.

const (
	bsdPfAnchorLine = `anchor "shentu"`
	bsdPfAdded      = "\n# shentu: block_ip's anchor (shentu service install --pf; uninstall --pf removes these lines)\n" + bsdPfAnchorLine + "\n"
)

var (
	bsdPfConf    = "/etc/pf.conf"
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
		return bsdPfCheck()
	}
	if err := bsdLogFolder(); err != nil {
		return err
	}
	var st pfState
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
	conf, err := os.ReadFile(bsdPfConf)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := writeRootFile(bsdPfConf, []byte(bsdPfAnchorLine+"\n")); err != nil {
			return err
		}
		st.Conf = "created"
	case err != nil:
		return err
	case !hasLine(string(conf), bsdPfAnchorLine):
		f, err := os.OpenFile(bsdPfConf, os.O_WRONLY|os.O_APPEND, 0)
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
	undoConf := func() { restorePfConf(st.Conf) }
	if err := bsdRunErr(ctx, "/sbin/pfctl", "-n", "-f", bsdPfConf); err != nil {
		undoConf()
		return fmt.Errorf("%s does not load with shentu's anchor, so it was left as it was: %v", bsdPfConf, err)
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
		err = bsdRunErr(ctx, "/sbin/pfctl", "-f", bsdPfConf)
	} else {
		err = bsdRunErr(ctx, "/usr/sbin/service", "pf", "start")
	}
	if err != nil {
		return err
	}
	return bsdPfCheck()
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
	if err := restorePfConf(st.Conf); err != nil {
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
		err = bsdRunErr(ctx, "/sbin/pfctl", "-f", bsdPfConf)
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

// restorePfConf undoes what install did to pf.conf: the file it made, if
// it is still that one line; else only its lines.
func restorePfConf(how string) error {
	b, err := os.ReadFile(bsdPfConf)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	s := string(b)
	switch how {
	case "created":
		if s == bsdPfAnchorLine+"\n" {
			return os.Remove(bsdPfConf)
		}
		s = strings.Replace(s, bsdPfAnchorLine+"\n", "", 1)
	case "appended":
		if strings.Contains(s, bsdPfAdded) {
			s = strings.Replace(s, bsdPfAdded, "", 1)
		} else {
			return fmt.Errorf("%s no longer ends with shentu's lines as added; remove the line %s yourself", bsdPfConf, bsdPfAnchorLine)
		}
	default:
		return nil
	}
	fi, err := os.Stat(bsdPfConf)
	if err != nil {
		return err
	}
	if err := writeRootFile(bsdPfConf, []byte(s)); err != nil {
		return err
	}
	return os.Chmod(bsdPfConf, fi.Mode().Perm()) // as it was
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
	return "pf: installed, on, with anchor \"shentu\" in " + bsdPfConf
}
