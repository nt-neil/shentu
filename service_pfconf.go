//go:build darwin || freebsd || openbsd

// The rules-file part of shentu service install --pf, FreeBSD's
// (service_pf_freebsd.go) and OpenBSD's (service_obsd_pf.go); built on
// macOS too, so OpenBSD's tests run there.

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	bsdPfAnchorLine = `anchor "shentu"`
	bsdPfAdded      = "\n# shentu: block_ip's anchor (shentu service install --pf; uninstall --pf removes these lines)\n" + bsdPfAnchorLine + "\n"
)

// pfState is what install --pf found, for uninstall --pf.
type pfState struct {
	EnableSet   bool   `json:"pf_enable_set"`   // pf_enable was in rc.conf
	EnableValue string `json:"pf_enable_value"` // and its value
	Conf        string `json:"pf_conf"`         // "created", "appended" or "" (named already)
	WasOn       bool   `json:"pf_was_on"`
	Rules       string `json:"pf_rules"` // the rules file (rc.conf's pf_rules)
	Flags       string `json:"pf_flags"` // and pf_flags, as rc.d loads it
}

// readPfStateFile is what install --pf wrote in p; nil when there is none.
func readPfStateFile(p string) (*pfState, error) {
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st pfState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s not understood: %v", p, err)
	}
	return &st, nil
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

// undoPfConf puts the rules file back after install failed with err; a
// failure to put it back is said, not dropped (S-445-3).
func undoPfConf(st *pfState, err error) error {
	if rerr := restorePfConf(st); rerr != nil {
		return fmt.Errorf("%w; putting %s back as it was failed: %v", err, st.Rules, rerr)
	}
	return fmt.Errorf("%w; %s was left as it was", err, st.Rules)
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
