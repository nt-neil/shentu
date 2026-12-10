//go:build darwin || freebsd || openbsd

// OpenBSD's install --pf (service_obsd.go runs it); built on macOS and
// FreeBSD too, so its tests run there.

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/nt-neil/shentu/tools"
)

// block_ip on OpenBSD blocks in pf's anchor "shentu" (O3c of plan 743e09),
// as on FreeBSD. OpenBSD's pf is on from the start and /etc/rc always loads
// /etc/pf.conf, so `shentu service install --pf` only names the anchor
// there: it shows the two lines it would add at the file's end and adds
// them when the user types yes, checks the file with pfctl -n and loads it.
// A pf that is off is refused, saying how to turn it on: shentu does not
// turn on a firewall that its user turned off. uninstall --pf (and
// uninstall) removes the blocks, then the lines, and loads the file again.
// The rest of /etc/pf.conf is never changed; the anchor at its end blocks
// unless a pass quick rule before it lets the traffic through.

// Where OpenBSD's pf files are; tests replace them.
var (
	obsdPfConf              = "/etc/pf.conf"
	obsdPfState             = "/var/db/shentu-pf.json"
	obsdPfEnabled           = tools.PFEnabled
	obsdPfCheck             = func() error { return tools.PFCheck() }
	obsdPfRemove            = tools.RemovePfBlocks
	obsdPfAnswer  io.Reader = os.Stdin
)

func obsdPfctl(ctx context.Context, args ...string) error {
	if out, err := obsdRun(ctx, "", "/sbin/pfctl", args...); err != nil {
		return fmt.Errorf("pfctl %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installOBSDPf(ctx context.Context) error {
	if st, err := readPfStateFile(obsdPfState); err != nil {
		return err
	} else if st != nil { // installed: check it is still so
		if err := obsdPfCheck(); err != nil {
			return fmt.Errorf("%v\nan earlier install --pf did not finish or pf was changed since: run doas %s service uninstall --pf, then install --pf again", err, openbsdShentu)
		}
		return nil
	}
	on, err := obsdPfEnabled(ctx)
	if err != nil {
		return fmt.Errorf("whether pf is on could not be read: %v; nothing was changed", err)
	}
	if !on {
		return errors.New("pf is off, and shentu does not turn on a firewall that was turned off; nothing was changed: turn it on with doas pfctl -e (and remove pf=NO from /etc/rc.conf.local, so it stays on at the next start), then run install --pf again")
	}
	if err := noLinkPath(obsdPfConf); err != nil {
		return fmt.Errorf("%v; nothing was changed", err)
	}
	conf, err := os.ReadFile(obsdPfConf)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("pf is on but %s is not there, so the rules it runs were not loaded from it; nothing was changed: write the rules pf runs to %s with the line %s, and load it with doas pfctl -f %s", obsdPfConf, obsdPfConf, bsdPfAnchorLine, obsdPfConf)
	}
	if err != nil {
		return err
	}
	st := pfState{Rules: obsdPfConf, WasOn: true}
	if !hasLine(string(conf), bsdPfAnchorLine) {
		fmt.Printf("block_ip blocks in pf's anchor \"shentu\", which %s must name. These lines will be added at its end, and the file loaded again (pfctl -f %s):\n%s\nType yes to add them: ", obsdPfConf, obsdPfConf, bsdPfAdded)
		answer, _ := bufio.NewReader(obsdPfAnswer).ReadString('\n')
		if strings.TrimSpace(answer) != "yes" {
			return errors.New("not yes: nothing was changed")
		}
		f, err := os.OpenFile(obsdPfConf, os.O_WRONLY|os.O_APPEND, 0)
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
	if err := obsdPfctl(ctx, "-n", "-f", obsdPfConf); err != nil {
		restorePfConf(&st)
		return fmt.Errorf("%s does not load with shentu's anchor, so it was left as it was: %v", obsdPfConf, err)
	}
	b, _ := json.Marshal(st)
	if err := writeRootFile(obsdPfState, b); err != nil {
		restorePfConf(&st)
		return err
	}
	if err := obsdPfctl(ctx, "-f", obsdPfConf); err != nil {
		return fmt.Errorf("%v\nrun doas %s service uninstall --pf to put pf back as it was", err, openbsdShentu)
	}
	return obsdPfCheck()
}

func uninstallOBSDPf(ctx context.Context) error {
	st, err := readPfStateFile(obsdPfState)
	if err != nil || st == nil {
		return err // not installed: nothing to put back
	}
	var errs []error
	if err := obsdPfRemove(ctx); err != nil {
		errs = append(errs, err)
	}
	if err := restorePfConf(st); err != nil {
		errs = append(errs, err)
	}
	if on, err := obsdPfEnabled(ctx); err != nil {
		errs = append(errs, fmt.Errorf("whether pf is on could not be read: %v", err))
	} else if on { // loaded again without the anchor; a pf turned off since stays off
		if err := obsdPfctl(ctx, "-f", obsdPfConf); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 { // the state stays: uninstall --pf can be run again
		return errors.Join(errs...)
	}
	if err := os.Remove(obsdPfState); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func obsdPfStatus() string {
	st, err := readPfStateFile(obsdPfState)
	switch {
	case err != nil:
		return "pf: " + err.Error()
	case st == nil:
		return "pf: not installed (block_ip needs doas " + openbsdShentu + " service install --pf)"
	}
	if err := obsdPfCheck(); err != nil {
		return "pf: installed, but " + err.Error()
	}
	return "pf: installed, on, with anchor \"shentu\" in " + st.Rules
}
