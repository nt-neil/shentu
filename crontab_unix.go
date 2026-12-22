//go:build darwin || freebsd || linux || openbsd

package main

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Root's crontab, as OpenBSD's service (service_obsd.go) and OpenRC's
// (openrc_linux.go) keep their lines there: between marker lines that are
// Shentu's alone.

// What they run; tests replace them.
var (
	obsdServiceRoot = privileged
	obsdRun         = obsdExec
)

// obsdExec runs name and returns its standard output alone: what crontab
// -l prints on its standard error is never read as part of root's crontab
// (S-442-2); it goes in the error when name fails.
func obsdExec(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.Output()
	if err != nil {
		err = fmt.Errorf("%v %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, err
}

func blockBegin(name string) string { return "# BEGIN shentu " + name + " (shentu service install)" }
func blockEnd(name string) string   { return "# END shentu " + name }

// withBlock is text with Shentu's block name holding lines ("" takes the
// block out): the rest of text is left as it is, byte for byte. A marker
// is a whole line, newline included, and nothing else (N-442-1): the
// marker's words anywhere else (in a comment, after spaces, with no
// newline), a block begun and not ended, or found twice, are refused, not
// guessed at.
func withBlock(text, name, lines string) (string, error) {
	begin, end := blockBegin(name)+"\n", blockEnd(name)+"\n"
	ls := strings.SplitAfter(text, "\n")
	bi, ei := -1, -1
	for k, l := range ls {
		switch {
		case l == begin && bi < 0:
			bi = k
		case l == end && ei < 0:
			ei = k
		case strings.Contains(l, blockBegin(name)) || strings.Contains(l, blockEnd(name)):
			return "", fmt.Errorf("root's crontab has Shentu's %s marker words where they do not belong (%q): fix it by hand with crontab -e", name, strings.TrimRight(l, "\n"))
		}
	}
	if (bi < 0) != (ei < 0) || ei < bi {
		return "", fmt.Errorf("root's crontab has Shentu's %s marker lines out of order or only one of them: fix it by hand with crontab -e", name)
	}
	if bi >= 0 {
		text = strings.Join(ls[:bi], "") + strings.Join(ls[ei+1:], "")
	}
	if lines == "" {
		return text, nil
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return text + begin + lines + end, nil
}

// obsdCrontab is root's crontab now.
func obsdCrontab(ctx context.Context) (string, error) {
	out, err := obsdRun(ctx, "", "/usr/bin/crontab", "-l", "-u", "root")
	if err != nil {
		if strings.Contains(err.Error(), "no crontab for root") || strings.Contains(err.Error(), "can't open 'root'") { // OpenBSD's, busybox's
			return "", nil
		}
		return "", fmt.Errorf("crontab -l -u root: %v", err)
	}
	return string(out), nil
}

// obsdSetBlock writes Shentu's block name in root's crontab ("" takes it
// out); crontab(1) installs it, and cron reads it then.
func obsdSetBlock(ctx context.Context, name, lines string) error {
	cur, err := obsdCrontab(ctx)
	if err != nil {
		return err
	}
	next, err := withBlock(cur, name, lines)
	if err != nil || next == cur {
		return err
	}
	if out, err := obsdRun(ctx, next, "/usr/bin/crontab", "-u", "root", "-"); err != nil {
		return fmt.Errorf("crontab -u root -: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
