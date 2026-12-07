package hostenv

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"
)

// FreeBSD has no journal: sshd logs through syslog to /var/log/auth.log
// (the auth facility, in /etc/syslog.conf), which anyone can add a line
// to with logger(1), so its events are never verified, as Linux's text
// logs are not (F4 of plan 743e09).
var errNoJournal = errors.New("FreeBSD has no journal")

const freebsdAuthWhy = "FreeBSD logs sshd through syslog"

// FreeBSDAuthLog is where FreeBSD's syslog writes sshd's logins.
const FreeBSDAuthLog = "/var/log/auth.log"

// ScanAuthLogs streams the text auth logs among logPaths (as on Linux,
// patterns naming "auth" or "secure") changed since since to a consumer
// from sink. newsyslog's rotated files (auth.log.0.bz2) are not read.
func (FreeBSDCollector) ScanAuthLogs(ctx context.Context, src Source, logPaths []string, since time.Time, sink func() func(line string)) (source string, verified bool, err error) {
	files := authLogFiles(src, logPaths, since)
	if len(files) == 0 {
		return "none (no auth log readable; " + freebsdAuthWhy + ")", false, fmt.Errorf("%w: no auth log changed in the window", fs.ErrNotExist)
	}
	return scanAuthText(src, files, since, sink, errNoJournal, freebsdAuthWhy)
}

// AuthEvents counts the last 24 hours of sshd's failed logins by source
// from auth.log, unverified.
func (c FreeBSDCollector) AuthEvents(ctx context.Context, src Source, at time.Time, logPaths []string) Obs[AuthEvents] {
	if logPaths == nil {
		logPaths = []string{FreeBSDAuthLog}
	}
	since := at.Add(-24 * time.Hour)
	var aggs []*SSHLogins
	source, verified, err := c.ScanAuthLogs(ctx, src, logPaths, since, func() func(string) {
		a := NewSSHLogins(since, at, "")
		aggs = append(aggs, a)
		return a.Add
	})
	return authEventsFrom(aggs, source, verified, err)
}
