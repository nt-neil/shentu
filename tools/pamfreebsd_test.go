package tools

import (
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// bsdDirHost is statHost read as FreeBSD, counting folder reads.
type bsdDirHost struct {
	statHost
	reads *int
}

func (bsdDirHost) Info() hostenv.SourceInfo {
	return hostenv.SourceInfo{GOOS: "freebsd", GOARCH: "amd64"}
}
func (h bsdDirHost) ReadDir(p string) ([]string, error) {
	*h.reads++
	return h.statHost.ReadDir(p)
}

// S-388-3: on FreeBSD the Linux PAM walk is not made (its modules are in
// /usr/lib, in no "security" folder, and no dpkg or rpm says who put them).
func TestUnpackagedPAMFreeBSD(t *testing.T) {
	n := 0
	withHost(t, bsdDirHost{statHost{files: map[string]string{}}, &n})
	if got := unpackagedPAM(); got != nil || n != 0 {
		t.Errorf("FreeBSD PAM: %v after %d folder reads", got, n)
	}
}

// obsdDirHost is bsdDirHost read as OpenBSD.
type obsdDirHost struct{ bsdDirHost }

func (obsdDirHost) Info() hostenv.SourceInfo {
	return hostenv.SourceInfo{GOOS: "openbsd", GOARCH: "amd64"}
}

// OpenBSD has no PAM: the Linux walk tried every file in /usr/lib as a
// folder (openbsd.yml's first fixture, O1).
func TestUnpackagedPAMOpenBSD(t *testing.T) {
	n := 0
	withHost(t, obsdDirHost{bsdDirHost{statHost{files: map[string]string{}}, &n}})
	if got := unpackagedPAM(); got != nil || n != 0 {
		t.Errorf("OpenBSD PAM: %v after %d folder reads", got, n)
	}
}
