package tools

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// S-387-3: the nginx log folder of an older Debian host. Made root:adm
// (the package's layout since 2016) every log in it is read, root's or
// www-data's. Owned by www-data (an upgraded or hand-made host) a
// www-data log is read and a root one is refused, since www-data could
// have moved a root file there; the error names both owners and the fix.
func TestLogSearchOwnedOldDebianFolder(t *testing.T) {
	const dir = "/var/log/nginx"
	one := uint64(1)
	gid := 4 // adm
	host := func(dirUID int) statHost {
		d := hostenv.FileStat{Mode: fs.ModeDir | 0o755}
		w := d
		w.UID, w.GID = dirUID, &gid
		return statHost{files: map[string]string{dir + "/access.log": "x"}, stat: map[string]hostenv.FileStat{
			"/": d, "/var": d, "/var/log": d, dir: w,
		}}
	}
	file := func(uid int) hostenv.FileStat { return hostenv.FileStat{Mode: 0o640, UID: uid, GID: &gid, NLink: &one} }
	for _, c := range []struct {
		name         string
		dirUID, file int
		want         string // "" read; else a part of the error
	}{
		{"root:adm folder, www-data log", 0, 33, ""},
		{"root:adm folder, root log", 0, 0, ""},
		{"www-data folder, www-data log", 33, 33, ""},
		{"www-data folder, root log", 33, 0, "owned by uid 0, in /var/log/nginx owned by uid 33"},
		{"www-data folder, another user's log", 33, 1000, "chown root /var/log/nginx"},
	} {
		err := logSearchOwned(host(c.dirUID), dir+"/access.log", file(c.file))
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}

	// A folder above the log not root's, the log folder itself root's.
	h := host(0)
	st := h.stat["/var"]
	st.UID = 1000
	h.stat["/var"] = st
	if err := logSearchOwned(h, dir+"/access.log", file(0)); err == nil || !strings.Contains(err.Error(), "a folder above /var/log/nginx is not root's") {
		t.Errorf("a user's folder above: %v", err)
	}
}
