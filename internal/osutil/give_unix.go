//go:build !windows

package osutil

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"

	"golang.org/x/sys/unix"
)

// giveDepth bounds how deep GiveFiles goes into a folder.
const giveDepth = 8

// GiveFiles gives uid and gid what from owns in dir (from below 0: what
// anyone does), for root to call on a
// folder another account can write to while it runs: the entries of dir
// whose name known accepts (nil: all), and everything in the folders among them.
// Every step is by descriptor (openat, O_NOFOLLOW), so a link is never
// followed and a folder swapped for one leads nowhere. A file is not
// chowned: the account could make its name a hard link to someone else's
// file in between. It is copied into a new file (O_EXCL), which is given
// and renamed over it, its time kept: only an inode made here ever changes owner. A
// folder has no hard links and is given through its descriptor, after
// what is in it. Links, devices, files with more than one name and
// anything from does not own are left, and one gone by the time it is
// opened (a temporary file of a program still running) is passed over.
// given is what was, by path in dir: names the account chose, to be quoted
// where they are printed, as the errors' are.
func GiveFiles(dir string, known func(name string) bool, from, uid, gid int) (given []string, err error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", dir, err)
	}
	defer unix.Close(fd)
	g := giver{dir: dir, from: from, uid: uid, gid: gid}
	err = g.folder(fd, "", known, 0)
	return g.given, err
}

// giveListed runs between a name's stat and its open (tests).
var giveListed = func(string) {}

type giver struct {
	dir            string
	from, uid, gid int
	given          []string
}

func (g *giver) fail(op, rel string, err error) error {
	return fmt.Errorf("%s %q: %w", op, filepath.Join(g.dir, rel), err)
}

func (g *giver) folder(fd int, rel string, known func(string) bool, depth int) error {
	if depth > giveDepth {
		return g.fail("give", rel, errors.New("too many folders inside each other"))
	}
	lfd, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return g.fail("open", rel, err)
	}
	l := os.NewFile(uintptr(lfd), rel)
	names, err := l.Readdirnames(-1)
	l.Close()
	if err != nil {
		return g.fail("read", rel, err)
	}
	sort.Strings(names)
	for _, name := range names {
		if known != nil && !known(name) {
			continue
		}
		p := path.Join(rel, name)
		var st unix.Stat_t
		if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if err == unix.ENOENT {
				continue
			}
			return g.fail("stat", p, err)
		}
		giveListed(p)
		switch uint32(st.Mode) & unix.S_IFMT {
		case unix.S_IFDIR:
			err = g.sub(fd, name, p, depth)
		case unix.S_IFREG:
			err = g.file(fd, name, p)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (g *giver) sub(fd int, name, p string, depth int) error {
	sfd, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == unix.ENOENT {
		return nil
	}
	if err != nil {
		return g.fail("open", p, err)
	}
	defer unix.Close(sfd)
	if err := g.folder(sfd, p, nil, depth+1); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstat(sfd, &st); err != nil {
		return g.fail("stat", p, err)
	}
	if g.from >= 0 && int(st.Uid) != g.from {
		return nil
	}
	if err := unix.Fchown(sfd, g.uid, g.gid); err != nil {
		return g.fail("chown", p, err)
	}
	g.given = append(g.given, p)
	return nil
}

func (g *giver) file(fd int, name, p string) (err error) {
	sfd, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err == unix.ENOENT {
		return nil
	}
	if err != nil {
		return g.fail("open", p, err)
	}
	src := os.NewFile(uintptr(sfd), p)
	defer src.Close()
	var st unix.Stat_t
	if err := unix.Fstat(sfd, &st); err != nil {
		return g.fail("stat", p, err)
	}
	fi, err := src.Stat()
	if err != nil {
		return g.fail("stat", p, err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG || g.from >= 0 && int(st.Uid) != g.from || uint64(st.Nlink) != 1 {
		return nil
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	tmp := name + ".give-" + hex.EncodeToString(b)
	dfd, err := unix.Openat(fd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return g.fail("create", p, err)
	}
	dst := os.NewFile(uintptr(dfd), p)
	_, err = io.Copy(dst, src)
	if err == nil {
		err = dst.Sync()
	}
	if err == nil {
		tv := unix.NsecToTimeval(fi.ModTime().UnixNano())
		err = unix.Futimes(dfd, []unix.Timeval{tv, tv}) // some caches go by it
	}
	if err == nil {
		err = unix.Fchown(dfd, g.uid, g.gid)
	}
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = unix.Renameat(fd, tmp, fd, name)
	}
	if err != nil {
		unix.Unlinkat(fd, tmp, 0)
		return g.fail("give", p, err)
	}
	g.given = append(g.given, p)
	return nil
}
