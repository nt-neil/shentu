package tools

// Amazon Linux's security advisories (ALAS): OSV does not carry them, so
// the repository's updateinfo.xml is read, streamed, and each advisory that
// fixes an installed package at a newer version than the one installed
// counts. The repository is public (cdn.amazonlinux.com), outside AWS too.

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nt-neil/shentu/hostenv"
	"github.com/nt-neil/shentu/internal/netfail"
)

type alasHit struct {
	Package string   `json:"package"`
	Version string   `json:"version"`
	IDs     []string `json:"ids"`
}

// errCacheDropped marks an updateinfo failure that came from a damaged
// cached copy, now dropped: the next run fetches it again; the server was
// not at fault.
var errCacheDropped = errors.New("cached copy dropped, fetched again next time")

var (
	// updateinfoData is repomd's entry for updateinfo: the file's location
	// and the sha256 of the file as served (compressed) are both taken from
	// it, so they cannot come from two entries.
	updateinfoData   = regexp.MustCompile(`(?s)<data type="updateinfo">.*?</data>`)
	updateinfoHref   = regexp.MustCompile(`<location href="([^"]+)"`)
	updateinfoSHA256 = regexp.MustCompile(`<checksum type="sha256">([0-9a-fA-F]{64})</checksum>`)
	updateinfoSHA1   = regexp.MustCompile(`<checksum type="sha1?">([0-9a-fA-F]{40})</checksum>`) // Oracle Linux 7's repomd gives sha1 only
)

// alasMirrorList is hostenv.ALASMirrorList (and alasExtrasMirrorList the
// extras one), and mirrorPrefixes what a mirror they name may start with;
// tests point them at a fake repository.
var (
	alasMirrorList       = hostenv.ALASMirrorList
	alasExtrasMirrorList = hostenv.ALASExtrasMirrorList
	mirrorPrefixes       = []string{"https://cdn.amazonlinux.com/"}
)

// alasCacheDir keeps downloaded updateinfo between runs: the state
// directory when the service can write it, else the user's cache.
var alasCacheDir = func() string {
	if info, err := os.Stat("/var/lib/shentu"); err == nil && info.IsDir() && os.Geteuid() == 0 {
		return "/var/lib/shentu"
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "shentu")
	}
	return ""
}

// alasAffected returns the installed packages with security fixes pending,
// and the advisories by id. It reads the release's core repository and,
// on Amazon Linux 2, each amazon-linux-extras topic enabled (kernel-5.10,
// php8.2). Every installed version of a name counts (several kernels), and
// a fix counts for the architecture it was built for.
//
// A topic that fails (a 404, a bad checksum) leaves the core and the other
// topics checked: it is named in failed with why, and the answer is
// partial. A core that fails is an error.
func alasAffected(ctx context.Context, hc *http.Client, feed hostenv.PatchFeed, arch string, items []hostenv.Package) (hits []alasHit, advisories map[string]hostenv.Advisory, failed []string, err error) {
	pruneALASTemp()
	var mirrors []string // mirror lists; Oracle Linux: its repositories themselves
	switch {
	case feed.Kind == "elsa":
		for _, u := range feed.Repos {
			if !hostenv.OracleRepoURL.MatchString(u) {
				return nil, nil, nil, errors.New("not a repository on Oracle's yum: " + u)
			}
			mirrors = append(mirrors, strings.NewReplacer("$basearch", arch, "$arch", arch).Replace(u))
		}
		if len(mirrors) == 0 {
			return nil, nil, nil, errors.New("no repository on Oracle's yum to read")
		}
	default:
		mirrors = []string{alasMirrorList(feed.Release, arch)}
		if feed.Release == "2" {
			for _, topic := range feed.Repos {
				if u := alasExtrasMirrorList(topic, arch); u != "" {
					mirrors = append(mirrors, u)
				}
			}
		}
	}
	installed := map[string][]hostenv.Package{}
	names := map[string]bool{}
	for _, p := range items {
		installed[p.Name], names[p.Name] = append(installed[p.Name], p), true
	}
	advs := map[string]hostenv.Advisory{}
	byKey := map[string]*alasHit{} // name and version
	used := map[string]bool{}
	for i, ml := range mirrors {
		r, cached, err := updateinfo(ctx, hc, ml, feed.Kind == "elsa")
		if err != nil {
			if i == 0 {
				return nil, nil, nil, err
			}
			failed = append(failed, repoOf(feed, ml)+": "+err.Error())
			continue
		}
		used[cached] = true
		// This repository's hits are kept apart until its updateinfo is
		// read whole and matched its checksum (N-496-2): one failing at
		// its end adds none.
		type hit struct {
			name, version string
			adv           hostenv.Advisory
		}
		var hits []hit
		err = hostenv.ScanUpdateInfo(r, names, func(a hostenv.Advisory) {
			for name := range a.Names() {
				for _, p := range installed[name] {
					fixed, ok := a.FixedArch[hostenv.FixedKey(name, p.Arch)]
					if !ok {
						fixed, ok = a.FixedArch[hostenv.FixedKey(name, "noarch")]
					}
					if !ok && p.Arch == "" {
						fixed, ok = a.Fixed[name], true
					}
					if p.Module != "" { // from a module: its own stream's fix only
						fixed, ok = a.FixedModule[hostenv.FixedKey(name, p.Arch)+"\x00"+p.Module]
						if !ok {
							fixed, ok = a.FixedModule[hostenv.FixedKey(name, "noarch")+"\x00"+p.Module]
						}
					}
					if !ok || hostenv.CompareEVR(p.Version, fixed) >= 0 {
						continue
					}
					hits = append(hits, hit{name, p.Version, a})
				}
			}
		})
		r.Close()
		if err != nil && cached != "" {
			// Unreadable as cached: without a checksum in repomd (or a file
			// damaged after the check) it would fail the same way every run.
			os.Remove(cached)
			delete(used, cached)
			err = fmt.Errorf("%w (%w)", err, errCacheDropped)
		}
		if err != nil && i == 0 {
			return nil, nil, nil, fmt.Errorf("updateinfo: %w", err)
		}
		if err != nil {
			failed = append(failed, repoOf(feed, ml)+": updateinfo: "+err.Error())
			continue
		}
		for _, x := range hits {
			advs[x.adv.ID] = x.adv
			k := x.name + "\x00" + x.version
			h := byKey[k]
			if h == nil {
				h = &alasHit{Package: x.name, Version: x.version}
				byKey[k] = h
			}
			if !slices.Contains(h.IDs, x.adv.ID) {
				h.IDs = append(h.IDs, x.adv.ID)
			}
		}
	}
	pruneALASCache(used)
	var out []alasHit
	for _, h := range byKey {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		return hostenv.CompareEVR(out[i].Version, out[j].Version) < 0
	})
	return out, advs, failed, nil
}

// repoOf names the repository ml is: Oracle's by its path on the yum
// server (OL9/UEKR7/x86_64), else an amazon-linux-extras topic.
func repoOf(feed hostenv.PatchFeed, ml string) string {
	if feed.Kind == "elsa" {
		_, p, _ := strings.Cut(ml, "/repo/OracleLinux/")
		return "repository " + strings.TrimSuffix(p, "/")
	}
	return extrasTopicOf(ml, feed.Repos)
}

// extrasTopicOf names the topic whose mirror list ml is.
func extrasTopicOf(ml string, topics []string) string {
	for _, t := range topics {
		if strings.Contains(ml, "/"+t+"/") {
			return "extras topic " + t
		}
	}
	return "extras " + ml
}

// updateinfo opens a repository's updateinfo (unpacked), from the cache
// when it holds it: the file's name in repomd names its content (a hash),
// so the same address is the same file. cached is the cache file ("" none).
// direct: mirrorList is the repository itself (Oracle's), not a list.
func updateinfo(ctx context.Context, hc *http.Client, mirrorList string, direct bool) (io.ReadCloser, string, error) {
	base := mirrorList
	if !direct {
		var err error
		if base, err = httpFirstLine(ctx, hc, mirrorList); err != nil {
			return nil, "", fmt.Errorf("mirror list: %w", err)
		}
	}
	base = strings.TrimSuffix(base, "/") + "/"
	repomd, err := httpBody(ctx, hc, base+"repodata/repomd.xml", 1<<20)
	if err != nil {
		return nil, "", fmt.Errorf("repomd: %w", err)
	}
	d := updateinfoData.Find(repomd)
	m := updateinfoHref.FindSubmatch(d)
	if m == nil {
		return nil, "", errors.New("the repository lists no updateinfo")
	}
	want, algo := "", "sha256" // the checksum repomd gives (sha256, else sha1), when it gives one
	if c := updateinfoSHA256.FindSubmatch(d); c != nil {
		want = strings.ToLower(string(c[1]))
	} else if c := updateinfoSHA1.FindSubmatch(d); c != nil {
		want, algo = strings.ToLower(string(c[1])), "sha1"
	}
	if want == "" && direct { // Oracle's: never read unchecked (N-496-1)
		return nil, "", errors.New("repomd gives no sha256 or sha1 checksum for updateinfo: not read unchecked")
	}
	url := base + string(m[1])
	sum := sha256.Sum256([]byte(url))
	cached := ""
	var f io.ReadCloser
	if dir := alasCacheDir(); dir != "" {
		cached = filepath.Join(dir, "alas-"+hex.EncodeToString(sum[:8])+path.Ext(string(m[1])))
		if want != "" && fileSum(cached, algo) != want {
			os.Remove(cached) // cut short or damaged: fetched again below
		}
		if c, err := os.Open(cached); err == nil {
			f = c
		}
	}
	if f == nil {
		body, err := httpStream(ctx, hc, url)
		if err != nil {
			return nil, "", err
		}
		f = body
		if cached == "" && want != "" { // no cache: checked as it is read, a mismatch an error at its end
			f = &sumReader{ReadCloser: body, h: newSum(algo), want: want}
		}
		if cached != "" {
			saved, err := saveCache(cached, body)
			if err != nil {
				return nil, "", err
			}
			if want != "" && fileSum(cached, algo) != want {
				saved.Close()
				os.Remove(cached)
				return nil, "", errors.New("updateinfo does not match the checksum repomd gives")
			}
			f = saved
		}
	}
	if !strings.HasSuffix(string(m[1]), ".gz") {
		return f, cached, nil
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		if cached != "" {
			os.Remove(cached) // not gzip: damaged, fetched again next time
			err = fmt.Errorf("%w (%w)", err, errCacheDropped)
		}
		return nil, "", err
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(gz, 2<<30), f}, cached, nil
}

// fileSum is the hex digest (algo sha256 or sha1) of a file, "" when it
// cannot be read.
func fileSum(p, algo string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := newSum(algo)
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func newSum(algo string) hash.Hash {
	if algo == "sha1" {
		return sha1.New()
	}
	return sha256.New()
}

// sumReader hashes what is read and, at its end, gives an error in place
// of io.EOF when the digest is not want.
type sumReader struct {
	io.ReadCloser
	h    hash.Hash
	want string
}

func (r *sumReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.h.Write(p[:n])
	if err == io.EOF && hex.EncodeToString(r.h.Sum(nil)) != r.want {
		return n, errors.New("updateinfo does not match the checksum repomd gives")
	}
	return n, err
}

// saveCache writes body (at most 512 MiB) to path through a temporary file
// (mode 0600) and opens the result; body is closed.
func saveCache(path string, body io.ReadCloser) (io.ReadCloser, error) {
	defer body.Close()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".alas-")
	if err != nil {
		return nil, err
	}
	n, err := io.Copy(tmp, io.LimitReader(body, 512<<20+1))
	if err == nil && n > 512<<20 {
		err = errors.New("updateinfo over 512 MiB")
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return nil, err
	}
	return os.Open(path)
}

// pruneALASCache removes cached updateinfo no repository of this host
// names any more (each repository update gives a new file).
func pruneALASCache(used map[string]bool) {
	dir := alasCacheDir()
	if dir == "" {
		return
	}
	old, _ := filepath.Glob(filepath.Join(dir, "alas-*"))
	for _, f := range old {
		if !used[f] {
			os.Remove(f)
		}
	}
}

// pruneALASTemp removes downloads left half way by an earlier run (a
// temporary file older than an hour: none of this run's).
func pruneALASTemp() {
	dir := alasCacheDir()
	if dir == "" {
		return
	}
	tmps, _ := filepath.Glob(filepath.Join(dir, ".alas-*"))
	for _, f := range tmps {
		if st, err := os.Stat(f); err == nil && time.Since(st.ModTime()) > time.Hour {
			os.Remove(f)
		}
	}
}

func httpStream(ctx context.Context, hc *http.Client, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, netfail.Wrap(err)
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, fmt.Errorf("updateinfo: HTTP %d", resp.StatusCode)
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(netfail.Body(resp.Body), 512<<20), resp.Body}, nil
}

func httpFirstLine(ctx context.Context, hc *http.Client, url string) (string, error) {
	b, err := httpBody(ctx, hc, url, 64<<10)
	if err != nil {
		return "", err
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	if sc.Scan() {
		for _, p := range mirrorPrefixes {
			if strings.HasPrefix(sc.Text(), p) {
				return strings.TrimSpace(sc.Text()), nil
			}
		}
	}
	return "", errors.New("no https mirror in " + url)
}

func httpBody(ctx context.Context, hc *http.Client, url string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, netfail.Wrap(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(netfail.Body(resp.Body), max))
}
