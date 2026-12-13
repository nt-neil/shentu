package hostenv

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// OracleRepoURL is what an Oracle Linux repository on Oracle's public yum
// looks like once its variables are set: yum.oracle.com, or a regional
// mirror ($ociregion "-phx": yum-phx.oracle.com).
var OracleRepoURL = regexp.MustCompile(`^https://yum(-[a-z0-9]+)*\.oracle\.com/repo/OracleLinux/`)

var repoVar = regexp.MustCompile(`\$(\{\w+\}|\w+)`)

// OracleRepos reads the host's enabled yum repositories and returns the
// base URLs of those on Oracle's public yum, the release's base repository
// first ($basearch and $arch left for the caller to set). noSource says
// why Oracle's advisories cannot be told for the host ("" when they can):
// no such repository enabled (ULN, a local mirror), its base one not
// enabled, or an enabled repository's address naming a variable not set
// here (which repositories the host uses is then not known).
func OracleRepos(src Source, major string) (repos []string, noSource string) {
	vars := map[string]string{"releasever": major}
	for _, d := range []string{"/etc/yum/vars", "/etc/dnf/vars"} { // dnf's last: it wins
		names, err := src.ReadDir(d)
		if err != nil {
			continue // none set there
		}
		for _, n := range names {
			if b, err := src.ReadFile(d + "/" + n); err == nil {
				v, _, _ := strings.Cut(string(b), "\n")
				vars[n] = strings.TrimSpace(v)
			}
		}
	}
	const dir = "/etc/yum.repos.d"
	names, err := src.ReadDir(dir)
	if err != nil {
		return nil, dir + " (" + string(Classify(err)) + "): the repositories the host uses are not known"
	}
	var unset []string
	for _, n := range names {
		if !strings.HasSuffix(n, ".repo") {
			continue
		}
		b, err := src.ReadFile(dir + "/" + n)
		if err != nil {
			return nil, dir + "/" + n + " (" + string(Classify(err)) + "): the repositories the host uses are not known"
		}
		for _, r := range parseRepoFile(b) {
			if !r.enabled || r.baseurl == "" {
				continue
			}
			var missing []string
			u := repoVar.ReplaceAllStringFunc(r.baseurl, func(m string) string {
				k := strings.Trim(m[1:], "{}")
				if k == "basearch" || k == "arch" {
					return "$" + k
				}
				v, ok := vars[k]
				if !ok {
					missing = append(missing, m)
				}
				return v
			})
			if len(missing) > 0 {
				unset = append(unset, r.id+" ("+strings.Join(missing, ", ")+")")
				continue
			}
			if u = strings.TrimSuffix(u, "/") + "/"; OracleRepoURL.MatchString(u) && !slices.Contains(repos, u) {
				repos = append(repos, u)
			}
		}
	}
	if len(unset) > 0 {
		return nil, "the address of enabled repository " + strings.Join(unset, ", ") + " names a variable not set on the host: the repositories it uses are not known"
	}
	if len(repos) == 0 {
		return nil, "no enabled repository is on Oracle's public yum (yum.oracle.com): its advisories are not read for one elsewhere (ULN, a local mirror)"
	}
	want := "/OL" + major + "/baseos/latest/"
	if major == "7" {
		want = "/OL7/latest/"
	}
	for i, u := range repos {
		if strings.Contains(u, want) {
			repos[0], repos[i] = repos[i], repos[0]
			return repos, ""
		}
	}
	return nil, "Oracle's base repository (" + strings.Trim(path.Dir(want+"x"), "/") + ") is not enabled: its packages' advisories are not read"
}

type repoSection struct {
	id, baseurl string
	enabled     bool
}

// parseRepoFile reads a yum .repo file's sections: each one's first
// baseurl address, and whether it is enabled (yum's default: yes).
func parseRepoFile(b []byte) []repoSection {
	var out []repoSection
	var cur *repoSection
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "" || l[0] == '#' || l[0] == ';':
		case l[0] == '[' && strings.HasSuffix(l, "]"):
			out = append(out, repoSection{id: l[1 : len(l)-1], enabled: true})
			cur = &out[len(out)-1]
		case cur != nil:
			k, v, ok := strings.Cut(l, "=")
			if !ok {
				continue
			}
			v = strings.TrimSpace(v)
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "enabled":
				switch strings.ToLower(v) {
				case "0", "false", "no", "off":
					cur.enabled = false
				default:
					cur.enabled = true
				}
			case "baseurl":
				if f := strings.Fields(strings.ReplaceAll(v, ",", " ")); len(f) > 0 && cur.baseurl == "" {
					cur.baseurl = f[0]
				}
			}
		}
	}
	return out
}
