package tools

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// olRepoFile is Oracle's own repository file for release major (as
// oraclelinux-release-el9 ships it): base and appstream (OL7: latest)
// and UEK enabled, an update's frozen base not.
func olRepoFile(major string) string {
	if major == "7" {
		return "[ol7_latest]\nname=Oracle Linux 7 Latest\nbaseurl=https://yum$ociregion.$ocidomain/repo/OracleLinux/OL7/latest/$basearch/\ngpgcheck=1\nenabled=1\n\n" +
			"[ol7_UEKR6]\nbaseurl=https://yum$ociregion.$ocidomain/repo/OracleLinux/OL7/UEKR6/$basearch/\nenabled=1\n"
	}
	return "[ol" + major + "_baseos_latest]\nbaseurl=https://yum$ociregion.$ocidomain/repo/OracleLinux/OL" + major + "/baseos/latest/$basearch/\nenabled=1\n\n" +
		"[ol" + major + "_appstream]\nbaseurl=https://yum$ociregion.$ocidomain/repo/OracleLinux/OL" + major + "/appstream/$basearch/\nenabled=1\n\n" +
		"[ol" + major + "_u0_baseos_base]\nbaseurl=https://yum$ociregion.$ocidomain/repo/OracleLinux/OL" + major + "/0/baseos/base/$basearch/\nenabled=0\n\n" +
		"[ol" + major + "_UEKR7]\nbaseurl=https://yum$ociregion.$ocidomain/repo/OracleLinux/OL" + major + "/UEKR7/$basearch/\nenabled=1\n"
}

// olHost is an Oracle Linux host of version ver with repository files
// repos (name -> content): openssl, and nodejs from the nodejs:18 module
// stream (OL8 on).
func olHost(ver string, repos map[string]string) dirHost {
	major, _, _ := strings.Cut(ver, ".")
	files := memHost{
		"/etc/os-release":         "NAME=\"Oracle Linux Server\"\nID=\"ol\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"" + ver + "\"\n",
		"/etc/dnf/vars/ociregion": "\n",
		"/etc/dnf/vars/ocidomain": "oracle.com\n",
	}
	for n, c := range repos {
		files["/etc/yum.repos.d/"+n] = c
	}
	el := ".el" + major
	return dirHost{scriptHost{memHost: files, cmds: map[string]hostenv.CmdResult{
		strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", hostenv.RpmQueryFormat}, " "): {Stdout: []byte(
			"openssl\t1:3.0.7-25" + el + "\tx86_64\n" +
				"nodejs\t1:18.0.0-1.module+" + el + ".0+1+abc\tx86_64\n")},
		strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", rpmSourceQF}, " "): {Stdout: []byte(
			"openssl\tx86_64\topenssl-3.0.7-25" + el + ".src.rpm\n" +
				"nodejs\tx86_64\tnodejs-18.0.0-1.module+" + el + ".0+1+abc.src.rpm\n")},
		strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", hostenv.RpmModuleFormat}, " "): {Stdout: []byte(
			"openssl\tx86_64\t(none)\n" +
				"nodejs\tx86_64\tnodejs:18:" + major + "000020240101:abc\n")},
	}}}
}

// olUpdateinfo: openssl's fix (ELSA-2099-0001); nodejs's in the nodejs:18
// stream (ELSA-2099-0002, which also fixes nodejs:20) and in the nodejs:20
// stream alone (ELSA-2099-0003), and a plain nodejs build's
// (ELSA-2099-0004): only the first two are the host's.
func olUpdateinfo(major string) string {
	el := ".el" + major
	return `<?xml version="1.0" ?><updates>
<update type="security"><id>ELSA-2099-0001</id><severity>Important</severity><references><reference id="CVE-2099-0001" type="cve"/></references>
<pkglist><collection><package name="openssl" version="3.0.7" release="30` + el + `" epoch="1" arch="x86_64"/></collection></pkglist></update>
<update type="security"><id>ELSA-2099-0002</id><pkglist>
<collection><module name="nodejs" stream="20" version="1" context="abc" arch="x86_64"/><package name="nodejs" version="20.9.0" release="1.module+` + el + `.0+2+abc" epoch="1" arch="x86_64"/></collection>
<collection><module name="nodejs" stream="18" version="1" context="abc" arch="x86_64"/><package name="nodejs" version="18.20.0" release="1.module+` + el + `.0+2+abc" epoch="1" arch="x86_64"/></collection>
</pkglist></update>
<update type="security"><id>ELSA-2099-0003</id><pkglist><collection><module name="nodejs" stream="20" version="1" context="abc" arch="x86_64"/><package name="nodejs" version="20.10.0" release="1.module+` + el + `.0+3+abc" epoch="1" arch="x86_64"/></collection></pkglist></update>
<update type="security"><id>ELSA-2099-0004</id><pkglist><collection><package name="nodejs" version="22.0.0" release="1` + el + `" epoch="1" arch="x86_64"/></collection></pkglist></update>
</updates>`
}

// olYum answers as yum.oracle.com does: every repository has updateinfo
// (the same advisories), but those named in missing are 404.
type olYum struct {
	mu      *sync.Mutex
	asked   *[]string
	major   string
	missing []string
}

func (o olYum) RoundTrip(r *http.Request) (*http.Response, error) {
	o.mu.Lock()
	*o.asked = append(*o.asked, r.URL.String())
	o.mu.Unlock()
	body, code := "", 200
	_, repo, _ := strings.Cut(r.URL.Path, "/repo/OracleLinux/")
	switch {
	case strings.Contains(r.URL.Host, "kev.example.test"):
		body = `{"vulnerabilities":[]}`
	case !strings.HasSuffix(r.URL.Host, "oracle.com") || slices.ContainsFunc(o.missing, func(m string) bool { return strings.HasPrefix(repo, m) }):
		body, code = "not found", 404
	case strings.HasSuffix(r.URL.Path, "/repodata/repomd.xml"):
		body = `<repomd><data type="updateinfo"><location href="repodata/abc-updateinfo.xml.gz"/></data></repomd>`
	case strings.HasSuffix(r.URL.Path, "/repodata/abc-updateinfo.xml.gz"):
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		zw.Write([]byte(olUpdateinfo(o.major)))
		zw.Close()
		body = b.String()
	default:
		body, code = "not found", 404
	}
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func olRun(t *testing.T, h dirHost, major string, missing ...string) (map[string]any, []string, error) {
	t.Helper()
	oldK, oldC := kevURL, alasCacheDir
	kevURL = "https://kev.example.test/kev.json"
	cache := t.TempDir()
	alasCacheDir = func() string { return cache }
	t.Cleanup(func() { kevURL, alasCacheDir = oldK, oldC })
	var asked []string
	withHost(t, h)
	out, err := PackageVulns(context.Background(), &http.Client{Transport: olYum{mu: &sync.Mutex{}, asked: &asked, major: major, missing: missing}}, "")
	return out, asked, err
}

// Oracle Linux 9: its enabled repositories on Oracle's yum are read (the
// disabled one not); openssl's fix counts, and nodejs from the nodejs:18
// stream counts its own stream's fix only. A repository that fails other
// than the base one is said, the rest still checked.
func TestPackageVulnsOracleLinux9(t *testing.T) {
	out, asked, err := olRun(t, olHost("9.5", map[string]string{"oracle-linux-ol9.repo": olRepoFile("9")}), "9", "OL9/UEKR7/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	s := string(b)
	for _, want := range []string{`"ecosystem":"Oracle Linux 9"`, `"upgrade_command":"dnf upgrade --security"`, `ELSA-2099-0001`, `ELSA-2099-0002`, `"total_vulns":2`, `repository OL9/UEKR7`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in %s", want, s)
		}
	}
	for _, not := range []string{`ELSA-2099-0003`, `ELSA-2099-0004`, `public_fixes_ended`} {
		if strings.Contains(s, not) {
			t.Errorf("%s in %s", not, s)
		}
	}
	for _, u := range asked {
		if strings.Contains(u, "/0/baseos/base/") {
			t.Errorf("a disabled repository read: %s", u)
		}
	}
	if !slices.ContainsFunc(asked, func(u string) bool {
		return strings.HasPrefix(u, "https://yum.oracle.com/repo/OracleLinux/OL9/appstream/")
	}) {
		t.Errorf("appstream not read: %v", asked)
	}
}

// The base repository failing fails the check: never a short "nothing".
func TestPackageVulnsOracleLinuxBaseFails(t *testing.T) {
	out, _, err := olRun(t, olHost("9.5", map[string]string{"oracle-linux-ol9.repo": olRepoFile("9")}), "9", "OL9/baseos/latest/")
	if err == nil || !strings.Contains(err.Error(), "Oracle Linux security advisories (ELSA)") {
		t.Fatalf("base repository failed but: %v %v", err, out)
	}
}

// Advisories not read from Oracle's yum are "cannot tell", never none
// found: no enabled repository there (ULN, a local mirror), an address
// naming a variable not set, or the base repository not enabled. Nothing
// is fetched.
func TestPackageVulnsOracleLinuxNoSource(t *testing.T) {
	for _, c := range []struct {
		name, repo, want string
	}{
		{"uln", "[ol9_uln]\nbaseurl=https://mirror.example.internal/OL9/baseos/x86_64/\nenabled=1\n" + strings.ReplaceAll(olRepoFile("9"), "enabled=1", "enabled=0"), "no enabled repository is on Oracle's public yum"},
		{"unset", olRepoFile("9") + "\n[local]\nbaseurl=https://$mirrorhost/ol9/\nenabled=1\n", "names a variable not set on the host"},
		{"nobase", "[ol9_appstream]\nbaseurl=https://yum.oracle.com/repo/OracleLinux/OL9/appstream/$basearch/\n", "base repository (OL9/baseos/latest) is not enabled"},
	} {
		out, asked, err := olRun(t, olHost("9.5", map[string]string{"x.repo": c.repo}), "9")
		if err == nil || !strings.HasPrefix(err.Error(), "cannot tell: Oracle Linux 9's advisories are not read: ") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v %v", c.name, err, out)
		}
		for _, u := range asked {
			if !strings.Contains(u, "kev.example.test") {
				t.Errorf("%s: fetched %s", c.name, u)
			}
		}
	}
}

// Oracle Linux 7 only: its public advisories stopped, said so; OL8, OL9,
// OL10 and RHEL 7 never.
func TestPackageVulnsOracleLinux7Ended(t *testing.T) {
	for _, v := range []string{"7.9", "8.10", "9.5", "10.0"} {
		major, _, _ := strings.Cut(v, ".")
		out, _, err := olRun(t, olHost(v, map[string]string{"oracle-linux.repo": olRepoFile(major)}), major)
		if err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		_, ended := out["public_fixes_ended"]
		if ended != (major == "7") {
			t.Errorf("Oracle Linux %s: public_fixes_ended %v", v, ended)
		}
		if major == "7" && (out["upgrade_command"] != "yum update --security" || out["ecosystem"] != "Oracle Linux 7") {
			t.Errorf("Oracle Linux 7: %v", out)
		}
	}
	out, _, err := rhel7Run(t, rhel7Host("server"), false)
	if _, ended := out["public_fixes_ended"]; err != nil || ended {
		t.Errorf("RHEL 7: %v %v", err, out)
	}
}

// A regional mirror ($ociregion set) is Oracle's yum too; repository
// variables come from dnf's vars over yum's, and the base one is first.
func TestOracleRepos(t *testing.T) {
	h := olHost("9.5", map[string]string{"a.repo": "[ol9_UEKR7]\nbaseurl=https://yum$ociregion.$ocidomain/repo/OracleLinux/OL9/UEKR7/$basearch/\n\n" + olRepoFile("9")})
	h.memHost["/etc/yum/vars/ociregion"] = "-ignored\n"
	h.memHost["/etc/dnf/vars/ociregion"] = "-phx\n"
	repos, why := hostenv.OracleRepos(h, "9")
	want := []string{"https://yum-phx.oracle.com/repo/OracleLinux/OL9/baseos/latest/$basearch/", "https://yum-phx.oracle.com/repo/OracleLinux/OL9/UEKR7/$basearch/",
		"https://yum-phx.oracle.com/repo/OracleLinux/OL9/appstream/$basearch/"} // UEKR7 named twice, read once
	if why != "" || !slices.Equal(repos, want) {
		t.Errorf("repos %q, %q", repos, why)
	}
	// Not Oracle's: a look-alike host.
	h = olHost("9.5", map[string]string{"a.repo": "[x]\nbaseurl=https://yum.oracle.com.example.net/repo/OracleLinux/OL9/baseos/latest/x86_64/\n"})
	if _, why := hostenv.OracleRepos(h, "9"); !strings.Contains(why, "no enabled repository is on Oracle's public yum") {
		t.Errorf("look-alike host: %q", why)
	}
}
