package tools

import (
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

// rhel7Host is a RHEL 7.9 host of product variant ("" leaves VARIANT_ID
// out): openssl, bash and the kernel. rpm's module query is not answered:
// RHEL 7 has none, and asking would be said as a gap.
func rhel7Host(variant string) dirHost {
	osr := "NAME=\"Red Hat Enterprise Linux Server\"\nVERSION=\"7.9 (Maipo)\"\nID=\"rhel\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"7.9\"\n"
	if variant != "" {
		osr += "VARIANT_ID=\"" + variant + "\"\n"
	}
	return dirHost{scriptHost{memHost: memHost{"/etc/os-release": osr}, cmds: map[string]hostenv.CmdResult{
		strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", hostenv.RpmQueryFormat}, " "): {Stdout: []byte(
			"openssl\t1:1.0.2k-25.el7_9\tx86_64\n" +
				"bash\t0:4.2.46-35.el7_9\tx86_64\n" +
				"kernel\t0:3.10.0-1160.119.1.el7\tx86_64\n")},
		strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", rpmSourceQF}, " "): {Stdout: []byte(
			"openssl\tx86_64\topenssl-1.0.2k-25.el7_9.src.rpm\n" +
				"bash\tx86_64\tbash-4.2.46-35.el7_9.src.rpm\n" +
				"kernel\tx86_64\tkernel-3.10.0-1160.119.1.el7.src.rpm\n")},
	}}}
}

// rhel7Hits: made-up advisories by package and ecosystem. RHSA-2098:0001 is
// in both the product's and ELS's; 0101 and 0102 are ELS's only.
var rhel7Hits = map[string][]string{
	"openssl@Red Hat:enterprise_linux:7::server":      {"RHSA-2098:0001"},
	"openssl@Red Hat:enterprise_linux:7::workstation": {"RHSA-2098:0001"},
	"openssl@" + hostenv.RHELELS7:                     {"RHSA-2098:0001", "RHSA-2098:0101"},
	"bash@" + hostenv.RHELELS7:                        {"RHSA-2098:0102"},
	"kernel@Red Hat:enterprise_linux:7::server":       {"RHSA-2098:0003"},
}

var rhel7Fixed = map[string][2]string{ // advisory -> package, fixed
	"RHSA-2098:0001": {"openssl", "1:1.0.2k-26.el7_9"},
	"RHSA-2098:0101": {"openssl", "1:1.0.2k-26.el7_9.3"},
	"RHSA-2098:0102": {"bash", "0:4.2.46-36.el7_9"},
	"RHSA-2098:0003": {"kernel", "0:3.10.0-1160.120.1.el7"},
}

// rhel7OSV answers as OSV does; failELS fails every query that asks ELS's
// ecosystem.
type rhel7OSV struct {
	mu      *sync.Mutex
	asked   *[]string
	failELS bool
}

func (o rhel7OSV) RoundTrip(r *http.Request) (*http.Response, error) {
	body, code := `{}`, 200
	switch {
	case strings.HasSuffix(r.URL.Path, "/querybatch"):
		var q struct {
			Queries []struct {
				Package struct{ Name, Ecosystem string } `json:"package"`
			} `json:"queries"`
		}
		json.NewDecoder(r.Body).Decode(&q)
		res := make([]map[string]any, len(q.Queries))
		o.mu.Lock()
		for i, x := range q.Queries {
			*o.asked = append(*o.asked, x.Package.Name+"@"+x.Package.Ecosystem)
			if o.failELS && x.Package.Ecosystem == hostenv.RHELELS7 {
				code = 503
			}
			var v []map[string]string
			for _, id := range rhel7Hits[x.Package.Name+"@"+x.Package.Ecosystem] {
				v = append(v, map[string]string{"id": id})
			}
			res[i] = map[string]any{"vulns": v}
		}
		o.mu.Unlock()
		b, _ := json.Marshal(map[string]any{"results": res})
		body = string(b)
		if code != 200 {
			body = `{"code":14,"message":"unavailable"}`
		}
	case strings.Contains(r.URL.Path, "/vulns/"):
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		f, ok := rhel7Fixed[id]
		if !ok {
			body, code = `{"code":5,"message":"Bug not found."}`, 404
			break
		}
		var aff []map[string]any
		for k, ids := range rhel7Hits {
			if slices.Contains(ids, id) && strings.HasPrefix(k, f[0]+"@") {
				aff = append(aff, map[string]any{"package": map[string]string{"name": f[0], "ecosystem": strings.TrimPrefix(k, f[0]+"@")},
					"ranges": []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": f[1]}}}}})
			}
		}
		b, _ := json.Marshal(map[string]any{"summary": "Red Hat Security Advisory: " + f[0] + " security update", "upstream": []string{"CVE-2098-0001"}, "affected": aff})
		body = string(b)
	case strings.Contains(r.URL.Host, "kev.example.test"):
		body = `{"vulnerabilities":[]}`
	}
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func rhel7Run(t *testing.T, h dirHost, failELS bool) (map[string]any, []string, error) {
	t.Helper()
	old := kevURL
	kevURL = "https://kev.example.test/kev.json"
	t.Cleanup(func() { kevURL = old })
	var asked []string
	withHost(t, h)
	out, err := PackageVulns(context.Background(), &http.Client{Transport: rhel7OSV{mu: &sync.Mutex{}, asked: &asked, failELS: failELS}}, "")
	return out, asked, err
}

// RHEL 7: the product's advisories and ELS's are asked; an advisory found
// in ELS's only is said to have its fix there; the end of maintenance is
// said with ELS named; no module query is made (no gap said for it).
func TestPackageVulnsRHEL7(t *testing.T) {
	out, asked, err := rhel7Run(t, rhel7Host("server"), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"openssl@Red Hat:enterprise_linux:7::server", "openssl@" + hostenv.RHELELS7, "bash@" + hostenv.RHELELS7} {
		if !slices.Contains(asked, want) {
			t.Errorf("not asked: %s (asked %v)", want, asked)
		}
	}
	if n, _ := out["total_vulns"].(int); n != 4 {
		t.Errorf("total_vulns = %v, want 4 (0001 once though in both)", out["total_vulns"])
	}
	if got, _ := out["fix_only_extended_support"].([]string); !slices.Equal(got, []string{"RHSA-2098:0101", "RHSA-2098:0102"}) {
		t.Errorf("fix_only_extended_support = %v, want 0101 and 0102", out["fix_only_extended_support"])
	}
	e, ok := out["end_of_support"].(EndOfSupport)
	if !ok || e.Ended != "2024-06-30" || e.Extended == "" {
		t.Errorf("end_of_support = %+v, want RHEL 7's with ELS", out["end_of_support"])
	}
	if n, _ := out["end_of_support_note"].(string); !strings.Contains(n, "Extended Life Cycle Support") {
		t.Errorf("end_of_support_note = %q, want ELS named", n)
	}
	if p, _ := out["partial"].(string); strings.Contains(p, "module") {
		t.Errorf("partial = %q: RHEL 7 has no module streams to read", p)
	}
	if out["upgrade_command"] != "yum update --security" {
		t.Errorf("upgrade_command = %v", out["upgrade_command"])
	}
}

// ELS's query failing fails the check (not checked, never "none found").
func TestPackageVulnsRHEL7ELSFails(t *testing.T) {
	out, _, err := rhel7Run(t, rhel7Host("server"), true)
	if err == nil {
		t.Fatalf("ELS's query failed but the check passed: %v", out)
	}
}

// The product's advisories by VARIANT_ID; none read: Server's, said.
func TestPackageVulnsRHEL7Variant(t *testing.T) {
	_, asked, err := rhel7Run(t, rhel7Host("workstation"), false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(asked, "openssl@Red Hat:enterprise_linux:7::workstation") || slices.Contains(asked, "openssl@Red Hat:enterprise_linux:7::server") {
		t.Errorf("workstation: asked %v", asked)
	}
	out, asked, err := rhel7Run(t, rhel7Host(""), false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(asked, "openssl@Red Hat:enterprise_linux:7::server") {
		t.Errorf("no VARIANT_ID: asked %v, want Server's", asked)
	}
	if n, _ := out["ecosystems_note"].(string); !strings.Contains(n, "Server's") {
		t.Errorf("ecosystems_note = %q, want the fallback said", n)
	}
}

// CentOS 7: still no source of advisories, its end of support said.
func TestPackageVulnsCentOS7EOL(t *testing.T) {
	withHost(t, memHost{"/etc/os-release": "NAME=\"CentOS Linux\"\nVERSION=\"7 (Core)\"\nID=\"centos\"\nVERSION_ID=\"7\"\n"})
	_, err := PackageVulns(context.Background(), &http.Client{Transport: rhel7OSV{mu: &sync.Mutex{}, asked: &[]string{}}}, "")
	if err == nil || !strings.Contains(err.Error(), "cannot tell") || !strings.Contains(err.Error(), "CentOS Linux 7 ended all support on 2024-06-30") {
		t.Errorf("err = %v, want cannot tell with CentOS 7's end", err)
	}
}

// The end of RHEL 7 by its major version (every 7.x), others as before.
func TestEndOfSupportMajor(t *testing.T) {
	for _, c := range []struct {
		id, ver, want string
	}{
		{"rhel", "7.0", "Red Hat Enterprise Linux 7"}, {"rhel", "7.9", "Red Hat Enterprise Linux 7"},
		{"centos", "7", "CentOS Linux 7"}, {"rhel", "8.10", ""}, {"rhel", "9.4", ""},
		{"debian", "11", "Debian 11"}, {"debian", "11.5", ""}, {"ubuntu", "20.04", "Ubuntu 20.04 LTS"},
	} {
		e := endOfSupportFor(map[string]string{"ID": c.id, "VERSION_ID": c.ver})
		got := ""
		if e != nil {
			got = e.Release
		}
		if got != c.want {
			t.Errorf("%s %s: %q, want %q", c.id, c.ver, got, c.want)
		}
	}
}

// An advisory whose record is not read is kept and said, without module
// streams named: RHEL 7 has none.
func TestPackageVulnsRHEL7RecordUnread(t *testing.T) {
	f := rhel7Fixed["RHSA-2098:0101"]
	delete(rhel7Fixed, "RHSA-2098:0101")
	t.Cleanup(func() { rhel7Fixed["RHSA-2098:0101"] = f })
	out, _, err := rhel7Run(t, rhel7Host("server"), false)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := out["partial"].(string)
	if !strings.Contains(p, "1 Red Hat advisories kept without telling whether they apply to the installed package") || strings.Contains(p, "module") {
		t.Errorf("partial = %q, want the unread record said without module streams", p)
	}
}
