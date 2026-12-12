package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// iisHost is a Windows Server read made in the test for the .NET Framework
// CVE: its build, services, IIS components, .NET 4 Release and installed KBs.
type iisHost struct {
	dnsHost
	reg    map[string]map[string]hostenv.RegValue // besides the version key
	regErr map[string]error
	kbs    []string
	kbsErr error
}

func (h iisHost) RegValues(key string) (map[string]hostenv.RegValue, error) {
	if err := h.regErr[key]; err != nil {
		return nil, err
	}
	if v, ok := h.reg[key]; ok {
		return v, nil
	}
	if strings.HasPrefix(key, hostenv.KeyCBSPackages+`\`) {
		return map[string]hostenv.RegValue{"CurrentState": {Type: "DWORD", Int: 0x70}}, nil
	}
	return h.dnsHost.RegValues(key)
}
func (h iisHost) RegSubkeys(key string) ([]string, error) {
	if key != hostenv.KeyCBSPackages {
		return nil, os.ErrNotExist
	}
	var out []string
	for _, kb := range h.kbs {
		out = append(out, "Package_for_"+kb+"~31bf3856ad364e35~amd64~~10.0.1.0")
	}
	return out, h.kbsErr
}

// netCVRF is a release with the .NET Framework rows MSRC lists for
// CVE-2026-142748 on Windows Server (2026-Dec CVRF, read 12-09: no OS row
// lists it), and an OS fix of another CVE so the OS comparison has each
// server named. later is a newer release: a .NET KB for 4.8.1 on Windows
// Server 2022 (another CVE).
func netCVRF(later bool) string {
	type fix struct{ product, kb, build string }
	fixes := []fix{
		{"Windows Server 2016", "5134786", "10.0.14393.9782"}, {"Windows Server 2019", "5134640", "10.0.17763.9623"},
		{"Windows Server 2022", "5133464", "10.0.20348.6016"}, {"Windows Server 2025", "5134635", "10.0.26100.34029"},
		{"Microsoft .NET Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2016", "5134786", "2.0.50727.8990 AND 4.7.4152.0"},
		{"Microsoft .NET Framework 4.8 on Windows Server 2016", "5137295", "4.8.4813.0"},
		{"Microsoft .NET Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2019", "5137290", "2.0.50727.9077 AND 4.7.4152.0"},
		{"Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2019", "5137289", "2.0.50727.9077 AND 4.8.4813.0"},
		{"Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2022", "5137287", "2.0.50727.9192 AND 4.8.4813.0"},
		{"Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022", "5137284", "2.0.50727.9192 AND 4.8.9366.0"},
		{"Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2025", "5137282", "2.0.50727.9192 AND 4.8.9366.0"},
	}
	cve, title, sev := "CVE-2026-142748", ".NET Framework Remote Code Execution Vulnerability", "Critical"
	if later {
		fixes = []fix{{"Windows Server 2022", "5139990", "10.0.20348.6100"}, {"Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022", "5139999", "4.8.9400.0"}}
		cve, title, sev = "CVE-2027-0001", "a later one", "Important"
	}
	var tree []any
	vuln := func(cve, title, sev string) map[string]any {
		return map[string]any{"CVE": cve, "Title": map[string]string{"Value": title}, "Threats": []any{}, "Remediations": []any{}, "sev": sev}
	}
	dotnet, osFix := vuln(cve, title, sev), vuln(cve+"-os", "an OS fix", "Important")
	for i, f := range fixes {
		id := fmt.Sprint(i + 1)
		tree = append(tree, map[string]string{"ProductID": id, "Value": f.product})
		v := dotnet
		if !strings.HasPrefix(f.product, "Microsoft ") {
			v = osFix
		}
		v["Threats"] = append(v["Threats"].([]any), map[string]any{"Type": 3, "Description": map[string]string{"Value": v["sev"].(string)}, "ProductID": []string{id}})
		v["Remediations"] = append(v["Remediations"].([]any), map[string]any{"Type": 2, "SubType": "Security Update", "Description": map[string]string{"Value": f.kb}, "ProductID": []string{id}, "FixedBuild": f.build})
	}
	delete(dotnet, "sev")
	delete(osFix, "sev")
	b, _ := json.Marshal(map[string]any{"ProductTree": map[string]any{"FullProductName": tree}, "Vulnerability": []any{osFix, dotnet}})
	return string(b)
}

func TestRoleCVEsDotNet(t *testing.T) {
	withLater := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/updates":
			if withLater {
				fmt.Fprint(w, `{"value":[{"ID":"2027-Jan","InitialReleaseDate":"2027-01-12T00:00:00Z"},{"ID":"2026-Dec","InitialReleaseDate":"2026-12-08T00:00:00Z"}]}`)
			} else {
				fmt.Fprint(w, `{"value":[{"ID":"2026-Dec","InitialReleaseDate":"2026-12-08T00:00:00Z"}]}`)
			}
		case "/cvrf/2026-Dec":
			fmt.Fprint(w, netCVRF(false))
		case "/cvrf/2027-Jan":
			fmt.Fprint(w, netCVRF(true))
		case "/kev":
			fmt.Fprint(w, `{"vulnerabilities":[]}`)
		case "/kev-listed":
			fmt.Fprint(w, `{"vulnerabilities":[{"cveID":"CVE-2026-142748","vulnerabilityName":"NET RCE","dateAdded":"2026-12-09","knownRansomwareCampaignUse":"Known"}]}`)
		case "/kev-loose": // the ID as CISA might one day write it: lower case, spaces around
			fmt.Fprint(w, `{"vulnerabilities":[{"cveID":" cve-2026-142748 ","vulnerabilityName":"NET RCE","dateAdded":"2026-12-09","knownRansomwareCampaignUse":"Known"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	oldAPI, oldKEV := msrcAPI, kevURL
	msrcAPI = srv.URL
	t.Cleanup(func() { msrcAPI, kevURL = oldAPI, oldKEV })

	iis := []hostenv.WinService{{Name: "W3SVC", State: "running"}}
	asp := map[string]hostenv.RegValue{"W3SVC": {Type: "DWORD", Int: 1}, "ASPNET45": {Type: "DWORD", Int: 1}}
	noAsp := map[string]hostenv.RegValue{"W3SVC": {Type: "DWORD", Int: 1}}
	asp35 := map[string]hostenv.RegValue{"W3SVC": {Type: "DWORD", Int: 1}, "ASPNET": {Type: "DWORD", Int: 1}}
	both := map[string]hostenv.RegValue{"W3SVC": {Type: "DWORD", Int: 1}, "ASPNET": {Type: "DWORD", Int: 1}, "ASPNET45": {Type: "DWORD", Int: 1}}
	rel := func(n uint64) map[string]hostenv.RegValue {
		return map[string]hostenv.RegValue{"Release": {Type: "DWORD", Int: n}}
	}
	const v481, v48, v472, v45 = 533325, 528449, 461814, 378389
	cases := []struct {
		name, build, ubr string
		svcs             []hostenv.WinService
		comp             map[string]hostenv.RegValue
		release          uint64
		kbs              []string
		later, kev       bool
		kevLoose         bool // with kev: the list's ID in lower case, spaced
		regErr           map[string]error
		kbsErr           error
		kb               string // the finding's KB, "" for none
		detail           string // in its evidence besides the service; "" for ASPNET45 = 1
		unchecked        string
		err              string
	}{
		{name: "2022 4.8.1 unfixed", build: "20348", ubr: "5870", svcs: iis, comp: asp, release: v481, kbs: []string{"KB5127693"}, kb: "KB5137284"},
		{name: "2022 4.8.1 fixed", build: "20348", ubr: "5870", svcs: iis, comp: asp, release: v481, kbs: []string{"KB5127693", "KB5137284"}},
		{name: "2022 4.8.1 a later release's KB", build: "20348", ubr: "5870", svcs: iis, comp: asp, release: v481, kbs: []string{"KB5139999"}, later: true},
		{name: "2022 4.8.1 the OS update alone", build: "20348", ubr: "6016", svcs: iis, comp: asp, release: v481, kbs: []string{"KB5133464"}, kb: "KB5137284"},
		{name: "2022 4.8", build: "20348", ubr: "5870", svcs: iis, comp: asp, release: v48, kb: "KB5137287"},
		{name: "2025 4.8.1 unfixed", build: "26100", ubr: "33828", svcs: iis, comp: asp, release: v481, kb: "KB5137282"},
		{name: "2025 4.8.1 fixed", build: "26100", ubr: "33828", svcs: iis, comp: asp, release: v481, kbs: []string{"KB5137282"}},
		{name: "2019 4.7.2", build: "17763", ubr: "9000", svcs: iis, comp: asp, release: v472, kb: "KB5137290"},
		{name: "2019 4.8", build: "17763", ubr: "9000", svcs: iis, comp: asp, release: v48, kb: "KB5137289"},
		{name: "2016 4.7.2", build: "14393", ubr: "9000", svcs: iis, comp: asp, release: v472, kb: "KB5134786"},
		{name: "2016 4.8 fixed", build: "14393", ubr: "9000", svcs: iis, comp: asp, release: v48, kbs: []string{"KB5137295"}},
		{name: "IIS without ASP.NET", build: "20348", ubr: "5870", svcs: iis, comp: noAsp, release: v481},
		// ASP.NET 3.5 (Web-Asp-Net): MSRC lists 3.5 with the 4.x installed, both fixed by its KB
		{name: "2022 3.5 only, 4.8.1 unfixed", build: "20348", ubr: "5870", svcs: iis, comp: asp35, release: v481, kbs: []string{"KB5127693"}, kb: "KB5137284",
			detail: `Components ASPNET = 1; .NET Framework 3.5 and 4.8.1 (Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022)`},
		{name: "2022 3.5 only, fixed", build: "20348", ubr: "5870", svcs: iis, comp: asp35, release: v481, kbs: []string{"KB5137284"}},
		{name: "2016 3.5 with 4.7.2", build: "14393", ubr: "9000", svcs: iis, comp: asp35, release: v472, kb: "KB5134786", detail: ".NET Framework 3.5 and 4.7.2"},
		{name: "2019 3.5 and 4.x, 4.8", build: "17763", ubr: "9000", svcs: iis, comp: both, release: v48, kb: "KB5137289", detail: "ASPNET = 1; HKLM"},
		// 2016's 4.8 row does not name 3.5: no row to judge 3.5 by
		{name: "2016 3.5 with 4.8", build: "14393", ubr: "9000", svcs: iis, comp: asp35, release: v48, kbs: []string{"KB5137295"},
			unchecked: "CVE-2026-142748: this server runs IIS with ASP.NET, and MSRC lists no fix of it for the .NET Framework 3.5 and 4.8 here"},
		{name: "2016 3.5 and 4.x, 4.8", build: "14393", ubr: "9000", svcs: iis, comp: both, release: v48, unchecked: "for the .NET Framework 3.5 and 4.8 here"},
		{name: "no IIS", build: "20348", ubr: "5870", comp: asp, release: v481},
		{name: "IIS components unreadable", build: "20348", ubr: "5870", svcs: iis, release: v481, regErr: map[string]error{keyIISComponents: os.ErrPermission},
			unchecked: "CVE-2026-142748: whether this server runs IIS with ASP.NET cannot be told (the IIS components"},
		{name: ".NET version unreadable", build: "20348", ubr: "5870", svcs: iis, comp: asp, regErr: map[string]error{keyNetFx4: os.ErrPermission},
			unchecked: "whether it has the fix cannot be told (the .NET Framework 4 version"},
		{name: "installed KBs unknown", build: "20348", ubr: "5870", svcs: iis, comp: asp, release: v481, kbsErr: errors.New("access denied"),
			unchecked: "whether it has the fix cannot be told (installed KBs unknown"},
		{name: ".NET 4.5", build: "20348", ubr: "5870", svcs: iis, comp: asp, release: v45, unchecked: "older than 4.6.2"},
		// the KEV alert covers the OS's missing fixes only: a .NET Framework one on the list alerts here, said exploited
		{name: "on the KEV list", build: "20348", ubr: "5870", svcs: iis, comp: asp, release: v481, kev: true, kb: "KB5137284"},
		{name: "on the KEV list, its ID lower case", build: "20348", ubr: "5870", svcs: iis, comp: asp, release: v481, kev: true, kevLoose: true, kb: "KB5137284"},
		{name: "2012 R2 with the role", build: "9600", ubr: "21000", svcs: iis, comp: asp, release: v481,
			err: "CVE-2026-142748: this server runs IIS with ASP.NET, and Microsoft no longer provides fix data for this Windows version"},
		{name: "2012 R2 without it", build: "9600", ubr: "21000", svcs: iis, comp: noAsp, release: v481, err: "cannot tell"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withLater = c.later
			kevURL = srv.URL + "/kev"
			if c.kev {
				kevURL = srv.URL + "/kev-listed"
				if c.kevLoose {
					kevURL = srv.URL + "/kev-loose"
				}
			}
			reg := map[string]map[string]hostenv.RegValue{}
			if c.comp != nil {
				reg[keyIISComponents] = c.comp
			}
			if c.release != 0 {
				reg[keyNetFx4] = rel(c.release)
			}
			h := iisHost{dnsHost: dnsHost{winRead: newWinRead(), build: c.build, ubr: c.ubr, svcs: c.svcs}, reg: reg, regErr: c.regErr, kbs: c.kbs, kbsErr: c.kbsErr}
			out, err := msrcVulns(context.Background(), srv.Client(), t.TempDir(), h)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) || c.name == "2012 R2 without it" && strings.Contains(err.Error(), "no longer provides") {
					t.Fatalf("err = %v, want %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			hits, _ := out["role_cves"].([]RoleCVE)
			u, _ := out["role_cves_unchecked"].(string)
			if c.unchecked == "" && u != "" || !strings.Contains(u, c.unchecked) {
				t.Errorf("unchecked = %q, want %q", u, c.unchecked)
			}
			if c.kb == "" {
				if len(roleCVESurface(out)) != 0 {
					t.Errorf("surface %+v, want none", roleCVESurface(out))
				}
				if len(hits) != 0 {
					t.Fatalf("findings %+v, want none", hits)
				}
				return
			}
			if len(hits) != 1 {
				t.Fatalf("findings %+v, want one", hits)
			}
			g := hits[0]
			if c.detail == "" {
				c.detail = "ASPNET45 = 1"
			}
			if s := roleCVESurface(out); len(s) != 1 || s[0].CVE != "CVE-2026-142748" || s[0].ID != s[0].CVE || s[0].Source != "os" || s[0].Ecosystem != "Windows" ||
				s[0].Package != "IIS with ASP.NET" || s[0].Fixed != c.kb {
				t.Errorf("surface %+v", s)
			}
			text := "f_role_cve_poc"
			if c.kev {
				text = "f_role_cve_kev"
			}
			if g.Exploited != c.kev || g.Ransomware != c.kev {
				t.Errorf("exploited %v ransomware %v, want %v", g.Exploited, g.Ransomware, c.kev)
			}
			if g.CVE != "CVE-2026-142748" || g.KB != c.kb || g.Severity != "critical" || g.Rated != "Critical" || g.Text != text ||
				!strings.Contains(g.Detail, `Services\W3SVC (running)`) || !strings.Contains(g.Detail, c.detail) ||
				!strings.Contains(g.Detail, "runtime compilation is not checked") {
				t.Errorf("finding %+v, want %s critical", g, c.kb)
			}
		})
	}
}
