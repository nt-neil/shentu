package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// decHTTPSysCVRF is December 2026 as MSRC's CVRF API lists CVE-2026-145705
// (read 12-10), its Server rows: 2019, 2022, 2025 and 2025's hotpatch.
func decHTTPSysCVRF() string {
	products := []string{"Windows Server 2016", "Windows Server 2019", "Windows Server 2022", "Windows Server 2025"}
	var tree []any
	for i, p := range products {
		tree = append(tree, map[string]string{"ProductID": fmt.Sprint(i + 1), "Value": p})
	}
	fix := func(kb, build, sub string, id ...string) map[string]any {
		return map[string]any{"Type": 2, "SubType": sub, "Description": map[string]string{"Value": kb}, "ProductID": id, "FixedBuild": build}
	}
	v := map[string]any{"CVE": "CVE-2026-145705", "Title": map[string]string{"Value": "HTTP.sys Information Disclosure Vulnerability"},
		"Threats": []any{map[string]any{"Type": 3, "Description": map[string]string{"Value": "Important"}, "ProductID": []string{"2", "3", "4"}}},
		"Remediations": []any{fix("5134640", "10.0.17763.9623", "Security Update", "2"), fix("5133464", "10.0.20348.6016", "Security Update", "3"),
			fix("5134635", "10.0.26100.34029", "Security Update", "4"), fix("5134633", "10.0.26100.33917", "Security Hotpatch Update", "4")}}
	b, _ := json.Marshal(map[string]any{"ProductTree": map[string]any{"FullProductName": tree}, "Vulnerability": []any{v}})
	return string(b)
}

// IIS2Bleed (CVE-2026-145705): a server with IIS installed (W3SVC) without
// December's cumulative update gets a warning naming the CVE and the KB;
// nothing else is read. Without IIS, with the fix, or on the KEV list
// (alerted as exploited instead) there is none.
func TestHTTPSysRoleCVE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/updates":
			fmt.Fprint(w, `{"value":[{"ID":"2026-Dec","InitialReleaseDate":"2026-12-08T00:00:00Z"}]}`)
		case "/cvrf/2026-Dec":
			fmt.Fprint(w, decHTTPSysCVRF())
		case "/kev":
			fmt.Fprint(w, `{"vulnerabilities":[]}`)
		case "/kev-listed":
			fmt.Fprint(w, `{"vulnerabilities":[{"cveID":"CVE-2026-145705","vulnerabilityName":"HTTP.sys","dateAdded":"2026-12-10"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	oldAPI, oldKEV := msrcAPI, kevURL
	msrcAPI = srv.URL
	t.Cleanup(func() { msrcAPI, kevURL = oldAPI, oldKEV })

	iis := []hostenv.WinService{{Name: "HTTP", State: "running"}, {Name: "W3SVC", State: "running"}}
	for _, c := range []struct {
		name, build, ubr string
		svcs             []hostenv.WinService
		svcErr           error
		kev              bool
		kb               string // "" for no finding
		unchecked        string
	}{
		{name: "2019 before", build: "17763", ubr: "9622", svcs: iis, kb: "KB5134640"},
		{name: "2019 after", build: "17763", ubr: "9623", svcs: iis},
		{name: "2022 before", build: "20348", ubr: "5773", svcs: iis, kb: "KB5133464"},
		{name: "2022 after", build: "20348", ubr: "6016", svcs: iis},
		{name: "2025 before", build: "26100", ubr: "33674", svcs: iis, kb: "KB5134635"},
		{name: "2025 hotpatch", build: "26100", ubr: "33917", svcs: iis},
		{name: "2025 after", build: "26100", ubr: "34029", svcs: iis},
		{name: "HTTP.sys without IIS", build: "20348", ubr: "5773", svcs: iis[:1]},
		{name: "on the KEV list", build: "20348", ubr: "5773", svcs: iis, kev: true},
		{name: "services unreadable", build: "20348", ubr: "5773", svcErr: errors.New("access denied"), unchecked: "CVE-2026-145705: whether this server runs the IIS role cannot be told (the service list: access denied)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			kevURL = srv.URL + "/kev"
			if c.kev {
				kevURL = srv.URL + "/kev-listed"
			}
			h := dnsHost{winRead: newWinRead(), build: c.build, ubr: c.ubr, svcs: c.svcs, svcErr: c.svcErr}
			out, err := msrcVulns(context.Background(), srv.Client(), t.TempDir(), h)
			if err != nil {
				t.Fatal(err)
			}
			hits, _ := out["role_cves"].([]RoleCVE)
			// (NemesIIS's row reads IIS's components too: its lines are not this test's)
			if u, _ := out["role_cves_unchecked"].(string); c.unchecked == "" && strings.Contains(u, "CVE-2026-145705") || !strings.Contains(u, c.unchecked) {
				t.Errorf("unchecked = %q, want %q", u, c.unchecked)
			}
			if c.kb == "" {
				if len(hits) != 0 {
					t.Fatalf("findings %+v, want none", hits)
				}
				return
			}
			if len(hits) != 1 {
				t.Fatalf("findings %+v, want one", hits)
			}
			g := hits[0]
			if g.CVE != "CVE-2026-145705" || g.Severity != "warning" || g.KB != c.kb || g.Role != "IIS" || g.Rated != "Important" ||
				g.Title != "HTTP.sys Information Disclosure Vulnerability" || g.Text != "f_role_cve_plain" ||
				!strings.Contains(g.Detail, `HKLM\SYSTEM\CurrentControlSet\Services\W3SVC (running)`) {
				t.Errorf("finding %+v", g)
			}
		})
	}
}
