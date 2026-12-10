package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// dnsHost is a Windows Server read made in the test: its build, its
// services and its TrustAnchors.dns as the case gives them.
type dnsHost struct {
	winRead
	build, ubr string
	svcs       []hostenv.WinService
	svcErr     error
}

func (h dnsHost) RegValues(key string) (map[string]hostenv.RegValue, error) {
	if key != hostenv.KeyCurrentVersion {
		return nil, os.ErrNotExist
	}
	if h.build == "" { // the version key unreadable
		return nil, os.ErrPermission
	}
	v := map[string]hostenv.RegValue{"SystemRoot": {Type: "SZ", String: `C:\Windows`}, "InstallationType": {Type: "SZ", String: "Server"},
		"ProductName": {Type: "SZ", String: "Windows Server Datacenter"}}
	var n uint64
	fmt.Sscan(h.ubr, &n)
	v["CurrentBuild"] = hostenv.RegValue{Type: "SZ", String: h.build}
	v["UBR"] = hostenv.RegValue{Type: "DWORD", Int: n}
	return v, nil
}
func (h dnsHost) Services() ([]hostenv.WinService, error) { return h.svcs, h.svcErr }

// decCVRF is December 2026 as MSRC lists CVE-2026-122851 (its affectedProduct
// API, read 12-09): the four Server versions, and 2025's hotpatch.
func decCVRF() string {
	products := []string{"Windows Server 2016", "Windows Server 2019", "Windows Server 2022", "Windows Server 2025"}
	var tree []any
	var ids []string
	for i, p := range products {
		tree = append(tree, map[string]string{"ProductID": fmt.Sprint(i + 1), "Value": p})
		ids = append(ids, fmt.Sprint(i+1))
	}
	fix := func(kb, build, sub string, id ...string) map[string]any {
		return map[string]any{"Type": 2, "SubType": sub, "Description": map[string]string{"Value": kb}, "ProductID": id, "FixedBuild": build}
	}
	v := map[string]any{"CVE": "CVE-2026-122851", "Title": map[string]string{"Value": "Windows DNS Elevation of Privilege Vulnerability"},
		"Threats": []any{map[string]any{"Type": 3, "Description": map[string]string{"Value": "Important"}, "ProductID": ids}},
		"Remediations": []any{fix("5134786", "10.0.14393.9782", "Security Update", "1"), fix("5134640", "10.0.17763.9623", "Security Update", "2"),
			fix("5133464", "10.0.20348.6016", "Security Update", "3"), fix("5134635", "10.0.26100.34029", "Security Update", "4"),
			fix("5134633", "10.0.26100.33917", "Security Hotpatch Update", "4")}}
	b, _ := json.Marshal(map[string]any{"ProductTree": map[string]any{"FullProductName": tree}, "Vulnerability": []any{v}})
	return string(b)
}

func TestRoleCVEs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/updates":
			fmt.Fprint(w, `{"value":[{"ID":"2026-Dec","InitialReleaseDate":"2026-12-08T00:00:00Z"}]}`)
		case "/cvrf/2026-Dec":
			fmt.Fprint(w, decCVRF())
		case "/kev":
			fmt.Fprint(w, `{"vulnerabilities":[]}`)
		case "/kev-listed":
			fmt.Fprint(w, `{"vulnerabilities":[{"cveID":"CVE-2026-122851","vulnerabilityName":"Win DNS","dateAdded":"2026-12-10"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	oldAPI, oldKEV := msrcAPI, kevURL
	msrcAPI, kevURL = srv.URL, srv.URL+"/kev"
	t.Cleanup(func() { msrcAPI, kevURL = oldAPI, oldKEV })

	dns := []hostenv.WinService{{Name: "Dnscache", State: "running"}, {Name: "DNS", State: "running"}}
	anchors := `C:\Windows\System32\dns\TrustAnchors.dns`
	withAnchors := map[string]string{anchors: "; trust anchors\n. 3600 DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n"}
	commented := map[string]string{anchors: "; . DS 20326 8 2 E06D\n"}
	denied := map[string]string{anchors: "\x00denied"}
	ds := "; trust anchors\r\n. 3600 DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\r\n"
	utf16 := func(bom []byte, be bool) map[string]string {
		b := append([]byte{}, bom...)
		for _, r := range ds {
			if be {
				b = append(b, byte(r>>8), byte(r))
			} else {
				b = append(b, byte(r), byte(r>>8))
			}
		}
		return map[string]string{anchors: string(b)}
	}
	cases := []struct {
		name, build, ubr string
		svcs             []hostenv.WinService
		svcErr           error
		files            map[string]string
		sev, kb          string // "" for no finding
		seen             bool
		unchecked        string // in role_cves_unchecked
		kev              bool   // the CVE on the KEV list
		detail           string // in the finding's detail
		err              string // msrcVulns fails (not checked)
	}{
		{name: "2016 before", build: "14393", ubr: "9781", svcs: dns, files: withAnchors, sev: "critical", kb: "KB5134786", seen: true},
		{name: "2016 after", build: "14393", ubr: "9782", svcs: dns, files: withAnchors},
		{name: "2019 before", build: "17763", ubr: "9622", svcs: dns, sev: "warning", kb: "KB5134640"},
		{name: "2019 after", build: "17763", ubr: "9623", svcs: dns},
		{name: "2022 before", build: "20348", ubr: "5773", svcs: dns, files: commented, sev: "warning", kb: "KB5133464"},
		{name: "2022 after", build: "20348", ubr: "6016", svcs: dns},
		{name: "2025 before", build: "26100", ubr: "33674", svcs: dns, files: denied, sev: "warning", kb: "KB5134635"},
		{name: "2025 after", build: "26100", ubr: "34029", svcs: dns},
		{name: "2025 hotpatch", build: "26100", ubr: "33917", svcs: dns},
		{name: "2025 past hotpatch, short of the update", build: "26100", ubr: "33950", svcs: dns, sev: "warning", kb: "KB5134635"},
		{name: "anchors in UTF-16LE", build: "20348", ubr: "5773", svcs: dns, files: utf16([]byte{0xFF, 0xFE}, false), sev: "critical", kb: "KB5133464", seen: true},
		{name: "anchors in UTF-16BE", build: "20348", ubr: "5773", svcs: dns, files: utf16([]byte{0xFE, 0xFF}, true), sev: "critical", kb: "KB5133464", seen: true},
		{name: "anchors in UTF-8 with a mark", build: "20348", ubr: "5773", svcs: dns, files: map[string]string{anchors: "\xEF\xBB\xBF" + ds}, sev: "critical", kb: "KB5133464", seen: true},
		{name: "on the KEV list: alerted as exploited only", build: "20348", ubr: "5773", svcs: dns, kev: true},
		{name: "anchors past what is read", build: "20348", ubr: "5773", svcs: dns, files: map[string]string{anchors: strings.Repeat("; x\n", hostenv.MaxFileBytes/4+1) + ds},
			sev: "warning", kb: "KB5133464", detail: "has no trust anchor in the first " + strconv.Itoa(hostenv.MaxFileBytes) + " bytes read (the rest not read)"},
		{name: "no DNS role", build: "20348", ubr: "5773", svcs: dns[:1]},
		{name: "services unreadable", build: "20348", ubr: "5773", svcErr: errors.New("access denied"), unchecked: "cannot be told (the service list: access denied)"},
		{name: "version unreadable", svcs: dns, err: "cannot tell"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := dnsHost{winRead: newWinRead(), build: c.build, ubr: c.ubr, svcs: c.svcs, svcErr: c.svcErr}
			for k, v := range c.files {
				h.files[k] = v
			}
			kevURL = srv.URL + "/kev"
			if c.kev {
				kevURL = srv.URL + "/kev-listed"
			}
			out, err := msrcVulns(context.Background(), srv.Client(), t.TempDir(), h)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("err = %v, want %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			hits, _ := out["role_cves"].([]RoleCVE)
			if ex, _ := out["actively_exploited"].([]Exploit); c.kev != (len(ex) == 1) {
				t.Errorf("actively_exploited %+v, want the CVE: %v", ex, c.kev)
			}
			u, _ := out["role_cves_unchecked"].(string)
			if c.unchecked == "" && u != "" || !strings.Contains(u, c.unchecked) {
				t.Errorf("unchecked = %q, want %q", u, c.unchecked)
			}
			if c.sev == "" {
				if len(hits) != 0 {
					t.Fatalf("findings %+v, want none", hits)
				}
				return
			}
			if len(hits) != 1 {
				t.Fatalf("findings %+v, want one", hits)
			}
			g := hits[0]
			if g.CVE != "CVE-2026-122851" || g.Severity != c.sev || g.KB != c.kb || g.Seen != c.seen || g.Rated != "Important" || g.Role != "DNS Server" ||
				!strings.Contains(g.Detail, `HKLM\SYSTEM\CurrentControlSet\Services\DNS (running)`) {
				t.Errorf("finding %+v, want %s %s seen=%v", g, c.sev, c.kb, c.seen)
			}
			if !strings.Contains(g.Detail, c.detail) {
				t.Errorf("detail %q, want %q", g.Detail, c.detail)
			}
		})
	}
}
