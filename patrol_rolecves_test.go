package main

import (
	"strings"
	"testing"

	"github.com/nt-neil/shentu/tools"
)

// The text says what MSRC says and which KB to install; what was read
// (the service key, the trust anchor file) stays in the evidence.
func TestRoleCVEFindings(t *testing.T) {
	r := map[string]any{"role_cves": []tools.RoleCVE{
		{CVE: "CVE-2026-122851", Title: "Windows DNS Elevation of Privilege Vulnerability", Role: "DNS Server", KB: "KB5133464", FixedIn: "10.0.20348.6016",
			Rated: "Important", Severity: "warning", Cond: "dnssec", Detail: `service HKLM\SYSTEM\CurrentControlSet\Services\DNS (running); C:\Windows\System32\dns\TrustAnchors.dns absent`},
		{CVE: "CVE-2026-122851", Title: "Windows DNS Elevation of Privilege Vulnerability", Role: "DNS Server", KB: "KB5134786",
			Rated: "Important", Severity: "critical", Cond: "dnssec", Seen: true, Detail: "x"},
	}}
	f := roleCVEFindings(r)
	if len(f) != 2 || f[0].Key != "msrc:CVE-2026-122851" || f[0].Severity != "warning" || f[1].Severity != "critical" {
		t.Fatalf("findings %+v", f)
	}
	want := []struct{ en, zh string }{
		{"This server runs the DNS Server role and lacks the fix for CVE-2026-122851 (Windows DNS Elevation of Privilege Vulnerability, rated Important by Microsoft); whether DNSSEC validation is on could not be confirmed. Install KB5133464.",
			"這台主機有 DNS Server 角色，缺少 CVE-2026-122851 的修補（Windows DNS Elevation of Privilege Vulnerability，微軟評為重要）；無法確認是否啟用 DNSSEC 驗證。請安裝 KB5133464。"},
		{"; it has DNSSEC trust anchors. Install KB5134786.", "；設有 DNSSEC 信任錨點。請安裝 KB5134786。"},
	}
	for i, w := range want {
		if !strings.Contains(f[i].Summary, w.en) || !strings.Contains(f[i].zh, w.zh) {
			t.Errorf("text %d:\n%s\n%s", i, f[i].Summary, f[i].zh)
		}
		if strings.Contains(f[i].Summary+f[i].zh, `HKLM`) || strings.Contains(f[i].Summary+f[i].zh, "TrustAnchors") {
			t.Errorf("text %d names what was read: %s", i, f[i].Summary)
		}
	}
	if e, _ := f[0].Evidence.(tools.RoleCVE); !strings.Contains(e.Detail, `Services\DNS`) {
		t.Errorf("evidence %+v lacks the service key", f[0].Evidence)
	}
	// MSRC gives no rating: that part is left out
	u := roleCVEFindings(map[string]any{"role_cves": []tools.RoleCVE{{CVE: "CVE-2026-122851", Title: "Windows DNS Elevation of Privilege Vulnerability", Role: "DNS Server",
		KB: "KB5133464", Severity: "warning", Cond: "dnssec"}}})
	if len(u) != 1 || !strings.Contains(u[0].Summary, "(Windows DNS Elevation of Privilege Vulnerability); ") || !strings.Contains(u[0].zh, "（Windows DNS Elevation of Privilege Vulnerability）；") ||
		strings.Contains(u[0].Summary+u[0].zh, "rated") || strings.Contains(u[0].zh, "微軟評為") {
		t.Errorf("no rating: %+v %q", u, u[0].zh)
	}
	if len(roleCVEFindings(map[string]any{})) != 0 {
		t.Error("findings from a result without role_cves")
	}
}
