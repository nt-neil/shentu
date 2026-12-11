package main

import (
	"strings"
	"testing"

	"github.com/nt-neil/shentu/detect"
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
	// exploit code public: critical, says so, install now; the role in each language
	p := roleCVEFindings(map[string]any{"role_cves": []tools.RoleCVE{{CVE: "CVE-2026-142748", Title: ".NET Framework Remote Code Execution Vulnerability",
		Role: "IIS with ASP.NET", RoleZh: "IIS 和 ASP.NET", KB: "KB5137284", Rated: "Critical", Severity: "critical", Text: "f_role_cve_poc",
		Detail: `service HKLM\SYSTEM\CurrentControlSet\Services\W3SVC (running); whether the applications allow runtime compilation is not checked`}}})
	if len(p) != 1 || p[0].Key != "msrc:CVE-2026-142748" || p[0].Severity != "critical" ||
		p[0].Summary != "This server runs IIS with ASP.NET and lacks the fix for CVE-2026-142748 (.NET Framework Remote Code Execution Vulnerability, rated Critical by Microsoft); exploit code for it is public. Install KB5137284 as soon as possible." ||
		p[0].zh != "這台主機有 IIS 和 ASP.NET，缺少 CVE-2026-142748 的修補（.NET Framework Remote Code Execution Vulnerability，微軟評為重大）；這個漏洞的攻擊程式已經公開。請盡快安裝 KB5137284。" {
		t.Errorf("poc: %+v %q", p, p[0].zh)
	}
	// on the CISA KEV list (W50): critical, says it is exploited, install now
	k := roleCVEFindings(map[string]any{"role_cves": []tools.RoleCVE{{CVE: "CVE-2026-142748", Title: ".NET Framework Remote Code Execution Vulnerability",
		Role: "IIS with ASP.NET", RoleZh: "IIS 和 ASP.NET", KB: "KB5137284", Rated: "Critical", Severity: "critical", Text: "f_role_cve_kev", Exploited: true}}})
	if len(k) != 1 || k[0].Key != "msrc:CVE-2026-142748" || k[0].Severity != "critical" ||
		k[0].Summary != "This server runs IIS with ASP.NET and lacks the fix for CVE-2026-142748 (.NET Framework Remote Code Execution Vulnerability, rated Critical by Microsoft); CISA lists it as actively exploited. Install KB5137284 now." ||
		k[0].zh != "這台主機有 IIS 和 ASP.NET，缺少 CVE-2026-142748 的修補（.NET Framework Remote Code Execution Vulnerability，微軟評為重大）；CISA 已列為正在被利用的漏洞。請立即安裝 KB5137284。" {
		t.Errorf("kev: %+v %q", k, k[0].zh)
	}
	// no rating with exploit code public: that part is left out too
	q := roleCVEFindings(map[string]any{"role_cves": []tools.RoleCVE{{CVE: "CVE-2026-142748", Title: "T", Role: "IIS with ASP.NET", RoleZh: "IIS 和 ASP.NET", KB: "KB5137284", Severity: "critical", Text: "f_role_cve_poc"}}})
	if len(q) != 1 || !strings.Contains(q[0].Summary, "fix for CVE-2026-142748 (T); exploit") || !strings.Contains(q[0].zh, "的修補（T）；") {
		t.Errorf("poc no rating: %+v %q", q, q[0].zh)
	}
	// IIS2Bleed: no condition and no exploit code named: a warning with MSRC's title, rating and the KB only
	w := roleCVEFindings(map[string]any{"role_cves": []tools.RoleCVE{{CVE: "CVE-2026-145705", Title: "HTTP.sys Information Disclosure Vulnerability",
		Role: "IIS", RoleZh: "IIS", KB: "KB5133464", Rated: "Important", Severity: "warning", Text: "f_role_cve_plain"}}})
	if len(w) != 1 || w[0].Key != "msrc:CVE-2026-145705" || w[0].Severity != "warning" ||
		w[0].Summary != "This server has IIS installed and lacks the fix for CVE-2026-145705 (HTTP.sys Information Disclosure Vulnerability, rated Important by Microsoft). Install KB5133464." ||
		w[0].zh != "這台主機裝有 IIS，缺少 CVE-2026-145705 的修補（HTTP.sys Information Disclosure Vulnerability，微軟評為重要）。請安裝 KB5133464。" {
		t.Errorf("plain: %+v %q", w, w[0].zh)
	}
	if len(roleCVEFindings(map[string]any{})) != 0 {
		t.Error("findings from a result without role_cves")
	}
}

func TestUncomparedEcosystem(t *testing.T) {
	role := detect.PackageVuln{Source: "os", Ecosystem: "Windows", Package: "IIS with ASP.NET", CVE: "CVE-2026-142748"}
	php := detect.PackageVuln{Source: "os", Ecosystem: "PHP", Package: "php-cgi", Version: "8.3.7"}
	deb := detect.PackageVuln{Source: "os", Ecosystem: "Debian:12", Package: "openssl", Version: "3.0.11-1"}
	for _, c := range []struct {
		s    []detect.PackageVuln
		want string
	}{
		{[]detect.PackageVuln{role}, ""},
		{nil, ""},
		{[]detect.PackageVuln{role, php}, "PHP"},
		{[]detect.PackageVuln{php, role}, "PHP"},
		{[]detect.PackageVuln{deb, role}, ""},
	} {
		if got := uncomparedEcosystem(c.s); got != c.want {
			t.Errorf("%+v: %q, want %q", c.s, got, c.want)
		}
	}
}
