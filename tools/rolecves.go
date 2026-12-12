package tools

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/nt-neil/shentu/detect"
	"github.com/nt-neil/shentu/hostenv"
	"github.com/nt-neil/shentu/internal/msrc"
)

// roleCVE is a Windows CVE that only a server running one role is exposed
// to. The MSRC comparison (msrcVulns) says whether the fix is missing; the
// row says which role must be installed for it to matter and how severe it
// is there. One row per CVE: the next role-bound CVE is one more row.
type roleCVE struct {
	CVE     string
	Role    string // as the report names it
	RoleZh  string // the same in Chinese
	Service string // the role's service, the key under HKLM\SYSTEM\CurrentControlSet\Services
	// Extra is what the role needs besides its service (nil: nothing):
	// whether it is there, what was read, the .NET Framework versions it
	// runs on (DotNet: "3.5", "4" for the 4.x installed), or why it cannot
	// be told.
	Extra func(ws hostenv.WinSource) (bool, string, []string, error)
	// DotNet: the fix is a .NET Framework update, a KB of its own judged by
	// the installed KBs (msrc.FixedByKB), not by the OS build.
	DotNet bool
	// OldServers: also affects Windows Server 2012 and 2012 R2, for which
	// MSRC lists nothing any more: a host with the role is said not checked.
	OldServers bool
	Cond       string // what Grade looks for, the report's words for it (dnssec: role_dnssec_seen, role_dnssec_unseen)
	Text       string // the finding's text (dailytext): f_role_cve, f_role_cve_poc
	// Grade is the severity on a host with the role, and whether the
	// condition that raises it was seen (detail says what was read).
	Grade func(ws hostenv.WinSource) (severity string, seen bool, detail string)
}

var roleCVEs = []roleCVE{
	// Windows DNS Server: MSRC's FAQ says an attacker exploits it "by causing
	// an affected Windows DNS server to process a specially crafted DNS
	// response during DNSSEC validation".
	// https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-122851
	{CVE: "CVE-2026-122851", Role: "DNS Server", RoleZh: "DNS Server", Service: "DNS", Cond: "dnssec", Text: "f_role_cve", Grade: dnssecGrade},
	// ASP.NET on the .NET Framework (3.5 or 4.x) under IIS: "an affected
	// ASP.NET application running on .NET Framework that allows runtime
	// compilation" (MSRC's FAQ; every row it lists names 3.5 too, fixed
	// builds 2.0.50727.x); its finders say IIS with ASP.NET as installed is
	// enough, Windows Server 2012 to 2025, and exploit code is public.
	// Critical, whatever else is read. .NET 5+ and .NET Core are not affected.
	// https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
	// https://www.slcyber.io/research/nemesiis
	{CVE: "CVE-2026-142748", Role: "IIS with ASP.NET", RoleZh: "IIS 和 ASP.NET", Service: "W3SVC", Extra: aspnet, DotNet: true, OldServers: true,
		Text: "f_role_cve_poc", Grade: func(hostenv.WinSource) (string, bool, string) {
			return "critical", false, "whether the applications allow runtime compilation is not checked"
		}},
	// HTTP.sys, which IIS serves through: MSRC's FAQ says an attacker "could
	// view heap memory from a privileged process running on the server";
	// not exploited, not publicly disclosed (MSRC, 12-08). The fix is the
	// OS's cumulative update (OS rows). A warning on a server with IIS installed (W3SVC, in any state; S-448-1: the text says installed);
	// nothing else is read, MSRC naming no condition.
	// https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705
	{CVE: "CVE-2026-145705", Role: "IIS", RoleZh: "IIS", Service: "W3SVC", Text: "f_role_cve_plain",
		Grade: func(hostenv.WinSource) (string, bool, string) {
			return "warning", false, "nothing besides the service is read"
		}},
}

// RoleCVE is a roleCVE whose fix this host lacks while it runs the role.
type RoleCVE struct {
	CVE      string `json:"cve"`
	Title    string `json:"title"`
	Role     string `json:"role"`
	RoleZh   string `json:"-"`
	KB       string `json:"kb"`
	FixedIn  string `json:"fixed_in"`
	Rated    string `json:"msrc_severity"` // MSRC's: Critical, Important, ...
	Severity string `json:"severity"`      // the finding's: critical, or warning
	Cond     string `json:"condition"`
	Seen     bool   `json:"condition_seen"`
	Text     string `json:"-"`
	Detail   string `json:"detail"` // what was read: the service key, the files
	// Exploited: a .NET Framework fix (not among the OS's KEV alerts) on the
	// CISA KEV list; Ransomware: CISA knows it used in ransomware campaigns.
	Exploited  bool `json:"actively_exploited,omitempty"`
	Ransomware bool `json:"known_ransomware,omitempty"`
}

// dotnetFix is msrcVulns's answer for a .NET Framework CVE on this host,
// for the versions the role runs on (Extra's): the fix, and the .NET
// versions it was looked up for.
type dotnetFix func(cve string, need []string) (msrc.KBResult, string, error)

// roleCVEsOf matches the missing fixes against roleCVEs; a CVE alerted as
// exploited already (kev: the OS's missing fixes on the CISA KEV list) is
// skipped. A .NET Framework fix is never among those, so it alerts here,
// said exploited when catalog (the CISA KEV list; nil when unread) has it. A row whose role
// cannot be told (the service list unreadable), or whose fix cannot be told
// (from the build: hotpatch only; for the .NET Framework: its version or the
// installed KBs unread, or MSRC lists no fix for it), is in unchecked, never
// left out quietly.
func roleCVEsOf(ws hostenv.WinSource, missing, cannotTell []msrc.Missing, kev map[string]bool, catalog map[string]kevEntry, dotnet dotnetFix) (hits []RoleCVE, unchecked []string) {
	roles := roleReader{ws: ws}
	for _, r := range roleCVEs {
		if kev[r.CVE] {
			continue
		}
		var fix msrc.Fix
		if r.DotNet {
			svc, detail, need, why := roles.has(r)
			if why != "" {
				unchecked = append(unchecked, why)
			}
			if svc == nil {
				continue
			}
			res, ver, err := dotnet(r.CVE, need)
			switch {
			case err != nil:
				unchecked = append(unchecked, r.CVE+": this server runs "+r.Role+", and whether it has the fix cannot be told ("+err.Error()+")")
				continue
			case !res.Found:
				unchecked = append(unchecked, r.CVE+": this server runs "+r.Role+", and MSRC lists no fix of it for the .NET Framework "+ver+" here")
				continue
			case res.Fixed:
				continue
			}
			h := roleHit(r, ws, res.Fix, svc, detail+"; .NET Framework "+ver+" ("+res.Product+")")
			if e, ok := catalog[kevKey(r.CVE)]; ok {
				h.Exploited, h.Ransomware = true, e.Ransomware == "Known"
				h.Text = "f_role_cve_kev"
			}
			hits = append(hits, h)
			continue
		}
		var m *msrc.Missing
		for i := range missing {
			if missing[i].CVE == r.CVE {
				m = &missing[i]
				break
			}
		}
		unsure := false
		for _, c := range cannotTell {
			unsure = unsure || c.CVE == r.CVE
		}
		if m == nil && !unsure {
			continue // fixed on this host, or not for this product
		}
		svc, detail, _, why := roles.has(r)
		if why != "" {
			unchecked = append(unchecked, why)
		}
		if svc == nil {
			continue
		}
		if m == nil {
			unchecked = append(unchecked, r.CVE+": this server runs the "+r.Role+" role, and whether it has the fix cannot be told from its build (fixed only by a hotpatch this month)")
			continue
		}
		fix = m.Fix
		hits = append(hits, roleHit(r, ws, fix, svc, detail))
	}
	return hits, unchecked
}

// roleHit is the finding of row r with its fix missing.
func roleHit(r roleCVE, ws hostenv.WinSource, fix msrc.Fix, svc *hostenv.WinService, detail string) RoleCVE {
	sev, seen, gd := r.Grade(ws)
	state := svc.State
	if state == "" {
		state = "state unknown"
	}
	d := `service HKLM\SYSTEM\CurrentControlSet\Services\` + svc.Name + " (" + state + ")"
	if detail != "" {
		d += "; " + detail
	}
	return RoleCVE{CVE: r.CVE, Title: fix.Title, Role: r.Role, RoleZh: r.RoleZh, KB: "KB" + fix.KB, FixedIn: fix.FixedBuild, Rated: fix.Severity, Severity: sev,
		Cond: r.Cond, Seen: seen, Text: r.Text, Detail: d + "; " + gd}
}

// roleReader reads the service list once, for every row that needs it.
type roleReader struct {
	ws   hostenv.WinSource
	svcs []hostenv.WinService
	err  error
	read bool
}

// has is the role's service on this host (nil: the role is not there, or
// cannot be told, why saying which), what else was read for it, and the
// .NET Framework versions it runs on (Extra's).
func (rr *roleReader) has(r roleCVE) (svc *hostenv.WinService, detail string, need []string, why string) {
	if !rr.read {
		rr.svcs, rr.err = rr.ws.Services()
		rr.read = true
	}
	if rr.err != nil {
		return nil, "", nil, r.CVE + ": whether this server runs the " + r.Role + " role cannot be told (the service list: " + rr.err.Error() + ")"
	}
	for i := range rr.svcs {
		if strings.EqualFold(rr.svcs[i].Name, r.Service) {
			svc = &rr.svcs[i]
		}
	}
	if svc == nil || r.Extra == nil {
		return svc, "", nil, ""
	}
	ok, detail, need, err := r.Extra(rr.ws)
	if err != nil {
		return nil, "", nil, r.CVE + ": whether this server runs " + r.Role + " cannot be told (" + err.Error() + ")"
	}
	if !ok {
		return nil, "", nil, ""
	}
	return svc, detail, need, ""
}

// oldServerUnchecked is, for a Windows Server 2012 or 2012 R2 host, what is
// said for each row that affects those too and whose role it runs: MSRC
// lists no fixes for them any more, so nothing is "fixed" or "missing".
func oldServerUnchecked(ws hostenv.WinSource) []string {
	roles := roleReader{ws: ws}
	var out []string
	for _, r := range roleCVEs {
		if !r.OldServers {
			continue
		}
		svc, _, _, why := roles.has(r)
		switch {
		case why != "":
			out = append(out, why)
		case svc != nil:
			out = append(out, r.CVE+": this server runs "+r.Role+", and Microsoft no longer provides fix data for this Windows version")
		}
	}
	return out
}

// keyIISComponents lists the IIS role services installed (value 1 each).
const keyIISComponents = `HKLM\SOFTWARE\Microsoft\InetStp\Components`

// aspnet is whether IIS has an ASP.NET role service, for the .NET
// Framework 4.x (ASPNET45 in keyIISComponents, as Install-WindowsFeature
// Web-Asp-Net45 writes it) or 3.5 (ASPNET, Web-Asp-Net), and which.
func aspnet(ws hostenv.WinSource) (bool, string, []string, error) {
	v, err := ws.RegValues(keyIISComponents)
	if err != nil {
		return false, "", nil, fmt.Errorf("the IIS components (%s): %w", keyIISComponents, err)
	}
	var read, need []string
	for _, c := range []struct{ name, ver string }{{"ASPNET", "3.5"}, {"ASPNET45", "4"}} {
		if v[c.name].Int == 1 {
			read = append(read, keyIISComponents+" "+c.name+" = 1")
			need = append(need, c.ver)
		}
	}
	return len(need) > 0, strings.Join(read, "; "), need, nil
}

// keyNetFx4 holds the .NET Framework 4.x's Release number.
const keyNetFx4 = `HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`

// netFx4Version is the .NET Framework 4.x installed, by its Release number
// as Microsoft documents it (the lowest Release of each version):
// https://learn.microsoft.com/en-us/dotnet/framework/install/how-to-determine-which-versions-are-installed
func netFx4Version(ws hostenv.WinSource) (string, error) {
	v, err := ws.RegValues(keyNetFx4)
	if err != nil {
		return "", fmt.Errorf("the .NET Framework 4 version (%s): %w", keyNetFx4, err)
	}
	rel, ok := v["Release"]
	if !ok {
		return "", fmt.Errorf("the .NET Framework 4 version: no Release in %s", keyNetFx4)
	}
	for _, x := range []struct {
		min uint64
		ver string
	}{{533320, "4.8.1"}, {528040, "4.8"}, {461808, "4.7.2"}, {461308, "4.7.1"}, {460798, "4.7"}, {394802, "4.6.2"}} {
		if rel.Int >= x.min {
			return x.ver, nil
		}
	}
	return "", fmt.Errorf("the .NET Framework 4 is older than 4.6.2 (Release %d), which MSRC no longer lists", rel.Int)
}

// dnssecGrade is critical where the DNS server has DNSSEC trust anchors,
// and a warning where that is not seen. Microsoft documents that a server
// validates with trust anchors ("Trust anchors must be configured on every
// non-authoritative DNS server that will attempt to validate DNS data") and
// that a standalone server keeps them in %windir%\system32\dns\TrustAnchors.dns
// while a domain controller keeps them in Active Directory:
// https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn593672(v=ws.11)
// https://learn.microsoft.com/en-us/windows-server/networking/dns/dnssec-overview
// No setting documented as readable here says validation is off, so no
// read lowers the severity below the warning: an absent file is unconfirmed
// (the anchors may be in Active Directory), not off.
func dnssecGrade(ws hostenv.WinSource) (string, bool, string) {
	root := `C:\Windows`
	if v, err := ws.RegValues(hostenv.KeyCurrentVersion); err == nil {
		if r := strings.TrimRight(v["SystemRoot"].String, `\`); r != "" {
			root = r
		}
	}
	p := root + `\System32\dns\TrustAnchors.dns`
	b, err := ws.ReadFile(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "warning", false, p + " absent (a domain controller keeps its trust anchors in Active Directory): DNSSEC not confirmed"
	case err != nil && !errors.Is(err, hostenv.ErrTruncated):
		return "warning", false, p + " unreadable (" + err.Error() + "): DNSSEC not confirmed"
	}
	for _, l := range strings.Split(anchorText(b), "\n") {
		if i := strings.IndexByte(l, ';'); i >= 0 {
			l = l[:i]
		}
		for _, f := range strings.Fields(l) {
			if f == "DNSKEY" || f == "DS" {
				return "critical", true, p + " has trust anchors"
			}
		}
	}
	if errors.Is(err, hostenv.ErrTruncated) {
		return "warning", false, p + " has no trust anchor in the first " + strconv.Itoa(len(b)) + " bytes read (the rest not read): DNSSEC not confirmed"
	}
	return "warning", false, p + " has no trust anchor: DNSSEC not confirmed"
}

// anchorText is TrustAnchors.dns as text. No Microsoft page says which
// encoding the DNS server writes it in, so a UTF-16 file (by its byte order
// mark, either order) reads as well as UTF-8, with or without a mark.
func anchorText(b []byte) string {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		order = binary.LittleEndian
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		order = binary.BigEndian
	default:
		return string(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}))
	}
	u := make([]uint16, (len(b)-2)/2)
	for i := range u {
		u[i] = order.Uint16(b[2+2*i:])
	}
	return string(utf16.Decode(u))
}

// roleCVESurface is the role-bound fixes missing on this host as detection's
// vulnerability surface (detect.Build): a signature written for the CVE then
// finds the host exposed. One entry per CVE, the role as its package.
func roleCVESurface(out map[string]any) []detect.PackageVuln {
	hits, _ := out["role_cves"].([]RoleCVE)
	var s []detect.PackageVuln
	for _, h := range hits {
		s = append(s, detect.PackageVuln{Source: "os", Ecosystem: "Windows", Package: h.Role, ID: h.CVE, CVE: h.CVE, Severity: h.Severity, Fixed: h.KB})
	}
	return s
}
