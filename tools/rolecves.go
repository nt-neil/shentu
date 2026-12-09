package tools

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"strconv"
	"strings"
	"unicode/utf16"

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
	Service string // the role's service, the key under HKLM\SYSTEM\CurrentControlSet\Services
	Cond    string // what Grade looks for, the report's words for it (dnssec: role_dnssec_seen, role_dnssec_unseen)
	// Grade is the severity on a host with the role, and whether the
	// condition that raises it was seen (detail says what was read).
	Grade func(ws hostenv.WinSource) (severity string, seen bool, detail string)
}

var roleCVEs = []roleCVE{
	// Windows DNS Server: MSRC's FAQ says an attacker exploits it "by causing
	// an affected Windows DNS server to process a specially crafted DNS
	// response during DNSSEC validation".
	// https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-122851
	{CVE: "CVE-2026-122851", Role: "DNS Server", Service: "DNS", Cond: "dnssec", Grade: dnssecGrade},
}

// RoleCVE is a roleCVE whose fix this host lacks while it runs the role.
type RoleCVE struct {
	CVE      string `json:"cve"`
	Title    string `json:"title"`
	Role     string `json:"role"`
	KB       string `json:"kb"`
	FixedIn  string `json:"fixed_in"`
	Rated    string `json:"msrc_severity"` // MSRC's: Critical, Important, ...
	Severity string `json:"severity"`      // the finding's: critical, or warning
	Cond     string `json:"condition"`
	Seen     bool   `json:"condition_seen"`
	Detail   string `json:"detail"` // what was read: the service key, the files
}

// roleCVEsOf matches the missing fixes against roleCVEs; a CVE on the CISA
// KEV list (kev) is skipped: it alerts as exploited already. A row whose role
// cannot be told (the service list unreadable), or whose fix cannot be told
// from the build (hotpatch only), is in unchecked, never left out quietly.
func roleCVEsOf(ws hostenv.WinSource, missing, cannotTell []msrc.Missing, kev map[string]bool) (hits []RoleCVE, unchecked []string) {
	var svcs []hostenv.WinService
	var svcErr error
	read := false
	for _, r := range roleCVEs {
		if kev[r.CVE] {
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
		if !read {
			svcs, svcErr = ws.Services()
			read = true
		}
		if svcErr != nil {
			unchecked = append(unchecked, r.CVE+": whether this server runs the "+r.Role+" role cannot be told (the service list: "+svcErr.Error()+")")
			continue
		}
		var svc *hostenv.WinService
		for i := range svcs {
			if strings.EqualFold(svcs[i].Name, r.Service) {
				svc = &svcs[i]
			}
		}
		if svc == nil {
			continue // the role is not installed
		}
		if m == nil {
			unchecked = append(unchecked, r.CVE+": this server runs the "+r.Role+" role, and whether it has the fix cannot be told from its build (fixed only by a hotpatch this month)")
			continue
		}
		sev, seen, detail := r.Grade(ws)
		state := svc.State
		if state == "" {
			state = "state unknown"
		}
		hits = append(hits, RoleCVE{CVE: r.CVE, Title: m.Title, Role: r.Role, KB: "KB" + m.KB, FixedIn: m.FixedBuild, Rated: m.Severity, Severity: sev, Cond: r.Cond, Seen: seen,
			Detail: `service HKLM\SYSTEM\CurrentControlSet\Services\` + svc.Name + " (" + state + "); " + detail})
	}
	return hits, unchecked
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
