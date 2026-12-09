package msrc

import "testing"

func TestDotNetProduct(t *testing.T) {
	p := map[string][]Fix{
		"Microsoft .NET Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2016": nil,
		"Microsoft .NET Framework 4.8 on Windows Server 2016":                           nil,
		"Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2022":                   nil,
		"Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022":                 nil,
		"Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022, 23H2 Edition":   nil,
		"Windows Server 2022": nil,
	}
	for _, c := range []struct {
		server string
		vers   []string
		want   string
	}{
		{"Windows Server 2022", []string{"4.8.1"}, "Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022"},
		{"Windows Server 2022", []string{"4.8"}, "Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2022"},
		{"Windows Server 2016", []string{"4.7.1"}, "Microsoft .NET Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2016"},
		{"Windows Server 2016", []string{"4.8"}, "Microsoft .NET Framework 4.8 on Windows Server 2016"},
		{"Windows Server 2016", []string{"4.8.1"}, ""},
		{"Windows Server 2019", []string{"4.8"}, ""},
		{"Windows Server 2022", []string{"3.5", "4.8.1"}, "Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022"},
		{"Windows Server 2016", []string{"3.5", "4.7.2"}, "Microsoft .NET Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2016"},
		{"Windows Server 2016", []string{"3.5", "4.8"}, ""}, // 4.8's row there does not list 3.5
		{"Windows Server 2022", nil, ""},
	} {
		if got := DotNetProduct(p, c.server, c.vers...); got != c.want {
			t.Errorf("%s %v: %q, want %q", c.server, c.vers, got, c.want)
		}
	}
	if !Indexed("Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2025") || !Indexed("Windows Server 2025") ||
		Indexed("Microsoft .NET Framework 3.5 AND 4.8.1 on Windows 11 Version 24H2") || Indexed("Microsoft Office 2019") {
		t.Error("Indexed")
	}
}

func TestFixedByKB(t *testing.T) {
	const prod = "Microsoft .NET Framework 3.5 AND 4.8.1 on Windows Server 2022"
	months := map[string]Month{
		"2027-Feb": {Products: map[string][]Fix{"Windows Server 2022": {{CVE: "CVE-2027-2", KB: "5140000"}}}}, // no .NET update that month
		"2027-Jan": {Products: map[string][]Fix{prod: {{CVE: "CVE-2027-1", KB: "5139999"}}}},
		"2026-Dec": {Products: map[string][]Fix{prod: {{CVE: "CVE-2026-142748", KB: "5137284", Severity: "Critical"}, {CVE: "CVE-2026-1", KB: "5137284"}}}},
		"2026-Oct": {Products: map[string][]Fix{prod: {{CVE: "CVE-2026-0", KB: "5127693"}}}},
	}
	ids := []string{"2027-Feb", "2027-Jan", "2026-Dec", "2026-Oct"}
	get := func(id string) (Month, error) { return months[id], nil }
	pick := func(m Month) string {
		if _, ok := m.Products[prod]; ok {
			return prod
		}
		return ""
	}
	for _, c := range []struct {
		name         string
		kbs          map[string]bool
		max          int
		found, fixed bool
	}{
		{"none", map[string]bool{"5127693": true}, 24, true, false},
		{"its KB", map[string]bool{"5137284": true}, 24, true, true},
		{"a later one", map[string]bool{"5139999": true}, 24, true, true},
		{"an earlier one", map[string]bool{"5127693": true}, 24, true, false},
		{"the OS update of a later month", map[string]bool{"5140000": true}, 24, true, false},
		{"not reached", map[string]bool{}, 2, false, false},
	} {
		r, err := FixedByKB("CVE-2026-142748", pick, c.kbs, ids, c.max, get)
		if err != nil || r.Found != c.found || r.Fixed != c.fixed || c.found && (r.KB != "5137284" || r.Month != "2026-Dec" || r.Product != prod) {
			t.Errorf("%s: %+v %v", c.name, r, err)
		}
	}
}
