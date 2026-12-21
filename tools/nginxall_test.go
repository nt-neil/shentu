package tools

import "testing"

// nginx.org's advisories since 2026-11-18 are 17 CVEs (2026-11-18: 10,
// 2026-11-23: 1, 2026-12-09: 6), each in one list and all in nginxAllCVEs:
// a CVE moved to a list of its own stays in the package comparison and the
// changelog read (S-518r3-1).
func TestNginxAllCVEs(t *testing.T) {
	lists := [][]nginxCVE{nginxH2CVEs, nginxTLS13CVE, nginxMailCVE, nginxSubreqCVE, nginxQUICOCSPCVE, nginxOtherCVEs}
	seen := map[string]bool{}
	n := 0
	for _, l := range lists {
		for _, c := range l {
			if seen[c.id] {
				t.Errorf("%s is in two lists", c.id)
			}
			seen[c.id] = true
			n++
		}
	}
	if n != 17 || len(nginxAllCVEs) != n {
		t.Errorf("%d CVEs in the lists, %d in nginxAllCVEs, want 17", n, len(nginxAllCVEs))
	}
	for _, c := range nginxAllCVEs {
		if !seen[c.id] {
			t.Errorf("%s is in nginxAllCVEs but in no list", c.id)
		}
	}
}
