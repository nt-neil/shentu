package tools

// package_vulns on FreeBSD: pkg audit against FreeBSD's own vulnerability
// database (VuXML), as the host keeps it. OSV has no FreeBSD ecosystem.
// The base system's patches are not checked yet.

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/nt-neil/shentu/detect"
	"github.com/nt-neil/shentu/hostenv"
)

func freebsdVulns(ctx context.Context, hc *http.Client) (map[string]any, []detect.PackageVuln, error) {
	a, err := hostenv.FreeBSDAudit(ctx, hostSource())
	if err != nil {
		return nil, nil, fmt.Errorf("cannot tell: %w", err)
	}
	type affected struct {
		Package string   `json:"package"`
		Version string   `json:"version"`
		IDs     []string `json:"ids"`
	}
	found := []affected{}
	total := 0
	var ids []string
	cvesOf := map[string][]string{}
	for _, v := range a.Vulns {
		found = append(found, affected{v.Package, v.Version, v.IDs})
		total += len(v.IDs)
		for _, id := range v.IDs {
			ids = append(ids, id)
			cvesOf[id] = v.CVEs[id]
		}
	}
	out := map[string]any{"ecosystem": "FreeBSD VuXML", "packages_checked": a.Checked, "affected_packages": len(found),
		"total_vulns": total, "vulnerability_database": a.DBTime.UTC().Format("2006-01-02 15:04 UTC"),
		"upgrade_command": "pkg upgrade", "base_system": "not checked: the base system's patches are not checked yet"}
	if len(found) > 0 {
		out["affected"] = found
	}
	var exploited []Exploit
	if total > 0 {
		kev, kerr := loadKEV(ctx, hc)
		if kerr != nil {
			out["kev"] = "CISA KEV list unavailable: " + kerr.Error()
		} else {
			var unchecked int
			exploited, unchecked = matchKEV(kev, ids, func(id string) ([]string, bool) {
				c := cvesOf[id]
				return c, len(c) > 0
			})
			switch {
			case unchecked > 0:
				out["kev_unchecked"] = unchecked
				out["kev"] = fmt.Sprintf("%d vulnerabilities name no CVE or were past 300, so they could not be checked against the CISA KEV list", unchecked)
			case len(exploited) == 0:
				out["kev"] = "none of these vulnerabilities is on the CISA KEV list of actively exploited vulnerabilities"
			}
		}
	}
	var surface []detect.PackageVuln
	for _, v := range a.Vulns {
		for _, id := range v.IDs {
			pv := detect.PackageVuln{Source: "os", Ecosystem: "FreeBSD", Package: v.Package, Version: v.Version, ID: id, CVEs: v.CVEs[id]}
			for i, e := range exploited {
				if e.ID == id {
					exploited[i].Package, exploited[i].Version = v.Package, v.Version
					pv.KEV, pv.KEVSince, pv.KEVCVE, pv.CVE = true, e.Added, e.CVE, e.CVE
				}
			}
			if pv.CVE == "" && len(pv.CVEs) > 0 {
				pv.CVE = pv.CVEs[0]
			}
			surface = append(surface, pv)
		}
	}
	if len(exploited) > 0 {
		slices.SortFunc(exploited, func(x, y Exploit) int { return strings.Compare(x.Package+x.ID, y.Package+y.ID) })
		out["actively_exploited"] = exploited
	}
	return out, surface, nil
}
