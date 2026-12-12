package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nt-neil/shentu/hostenv"
)

// TestPackageVulnsLiveRHEL runs package_vulns on the host it runs on, a
// RHEL (UBI) container in CI (oldlinux.yml), against OSV itself, with
// nodejs installed from a module stream. SHENTU_LIVE_OSV=1 turns it on.
func TestPackageVulnsLiveRHEL(t *testing.T) {
	if os.Getenv("SHENTU_LIVE_OSV") != "1" {
		t.Skip("SHENTU_LIVE_OSV=1 runs it (a RHEL host, OSV reached)")
	}
	ctx := context.Background()
	hc := &http.Client{Timeout: 2 * time.Minute}
	_, feed, set, _, err := installedSet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	module := ""
	for _, p := range set.Items {
		if p.Name == "nodejs" {
			module = p.Module
		}
	}
	if !strings.HasPrefix(module, "nodejs:") {
		t.Fatalf("nodejs's module stream %q, want nodejs:<stream> (set.ModulesUnread %q)", module, set.ModulesUnread)
	}
	out, err := PackageVulns(ctx, hc, "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	t.Logf("%s", b)
	if eco, _ := out["ecosystem"].(string); !strings.HasPrefix(eco, "Red Hat:enterprise_linux:") {
		t.Errorf("ecosystem %q", eco)
	}
	if p, _ := out["partial"].(string); strings.Contains(p, "module streams not read") {
		t.Errorf("partial %q", p)
	}
	// OSV itself lists other streams' advisories for this nodejs (a
	// nodejs:22 fix is newer than any nodejs:20): none of them is reported.
	var version string
	for _, p := range set.Items {
		if p.Name == "nodejs" {
			version = p.Version
		}
	}
	other := 0
	for _, e := range feed.Ecosystems {
		var q struct {
			Vulns []struct {
				ID      string `json:"id"`
				Summary string `json:"summary"`
			} `json:"vulns"`
		}
		if err := postJSON(ctx, hc, osvAPI+"/query", map[string]any{"package": map[string]string{"name": "nodejs", "ecosystem": e}, "version": version}, &q); err != nil {
			t.Fatal(err)
		}
		for _, v := range q.Vulns {
			if !strings.Contains(v.Summary, module) {
				other++
			}
		}
	}
	t.Logf("OSV lists %d advisories of other nodejs streams for nodejs %s (%s)", other, version, module)
	// nodejs's advisories listed are of its own stream, by their records.
	var rows []struct {
		Package string   `json:"package"`
		IDs     []string `json:"sample_ids"`
	}
	ab, _ := json.Marshal(out["affected"])
	json.Unmarshal(ab, &rows)
	for _, r := range rows {
		if r.Package != "nodejs" {
			continue
		}
		for _, id := range r.IDs {
			var rec rhelRecord
			if err := getJSON(ctx, hc, osvAPI+"/vulns/"+id, &rec); err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			if keep, unsure := streamOf(rec, "nodejs", module, feed.Ecosystems); !keep || unsure || !strings.Contains(rec.Summary, module) {
				t.Errorf("%s (%q) listed for nodejs of %s: keep %v unsure %v", id, rec.Summary, module, keep, unsure)
			}
		}
	}
}

// RHEL 7 for real (ubi7 on a GitHub runner, oldlinux.yml): the product's
// advisories and ELS's asked, no module query, the end of maintenance said.
func TestPackageVulnsLiveRHEL7(t *testing.T) {
	if os.Getenv("SHENTU_LIVE_OSV") != "1" {
		t.Skip("SHENTU_LIVE_OSV=1 runs it (a RHEL 7 host, OSV reached)")
	}
	ctx := context.Background()
	_, feed, set, _, err := installedSet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(feed.Ecosystems) != 2 || !strings.HasPrefix(feed.Ecosystems[0], "Red Hat:enterprise_linux:7::") || feed.Ecosystems[1] != hostenv.RHELELS7 {
		t.Fatalf("feed %+v, want RHEL 7's product and ELS", feed)
	}
	if len(set.Items) == 0 || set.ModulesUnread != "" {
		t.Fatalf("%d packages, modules unread %q", len(set.Items), set.ModulesUnread)
	}
	out, err := PackageVulns(ctx, &http.Client{Timeout: 2 * time.Minute}, "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	t.Logf("%s", b)
	if e, ok := out["end_of_support"].(EndOfSupport); !ok || e.Extended == "" {
		t.Errorf("end_of_support %v, want RHEL 7's with ELS", out["end_of_support"])
	}
	if p, _ := out["partial"].(string); strings.Contains(p, "module") || strings.Contains(p, "source package names not read") {
		t.Errorf("partial %q", p)
	}
}
