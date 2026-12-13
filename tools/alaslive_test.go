package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nt-neil/shentu/hostenv"
)

// Amazon Linux for real (amazonlinux images on a GitHub runner,
// oldlinux.yml's amazonlinux job): every repository Shentu reads on this
// host, and each amazon-linux-extras topic named in SHENTU_LIVE_ALAS_TOPICS
// (Amazon Linux 2), that has updateinfo has a sha256 or sha1 checksum for
// it in its repomd; those with no updateinfo at all are named, not failed
// (Amazon Linux 2's lustre and testing topics, 2026-12-13: package_vulns
// says them not checked). Each repomd is written to SHENTU_LIVE_ALAS_OUT
// for review.
// package_vulns reads them all (no partial). Amazon Linux 1 has no feed:
// cannot tell, nothing read.
func TestPackageVulnsLiveAmazonLinux(t *testing.T) {
	if os.Getenv("SHENTU_LIVE_ALAS") != "1" {
		t.Skip("SHENTU_LIVE_ALAS=1 runs it (an Amazon Linux host, cdn.amazonlinux.com reached)")
	}
	ctx := context.Background()
	hc := &http.Client{Timeout: 5 * time.Minute}
	_, feed, set, _, err := installedSet(ctx)
	if feed.Kind == "" {
		out, err := PackageVulns(ctx, hc, "")
		if err == nil || !strings.Contains(err.Error(), "cannot tell") || out != nil {
			t.Fatalf("no feed (Amazon Linux 1): %v %v, want cannot tell", out, err)
		}
		t.Logf("no feed: %v", err)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if feed.Kind != "alas" || len(set.Items) == 0 {
		t.Fatalf("feed %+v, %d packages", feed, len(set.Items))
	}
	plat, _ := hostPlatform()
	arch := hostenv.RPMArch(plat.Arch)
	lists := map[string]string{"core": alasMirrorList(feed.Release, arch)}
	for _, topic := range feed.Repos {
		lists["extras-"+topic] = alasExtrasMirrorList(topic, arch)
	}
	for _, topic := range strings.Split(os.Getenv("SHENTU_LIVE_ALAS_TOPICS"), ",") {
		if topic != "" && feed.Release == "2" {
			lists["extras-"+topic] = alasExtrasMirrorList(topic, arch)
		}
	}
	dir := os.Getenv("SHENTU_LIVE_ALAS_OUT")
	for name, ml := range lists {
		if ml == "" {
			t.Errorf("%s: no mirror list", name)
			continue
		}
		base, err := httpFirstLine(ctx, hc, ml)
		if err != nil {
			t.Errorf("%s: %s: %v", name, ml, err)
			continue
		}
		repomd, err := httpBody(ctx, hc, strings.TrimSuffix(base, "/")+"/repodata/repomd.xml", 1<<20)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if dir != "" {
			if err := os.WriteFile(filepath.Join(dir, name+"-repomd.xml"), repomd, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		d := updateinfoData.Find(repomd) // read with the product's own patterns (S-505-1)
		switch {
		case d == nil:
			t.Logf("%s: %s, no updateinfo (not counted)", name, base)
		case updateinfoSHA256.Match(d):
			t.Logf("%s: %s, updateinfo checksum sha256", name, base)
		case updateinfoSHA1.Match(d):
			t.Logf("%s: %s, updateinfo checksum sha1", name, base)
		default:
			t.Errorf("%s: repomd gives no sha256 or sha1 checksum for updateinfo", name)
		}
	}
	out, err := PackageVulns(ctx, hc, "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	t.Logf("Amazon Linux %s, topics %q\n%s", feed.Release, feed.Repos, b)
	if p, ok := out["partial"]; ok {
		t.Errorf("partial %v", p)
	}
}
