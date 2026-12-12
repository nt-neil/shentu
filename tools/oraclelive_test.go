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

// Oracle Linux for real (oraclelinux images on a GitHub runner,
// oldlinux.yml): the image's own repositories on Oracle's yum read, the
// base one first; module streams read (OL8 on); OL7 alone says its public
// fixes ended.
func TestPackageVulnsLiveOracleLinux(t *testing.T) {
	if os.Getenv("SHENTU_LIVE_OSV") != "1" {
		t.Skip("SHENTU_LIVE_OSV=1 runs it (an Oracle Linux host, yum.oracle.com reached)")
	}
	ctx := context.Background()
	_, feed, set, _, err := installedSet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if feed.Kind != "elsa" || len(feed.Repos) == 0 || !hostenv.OracleRepoURL.MatchString(feed.Repos[0]) {
		t.Fatalf("feed %+v, want Oracle's yum repositories", feed)
	}
	base := "/OL" + feed.Release + "/baseos/latest/"
	if feed.Release == "7" {
		base = "/OL7/latest/"
	}
	if !strings.Contains(feed.Repos[0], base) {
		t.Errorf("first repository %s, want the base one (%s)", feed.Repos[0], base)
	}
	if len(set.Items) == 0 || set.ModulesUnread != "" {
		t.Fatalf("%d packages, modules unread %q", len(set.Items), set.ModulesUnread)
	}
	out, err := PackageVulns(ctx, &http.Client{Timeout: 5 * time.Minute}, "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	t.Logf("repositories %q\n%s", feed.Repos, b)
	if _, ended := out["public_fixes_ended"]; ended != (feed.Release == "7") {
		t.Errorf("Oracle Linux %s: public_fixes_ended %v", feed.Release, ended)
	}
	if p, _ := out["partial"].(string); strings.Contains(p, "repository OL") || strings.Contains(p, "module") {
		t.Errorf("partial %q", p) // a repository not read, or module streams not read
	}
}
