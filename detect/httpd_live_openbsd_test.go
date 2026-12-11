package detect

import (
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nt-neil/shentu/hostenv"
)

// O3b, live in an OpenBSD VM (openbsd.yml's detect job, which starts
// httpd(8) with a default server and nothing else): requests that look
// like attacks reach httpd's access log, WebLogs lists it (httpd's common
// style, unverified), and every line of it splits into its fields.
func TestHttpdLive(t *testing.T) {
	if os.Getenv("SHENTU_LIVE_HTTPD") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("needs httpd running: openbsd.yml's VM only (SHENTU_LIVE_HTTPD=1)")
	}
	reqs := []string{"/index.php?id=1%27%20or%201=1", "/a?q=%3Cscript%3E", "/"}
	for _, r := range reqs {
		req, _ := http.NewRequest("GET", "http://127.0.0.1"+r, nil)
		req.Header.Set("User-Agent", "sqlmap/1.7 (https://sqlmap.org)")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		t.Logf("GET %s: %d", r, resp.StatusCode)
	}
	time.Sleep(time.Second)
	src, err := hostenv.NewLive(hostenv.ForOS("openbsd").Allowlist())
	if err != nil {
		t.Fatal(err)
	}
	logs := hostenv.OpenBSDCollector{}.WebLogs(src)
	var ls *hostenv.LogSource
	for i, l := range logs.Value {
		t.Logf("  %s server=%s format=%s verified=%v %s", l.Path, l.Server, l.Format, l.Verified, l.Reason)
		if l.Kind == "access" {
			ls = &logs.Value[i]
		}
	}
	if ls == nil || ls.Server != "httpd" || ls.Format != "common" || ls.Verified {
		t.Fatalf("httpd's access log: %+v", ls)
	}
	var recs []AccessRecord
	_, res, sig, err := ScanAccess(src, *ls, nil, "", NewBudget(DefaultBudgetBytes, time.Minute), nil, func(r AccessRecord, _ Line) { recs = append(recs, r) })
	t.Logf("read: verified=%v %s; lines %d, unparsed %d", res.Verified, res.Reason, sig.Lines, sig.Unparsed.Count)
	if err != nil || sig.Unparsed.Count != 0 || len(recs) < len(reqs) || res.Verified {
		t.Fatalf("scan: %v, unparsed %d, records %d, verified %v", err, sig.Unparsed.Count, len(recs), res.Verified)
	}
	for _, r := range recs {
		t.Logf("  %s %s %q vhost=%q path=%q query=%q status=%d", r.Time.Format(time.RFC3339), r.Client, r.Request, r.Vhost, r.Path, r.Query, r.Status)
	}
	// Found by query, not by place: the three requests are logged in one
	// second, and the order they are read back in is not theirs.
	var sqli, xss *AccessRecord
	for i, r := range recs[len(recs)-len(reqs):] {
		switch {
		case r.Query == "id=1%27%20or%201=1":
			sqli = &recs[len(recs)-len(reqs)+i]
		case strings.HasPrefix(r.Query, "q="):
			xss = &recs[len(recs)-len(reqs)+i]
		}
	}
	if sqli == nil || sqli.Vhost != "default" || sqli.Client != "127.0.0.1" || sqli.Time.IsZero() || xss == nil {
		t.Errorf("as read: %+v", recs[len(recs)-len(reqs):])
	}
}
