package msrc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// cvrf builds a small CVRF document in MSRC's layout. Each fix is
// "CVE|productID|KB|fixedBuild|severity".
func cvrf(products map[string]string, fixes ...string) string {
	type pn struct{ ProductID, Value string }
	var tree []pn
	for id, name := range products {
		tree = append(tree, pn{id, name})
	}
	var vulns []map[string]any
	for _, f := range fixes {
		p := strings.Split(f, "|")
		vulns = append(vulns, map[string]any{
			"CVE": p[0], "Title": map[string]string{"Value": "title of " + p[0]},
			"Notes": []any{map[string]string{"Value": strings.Repeat("x", 100)}},
			"Threats": []any{map[string]any{"Type": 3, "Description": map[string]string{"Value": p[4]}, "ProductID": []string{p[1]}},
				map[string]any{"Type": 1, "Description": map[string]string{"Value": "ignored"}, "ProductID": []string{p[1]}}},
			"Remediations": []any{
				map[string]any{"Type": 2, "Description": map[string]string{"Value": p[2]}, "ProductID": []string{p[1]}, "FixedBuild": p[3]},
				map[string]any{"Type": 5, "Description": map[string]string{"Value": "workaround"}, "ProductID": []string{p[1]}},
			},
		})
	}
	b, _ := json.Marshal(map[string]any{"DocumentTitle": map[string]string{"Value": "t"}, "ProductTree": map[string]any{
		"Branch": []any{}, "FullProductName": tree}, "Vulnerability": vulns})
	return string(b)
}

var prods = map[string]string{"1": "Windows Server 2022", "2": "Windows Server 2022 (Server Core installation)", "3": "Microsoft Edge"}

func TestParseCVRF(t *testing.T) {
	doc := cvrf(prods, "CVE-1|1|5001|10.0.20348.100|Critical", "CVE-2|2|5001|10.0.20348.100|Important", "CVE-3|3|9999|1.0|Low")
	got, err := ParseCVRF(strings.NewReader(doc), Server)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(got["Microsoft Edge"]) != 0 {
		t.Fatalf("only Windows Server products are kept: %+v", got)
	}
	f := got["Windows Server 2022"][0]
	if f != (Fix{CVE: "CVE-1", Title: "title of CVE-1", Severity: "Critical", KB: "5001", FixedBuild: "10.0.20348.100"}) {
		t.Errorf("fix %+v", f)
	}
	bad := `{"Vulnerability":[],"ProductTree":{"FullProductName":[]}}`
	if _, err := ParseCVRF(strings.NewReader(bad), Server); err == nil {
		t.Error("Vulnerability before ProductTree must be refused (it would be dropped)")
	}
	for _, s := range []string{``, `[]`, `{"ProductTree":`, `{"DocumentTitle":{}}`} {
		if _, err := ParseCVRF(strings.NewReader(s), Server); err == nil {
			t.Errorf("%q must be an error", s)
		}
	}
}

func TestCompareBuild(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"10.0.20348.2762", "10.0.20348.2762", 0}, {"10.0.20348.999", "10.0.20348.2762", -1},
		{"10.0.20348.10000", "10.0.20348.2762", 1}, {"10.0.20348", "10.0.20348.1", -1}} {
		if got := CompareBuild(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s: %d", c.a, c.b, got)
		}
	}
}

func TestCheck(t *testing.T) {
	months := map[string]Month{
		"2026-Nov": {Products: map[string][]Fix{"Windows Server 2022": {{CVE: "CVE-N1", KB: "5003", FixedBuild: "10.0.20348.300"}, {CVE: "CVE-N2", KB: "5003", FixedBuild: "10.0.20348.300"}}}},
		"2026-Oct": {Products: map[string][]Fix{"Windows Server 2025": {{CVE: "CVE-X", FixedBuild: "10.0.26100.1"}}}},
		"2026-Sep": {Products: map[string][]Fix{"Windows Server 2022": {{CVE: "CVE-S1", KB: "5002", FixedBuild: "10.0.20348.200"}}}},
		"2026-Aug": {Products: map[string][]Fix{"Windows Server 2022": {{CVE: "CVE-A1", KB: "5001", FixedBuild: "10.0.20348.100"}}}},
		"2026-Jul": {Products: map[string][]Fix{"Windows Server 2022": {{CVE: "CVE-J1", FixedBuild: "10.0.20348.50"}}}},
	}
	ids := []string{"2026-Nov", "2026-Oct", "2026-Sep", "2026-Aug", "2026-Jul"}
	var fetched []string
	get := func(id string) (Month, error) { fetched = append(fetched, id); return months[id], nil }

	r, _ := Check("Windows Server 2022", "10.0.20348.150", nil, ids, 24, get)
	if len(r.Missing) != 3 || r.Current != "2026-Aug" || strings.Join(fetched, ",") != "2026-Nov,2026-Oct,2026-Sep,2026-Aug" {
		t.Errorf("walk stops at the first month the host has: %+v fetched %v", r, fetched)
	}
	r, _ = Check("Windows Server 2022", "10.0.20348.150", map[string]bool{"5003": true}, ids, 24, get)
	if len(r.Missing) != 0 || r.Current != "2026-Nov" {
		t.Errorf("the newest cumulative KB installed: nothing missing: %+v", r)
	}
	r, _ = Check("Windows Server 2022", "10.0.20348.50", map[string]bool{"5002": true}, ids, 24, get)
	if len(r.Missing) != 2 || r.Current != "2026-Sep" {
		t.Errorf("September's KB installed: November's fixes missing: %+v", r)
	}
	r, _ = Check("Windows Server 2022", "10.0.20348.10", nil, ids, 2, get)
	if r.Current != "" || len(r.Months) != 2 {
		t.Errorf("maxMonths bounds the walk: %+v", r)
	}
	_, err := Check("Windows Server 2022", "1", nil, ids, 24, func(string) (Month, error) { return Month{}, fmt.Errorf("offline") })
	if err == nil {
		t.Error("a failed month is an error, not a clean result")
	}
}

func TestClientCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/updates":
			fmt.Fprint(w, `{"value":[{"ID":"2026-Oct","InitialReleaseDate":"2026-10-14T07:00:00Z"},{"ID":"2026-Nov","InitialReleaseDate":"2026-11-11T08:00:00Z"}]}`)
		case "/cvrf/2026-Nov":
			fmt.Fprint(w, cvrf(prods, "CVE-1|1|5001|10.0.20348.100|Critical"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	// The cache's age comes from the files' times, which are real: "now"
	// must start at the real time, not a fixed date that goes stale.
	now := time.Now().UTC()
	c := &Client{HTTP: srv.Client(), API: srv.URL, CacheDir: t.TempDir(), Now: func() time.Time { return now }}
	ctx := context.Background()
	ids, err := c.Releases(ctx)
	if err != nil || strings.Join(ids, ",") != "2026-Nov,2026-Oct" {
		t.Fatalf("newest first: %v %v", ids, err)
	}
	m, err := c.Month(ctx, "2026-Nov", true)
	if err != nil || len(m.Products["Windows Server 2022"]) != 1 {
		t.Fatalf("month: %+v %v", m, err)
	}
	before := hits.Load()
	if _, err := c.Releases(ctx); err != nil {
		t.Fatal(err)
	}
	if m2, err := c.Month(ctx, "2026-Nov", true); err != nil || hits.Load() != before || m2.ID != "2026-Nov" {
		t.Errorf("cached release list and month must not refetch: %d → %d, %v", before, hits.Load(), err)
	}
	now = now.Add(8 * 24 * time.Hour) // past the weekly refresh of a recent month
	c.Now = func() time.Time { return now }
	if _, err := c.Month(ctx, "2026-Nov", true); err != nil || hits.Load() == before {
		t.Errorf("a stale recent month is refetched: %v", err)
	}
	if _, err := c.Month(ctx, "2026-Dec", true); err == nil {
		t.Error("HTTP 404 must be an error")
	}
	if _, err := c.Month(ctx, "../../etc", true); err == nil {
		t.Error("a release id with a path in it must be refused")
	}
}

// W50: MSRC added CVE-2026-105519 (out of band, exploited) to its 2026-Dec
// release on 12-10, two days after it came out: a host that kept 12-08's
// copy reads it the day the release list shows the revision, not when the
// weekly refresh comes round. Unrevised, the copy kept is used.
func TestClientRefetchRevised(t *testing.T) {
	var cvrfHits atomic.Int32
	revised := "2026-12-08T08:00:00Z"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/updates":
			fmt.Fprintf(w, `{"value":[{"ID":"2026-Dec","InitialReleaseDate":"2026-12-08T08:00:00Z","CurrentReleaseDate":%q}]}`, revised)
		case "/cvrf/2026-Dec":
			n := cvrfHits.Add(1)
			fixes := "CVE-1|1|5001|10.0.20348.100|Critical"
			if n > 1 {
				fixes += ";CVE-2|1|5002|10.0.20348.200|Critical"
			}
			fmt.Fprint(w, cvrf(prods, strings.Split(fixes, ";")...))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	now := time.Now().UTC()
	dir := t.TempDir()
	client := func() *Client {
		return &Client{HTTP: srv.Client(), API: srv.URL, CacheDir: dir, Now: func() time.Time { return now }}
	}
	ctx := context.Background()
	month := func() Month {
		c := client()
		if _, err := c.Releases(ctx); err != nil {
			t.Fatal(err)
		}
		m, err := c.Month(ctx, "2026-Dec", true)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := month(); len(m.Products["Windows Server 2022"]) != 1 || cvrfHits.Load() != 1 {
		t.Fatalf("first fetch: %+v, %d fetches", m, cvrfHits.Load())
	}
	// a day on, the list (refreshed daily) names no new revision: the copy kept
	now = now.Add(25 * time.Hour)
	if month(); cvrfHits.Load() != 1 {
		t.Errorf("unrevised release refetched: %d fetches", cvrfHits.Load())
	}
	// two days on, MSRC revised it: refetched though the copy is a week fresh
	revised = "2026-12-10T08:00:00Z"
	now = now.Add(25 * time.Hour)
	if m := month(); len(m.Products["Windows Server 2022"]) != 2 || cvrfHits.Load() != 2 {
		t.Errorf("revised release: %+v, %d fetches, want refetched with CVE-2", m, cvrfHits.Load())
	}
	// and once refetched, kept again
	now = now.Add(25 * time.Hour)
	if month(); cvrfHits.Load() != 2 {
		t.Errorf("refetched release fetched again: %d fetches", cvrfHits.Load())
	}
}

func TestRevisedSince(t *testing.T) {
	d := func(s string) time.Time { v, _ := time.Parse(time.RFC3339, s); return v }
	for _, c := range []struct {
		m       Month
		revised string
		want    bool
	}{
		{Month{Revised: d("2026-12-08T08:00:00Z")}, "2026-12-10T08:00:00Z", true},
		{Month{Revised: d("2026-12-10T08:00:00Z")}, "2026-12-10T08:00:00Z", false},
		{Month{Fetched: d("2026-12-09T00:00:00Z")}, "2026-12-10T08:00:00Z", true}, // kept before Revised was: by when fetched
		{Month{Fetched: d("2026-12-11T00:00:00Z")}, "2026-12-10T08:00:00Z", false},
		{Month{Revised: d("2026-12-08T08:00:00Z")}, "", false}, // the list gave none
	} {
		var r time.Time
		if c.revised != "" {
			r = d(c.revised)
		}
		if got := revisedSince(c.m, r); got != c.want {
			t.Errorf("revisedSince(%+v, %s) = %v, want %v", c.m, c.revised, got, c.want)
		}
	}
}

// N9: a CVE with a cumulative update and a hotpatch (as Server 2022 and
// 2025 have in MSRC's 2025-Mar release) is covered by either.
func TestCheckAnyFixCovers(t *testing.T) {
	m := Month{Products: map[string][]Fix{"Windows Server 2022": {
		{CVE: "CVE-2024-9157", KB: "5053603", FixedBuild: "10.0.20348.3328"},                 // Security Update
		{CVE: "CVE-2024-9157", KB: "5053638", FixedBuild: "10.0.20348.3270", Hotpatch: true}, // SecurityHotpatchUpdate
	}}}
	get := func(string) (Month, error) { return m, nil }
	r, err := Check("Windows Server 2022", "10.0.20348.3270", nil, []string{"2025-Mar"}, 24, get)
	if err != nil || len(r.Missing) != 0 || r.Current != "2025-Mar" {
		t.Errorf("a hotpatched host has the fix: %+v %v", r, err)
	}
	r, _ = Check("Windows Server 2022", "10.0.20348.3207", nil, []string{"2025-Mar"}, 24, get)
	if len(r.Missing) != 1 || r.Missing[0].KB != "5053603" {
		t.Errorf("one missing CVE, reported with its cumulative update: %+v", r.Missing)
	}
	// A cumulative-chain build past the hotpatch's number is not the hotpatch.
	r, _ = Check("Windows Server 2022", "10.0.20348.3300", nil, []string{"2025-Mar"}, 24, get)
	if len(r.Missing) != 1 {
		t.Errorf("a hotpatch build counts only exactly or by its KB: %+v", r.Missing)
	}
	r, _ = Check("Windows Server 2022", "10.0.20348.3300", map[string]bool{"5053638": true}, []string{"2025-Mar"}, 24, get)
	if len(r.Missing) != 0 {
		t.Errorf("the installed hotpatch KB covers it: %+v", r.Missing)
	}
}

func TestParseCVRFHotpatch(t *testing.T) {
	doc := `{"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Windows Server 2025"}]},"Vulnerability":[{"CVE":"CVE-1",` +
		`"Remediations":[{"Type":2,"SubType":"Security Update","Description":{"Value":"5053598"},"ProductID":["1"],"FixedBuild":"10.0.26100.3476"},` +
		`{"Type":2,"SubType":"SecurityHotpatchUpdate","Description":{"Value":"5053636"},"ProductID":["1"],"FixedBuild":"10.0.26100.3403"}]}]}`
	got, err := ParseCVRF(strings.NewReader(doc), Server)
	if err != nil {
		t.Fatal(err)
	}
	f := got["Windows Server 2025"]
	if len(f) != 2 || f[0].Hotpatch || !f[1].Hotpatch {
		t.Errorf("hotpatch marked from SubType: %+v", f)
	}
}

// N7: no checked release names the product: unknown, not "nothing missing".
func TestCheckProductNeverNamed(t *testing.T) {
	get := func(string) (Month, error) {
		return Month{Products: map[string][]Fix{"Windows Server 2025": {{CVE: "CVE-1", FixedBuild: "10.0.26100.1"}}}}, nil
	}
	if r, err := Check("Windows Server 2019", "10.0.17763.1", nil, []string{"a", "b"}, 24, get); err == nil || len(r.Missing) != 0 {
		t.Errorf("a product no release names must be an error: %+v %v", r, err)
	}
}

// N13: the cache never creates the state directory it lives in.
func TestCacheNeedsStateDir(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, cvrf(prods, "CVE-1|1|5001|10.0.20348.100|Critical"))
	}))
	defer srv.Close()
	state := filepath.Join(t.TempDir(), "state") // not made
	c := &Client{HTTP: srv.Client(), API: srv.URL, CacheDir: filepath.Join(state, "cache")}
	if _, err := c.Month(context.Background(), "2026-Nov", true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("the cache created the state directory: %v", err)
	}
}

// Round 2: a CVE listed with a hotpatch alone is judged, on a host off the
// hotpatch, by the month's cumulative update; without one it cannot be told.
func TestCheckHotpatchOnlyCVE(t *testing.T) {
	month := Month{Products: map[string][]Fix{"Windows Server 2025": {
		{CVE: "CVE-CU", KB: "5070001", FixedBuild: "10.0.26100.4000"},
		{CVE: "CVE-HP", KB: "5070002", FixedBuild: "10.0.26100.3900", Hotpatch: true},
	}}}
	get := func(string) (Month, error) { return month, nil }
	r, _ := Check("Windows Server 2025", "10.0.26100.4000", nil, []string{"m"}, 24, get)
	if len(r.Missing) != 0 || len(r.CannotTell) != 0 || r.Current != "m" {
		t.Errorf("the month's CU covers the hotpatch-only CVE: %+v", r)
	}
	r, _ = Check("Windows Server 2025", "10.0.26100.3950", nil, []string{"m"}, 24, get)
	if len(r.Missing) != 2 {
		t.Errorf("below the CU, both are missing: %+v", r.Missing)
	}
	// Round 3 (S1): the fix to install is the month's cumulative update,
	// for the hotpatch-only CVE too; a host short of it cannot take the
	// hotpatch.
	for _, m := range r.Missing {
		if m.KB != "5070001" || m.Hotpatch {
			t.Errorf("%s: advises KB%s (hotpatch %v), want the CU KB5070001", m.CVE, m.KB, m.Hotpatch)
		}
	}
	// Round 3 re-review (N-2): only the KB and build come from the CU; the
	// CVE keeps its own title and severity.
	sev := Month{Products: map[string][]Fix{"Windows Server 2025": {
		{CVE: "CVE-CU", Title: "Low thing", Severity: "Low", KB: "5070001", FixedBuild: "10.0.26100.4000"},
		{CVE: "CVE-HP", Title: "Critical thing", Severity: "Critical", KB: "5070002", FixedBuild: "10.0.26100.3900", Hotpatch: true},
	}}}
	r, _ = Check("Windows Server 2025", "10.0.26100.3950", nil, []string{"m"}, 24, func(string) (Month, error) { return sev, nil })
	for _, m := range r.Missing {
		if m.CVE == "CVE-HP" && (m.Severity != "Critical" || m.Title != "Critical thing" || m.KB != "5070001" || m.FixedBuild != "10.0.26100.4000" || m.Hotpatch) {
			t.Errorf("hotpatch-only CVE reported as %+v", m)
		}
	}
	// A CVE listing both: the CU is reported even when the hotpatch's
	// build number sorts higher.
	both := Month{Products: map[string][]Fix{"Windows Server 2025": {
		{CVE: "CVE-X", KB: "5070003", FixedBuild: "10.0.26100.4100", Hotpatch: true},
		{CVE: "CVE-X", KB: "5070001", FixedBuild: "10.0.26100.4000"},
	}}}
	r, _ = Check("Windows Server 2025", "10.0.26100.3950", nil, []string{"m"}, 24, func(string) (Month, error) { return both, nil })
	if len(r.Missing) != 1 || r.Missing[0].KB != "5070001" || r.Missing[0].CVE != "CVE-X" {
		t.Errorf("CU and hotpatch: %+v", r.Missing)
	}
	only := Month{Products: map[string][]Fix{"Windows Server 2025": {{CVE: "CVE-HP", KB: "5070002", FixedBuild: "10.0.26100.3900", Hotpatch: true}}}}
	r, _ = Check("Windows Server 2025", "10.0.26100.4000", nil, []string{"m"}, 24, func(string) (Month, error) { return only, nil })
	if len(r.Missing) != 0 || len(r.CannotTell) != 1 || r.Current != "" {
		t.Errorf("no CU in the month: cannot tell, not missing, not current: %+v", r)
	}
}

// N-471-1, N-471-2, S-471-1 (#471 review 1): a fake MSRC whose list and
// documents the test sets per step.
type msrcFake struct {
	updates string         // the /updates body
	status  map[string]int // by release: answer this status, not the document
	hits    map[string]*atomic.Int32
}

func (f *msrcFake) serve(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/updates" {
			fmt.Fprint(w, f.updates)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/cvrf/")
		if f.hits[id] == nil {
			http.NotFound(w, r)
			return
		}
		f.hits[id].Add(1)
		if s := f.status[id]; s != 0 {
			w.WriteHeader(s)
			return
		}
		fmt.Fprint(w, cvrf(prods, "CVE-1|1|5001|10.0.20348.100|Critical"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func updatesOf(dates map[string]string) string {
	var v []string
	for _, id := range []string{"2026-Dec", "2026-Nov", "2026-Oct"} {
		d, ok := dates[id]
		cur := "null"
		if ok {
			cur = fmt.Sprintf("%q", d)
		}
		init := map[string]string{"2026-Dec": "2026-12-08", "2026-Nov": "2026-11-10", "2026-Oct": "2026-10-13"}[id]
		v = append(v, fmt.Sprintf(`{"ID":%q,"InitialReleaseDate":"%sT08:00:00Z","CurrentReleaseDate":%s}`, id, init, cur))
	}
	return `{"value":[` + strings.Join(v, ",") + `]}`
}

func TestClientRevisedRefetchFails(t *testing.T) {
	// the copies' age is their file's (written now): the clock runs from now
	now, dir, ctx := time.Now().UTC(), t.TempDir(), context.Background()
	day := func(d time.Time) string { return d.Format("2006-01-02") }
	f := &msrcFake{updates: updatesOf(map[string]string{"2026-Dec": now.Add(-time.Hour).Format(time.RFC3339)}),
		status: map[string]int{}, hits: map[string]*atomic.Int32{"2026-Dec": {}}}
	srv := f.serve(t)
	fetched := now
	run := func() (*Client, Month, error) {
		c := &Client{HTTP: srv.Client(), API: srv.URL, CacheDir: dir, Now: func() time.Time { return now }}
		if _, err := c.Releases(ctx); err != nil {
			t.Fatal(err)
		}
		m, err := c.Month(ctx, "2026-Dec", true)
		return c, m, err
	}
	if _, _, err := run(); err != nil {
		t.Fatal(err)
	}
	// MSRC revises it a day on, and refuses the refetch: the copy kept (a
	// week fresh) is used, and said; never "MSRC data unavailable".
	now = now.Add(25 * time.Hour)
	f.updates = updatesOf(map[string]string{"2026-Dec": now.Add(-time.Hour).Format(time.RFC3339)})
	f.status["2026-Dec"] = http.StatusTooManyRequests
	c, m, err := run()
	if err != nil || len(m.Products["Windows Server 2022"]) != 1 || f.hits["2026-Dec"].Load() != 2 {
		t.Fatalf("refetch refused: %+v, err %v, %d fetches; want the copy kept", m, err, f.hits["2026-Dec"].Load())
	}
	if n := c.Notes(); len(n) != 1 || !strings.Contains(n[0], "MSRC revised release 2026-Dec on "+day(now.Add(-time.Hour))+"; fetching it again failed") ||
		!strings.Contains(n[0], "HTTP 429") || !strings.Contains(n[0], "the copy fetched "+day(fetched)+" used") {
		t.Errorf("notes %q", n)
	}
	// past its week, with no copy in date, the refusal is the answer, as before
	now = now.Add(7 * 24 * time.Hour)
	if _, _, err := run(); err == nil || !strings.Contains(err.Error(), "HTTP 429") {
		t.Errorf("no copy in date: err %v", err)
	}
}

// An older release MSRC revised (as it did the last 24 in 2026-12) is kept by
// age: not fetched again until its month is out.
func TestClientOlderRevisedKept(t *testing.T) {
	f := &msrcFake{updates: updatesOf(nil), status: map[string]int{}, hits: map[string]*atomic.Int32{"2026-Oct": {}}}
	srv := f.serve(t)
	now, dir, ctx := time.Now().UTC(), t.TempDir(), context.Background()
	for day := range 5 {
		f.updates = updatesOf(map[string]string{"2026-Oct": now.Format(time.RFC3339)}) // revised every day
		c := &Client{HTTP: srv.Client(), API: srv.URL, CacheDir: dir, Now: func() time.Time { return now }}
		if _, err := c.Releases(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Month(ctx, "2026-Oct", false); err != nil {
			t.Fatal(day, err)
		}
		now = now.Add(25 * time.Hour)
	}
	if n := f.hits["2026-Oct"].Load(); n != 1 {
		t.Errorf("older release fetched %d times in 5 days, want once (by age)", n)
	}
}

// A revision date in another form is that release's revision not told: the
// list is still read, the copy kept by age, and the date said.
func TestClientRevisionDateForms(t *testing.T) {
	start := time.Now().UTC()
	later := start.Add(24 * time.Hour) // revised after the copy was fetched
	read := later.In(time.FixedZone("", 9*3600)).Format(time.RFC3339)
	for _, d := range []string{"", later.Format("2006-01-02"), later.Format("2006-01-02T15:04:05"), read} {
		f := &msrcFake{updates: updatesOf(map[string]string{"2026-Dec": start.Add(-time.Hour).Format(time.RFC3339)}), status: map[string]int{}, hits: map[string]*atomic.Int32{"2026-Dec": {}}}
		srv := f.serve(t)
		now, dir, ctx := start, t.TempDir(), context.Background()
		client := func() *Client {
			return &Client{HTTP: srv.Client(), API: srv.URL, CacheDir: dir, Now: func() time.Time { return now }}
		}
		c := client()
		if _, err := c.Releases(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Month(ctx, "2026-Dec", true); err != nil {
			t.Fatal(err)
		}
		now = now.Add(25 * time.Hour)
		f.updates = updatesOf(map[string]string{"2026-Dec": d})
		c = client()
		ids, err := c.Releases(ctx)
		if err != nil || len(ids) != 3 {
			t.Errorf("%q: the list unread: %v %v", d, ids, err)
			continue
		}
		if _, err := c.Month(ctx, "2026-Dec", true); err != nil {
			t.Fatal(err)
		}
		hits, notes := f.hits["2026-Dec"].Load(), c.Notes()
		switch d {
		case "": // none given: kept by age, nothing to say
			if hits != 1 || len(notes) != 0 {
				t.Errorf("%q: %d fetches, notes %q", d, hits, notes)
			}
		case read: // read (another zone): a revision after the copy, refetched
			if hits != 2 || len(notes) != 0 {
				t.Errorf("%q: %d fetches, notes %q", d, hits, notes)
			}
		default:
			if hits != 1 || len(notes) != 1 || !strings.Contains(notes[0], fmt.Sprintf("a revision date not read (%q)", d)) {
				t.Errorf("%q: %d fetches, notes %q", d, hits, notes)
			}
		}
	}
}
