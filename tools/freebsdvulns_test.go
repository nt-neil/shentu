package tools

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// The recorded FreeBSD 14.5 runner: pkg audit against the VM's VuXML found
// the file-less sudo 1.8.31 the workflow registered (4 entries, one of them
// CVE-2021-3156, on CISA's KEV list), python312 (2) and zstd (2), of the
// 21 installed.
func TestFreeBSDVulnsReplay(t *testing.T) {
	rp, err := hostenv.LoadReplay("../hostenv/testdata/freebsd/freebsd14-runner-root")
	if err != nil {
		t.Fatal(err)
	}
	withHost(t, rp)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"vulnerabilities":[{"cveID":"CVE-2021-3156","vulnerabilityName":"Sudo Heap-Based Buffer Overflow","dateAdded":"2022-04-06"}]}`)
	}))
	defer srv.Close()
	old := kevURL
	kevURL = srv.URL
	t.Cleanup(func() { kevURL = old })

	out, surface, err := freebsdVulns(context.Background(), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if out["ecosystem"] != "FreeBSD VuXML" || out["packages_checked"] != 21 || out["affected_packages"] != 3 || out["total_vulns"] != 8 {
		t.Errorf("summary: %v", out)
	}
	kev := 0
	for _, v := range surface {
		if v.KEV {
			kev++
			if v.Package != "sudo" || v.Version != "1.8.31" || v.CVE != "CVE-2021-3156" || v.ID != "f3cf4b33-6013-11eb-9a0e-206a8a720317" {
				t.Errorf("kev entry: %+v", v)
			}
		}
	}
	if len(surface) != 8 || kev != 1 {
		t.Errorf("surface: %d entries, %d on KEV: %+v", len(surface), kev, surface)
	}
}
