//go:build windows

package detect

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/nt-neil/shentu/hostenv"
)

// TestIISLive installs IIS on this host, sends it requests and reads its
// log as the patrol would: the GitHub windows runners only (windows.yml
// sets SHENTU_LIVE_IIS=1), never anyone's own machine or VM.
func TestIISLive(t *testing.T) {
	if os.Getenv("SHENTU_LIVE_IIS") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("installs IIS: GitHub windows runners only (SHENTU_LIVE_IIS=1)")
	}
	ps := func(script string) string {
		t.Helper()
		out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$ProgressPreference='SilentlyContinue'; "+script).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s\n%s", err, out, script)
		}
		return strings.TrimSpace(string(out))
	}
	t0 := time.Now()
	t.Logf("before: Web-Server %s, Web-Http-Logging %s", ps("(Get-WindowsFeature Web-Server).InstallState"), ps("(Get-WindowsFeature Web-Http-Logging).InstallState"))
	// With no HTTP Logging, IIS writes no access log, and WebLogs says so.
	if ps("(Get-WindowsFeature Web-Http-Logging).Installed") != "True" {
		ps("Install-WindowsFeature Web-Server | Out-Null")
		src, err := hostenv.NewLive(hostenv.ForOS("windows").Allowlist())
		if err != nil {
			t.Fatal(err)
		}
		if l := (hostenv.WindowsCollector{}).WebLogs(src); l.Status != hostenv.StatusPartial || !strings.Contains(l.Detail, "HTTP Logging") {
			_, cerr := src.ReadFile(`C:\Windows\System32\inetsrv\config\applicationHost.config`)
			_, derr := src.ReadFile(`C:\Windows\System32\inetsrv\loghttp.dll`)
			t.Errorf("IIS without HTTP Logging: %s %s %s (%d logs); reading the config: %v; loghttp.dll: %v; loghttp.dll %s; config: %s", l.Status, l.Reason, l.Detail, len(l.Value), cerr, derr,
				ps("Test-Path $env:SystemRoot\\System32\\inetsrv\\loghttp.dll"),
				ps("Select-String -Path $env:SystemRoot\\System32\\inetsrv\\config\\applicationHost.config -Pattern 'HttpLogging' | ForEach-Object { $_.Line.Trim() }"))
		}
	}
	ps("Install-WindowsFeature Web-Server, Web-Http-Logging | Out-Null")
	t.Logf("IIS installed: %v", time.Since(t0).Round(time.Second))
	ps("Set-Content -Path C:\\inetpub\\wwwroot\\index.html -Value ok")
	reqs := []string{
		"/index.html?id=1%27%20or%201=1",
		"/a%2Fb/../index.html?q=%3Cscript%3E",
		"/index.html",
	}
	for _, r := range reqs {
		t.Logf("GET %s: %s", r, ps("try { (Invoke-WebRequest -UseBasicParsing -UserAgent 'sqlmap/1.7 (https://sqlmap.org)' -Uri 'http://127.0.0.1"+r+"').StatusCode } catch { $_.Exception.Message }"))
	}
	// HTTP.sys writes the log from a buffer: flushed, then waited for.
	for i := 0; ; i++ {
		ps("netsh http flush logbuffer | Out-Null")
		files := ps("Get-ChildItem -Recurse -File C:\\inetpub\\logs\\LogFiles -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName + ' ' + $_.Length }")
		if files != "" || i == 12 {
			t.Logf("log files: %s", files)
			break
		}
		time.Sleep(5 * time.Second)
	}
	t.Logf("logFile settings: %s", ps("Select-String -Path $env:SystemRoot\\System32\\inetsrv\\config\\applicationHost.config -Pattern '<site |<logFile|centralLogFileMode' | ForEach-Object { $_.Line.Trim() }"))

	src, err := hostenv.NewLive(hostenv.ForOS("windows").Allowlist())
	if err != nil {
		t.Fatal(err)
	}
	logs := hostenv.WindowsCollector{}.WebLogs(src)
	t.Logf("WebLogs: %s %s", logs.Status, logs.Detail)
	var ls *hostenv.LogSource
	for i, l := range logs.Value {
		t.Logf("  %s format=%s verified=%v %s %s", l.Path, l.Format, l.Verified, l.Reason, l.Detail)
		if ls == nil && strings.Contains(l.Path, `\W3SVC1\`) {
			ls = &logs.Value[i]
		}
	}
	if ls == nil {
		t.Fatal("no log of the default site")
	}
	if !ls.Verified {
		t.Errorf("the default site's log is not verified: %s %s", ls.Reason, ls.Detail)
	}
	var recs []AccessRecord
	_, res, sig, err := ScanAccess(src, *ls, nil, "", NewBudget(DefaultBudgetBytes, time.Minute), nil, func(r AccessRecord, _ Line) { recs = append(recs, r) })
	t.Logf("read: verified=%v %s; lines %d, unparsed %d", res.Verified, res.Reason, sig.Lines, sig.Unparsed.Count)
	if err != nil || sig.Unparsed.Count != 0 || len(recs) < len(reqs) {
		t.Fatalf("scan: %v, unparsed %d, records %d", err, sig.Unparsed.Count, len(recs))
	}
	if !res.Verified {
		t.Errorf("the lines read are not verified: %s", res.Reason)
	}
	for _, r := range recs {
		t.Logf("  %s %s %q path=%q query=%q status=%d ua=%q", r.Time.Format(time.RFC3339), r.Client, r.Request, r.Path, r.Query, r.Status, r.UserAgent)
	}
	last := recs[len(recs)-len(reqs):]
	if last[0].Query != "id=1%27%20or%201=1" || last[0].UserAgent != "sqlmap/1.7 (https://sqlmap.org)" || last[0].Client == "" || last[0].Time.IsZero() {
		t.Errorf("first request as read: %+v", last[0])
	}
}
