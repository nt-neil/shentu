package hostenv

import (
	"strings"
	"testing"
)

const iisLogsConfig = `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <sites>
      <site name="Default Web Site" id="1">
        <application path="/"><virtualDirectory path="/" physicalPath="%SystemDrive%\inetpub\wwwroot" /></application>
      </site>
      <site name="shop" id="2">
        <logFile directory="D:\logs" />
      </site>
      <site name="old" id="3">
        <logFile logFormat="NCSA" />
      </site>
      <site name="quiet" id="4">
        <logFile enabled="false" />
      </site>
      <siteDefaults>
        <logFile logFormat="W3C" directory="%SystemDrive%\inetpub\logs\LogFiles" />
      </siteDefaults>
    </sites>
    <globalModules>
      <add name="HttpLoggingModule" image="%windir%\System32\inetsrv\loghttp.dll" />
    </globalModules>
  </system.applicationHost>
</configuration>`

func TestParseIISLogs(t *testing.T) {
	sites, central, err := ParseIISLogs([]byte(iisLogsConfig), `C:\Windows`)
	if err != nil || central != "" || len(sites) != 4 {
		t.Fatalf("%v %q %+v", err, central, sites)
	}
	want := []IISLogSite{
		{ID: "1", Name: "Default Web Site", Dir: `C:\inetpub\logs\LogFiles`, Format: "W3C", Enabled: true},
		{ID: "2", Name: "shop", Dir: `D:\logs`, Format: "W3C", Enabled: true},
		{ID: "3", Name: "old", Dir: `C:\inetpub\logs\LogFiles`, Format: "NCSA", Enabled: true},
		{ID: "4", Name: "quiet", Dir: `C:\inetpub\logs\LogFiles`, Format: "W3C", Enabled: false},
	}
	for i := range want {
		if sites[i] != want[i] {
			t.Errorf("site %d: %+v, want %+v", i, sites[i], want[i])
		}
	}
	c := strings.Replace(iisLogsConfig, "<sites>", `<log centralLogFileMode="CentralW3C" /><sites>`, 1)
	if _, central, _ := ParseIISLogs([]byte(c), `C:\Windows`); central != "CentralW3C" {
		t.Errorf("central %q", central)
	}
}

func iisHost() *fakeWin {
	w := newFakeWin()
	w.files[`C:\Windows`+winIISConfig] = iisLogsConfig
	w.reg[keyIISComponents] = map[string]RegValue{"W3SVC": dword(1), "HttpLogging": dword(1)}
	w.dirList[`C:\inetpub\logs\LogFiles\W3SVC1`] = []string{"u_ex261203.log", "u_ex261205.log", "u_ex261204.log", "notes.txt"}
	w.dirList[`D:\logs\W3SVC2`] = []string{"u_ex261205.log"}
	return w
}

// The newest two W3C files of each enabled site; another format is listed
// to be reported unrecognized; a source with no stat is never verified.
func TestIISWebLogs(t *testing.T) {
	w := iisHost()
	logs := WindowsCollector{}.WebLogs(w)
	if logs.Status != StatusOK {
		t.Fatalf("%+v", logs)
	}
	var got []string
	for _, l := range logs.Value {
		got = append(got, l.Path+"|"+l.Format+"|"+l.Spec)
		if l.Server != "iis" || l.Kind != "access" || l.Verified || l.FileID != "" {
			t.Errorf("%+v", l)
		}
	}
	want := `C:\inetpub\logs\LogFiles\W3SVC1\u_ex261205.log|W3C|#Fields ` +
		`C:\inetpub\logs\LogFiles\W3SVC1\u_ex261204.log|W3C|#Fields ` +
		`D:\logs\W3SVC2\u_ex261205.log|W3C|#Fields ` +
		`C:\inetpub\logs\LogFiles\W3SVC3|NCSA|`
	if strings.Join(got, " ") != want {
		t.Errorf("logs\n%s\nwant\n%s", strings.Join(got, "\n"), strings.ReplaceAll(want, " ", "\n"))
	}
	// IIS as the runners have it: the module named in the configuration,
	// HTTP Logging not installed.
	w.reg[keyIISComponents] = map[string]RegValue{"W3SVC": dword(1)}
	if l := (WindowsCollector{}).WebLogs(w); l.Status != StatusPartial || l.Reason != ReasonNotInstalled || len(l.Value) != 0 {
		t.Errorf("no HTTP Logging: %+v", l)
	}
	delete(w.reg, keyIISComponents) // unread: not concluded
	if l := (WindowsCollector{}).WebLogs(w); l.Status != StatusOK || len(l.Value) != 4 {
		t.Errorf("components unread: %+v", l)
	}
	delete(w.files, `C:\Windows`+winIISConfig)
	if l := (WindowsCollector{}).WebLogs(w); l.Status != StatusOK || len(l.Value) != 0 {
		t.Errorf("no IIS: %+v", l)
	}
}

// A log only SYSTEM, Administrators and TrustedInstaller can change, up
// to the log directory, is verified; a writer on the way is not.
func TestIISLogTrust(t *testing.T) {
	w := iisHost()
	p := `C:\inetpub\logs\LogFiles\W3SVC1\u_ex261205.log`
	if ok, why, d := winLogTrust(w, p, `C:\inetpub\logs\LogFiles`); !ok {
		t.Errorf("default ACLs: %s %s", why, d)
	}
	if got := strings.Join(w.secPaths, " "); got != p+` C:\inetpub\logs\LogFiles\W3SVC1 C:\inetpub\logs\LogFiles` {
		t.Errorf("judged %s", got)
	}
	w.sec = map[string]WinFileSecurity{`C:\inetpub\logs\LogFiles\W3SVC1`: {Owner: "S-1-5-18", Writers: []string{"S-1-5-32-568"}}} // IIS_IUSRS
	if ok, why, d := winLogTrust(w, p, `C:\inetpub\logs\LogFiles`); ok || why != ReasonUntrusted || !strings.Contains(d, "S-1-5-32-568") {
		t.Errorf("a web account may write the folder: %v %s %s", ok, why, d)
	}
	w.sec = nil
	w.denied[p] = true
	if ok, why, _ := winLogTrust(w, p, `C:\inetpub\logs\LogFiles`); ok || why != ReasonUnverified {
		t.Errorf("unreadable security: %v %s", ok, why)
	}
	if ok, _, _ := winLogTrust(w, `C:\elsewhere\u_ex1.log`, `C:\inetpub\logs\LogFiles`); ok {
		t.Error("a log outside the directory")
	}
}
