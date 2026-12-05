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
		{ID: "1", Name: "Default Web Site", Dir: `C:\inetpub\logs\LogFiles`, Format: "W3C", Enabled: true, Target: "File"},
		{ID: "2", Name: "shop", Dir: `D:\logs`, Format: "W3C", Enabled: true, Target: "File"},
		{ID: "3", Name: "old", Dir: `C:\inetpub\logs\LogFiles`, Format: "NCSA", Enabled: true, Target: "File"},
		{ID: "4", Name: "quiet", Dir: `C:\inetpub\logs\LogFiles`, Format: "W3C", Enabled: false, Target: "File"},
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
	// A drive root stays a root: "D:" alone is the drive's current folder.
	c = strings.Replace(iisLogsConfig, `directory="D:\logs"`, `directory="D:\"`, 1)
	if sites, _, _ := ParseIISLogs([]byte(c), `C:\Windows`); sites[1].Dir != `D:\` {
		t.Errorf("drive root: %q", sites[1].Dir)
	}
	// Forward slashes, as IIS takes them (S-369-r2-5).
	c = strings.Replace(iisLogsConfig, `directory="D:\logs"`, `directory="D:/logs/"`, 1)
	if sites, _, _ := ParseIISLogs([]byte(c), `C:\Windows`); sites[1].Dir != `D:\logs` {
		t.Errorf("slashes: %q", sites[1].Dir)
	}
	c = strings.Replace(iisLogsConfig, "<sites>", `<sites configSource="sites.config">`, 1)
	if _, _, err := ParseIISLogs([]byte(c), `C:\Windows`); err != ErrIISSitesElsewhere {
		t.Errorf("configSource: %v", err)
	}
}

// A site whose logs cannot be found or are not files is said, never an
// OK with fewer logs (N-369-1).
func TestIISWebLogsNotRead(t *testing.T) {
	for _, c := range []struct{ name, from, to, want string }{
		{"another variable", `directory="D:\logs"`, `directory="%ProgramData%\logs"`, `site shop (log directory %ProgramData%\logs is not`},
		{"relative", `directory="D:\logs"`, `directory="logs"`, `site shop (log directory logs is not`},
		{"drive-relative", `directory="D:\logs"`, `directory="D:logs"`, `site shop (log directory D:logs is not`},
		{"ETW only", `directory="D:\logs"`, `directory="D:\logs" logTargetW3C="ETW"`, `site shop (logs to ETW, not to a file)`},
		{"ETW by default", `<logFile logFormat="W3C" directory`, `<logFile logFormat="W3C" logTargetW3C="ETW" directory`, `site Default Web Site (logs to ETW`},
		{"sites elsewhere", "<sites>", `<sites configSource="sites.config">`, "the sites are in another file"},
	} {
		w := iisHost()
		w.files[`C:\Windows`+winIISConfig] = strings.Replace(iisLogsConfig, c.from, c.to, 1)
		l := WindowsCollector{}.WebLogs(w)
		if l.Status != StatusPartial || l.Reason != ReasonUnsupported || !strings.Contains(l.Detail, c.want) {
			t.Errorf("%s: %s %s %q (%d logs)", c.name, l.Status, l.Reason, l.Detail, len(l.Value))
		}
	}
	// Both ETW and a file: read.
	w := iisHost()
	w.files[`C:\Windows`+winIISConfig] = strings.Replace(iisLogsConfig, `directory="D:\logs"`, `directory="D:\logs" logTargetW3C="File,ETW"`, 1)
	if l := (WindowsCollector{}).WebLogs(w); l.Status != StatusOK || len(l.Value) != 4 {
		t.Errorf("File,ETW: %+v", l)
	}
	// A site's folder on a drive root.
	w.files[`C:\Windows`+winIISConfig] = strings.Replace(iisLogsConfig, `directory="D:\logs"`, `directory="D:\"`, 1)
	w.dirList[`D:\W3SVC2`] = []string{"u_ex261205.log"}
	if l := (WindowsCollector{}).WebLogs(w); l.Status != StatusOK || len(l.Value) != 4 || l.Value[2].Path != `D:\W3SVC2\u_ex261205.log` {
		t.Errorf("drive root: %+v", l)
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
	// HTTP Logging not installed, though the configuration may still name
	// its module.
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
	if got := strings.Join(w.secPaths, " "); got != p+` C:\inetpub\logs\LogFiles\W3SVC1 C:\inetpub\logs\LogFiles C:\inetpub\logs C:\inetpub C:\` {
		t.Errorf("judged %s", got)
	}
	// Above the log directory only replacing counts (S-369-1): the drive
	// root's default lets Users add folders and files, and is trusted; a
	// folder whose children Users may delete is not.
	users := "S-1-5-32-545"
	w.sec = map[string]WinFileSecurity{`C:\`: {Owner: "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", Writers: []string{"S-1-5-18", "S-1-5-32-544", users}, Replacers: []string{"S-1-5-18", "S-1-5-32-544"}}}
	if ok, why, d := winLogTrust(w, p, `C:\inetpub\logs\LogFiles`); !ok {
		t.Errorf("the drive root's default ACL: %s %s", why, d)
	}
	w.sec[`C:\inetpub\logs`] = WinFileSecurity{Owner: "S-1-5-18", Writers: []string{users}, Replacers: []string{users}} // DELETE_CHILD
	if ok, why, d := winLogTrust(w, p, `C:\inetpub\logs\LogFiles`); ok || why != ReasonUntrusted || !strings.Contains(d, `C:\inetpub\logs can be changed by `+users) {
		t.Errorf("Users may delete the log directory: %v %s %s", ok, why, d)
	}
	w.sec = map[string]WinFileSecurity{`C:\inetpub`: {Owner: users, Writers: []string{"S-1-5-18"}}}
	if ok, _, d := winLogTrust(w, p, `C:\inetpub\logs\LogFiles`); ok || !strings.Contains(d, "owner "+users) {
		t.Errorf("a user owns a folder above: %v %s", ok, d)
	}
	link := WinFileSecurity{Owner: "S-1-5-18", Writers: []string{users}}
	w.sec = map[string]WinFileSecurity{`C:\inetpub`: {Owner: "S-1-5-18", Link: &link}}
	if ok, _, d := winLogTrust(w, p, `C:\inetpub\logs\LogFiles`); ok || !strings.Contains(d, "link "+users) {
		t.Errorf("a link above that users may change: %v %s", ok, d)
	}
	// A log directory on a drive root, and on a share: up to the root.
	w.sec, w.secPaths = nil, nil
	if ok, why, d := winLogTrust(w, `D:\W3SVC2\u_ex1.log`, `D:\`); !ok || strings.Join(w.secPaths, " ") != `D:\W3SVC2\u_ex1.log D:\W3SVC2 D:\` {
		t.Errorf("drive root: %v %s %s judged %v", ok, why, d, w.secPaths)
	}
	w.secPaths = nil
	if ok, _, _ := winLogTrust(w, `\\fs\logs\iis\W3SVC2\u_ex1.log`, `\\fs\logs\iis`); !ok || strings.Join(w.secPaths, " ") != `\\fs\logs\iis\W3SVC2\u_ex1.log \\fs\logs\iis\W3SVC2 \\fs\logs\iis \\fs\logs` {
		t.Errorf("share: judged %v", w.secPaths)
	}
	w.sec = nil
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
