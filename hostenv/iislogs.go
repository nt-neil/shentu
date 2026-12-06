package hostenv

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io/fs"
	"sort"
	"strings"
)

// IIS's access logs for attack detection (detect.Sources on Windows).
// applicationHost.config says where each site logs: <siteDefaults>'s
// <logFile directory=… logFormat=…>, a site's own <logFile> over it, and
// the site's id. IIS writes a site's log to <directory>\W3SVC<id>\, a new
// file each period (u_exYYMMDD.log and the like), never renaming the old
// one: the newest two files are read, the one being written and the one
// before it, so the end of a period is read after IIS moved on.

// IISLogSite is one site's logging, as applicationHost.config sets it.
type IISLogSite struct {
	ID      string
	Name    string
	Dir     string // the directory the site's W3SVC<id> folder is in
	Format  string // W3C, IIS, NCSA or Custom
	Enabled bool
	Target  string // logTargetW3C: File, ETW or both ("File,ETW")
}

// iisLogFile is <logFile>'s attributes detect reads (empty: not set).
type iisLogFile struct {
	Directory string `xml:"directory,attr"`
	LogFormat string `xml:"logFormat,attr"`
	Enabled   string `xml:"enabled,attr"`
	Target    string `xml:"logTargetW3C,attr"`
}

// ParseIISLogs returns each site's logging from an applicationHost.config,
// in file order, its directory's %SystemDrive%, %windir% and %SystemRoot%
// expanded from systemRoot. central is the server's centralLogFileMode
// when it is not the per-site default ("CentralW3C", "CentralBinary").
// ErrIISSitesElsewhere: the sites are in another file (configSource).
func ParseIISLogs(b []byte, systemRoot string) (sites []IISLogSite, central string, err error) {
	var cfg struct {
		Log struct {
			Mode string `xml:"centralLogFileMode,attr"`
		} `xml:"system.applicationHost>log"`
		Defaults iisLogFile `xml:"system.applicationHost>sites>siteDefaults>logFile"`
		Sites    []struct {
			ID   string      `xml:"id,attr"`
			Name string      `xml:"name,attr"`
			Log  *iisLogFile `xml:"logFile"`
		} `xml:"system.applicationHost>sites>site"`
	}
	if err := xml.Unmarshal(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), &cfg); err != nil {
		return nil, "", err
	}
	if bytes.Contains(b, []byte("configSource")) && sitesElsewhere(b) {
		return nil, "", ErrIISSitesElsewhere
	}
	if m := strings.TrimSpace(cfg.Log.Mode); m != "" && !strings.EqualFold(m, "Site") {
		central = m
	}
	drive := "C:"
	if len(systemRoot) >= 2 && systemRoot[1] == ':' {
		drive = systemRoot[:2]
	}
	pick := func(site, def, builtin string) string {
		if v := strings.TrimSpace(site); v != "" {
			return v
		}
		if v := strings.TrimSpace(def); v != "" {
			return v
		}
		return builtin
	}
	for _, s := range cfg.Sites {
		var own iisLogFile
		if s.Log != nil {
			own = *s.Log
		}
		dir := pick(own.Directory, cfg.Defaults.Directory, `%SystemDrive%\inetpub\logs\LogFiles`)
		dir = expandWinVar(dir, "SystemDrive", drive)
		dir = expandWinVar(dir, "windir", systemRoot)
		dir = expandWinVar(dir, "SystemRoot", systemRoot)
		sites = append(sites, IISLogSite{
			ID:      strings.TrimSpace(s.ID),
			Name:    s.Name,
			Dir:     winDirClean(dir),
			Format:  pick(own.LogFormat, cfg.Defaults.LogFormat, "W3C"),
			Enabled: !strings.EqualFold(pick(own.Enabled, cfg.Defaults.Enabled, "true"), "false"),
			Target:  pick(own.Target, cfg.Defaults.Target, "File"),
		})
	}
	return sites, central, nil
}

// ErrIISSitesElsewhere: <sites configSource=…> keeps the sites, and their
// logging, in another file, which is not read.
var ErrIISSitesElsewhere = errors.New("the sites are in another file (configSource)")

// sitesElsewhere reports a <sites> element with a configSource attribute.
func sitesElsewhere(b []byte) bool {
	d := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))))
	var path []string
	for {
		tok, err := d.Token()
		if err != nil {
			return false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
			if strings.Join(path, ">") == "configuration>system.applicationHost>sites" {
				for _, a := range t.Attr {
					if a.Name.Local == "configSource" {
						return true
					}
				}
				return false
			}
		case xml.EndElement:
			path = path[:len(path)-1]
		}
	}
}

// winDirClean turns a directory's slashes into backslashes (IIS takes
// D:/logs) and drops the trailing ones, keeping a drive
// root's own ("D:\", not "D:", which is the drive's current directory).
func winDirClean(dir string) string {
	d := strings.TrimRight(strings.ReplaceAll(dir, "/", `\`), `\`)
	if len(d) == 2 && d[1] == ':' {
		d += `\`
	}
	return d
}

// winAbsDir: a drive's absolute path (X:\…) or a UNC one (\\…).
func winAbsDir(d string) bool {
	return strings.HasPrefix(d, `\\`) || len(d) >= 3 && d[1] == ':' && d[2] == '\\' &&
		(d[0] >= 'A' && d[0] <= 'Z' || d[0] >= 'a' && d[0] <= 'z')
}

// keyIISComponents lists IIS's installed role services, HttpLogging 1
// among them when IIS writes access logs. The configuration cannot tell:
// an IIS without HTTP Logging may still name its module and set where it
// would log.
const keyIISComponents = `HKLM\SOFTWARE\Microsoft\InetStp\Components`

// iisLogFilesKept is how many of a site's newest log files are read.
const iisLogFilesKept = 2

// WebLogs lists IIS's access logs, each judged (winLogTrust). No IIS is
// none, known. A site logging in a format other than W3C is listed with
// no Spec (format_unrecognized when read); central logging is not read.
func (WindowsCollector) WebLogs(src Source) Obs[[]LogSource] {
	ws, ok := src.(WinSource)
	if !ok {
		return Unknown[[]LogSource](ReasonUnsupported, "not a Windows source")
	}
	root := winSystemRoot(ws)
	path := root + winIISConfig
	b, err := ws.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return OK[[]LogSource](nil) // no IIS
	case err != nil:
		return Unknown[[]LogSource](Classify(err), "applicationHost.config could not be read")
	}
	sites, central, err := ParseIISLogs(b, root)
	if errors.Is(err, ErrIISSitesElsewhere) {
		return Partial[[]LogSource](nil, ReasonUnsupported, "IIS logs not read: "+err.Error())
	}
	if err != nil {
		return Unknown[[]LogSource](ReasonParse, "applicationHost.config could not be parsed")
	}
	if v, err := ws.RegValues(keyIISComponents); err == nil && v["HttpLogging"].Int == 0 {
		return Partial[[]LogSource](nil, ReasonNotInstalled, "IIS writes no access log: its HTTP Logging role service is not installed")
	}
	if central != "" {
		return Partial[[]LogSource](nil, ReasonUnsupported, "IIS logs every site to one file (centralLogFileMode "+central+"): not read yet")
	}
	var out []LogSource
	var unread, unsupported []string
	for _, s := range sites {
		if !s.Enabled || s.ID == "" {
			continue
		}
		if !strings.Contains(strings.ToLower(s.Target), "file") {
			unsupported = append(unsupported, "site "+s.Name+" (logs to "+s.Target+", not to a file)")
			continue
		}
		if strings.Contains(s.Dir, "%") || !winAbsDir(s.Dir) {
			unsupported = append(unsupported, "site "+s.Name+" (log directory "+s.Dir+" is not an absolute path once expanded)")
			continue
		}
		dir := strings.TrimSuffix(s.Dir, `\`) + `\W3SVC` + s.ID
		cfg := path + " (site " + s.Name + ")"
		if !strings.EqualFold(s.Format, "W3C") {
			out = append(out, LogSource{Path: dir, Server: "iis", Kind: "access", Format: s.Format, Config: cfg})
			continue
		}
		names, err := ws.ReadDir(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue // the site has not logged yet
		}
		if err != nil {
			unread = append(unread, dir+" ("+string(Classify(err))+")")
			continue
		}
		type file struct {
			path string
			st   FileStat
		}
		var files []file
		for _, n := range names {
			l := strings.ToLower(n)
			if !strings.HasSuffix(l, ".log") || !(strings.HasPrefix(l, "u_ex") || strings.HasPrefix(l, "ex")) {
				continue
			}
			p := dir + `\` + n
			st, err := Stat(ws, p)
			if (err != nil && !errors.Is(err, ErrNoStat)) || (err == nil && !st.Mode.IsRegular()) {
				continue
			}
			files = append(files, file{p, st}) // no stat (a recording): ordered by name, not verified
		}
		sort.Slice(files, func(i, j int) bool {
			if !files[i].st.ModTime.Equal(files[j].st.ModTime) {
				return files[i].st.ModTime.After(files[j].st.ModTime)
			}
			return files[i].path > files[j].path
		})
		for _, f := range files[:min(len(files), iisLogFilesKept)] {
			ls := LogSource{Path: f.path, Server: "iis", Kind: "access", Format: "W3C", Spec: "#Fields", Config: cfg}
			ls.Verified, ls.Reason, ls.Detail = winLogTrust(ws, f.path, s.Dir)
			if ls.Verified && f.st.ID == "" {
				ls.Verified, ls.Reason, ls.Detail = false, ReasonUnverified, f.path+": the file cannot be told from one swapped in later"
			}
			if ls.Verified {
				ls.FileID = f.st.ID
			}
			out = append(out, ls)
		}
	}
	switch {
	case len(unread) > 0:
		return Partial(out, ReasonPermission, "IIS logs not read: "+strings.Join(append(unread, unsupported...), ", "))
	case len(unsupported) > 0:
		return Partial(out, ReasonUnsupported, "IIS logs not read: "+strings.Join(unsupported, ", "))
	}
	return OK(out)
}

// winLogTrust says whether only SYSTEM, Administrators and TrustedInstaller
// can change the log at p: the file and every folder from it up to the
// sites' log directory top may be written by them only; the folders above
// top, up to the drive or share root, may have entries added by others
// (a drive root lets Users create folders) but not replaced: owner,
// delete, delete-child and permission rights, and links (UntrustedAbove).
func winLogTrust(ws WinSource, p, top string) (bool, Reason, string) {
	base := strings.TrimSuffix(top, `\`)
	if !strings.HasPrefix(strings.ToLower(p), strings.ToLower(base)+`\`) {
		return false, ReasonUnverified, p + " is not under " + top
	}
	above := false
	for cur := p; cur != ""; cur = winLogParent(cur) {
		sec, err := ws.FileSecurity(cur)
		if err != nil {
			return false, ReasonUnverified, cur + ": " + whyUnread(err)
		}
		u := sec.Untrusted()
		if above {
			u = sec.UntrustedAbove()
		}
		if len(u) > 0 {
			return false, ReasonUntrusted, cur + " can be changed by " + strings.Join(u, ", ")
		}
		above = above || strings.EqualFold(strings.TrimSuffix(cur, `\`), base)
	}
	return true, "", ""
}

// winLogParent is the folder above p ("" above a drive root, X:\, or a share
// root, \\server\share).
func winLogParent(p string) string {
	if strings.HasPrefix(p, `\\`) && strings.Count(strings.TrimSuffix(p[2:], `\`), `\`) <= 1 {
		return ""
	}
	i := strings.LastIndex(strings.TrimSuffix(p, `\`), `\`)
	switch {
	case i < 0, len(p) <= 3 && len(p) >= 2 && p[1] == ':':
		return ""
	case i == 2 && p[1] == ':':
		return p[:3]
	}
	return p[:i]
}

// AppUnits: IIS's applications have no journal: none.
func (WindowsCollector) AppUnits(Source) Obs[[]AppUnit] { return OK[[]AppUnit](nil) }

// WebAccounts: Windows accounts are SIDs, judged by winLogTrust: none here.
func (WindowsCollector) WebAccounts(Source) WebAccounts { return WebAccounts{} }
