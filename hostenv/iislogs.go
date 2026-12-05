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
}

// iisLogFile is <logFile>'s attributes detect reads (empty: not set).
type iisLogFile struct {
	Directory string `xml:"directory,attr"`
	LogFormat string `xml:"logFormat,attr"`
	Enabled   string `xml:"enabled,attr"`
}

// ParseIISLogs returns each site's logging from an applicationHost.config,
// in file order, its directory's %SystemDrive%, %windir% and %SystemRoot%
// expanded from systemRoot. central is the server's centralLogFileMode
// when it is not the per-site default ("CentralW3C", "CentralBinary").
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
			Dir:     strings.TrimRight(dir, `\`),
			Format:  pick(own.LogFormat, cfg.Defaults.LogFormat, "W3C"),
			Enabled: !strings.EqualFold(pick(own.Enabled, cfg.Defaults.Enabled, "true"), "false"),
		})
	}
	return sites, central, nil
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
	var unread []string
	for _, s := range sites {
		if !s.Enabled || s.ID == "" {
			continue
		}
		dir := s.Dir + `\W3SVC` + s.ID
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
	if len(unread) > 0 {
		return Partial(out, ReasonPermission, "IIS log folders unread: "+strings.Join(unread, ", "))
	}
	return OK(out)
}

// winLogTrust says whether only SYSTEM, Administrators and TrustedInstaller
// can change the log at p: the file and every folder from it up to the
// sites' log directory top (where a folder could be replaced). The folders
// above top are not judged.
func winLogTrust(ws WinSource, p, top string) (bool, Reason, string) {
	if !strings.HasPrefix(strings.ToLower(p), strings.ToLower(top)+`\`) {
		return false, ReasonUnverified, p + " is not under " + top
	}
	for cur := p; ; cur = cur[:strings.LastIndex(cur, `\`)] {
		sec, err := ws.FileSecurity(cur)
		if err != nil {
			return false, ReasonUnverified, cur + ": " + whyUnread(err)
		}
		if u := sec.Untrusted(); len(u) > 0 {
			return false, ReasonUntrusted, cur + " can be changed by " + strings.Join(u, ", ")
		}
		if strings.EqualFold(cur, top) {
			return true, "", ""
		}
	}
}

// AppUnits: IIS's applications have no journal: none.
func (WindowsCollector) AppUnits(Source) Obs[[]AppUnit] { return OK[[]AppUnit](nil) }

// WebAccounts: Windows accounts are SIDs, judged by winLogTrust: none here.
func (WindowsCollector) WebAccounts(Source) WebAccounts { return WebAccounts{} }
