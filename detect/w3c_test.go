package detect

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nt-neil/shentu/hostenv"
)

// IIS's default W3C fields (IIS 10), as it writes them.
const iisFields = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken"

func TestW3CParse(t *testing.T) {
	p := W3CParser(iisFields)
	r, ok := p.Parse([]byte("2026-12-05 10:11:12 10.0.0.5 GET /index.php id=1'+or+'1'='1 80 - 203.0.113.7 Mozilla/5.0+(Windows+NT+10.0) https://example.com/a 200 0 0 15\r"))
	want := AccessRecord{Client: "203.0.113.7", Time: time.Date(2026, 12, 5, 10, 11, 12, 0, time.UTC),
		Request: "GET /index.php?id=1'+or+'1'='1", Method: "GET", Path: "/index.php", Query: "id=1'+or+'1'='1",
		Status: 200, UserAgent: "Mozilla/5.0 (Windows NT 10.0)", Referer: "https://example.com/a"}
	if !ok || !reflect.DeepEqual(r, want) {
		t.Errorf("got %+v %v\nwant %+v", r, ok, want)
	}
	// IPv6, no query, no user agent.
	r, ok = p.Parse([]byte("2026-12-05 10:11:13 ::1 POST /login - 443 - 2001:db8::7 - - 401 1 2148074254 3"))
	if !ok || r.Client != "2001:db8::7" || r.Query != "" || r.UserAgent != "" || r.Request != "POST /login" || r.Status != 401 {
		t.Errorf("IPv6 line: %+v %v", r, ok)
	}
	for _, bad := range []string{
		"2026-12-05 10:11:12 10.0.0.5 GET /a - 80 - 203.0.113.7 x - 200 0 0 15 extra", // a field more: not the server's line
		"2026-12-05 10:11:12 10.0.0.5 GET /a - 80 - 203.0.113.7 x - 200 0 0",          // a field less
		"2026-12-05 10:11:12 10.0.0.5 GET /a - 80 - not-an-ip x - 200 0 0 15",
		"12/05/2026 10:11:12 10.0.0.5 GET /a - 80 - 203.0.113.7 x - 200 0 0 15",
		"",
	} {
		if r, ok := p.Parse([]byte(bad)); ok {
			t.Errorf("%q parsed: %+v", bad, r)
		}
	}
}

// The field order is the last #Fields above the line; before any, no line
// is read; other directives are neither requests nor unparsed lines.
func TestW3CDirectives(t *testing.T) {
	p := W3CParser("")
	line := []byte("2026-12-05 10:11:12 GET /a 203.0.113.7 200")
	if _, ok := p.Parse(line); ok {
		t.Error("parsed with no #Fields")
	}
	for _, d := range []string{"#Software: Microsoft Internet Information Services 10.0", "#Version: 1.0", "#Date: 2026-12-05 10:00:00", "#Fields: date time cs-method cs-uri-stem c-ip sc-status"} {
		if !p.Directive([]byte(d)) {
			t.Errorf("%q not a directive", d)
		}
	}
	if r, ok := p.Parse(line); !ok || r.Path != "/a" || r.Client != "203.0.113.7" {
		t.Errorf("after #Fields: %+v %v", r, ok)
	}
	if p.Directive(line) {
		t.Error("a request taken as a directive")
	}
	if np, _ := ParserFor(hostenv.LogSource{Server: "nginx", Kind: "access", Spec: ngxCombinedSpec}); np.Directive([]byte("#Fields: date")) {
		t.Error("nginx has no directives")
	}
	// Without the time a line is not read (a field detect needs).
	q := W3CParser("#Fields: cs-method cs-uri-stem c-ip")
	if _, ok := q.Parse([]byte("GET /a 203.0.113.7")); ok {
		t.Error("a line without its time")
	}
}

// ScanAccess on an IIS log: the order from the log's head on a first run
// (which reads only the tail), a #Fields change mid-file, and the order
// kept in the cursor for the next read.
func TestW3CScanAccess(t *testing.T) {
	src, d := logDir(t)
	head := "#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n#Date: 2026-12-05 00:00:00\r\n" + iisFields + "\r\n"
	var b strings.Builder
	b.WriteString(head)
	for i := 0; i < 2000; i++ { // past the first run's tail
		b.WriteString("2026-12-05 10:11:12 10.0.0.5 GET /old - 80 - 203.0.113.7 x - 200 0 0 15\r\n")
	}
	b.WriteString("2026-12-05 10:11:12 10.0.0.5 GET /tail - 80 - 203.0.113.8 x - 200 0 0 15\r\n")
	write(t, filepath.Join(d, "u_ex261205.log"), b.String(), os.O_CREATE)
	ls := hostenv.LogSource{Path: "/logs/u_ex261205.log", Server: "iis", Kind: "access", Format: "W3C", Spec: "#Fields"}
	var paths []string
	fn := func(r AccessRecord, _ Line) { paths = append(paths, r.Path) }
	c, _, sig, err := ScanAccess(src, ls, nil, "", NewBudget(4096, time.Minute), nil, fn)
	if err != nil || sig.Unparsed.Count != 0 || len(paths) == 0 || paths[len(paths)-1] != "/tail" || c.W3CFields != iisFields {
		t.Fatalf("first run: %v unparsed %d paths %d cursor fields %q", err, sig.Unparsed.Count, len(paths), c.W3CFields)
	}
	// IIS restarted with fewer fields: a new directive block mid-file.
	write(t, filepath.Join(d, "u_ex261205.log"), "#Software: Microsoft Internet Information Services 10.0\r\n#Fields: date time cs-method cs-uri-stem c-ip sc-status\r\n2026-12-05 11:00:00 GET /new 203.0.113.9 404\r\n", os.O_APPEND)
	paths = nil
	c2, _, sig, err := ScanAccess(src, ls, &c, "", NewBudget(DefaultBudgetBytes, time.Minute), nil, fn)
	if err != nil || sig.Unparsed.Count != 0 || strings.Join(paths, ",") != "/new" || !strings.HasSuffix(c2.W3CFields, "c-ip sc-status") {
		t.Errorf("after the restart: %v unparsed %d paths %v fields %q", err, sig.Unparsed.Count, paths, c2.W3CFields)
	}
	// The next read starts in the order the cursor kept.
	write(t, filepath.Join(d, "u_ex261205.log"), "2026-12-05 11:00:01 GET /next 203.0.113.9 200\r\n", os.O_APPEND)
	paths = nil
	if _, _, sig, err := ScanAccess(src, ls, &c2, "", NewBudget(DefaultBudgetBytes, time.Minute), nil, fn); err != nil || sig.Unparsed.Count != 0 || strings.Join(paths, ",") != "/next" {
		t.Errorf("resumed: %v unparsed %d paths %v", err, sig.Unparsed.Count, paths)
	}
}

// An IIS log is verified when the file opened is the one WebLogs judged
// (Windows has no uid or mode bits to check again).
func TestOpenedWin(t *testing.T) {
	if ok, _ := openedWin(hostenv.FileStat{Mode: 0o666, UID: -1, ID: "1:2"}, "1:2"); !ok {
		t.Error("the judged file")
	}
	for _, c := range []struct {
		st hostenv.FileStat
		id string
	}{
		{hostenv.FileStat{Mode: 0o666, UID: -1, ID: "1:3"}, "1:2"},
		{hostenv.FileStat{Mode: 0o666, UID: -1}, "1:2"},
		{hostenv.FileStat{Mode: 0o666, UID: -1, ID: "1:2"}, ""},
		{hostenv.FileStat{Mode: os.ModeDir | 0o777, UID: -1, ID: "1:2"}, "1:2"},
	} {
		if ok, _ := openedWin(c.st, c.id); ok {
			t.Errorf("%+v judged %q: verified", c.st, c.id)
		}
	}
}
