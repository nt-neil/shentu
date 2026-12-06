package detect

import (
	"io"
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

// A first run that starts past the log's first 64 KiB reads by the last
// #Fields above where it starts, not the head's (S-369-2); the order kept
// in the cursor is that one.
func TestW3CFirstRunLastFields(t *testing.T) {
	src, d := logDir(t)
	var b strings.Builder
	b.WriteString("#Software: Microsoft Internet Information Services 10.0\r\n" + iisFields + "\r\n")
	for b.Len() < 200<<10 { // well past the head
		b.WriteString("2026-12-05 10:11:12 10.0.0.5 GET /old - 80 - 203.0.113.7 x - 200 0 0 15\r\n")
	}
	swapped := "#Fields: date time cs-uri-stem cs-method c-ip sc-status"
	b.WriteString("#Software: Microsoft Internet Information Services 10.0\r\n" + swapped + "\r\n")
	for i := 0; i < 3000; i++ { // more than the first run reads, and past a 64 KiB chunk back
		b.WriteString("2026-12-05 11:00:00 /new GET 203.0.113.9 200\r\n")
	}
	write(t, filepath.Join(d, "u_ex261205.log"), b.String(), os.O_CREATE)
	ls := hostenv.LogSource{Path: "/logs/u_ex261205.log", Server: "iis", Kind: "access", Format: "W3C", Spec: "#Fields"}
	var recs []AccessRecord
	c, _, sig, err := ScanAccess(src, ls, nil, "", NewBudget(100<<10, time.Minute), nil, func(r AccessRecord, _ Line) { recs = append(recs, r) })
	if err != nil || sig.Unparsed.Count != 0 || len(recs) == 0 || recs[0].Path != "/new" || recs[0].Method != "GET" || c.W3CFields != swapped {
		t.Fatalf("%v unparsed %d records %d %.1v fields %q", err, sig.Unparsed.Count, len(recs), recs, c.W3CFields)
	}
}

func TestW3CBefore(t *testing.T) {
	head := iisFields + "\r\n"
	body := strings.Repeat("2026-12-05 10:11:12 10.0.0.5 GET /a - 80 - 203.0.113.7 x - 200 0 0 15\r\n", 2000)
	mid := "#Fields: date time c-ip\r\n"
	s := head + body + mid + body
	for _, c := range []struct {
		name  string
		start int
		want  string
	}{
		{"after the second", len(s) - 10, "#Fields: date time c-ip"},
		{"right after it", len(head + body + mid), "#Fields: date time c-ip"},
		{"inside it: not whole", len(head+body) + 5, iisFields},
		{"before it", len(head + body), iisFields},
		{"at the start", 0, ""},
	} {
		if got := w3cBefore(strings.NewReader(s), int64(c.start)); got != c.want {
			t.Errorf("%s: %q", c.name, got)
		}
	}
}

// IIS logs the stem decoded once: detect reads it as nginx reads the
// request sent (S-369-4). A stem logged as /a%41 was sent as /a%2541, a
// double encoding.
func TestW3CStemDecodedOnce(t *testing.T) {
	r, ok := W3CParser(iisFields).Parse([]byte("2026-12-05 10:11:12 10.0.0.5 GET /a%41 - 80 - 203.0.113.7 x - 200 0 0 15"))
	if !ok || r.Request != "GET /a%41" {
		t.Fatalf("%+v %v", r, ok)
	}
	q := Normalize(r)
	n, _ := NginxParser(ngxCombinedSpec, "")
	nr, _ := n.Parse([]byte(`203.0.113.7 - - [05/Dec/2026:10:11:12 +0000] "GET /a%2541 HTTP/1.1" 200 0 "-" "x"`))
	nq := Normalize(nr)
	if q.Path != nq.Path || q.RawPath != nq.RawPath || q.Encoded != nq.Encoded || !q.Encoded {
		t.Errorf("IIS %q %q encoded %v; nginx %q %q encoded %v", q.Path, q.RawPath, q.Encoded, nq.Path, nq.RawPath, nq.Encoded)
	}
}

// A log with no #Fields is searched back once: the cursor says so and the
// next reads do not search again (S-369-r2-2).
func TestW3CSoughtOnce(t *testing.T) {
	src, d := logDir(t)
	write(t, filepath.Join(d, "u_ex261205.log"), strings.Repeat("2026-12-05 10:11:12 GET /a 203.0.113.7 200\r\n", 3000), os.O_CREATE)
	ls := hostenv.LogSource{Path: "/logs/u_ex261205.log", Server: "iis", Kind: "access", Format: "W3C", Spec: "#Fields"}
	calls := 0
	defer func(f func(io.ReadSeeker, int64) string) { w3cSeek = f }(w3cSeek)
	w3cSeek = func(f io.ReadSeeker, start int64) string { calls++; return w3cBefore(f, start) }
	none := func(AccessRecord, Line) {}
	c, _, sig, err := ScanAccess(src, ls, nil, "", NewBudget(4096, time.Minute), nil, none)
	if err != nil || !c.W3CSought || c.W3CFields != "" || calls != 1 || sig.Unparsed.Count == 0 {
		t.Fatalf("first run: %v sought %v fields %q calls %d unparsed %d", err, c.W3CSought, c.W3CFields, calls, sig.Unparsed.Count)
	}
	write(t, filepath.Join(d, "u_ex261205.log"), "2026-12-05 10:11:13 GET /b 203.0.113.7 200\r\n", os.O_APPEND)
	c2, _, _, err := ScanAccess(src, ls, &c, "", NewBudget(DefaultBudgetBytes, time.Minute), nil, none)
	if err != nil || !c2.W3CSought || calls != 1 {
		t.Errorf("next run: %v sought %v calls %d", err, c2.W3CSought, calls)
	}
	// A #Fields written later is read, and the mark goes.
	write(t, filepath.Join(d, "u_ex261205.log"), "#Fields: date time cs-method cs-uri-stem c-ip sc-status\r\n2026-12-05 10:11:14 GET /c 203.0.113.7 200\r\n", os.O_APPEND)
	var paths []string
	c3, _, _, err := ScanAccess(src, ls, &c2, "", NewBudget(DefaultBudgetBytes, time.Minute), nil, func(r AccessRecord, _ Line) { paths = append(paths, r.Path) })
	if err != nil || c3.W3CSought || c3.W3CFields == "" || strings.Join(paths, ",") != "/c" || calls != 1 {
		t.Errorf("after a #Fields: %v sought %v fields %q paths %v calls %d", err, c3.W3CSought, c3.W3CFields, paths, calls)
	}
}
