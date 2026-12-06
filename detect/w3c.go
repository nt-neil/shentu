package detect

import (
	"bytes"
	"io"
	"strings"
	"time"
)

// IIS access logs, W3C extended format: lines of fields separated by one
// space, in the order of the last "#Fields:" directive above them. IIS
// writes the directives at the top of each file, and again when it
// restarts or its logging changes mid-file, so the order is the parser's
// state, kept in the log's cursor between reads (Cursor.W3CFields). IIS
// writes a value with a space in it with '+' for the space (the user
// agent, the referer), and "-" for none: a client cannot add a field.

// w3cFields maps the W3C fields detect reads (lower case) to what they
// fill; "date" and "time" together are the request's time (UTC).
var w3cFields = map[string]string{
	"date":            "w3c_date",
	"time":            "w3c_time",
	"c-ip":            "client",
	"cs-username":     "user",
	"cs-method":       "method",
	"cs-uri-stem":     "path",
	"cs-uri-query":    "query",
	"cs-version":      "proto",
	"sc-status":       "status",
	"sc-bytes":        "bytes",
	"cs-bytes":        "reqlen",
	"cs(user-agent)":  "ua",
	"cs(referer)":     "referer",
	"cs-host":         "host",
	"s-sitename":      "vhost",
	"x-forwarded-for": "xff",
}

// w3cBackBytes is how far back from where a read starts the last
// "#Fields:" is looked for when there is no cursor to say (a first run
// reads only the tail); past it, the log's first w3cHeadBytes are.
const (
	w3cBackBytes = 16 << 20
	w3cHeadBytes = 64 << 10
)

// W3CParser is the parser of IIS's W3C logs; fields is a "#Fields:"
// directive already known for the log ("" for none yet).
func W3CParser(fields string) *Parser {
	p := &Parser{w3c: true, hasTime: true}
	if fields != "" {
		p.Directive([]byte(fields))
	}
	return p
}

// Directive takes a W3C log's directive line ("#..."): a "#Fields:" one
// sets the order of the fields that follow. It says whether line was a
// directive (not a request, not to be counted as unparsed). Formats other
// than W3C have none.
func (p *Parser) Directive(line []byte) bool {
	if !p.w3c || len(line) == 0 || line[0] != '#' {
		return false
	}
	s := strings.TrimRight(string(line), " \r")
	if v, ok := strings.CutPrefix(s, "#Fields:"); ok {
		p.w3cFieldsLine = s
		p.cols = p.cols[:0]
		for _, f := range strings.Fields(v) {
			p.cols = append(p.cols, w3cFields[strings.ToLower(f)])
		}
	}
	return true
}

// W3CFields is the "#Fields:" directive the parser reads by ("" for none).
func (p *Parser) W3CFields() string { return p.w3cFieldsLine }

// parseW3C splits one W3C request line in the current field order.
func (p *Parser) parseW3C(line []byte, cut bool) (AccessRecord, bool) {
	s := string(line)
	if !cut {
		s = strings.TrimRight(s, " \r")
	}
	f := strings.Split(s, " ")
	if len(p.cols) == 0 || len(f) > len(p.cols) || (!cut && len(f) != len(p.cols)) {
		p.Unparsed++
		return AccessRecord{}, false
	}
	if cut { // the last field may be cut short: not read
		f = f[:len(f)-1]
	}
	var r AccessRecord
	var date, clock string
	for i, v := range f {
		switch k := p.cols[i]; k {
		case "":
		case "w3c_date":
			date = v
		case "w3c_time":
			clock = v
		case "ua", "referer":
			if !r.set(k, strings.ReplaceAll(v, "+", " ")) {
				p.Unparsed++
				return AccessRecord{}, false
			}
		default:
			if !r.set(k, v) {
				p.Unparsed++
				return AccessRecord{}, false
			}
		}
	}
	if date != "" && clock != "" {
		t, err := time.Parse("2006-01-02 15:04:05", date+" "+clock)
		if err != nil {
			p.Unparsed++
			return AccessRecord{}, false
		}
		r.Time = t.UTC()
	}
	if r.Client == "" || r.Method == "" || r.Path == "" || (!cut && r.Time.IsZero()) {
		p.Unparsed++
		return AccessRecord{}, false
	}
	r.Request = r.Method + " " + r.Path
	if r.Query != "" {
		r.Request += "?" + r.Query
	}
	if r.Proto != "" {
		r.Request += " " + r.Proto
	}
	// IIS logs the stem decoded once; detect decodes a path as sent. Its
	// '%' put back as %25, a "%41" IIS logged reads as "%41", not "A"
	// (a second round would be taken for a double encoding the client
	// never sent). The query is logged as sent.
	r.Path = strings.ReplaceAll(r.Path, "%", "%25")
	r.Cut = cut
	p.Parsed++
	return r, true
}

// w3cSeek is w3cBefore; tests count its calls.
var w3cSeek = w3cBefore

// w3cBefore is the last "#Fields:" directive wholly before start in f,
// looked for back from start for up to w3cBackBytes, then in the log's
// first w3cHeadBytes ("" for none, or a log that cannot be read: its lines
// are then unparsed until a directive comes).
func w3cBefore(f io.ReadSeeker, start int64) string {
	const chunk = 64 << 10
	var carry []byte // the start of the chunk read last, up to its first newline
	pos := start
	for pos > 0 && start-pos < w3cBackBytes {
		n := min(int64(chunk), pos)
		pos -= n
		buf := make([]byte, n, int(n)+len(carry))
		if _, err := f.Seek(pos, io.SeekStart); err != nil {
			return ""
		}
		if _, err := io.ReadFull(f, buf); err != nil {
			return ""
		}
		data := append(buf, carry...)
		for end := len(data); ; {
			i := bytes.LastIndex(data[:end], []byte("#Fields:"))
			if i < 0 {
				break
			}
			if i > 0 && data[i-1] == '\n' || i == 0 && pos == 0 {
				if j := bytes.IndexByte(data[i:], '\n'); j >= 0 {
					return string(bytes.TrimRight(data[i:i+j], " \r"))
				}
			}
			end = i
		}
		if k := bytes.IndexByte(data, '\n'); k >= 0 {
			carry = data[:k+1]
		} else {
			carry = data
		}
	}
	if pos == 0 {
		return ""
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(f, w3cHeadBytes))
	ls := bytes.Split(b, []byte("\n"))
	if len(b) == w3cHeadBytes {
		ls = ls[:len(ls)-1] // cut at the limit
	}
	last := ""
	for _, l := range ls {
		if bytes.HasPrefix(l, []byte("#Fields:")) {
			last = string(bytes.TrimRight(l, " \r"))
		}
	}
	return last
}
