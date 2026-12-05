package detect

import (
	"bytes"
	"io"
	"strings"
	"time"

	"github.com/nt-neil/shentu/hostenv"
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

// w3cHeadBytes is how much of a log's start is read for its first #Fields
// when there is no cursor to say (a first run reads only the tail).
const w3cHeadBytes = 64 << 10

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
	r.Cut = cut
	p.Parsed++
	return r, true
}

// w3cHead is the last "#Fields:" directive in the first w3cHeadBytes of
// the log at path ("" for none, or a log that cannot be opened: its lines
// are then unparsed until a directive comes).
func w3cHead(src hostenv.Source, path string) string {
	f, err := hostenv.OpenLog(src, path)
	if err != nil {
		return ""
	}
	defer f.Close()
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
