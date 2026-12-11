package hostenv

import (
	"errors"
	"io/fs"
	"path"
	"strconv"
	"strings"
)

// OpenBSD's web logs (O3b): base httpd(8) writes /var/www/logs/access.log
// and error.log (root:daemon 644 in a root:daemon 755 folder), each access
// line led by the server's name; the nginx package's default
// configuration writes the same two files, in nginx's combined format.
// Formats taken from OpenBSD 7.8 and 7.9 VMs (.agent-team probes
// bsd-openbsd-o3b, run 48441632461).

// httpd's log styles detect reads, as nginx formats ($server_name is the
// server block's name). forwarded (X-Forwarded-For and -Port unquoted)
// and connection (no request line) are not read.
var httpdStyles = map[string]string{
	"common":   `$server_name $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent`,
	"combined": `$server_name $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`,
}

const (
	httpdConf     = "/etc/httpd.conf"
	openbsdNginx  = "/usr/local/sbin/nginx"
	openbsdLogDir = "/var/www/logs"
)

// openbsdLogWhy is why no web log is verified on OpenBSD: as on FreeBSD,
// whether application code runs in the processes that write a log cannot
// be told. Its lines are reported, never enough alone to block.
const openbsdLogWhy = "the web servers' processes are not judged on OpenBSD, so their logs are read but never verified"

// httpdConfMax is the most of httpd.conf read; a longer one is not
// guessed at.
const httpdConfMax = 1 << 20

// httpdTok is a word of httpd.conf: quoted (its quotes off), a bare word,
// or one of { } ; = and "\n" (a statement ends at ; or a line's end).
type httpdTok struct {
	text   string
	quoted bool
}

// httpdTokens splits httpd.conf as its parser does: words between single
// or double quotes (a backslash takes the next character as it is), #
// outside quotes to the line's end a comment, { } ; = and line ends tokens
// of their own. A quote not closed, or a backslash outside quotes, is not
// guessed at: an error.
func httpdTokens(conf string) ([]httpdTok, error) {
	var out []httpdTok
	var word strings.Builder
	end := func() {
		if word.Len() > 0 {
			out = append(out, httpdTok{text: word.String()})
			word.Reset()
		}
	}
	rs := []rune(conf)
	for i := 0; i < len(rs); i++ {
		switch c := rs[i]; {
		case c == ' ' || c == '\t' || c == '\r':
			end()
		case c == '\n' || c == '{' || c == '}' || c == ';' || c == '=':
			end()
			out = append(out, httpdTok{text: string(c)})
		case c == '#':
			end()
			for i+1 < len(rs) && rs[i+1] != '\n' {
				i++
			}
		case c == '"' || c == '\'':
			end()
			var q strings.Builder
			closed := false
			for i++; i < len(rs); i++ {
				if rs[i] == '\\' && i+1 < len(rs) {
					i++
					q.WriteRune(rs[i])
					continue
				}
				if rs[i] == c {
					closed = true
					break
				}
				q.WriteRune(rs[i])
			}
			if !closed {
				return nil, errors.New("httpd.conf has a quote not closed")
			}
			out = append(out, httpdTok{text: q.String(), quoted: true})
		case c == '\\':
			return nil, errors.New("httpd.conf has a backslash outside quotes")
		default:
			word.WriteRune(c)
		}
	}
	end()
	return out, nil
}

// httpdMimeTypes is the one file an include may read (in the top types
// block): the system's MIME types, as httpd.conf(5)'s example has it.
const httpdMimeTypes = "/usr/share/misc/mime.types"

// httpdMacroWords are the words a macro's value must not hold: put in
// where it is used, they would set or change a log (N-443-4).
var httpdMacroWords = map[string]bool{"log": true, "style": true, "access": true, "{": true, "}": true, "include": true}

// httpdMacros is why httpd.conf's macros cannot be told apart from what
// they would put in: a value holding one of httpdMacroWords, or a macro
// used and not defined before. "" when they can.
func httpdMacros(toks []httpdTok) string {
	defined := map[string]bool{}
	for i, t := range toks {
		if !t.quoted && i+2 < len(toks) && toks[i+1].text == "=" && !toks[i+1].quoted && (i == 0 || toks[i-1].text == "\n") {
			val, err := httpdTokens(toks[i+2].text)
			if err != nil {
				return "httpd.conf has a macro not understood"
			}
			for _, v := range val {
				if httpdMacroWords[v.text] {
					return "httpd.conf has a macro whose value holds " + strconv.Quote(v.text)
				}
			}
			defined[t.text] = true
			continue
		}
		if !t.quoted && strings.HasPrefix(t.text, "$") && !defined[t.text[1:]] {
			return "httpd.conf uses a macro not defined before"
		}
	}
	return ""
}

// httpdStyle is the log style httpd.conf's servers write (common when a
// server sets none), or why it cannot be told; what is not understood is
// never guessed at (N-443-3). Each server block (found by its braces,
// whatever its name) decides alone: no style is common, one is that one,
// two or more (even the same) cannot be told. The servers must all agree.
// Cannot be told either: a log style set in a location block, or outside
// a server; an include (its files are not read) but of the system's
// mime.types in the top types block (S-443-4, S-443-6); a macro ($name)
// in a log statement, one not defined, or one whose value holds a word
// that would change the logs (httpd puts the value in as it is,
// N-443-4); braces that do not balance; a quote not closed.
func httpdStyle(conf string) (style, why string) {
	toks, err := httpdTokens(conf)
	if err != nil {
		return "", err.Error()
	}
	if why := httpdMacros(toks); why != "" {
		return "", why
	}
	type block struct{ kind string } // "server", "location", "log", "types", "other"
	var stack []block
	in := func(kind string) bool {
		for _, b := range stack {
			if b.kind == kind {
				return true
			}
		}
		return false
	}
	var styles []int // per server, how many styles it sets
	var names []string
	pending := ""  // the block the next { opens
	inLog := false // in a log statement (to its end, or its block's)
	for i, t := range toks {
		if t.quoted {
			continue
		}
		switch t.text {
		case "include":
			if len(stack) == 1 && stack[0].kind == "types" && i+1 < len(toks) && toks[i+1].text == httpdMimeTypes {
				continue // the system's mime.types: no server or log in it (S-443-6)
			}
			return "", "httpd.conf includes other files, which are not read"
		case "{":
			kind := pending
			if kind == "" {
				kind = "other"
			}
			if kind == "server" {
				styles, names = append(styles, 0), append(names, "")
			}
			stack, pending = append(stack, block{kind}), ""
			continue
		case "}":
			if len(stack) == 0 {
				return "", "httpd.conf's braces do not balance"
			}
			if stack[len(stack)-1].kind == "log" {
				inLog = false
			}
			stack = stack[:len(stack)-1]
			continue
		case ";", "\n":
			if !in("log") {
				inLog = false
			}
			continue
		}
		switch {
		case t.text == "server" && len(stack) == 0:
			pending = "server"
		case t.text == "types" && len(stack) == 0:
			pending = "types"
		case t.text == "server":
			return "", "httpd.conf has a server inside a block"
		case t.text == "location" && in("server"):
			pending = "location"
		case t.text == "log" && in("server"):
			inLog, pending = true, "log"
		case inLog && strings.HasPrefix(t.text, "$"):
			return "", "httpd.conf's log statement uses a macro"
		case t.text == "style" && inLog:
			if in("location") {
				return "", "httpd.conf sets a log style in a location block"
			}
			if i+1 >= len(toks) || toks[i+1].text == "" || !toks[i+1].quoted && strings.ContainsAny(toks[i+1].text, "{};\n") {
				return "", "httpd.conf's log style is not understood"
			}
			styles[len(styles)-1]++
			names[len(names)-1] = toks[i+1].text
		case t.text == "style":
			return "", "httpd.conf sets a log style outside a server's log statement"
		}
		if pending == "log" && t.text != "log" {
			pending = "" // "log style x": no block follows
		}
	}
	if len(stack) != 0 {
		return "", "httpd.conf's braces do not balance"
	}
	style = "common"
	for k, n := range styles {
		s := "common"
		switch {
		case n > 1:
			return "", "a server in httpd.conf sets its log style more than once"
		case n == 1:
			s = names[k]
		}
		if k > 0 && s != style {
			return "", "httpd.conf's servers log in more than one style"
		}
		style = s
	}
	if httpdStyles[style] == "" {
		return "", "httpd's log style " + style + " is not read"
	}
	return style, ""
}

// WebLogs on OpenBSD: /var/www/logs's access and error logs, when there,
// in a folder tree of root's no one else can write, owner root, none
// verified. Whose they are: httpd's when httpd.conf is there, nginx's when
// only the nginx package is; both there, the access log's format is not
// guessed (the two may write the same file). httpd.conf there but not
// read, or too long, leaves the format unknown: never taken for nginx's
// (S-443-2). A configuration that writes elsewhere is not read (known
// limit). The folders are looked at here; the log file itself (a regular
// file with one link, owned by root) is checked when detect opens it,
// against OwnerUID and OwnerRoot (detect's logread, S-443-1).
func (OpenBSDCollector) WebLogs(src Source) Obs[[]LogSource] {
	conf, confErr := ReadFileMax(src, httpdConf, httpdConfMax+1)
	httpd, nginx := !errors.Is(confErr, fs.ErrNotExist), exists(src, openbsdNginx)
	confWhy := ""
	switch {
	case confErr != nil && httpd:
		confWhy = "httpd.conf cannot be read"
	case len(conf) > httpdConfMax:
		confWhy = "httpd.conf is longer than is read"
	}
	if !httpd && !nginx {
		return OK[[]LogSource](nil)
	}
	access := LogSource{Path: path.Join(openbsdLogDir, "access.log"), Kind: "access"}
	errLog := LogSource{Path: path.Join(openbsdLogDir, "error.log"), Kind: "error"}
	switch {
	case httpd && nginx:
		access.Server, errLog.Server = "httpd", "httpd"
		access.Format = "httpd and nginx (both write " + openbsdLogDir + ")"
	case httpd:
		access.Server, errLog.Server = "httpd", "httpd"
		style, why := httpdStyle(string(conf))
		if confWhy != "" {
			style, why = "", confWhy
		}
		access.Format, access.Spec = style, httpdStyles[style]
		if why != "" {
			access.Format = why
		}
	default:
		access.Server, errLog.Server = "nginx", "nginx"
		access.Format, access.Spec = "combined", ngxCombined
	}
	var out []LogSource
	for _, l := range []LogSource{access, errLog} {
		if !exists(src, l.Path) || !rootTree(src, path.Dir(l.Path)) {
			continue
		}
		root := 0
		l.OwnerUID, l.OwnerRoot = &root, true
		l.Reason, l.Detail = ReasonWebUserWritable, openbsdLogWhy
		l.Config = "default (OpenBSD)"
		out = append(out, l)
	}
	return OK(out)
}

// AppUnits: OpenBSD has no systemd units.
func (OpenBSDCollector) AppUnits(Source) Obs[[]AppUnit] { return OK[[]AppUnit](nil) }

// WebAccounts: none are judged on OpenBSD; every web log is unverified.
func (OpenBSDCollector) WebAccounts(Source) WebAccounts { return WebAccounts{} }
