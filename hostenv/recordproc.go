package hostenv

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

// environKept are the variables of a process's environment that checks look
// at, and what is kept of each value: no check sees more, live or replayed,
// and a recording holds nothing else of an environment. A check that needs
// another one adds it here.
var environKept = map[string]func(string) string{
	"G4F_API_KEY":                keptSet,
	"MCP_API_KEY":                keptSet,
	"MCP_SSE_MODE":               keptOne,
	"MCP_STREAMABLE_HTTP_MODE":   keptOne,
	"MCP_OAUTH_ENABLED":          keptOn,
	"MCP_ALLOW_ANONYMOUS_ACCESS": keptOn,
}

// keptSet keeps whether there is a value.
func keptSet(v string) string {
	if v == "" {
		return ""
	}
	return "set"
}

// keptOne keeps whether the value is 1, for a switch that only 1 turns on.
func keptOne(v string) string {
	if v == "1" {
		return "1"
	}
	return "0"
}

// keptOn keeps whether the value is one mcp-memory-service reads as true
// (its config/base.py, safe_get_bool_env).
func keptOn(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on", "enabled":
		return "1"
	}
	return "0"
}

// ProcEnviron is what environKept keeps of a process's environment, as
// NUL-ended NAME=value. Only Linux has the file; elsewhere it is an error.
func ProcEnviron(src Source, pid int) ([]byte, error) {
	b, err := ReadFileMax(src, fmt.Sprintf("/proc/%d/environ", pid), 256<<10)
	return keepEnviron(b, errors.Is(err, ErrTruncated)), err
}

// keepEnviron is the part of an environment environKept keeps; the last
// variable of one cut short may be cut too, and is left out.
func keepEnviron(b []byte, cut bool) []byte {
	if b == nil {
		return nil
	}
	vars := bytes.Split(b, []byte{0})
	if cut {
		vars = vars[:len(vars)-1]
	}
	out := []byte{}
	for _, e := range vars {
		name, v, ok := strings.Cut(string(e), "=")
		if keep := environKept[name]; ok && keep != nil {
			out = append(out, name+"="+keep(v)+"\x00"...)
		}
	}
	return out
}

// procNUL: a process's environment or command line, NUL between its parts.
func procNUL(e *entry) bool {
	b := path.Base(e.Path)
	return e.Op == "file" && strings.HasPrefix(e.Path, "/proc/") && (b == "environ" || b == "cmdline")
}

// keepProc makes of a recorded answer about processes what a recording may
// hold: of an environment what environKept keeps, of a command line all but
// its secrets. e.data is replaced, never changed: the caller has it too.
func keepProc(e *entry) {
	if e.data == nil {
		return
	}
	switch {
	case procNUL(e) && path.Base(e.Path) == "environ":
		e.data = keepEnviron(e.data, e.cut)
	case procNUL(e):
		e.data = []byte(strings.Join(hideArgs(maskArgs(strings.Split(string(e.data), "\x00"), asIs), asIs), "\x00"))
	case e.Op == "cmd" && len(e.Argv) > 0 && baseName(e.Argv[0]) == "ps" && strings.Contains(strings.Join(e.Argv, " "), "args="):
		lines := strings.Split(string(e.data), "\n")
		for i, l := range lines {
			lines[i] = hidePsLine(l)
		}
		e.data = []byte(strings.Join(lines, "\n"))
	case e.Op == "winproc":
		var ps []WinProcess
		if json.Unmarshal(e.data, &ps) != nil {
			e.data, e.Err = nil, "other:not kept: no list of processes"
			return
		}
		for i := range ps {
			ps[i].Cmdline = strings.Join(hideArgs(SplitWinCmdline(ps[i].Cmdline), unquoted), " ")
		}
		if b, err := json.Marshal(ps); err == nil {
			e.data = b
		}
	}
}

const redacted = "[REDACTED]"

// secretWord is what the name of an option, a variable or a URL's parameter
// that holds a secret has in it; secretPart is such a name whole, or one
// that ends in pass.
const (
	secretWord = `(?:key|token|secret|passw|passphrase|pwd|credential)`
	secretPart = `(?:[\w.-]*` + secretWord + `[\w.-]*|[\w.-]*pass)`
	headerFlag = `\s(?:-H|--(?:proxy-)?header)[\s=]*`
)

var (
	secretName = regexp.MustCompile(`(?i)^` + secretPart + `$`)
	argName    = regexp.MustCompile(`^-{0,2}[\w.-]+$`)
	// A header given to -H or --header, or attached to it: its name, then
	// the blanks and the value after the colon (not "//": -H tcp://...).
	argHeader  = regexp.MustCompile(`^((?:-H|--(?:proxy-)?header=)?([\w-]+)\s*:)(\s*)([^\s/].*|/[^/].*)?$`)
	headerName = regexp.MustCompile(`(?i)` + secretWord + `|auth|cookie`)
	shellText  = regexp.MustCompile(`^-[a-z]*c$`) // sh -c, bash -lc: the next argument is a text
	urlStart   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)
	shellNext  = map[string]bool{";": true, "&&": true, "||": true, "|": true, "&": true}
	headerOpt  = map[string]bool{"-H": true, "--header": true, "--proxy-header": true}
)

// textSecrets are the same secrets inside a text: a URL, a shell's -c, a
// line of ps.
var textSecrets = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s"'/?#]*@`), "${1}" + redacted + "@"},
	{regexp.MustCompile(`(?i)([?&](?:[^=&\s"'#]*` + secretWord + `[^=&\s"'#]*|[^=&\s"'#]*pass(?:\]|%5D)?)=)[^&\s"'#]+`), "${1}" + redacted},
	{regexp.MustCompile(`(?i)((?:^|[^\w.?&-])-{0,2}` + secretPart + `=)(?:"[^"]*"|'[^']*'|[^\s"';|&]+)`), "${1}" + redacted},
	{regexp.MustCompile(`(?i)((?:^|[\s"'(;|&])-{1,2}` + secretPart + `\s+)(?:"[^"]*"|'[^']*'|[^\s"'-][^\s"']*)`), "${1}" + redacted},
	{regexp.MustCompile(`(` + headerFlag + `"[\w-]+\s*:\s*)[^"\n]+`), "${1}" + redacted},
	{regexp.MustCompile(`(` + headerFlag + `'[\w-]+\s*:\s*)[^'\n]+`), "${1}" + redacted},
	{regexp.MustCompile(`(?i)(` + headerFlag + `[\w-]*(?:` + secretWord + `|auth|cookie)[\w-]*:)[^"'\s]*[^"'\s;,]`), "${1}" + redacted},
}

func hideText(s string) string {
	for _, r := range textSecrets {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// hidePsLine is hideArgs for a line of ps, which joins the arguments with
// spaces, and for a text with spaces in one argument (a shell's -c): what
// the text shows by its quotes goes first, then word by word. A secret
// header's value goes on to the next option, URL or command. Of another
// value with spaces in it only the first word is known to be the value's.
func hidePsLine(l string) string {
	return strings.Join(hideWords(strings.Split(hideText(l), " "), asIs, true), " ")
}

// hideArgs is a command line's arguments without the secrets that MaskArgv,
// which goes by the value's form and a few names, does not know: the value
// of any option or variable whose name has one of secretWord in it
// ("--name value", "--name=value", "NAME=value"), a header's, a URL's user
// and password. An option that comes next is no value: it stays, so a value
// that begins with "-" does too. view is an argument as it is judged.
func hideArgs(args []string, view func(string) string) []string { return hideWords(args, view, false) }

// hideWords is hideArgs; split says that an argument with spaces in it is
// several words (ps).
func hideWords(args []string, view func(string) string, split bool) []string {
	out := slices.Clone(args)
	// What the arguments before make of this one: a secret, a header, a
	// shell's text, a word of a header's value (sure: it is one whatever it
	// looks like; maybe: unless it looks like what comes after the value).
	const maybe, sure = 1, 2
	hide, header, shell, words := false, false, false, 0
	next := func(v string) int {
		if strings.HasSuffix(v, ";") || strings.HasSuffix(v, ",") {
			return sure
		}
		return maybe
	}
	for i, a := range args {
		v := view(a)
		if v == "" {
			continue
		}
		wasHeader, wasShell := header, shell
		inValue := hide || words == sure || words == maybe && !urlStart.MatchString(v) && !shellNext[v]
		wasWords := words > 0
		hide, header, shell, words = false, false, false, 0
		name, value, eq := strings.Cut(v, "=")
		m := argHeader.FindStringSubmatch(v)
		if !wasHeader && !strings.HasPrefix(v, "-H") && !strings.HasPrefix(v, "--") {
			m = nil
		}
		switch {
		case inValue && !strings.HasPrefix(v, "-"):
			out[i] = redacted
			if wasWords {
				words = next(v)
			}
		case m != nil && m[4] == "": // "-H X-Key: v" as ps gives it
			if headerName.MatchString(m[2]) {
				words = sure
			}
		case m != nil && (m[3] != "" || headerName.MatchString(m[2])):
			out[i] = m[1] + m[3] + redacted
			if split {
				words = next(v)
			}
		case eq && !wasShell && argName.MatchString(name) && secretName.MatchString(name):
			if value != "" {
				out[i] = name + "=" + redacted
			}
		case headerOpt[v]:
			header = true
		case strings.HasPrefix(v, "-") && argName.MatchString(v) && secretName.MatchString(v):
			hide = true
		default:
			shell = shellText.MatchString(v)
			if !split && strings.Contains(a, " ") {
				out[i] = hidePsLine(a)
			} else {
				out[i] = hideText(a)
			}
		}
	}
	return out
}

func asIs(s string) string { return s }

func unquoted(s string) string { return strings.ReplaceAll(s, `"`, "") }
