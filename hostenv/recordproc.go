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

// keepProc makes of a recorded answer about processes what a recording may
// hold: of an environment what environKept keeps, of a command line all but
// its secrets. e.data is replaced, never changed: the caller has it too.
func keepProc(e *entry) {
	if e.data == nil {
		return
	}
	switch {
	case e.Op == "file" && strings.HasPrefix(e.Path, "/proc/") && path.Base(e.Path) == "environ":
		e.data = keepEnviron(e.data, e.cut)
	case e.Op == "file" && strings.HasPrefix(e.Path, "/proc/") && path.Base(e.Path) == "cmdline":
		e.data = []byte(strings.Join(hideArgs(maskArgs(strings.Split(string(e.data), "\x00"), asIs), asIs), "\x00"))
	case e.Op == "cmd" && len(e.Argv) > 0 && baseName(e.Argv[0]) == "ps" && strings.Contains(strings.Join(e.Argv, " "), "args="):
		lines := strings.Split(string(e.data), "\n")
		for i, l := range lines {
			lines[i] = strings.Join(hideArgs(strings.Split(l, " "), asIs), " ")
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
// that holds a secret has in it.
const secretWord = `(?:key|token|secret|passw|passphrase|pwd|credential)`

var (
	secretName = regexp.MustCompile(`(?i)` + secretWord + `|pass$`)
	argName    = regexp.MustCompile(`^-{0,2}[\w.-]+$`)
	// A header given to -H or --header, or attached to it: its name, then
	// the blanks and the value after the colon (not "//": -H tcp://...).
	argHeader  = regexp.MustCompile(`^((?:-H|--(?:proxy-)?header=)?([\w-]+)\s*:)(\s*)([^\s/].*|/[^/].*)?$`)
	headerName = regexp.MustCompile(`(?i)` + secretWord + `|auth|cookie`)
	shellText  = regexp.MustCompile(`^-[a-z]*c$`) // sh -c, bash -lc: the next argument is a text
	headerOpt  = map[string]bool{"-H": true, "--header": true, "--proxy-header": true}
)

// textSecrets are the same secrets inside one argument: a URL, or the text
// of a shell's -c.
var textSecrets = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s"'/?#]*@`), "${1}" + redacted + "@"},
	{regexp.MustCompile(`(?i)([?&][^=&\s"']*` + secretWord + `[^=&\s"']*=)[^&\s"'#]+`), "${1}" + redacted},
	{regexp.MustCompile(`(?i)((?:^|[^\w.?&-])-{0,2}[\w.-]*` + secretWord + `[\w.-]*=)(?:"[^"]*"|'[^']*'|[^\s"';|&]+)`), "${1}" + redacted},
	{regexp.MustCompile(`(?i)((?:^|[\s"'(;|&])-{1,2}[\w.-]*` + secretWord + `[\w.-]*\s+)(?:"[^"]*"|'[^']*'|[^\s"'-][^\s"']*)`), "${1}" + redacted},
	{regexp.MustCompile(`(?i)(\s(?:-H|--(?:proxy-)?header)[\s=]*["']?[\w-]+\s*:\s+)[^"'\n]+`), "${1}" + redacted},
	{regexp.MustCompile(`(?i)(\s(?:-H|--(?:proxy-)?header)[\s=]*["']?[\w-]*(?:` + secretWord + `|auth|cookie)[\w-]*\s*:)[^"'\s][^"'\n]*`), "${1}" + redacted},
}

// hideArgs is a command line's arguments without the secrets that MaskArgv,
// which goes by the value's form and a few names, does not know: the value
// of any option or variable whose name has one of secretWord in it
// ("--name value", "--name=value", "NAME=value"), a header's, a URL's user
// and password. An option that comes next is no value: it stays, so a value
// that begins with "-" does too. view is an argument as it is judged.
func hideArgs(args []string, view func(string) string) []string {
	out := slices.Clone(args)
	hide := 0 // how many of the next arguments are a secret
	header, shell := false, false
	for i, a := range args {
		v := view(a)
		if v == "" {
			continue
		}
		wasHide, wasHeader, wasShell := hide, header, shell
		hide, header, shell = 0, false, false
		name, value, eq := strings.Cut(v, "=")
		m := argHeader.FindStringSubmatch(v)
		if !wasHeader && !strings.HasPrefix(v, "-H") && !strings.HasPrefix(v, "--") {
			m = nil
		}
		switch {
		case wasHide > 0 && !strings.HasPrefix(v, "-"):
			out[i], hide = redacted, wasHide-1
		case m != nil && m[4] == "": // ps gives "-H X-Key: v" as three words
			if headerName.MatchString(m[2]) {
				hide = 1
			}
			if strings.HasSuffix(strings.ToLower(m[2]), "authorization") {
				hide = 2 // the scheme, then the secret
			}
		case m != nil && (m[3] != "" || headerName.MatchString(m[2])):
			out[i] = m[1] + m[3] + redacted
		case eq && !wasShell && argName.MatchString(name) && secretName.MatchString(name):
			if value != "" {
				out[i] = name + "=" + redacted
			}
		case headerOpt[v]:
			header = true
		case strings.HasPrefix(v, "-") && argName.MatchString(v) && secretName.MatchString(v):
			hide = 1
		default:
			shell = shellText.MatchString(v)
			for _, r := range textSecrets {
				a = r.re.ReplaceAllString(a, r.repl)
			}
			out[i] = a
		}
	}
	return out
}

func asIs(s string) string { return s }

func unquoted(s string) string { return strings.ReplaceAll(s, `"`, "") }
