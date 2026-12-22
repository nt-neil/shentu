package tools

import (
	"bytes"
	"fmt"
	"path"
	"sort"
	"strings"
)

// aiTool is an AI or MCP tool that serves without authentication unless
// configured to require it (or cannot require it at all). Only facts read
// on this host are reported: it listens beyond loopback, and no key it
// accepts is set. Its environment and command line are looked at for
// whether a key is set, never for the key itself.
type aiTool struct {
	name string
	// match reports whether a command line runs the tool's server; keyed
	// is false when that server has no authentication to turn on.
	match   func(args []string) (ok, keyed bool)
	keyEnv  []string // environment variables that, set, turn authentication on
	keyFlag []string // command-line options that, given a value, turn it on
	what    string   // what anyone who reaches it can do
	note    string   // the advisory, as it stands
}

// aiTools are the tools checked. CVE-2026-155815: mcp-python-interpreter's
// HTTP transport binds 0.0.0.0:8000 with no authentication (issue #17,
// open, no fixed release). CVE-2026-156570: gpt4free's API with no
// G4F_API_KEY runs shell commands through /mcp in a container (issue
// #3652, marked unverified upstream).
var aiTools = []aiTool{
	{
		name: "mcp-python-interpreter",
		match: func(args []string) (bool, bool) {
			for _, a := range args {
				if path.Base(a) == "mcp-python-interpreter" || strings.Contains(a, "mcp_python_interpreter") {
					return true, false
				}
			}
			return false, false
		},
		what: "run Python code on this server (its run_python_code tool)",
		note: "CVE-2026-155815 is this (1.2.4 to 1.2.5; no release fixes it yet)",
	},
	{
		name: "gpt4free",
		match: func(args []string) (bool, bool) {
			for i, a := range args {
				prog := path.Base(a) == "g4f" && i == 0 || path.Base(a) == "g4f" && i > 0 && strings.HasPrefix(path.Base(args[i-1]), "python")
				mod := i > 0 && args[i-1] == "-m" && (a == "g4f" || a == "g4f.cli")
				if !prog && !mod {
					continue
				}
				for _, sub := range args[i+1:] {
					if strings.HasPrefix(sub, "-") {
						continue
					}
					switch sub {
					case "api":
						return true, true
					case "mcp": // g4f mcp --http: no key option
						return true, false
					}
					return false, false
				}
			}
			return false, false
		},
		keyEnv:  []string{"G4F_API_KEY"},
		keyFlag: []string{"--g4f-api-key", "--api-key"},
		what:    "call its API, /mcp included",
		note:    "CVE-2026-156570 reports that /mcp then runs shell commands when gpt4free runs in a container; upstream has not confirmed it (issue #3652)",
	},
}

// envSet reports whether a NUL-separated environment sets key to a
// non-empty value. The value is not kept.
func envSet(environ []byte, key string) bool {
	for _, e := range bytes.Split(environ, []byte{0}) {
		if bytes.HasPrefix(e, []byte(key+"=")) && len(e) > len(key)+1 {
			return true
		}
	}
	return false
}

// flagSet reports whether args give one of flags a value ("--k v" or
// "--k=v"). The value is not kept.
func flagSet(args []string, flags []string) bool {
	for i, a := range args {
		for _, f := range flags {
			if a == f && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") || strings.HasPrefix(a, f+"=") && len(a) > len(f)+1 {
				return true
			}
		}
	}
	return false
}

// aiNoAuthRisks are the tools of aiTools that listen beyond loopback with
// no authentication. cmdline gives a process's command line, environ its
// environment (/proc/PID/environ); firewall is the survey's summary.
func aiNoAuthRisks(ports []Port, cmdline func(pid int) string, environ func(pid int) ([]byte, error), firewall string) []Risk {
	type hit struct {
		tool        *aiTool
		pid         int
		where       []string
		wide, keyed bool
	}
	by := map[int]*hit{}
	for _, p := range ports {
		if p.PID == 0 || !strings.HasPrefix(p.Proto, "tcp") {
			continue
		}
		h := by[p.PID]
		if h == nil {
			args := strings.Fields(cmdline(p.PID))
			h = &hit{pid: p.PID}
			for i := range aiTools {
				if ok, keyed := aiTools[i].match(args); ok {
					h.tool, h.keyed = &aiTools[i], keyed
					if keyed && flagSet(args, aiTools[i].keyFlag) {
						h.tool = nil // a key is given: authentication is on
					}
					break
				}
			}
			by[p.PID] = h
		}
		if h.tool == nil {
			continue
		}
		where, wide := reach(p.Addr)
		if where == "" {
			continue
		}
		h.where = append(h.where, fmt.Sprintf("%s (%s/%d)", where, p.Proto, p.Port))
		h.wide = h.wide || wide
	}
	pids := make([]int, 0, len(by))
	for pid, h := range by {
		if h.tool != nil && len(h.where) > 0 {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids)
	var out []Risk
	for _, pid := range pids {
		h := by[pid]
		t := h.tool
		key := "exposed:noauth:" + t.name
		sort.Strings(h.where)
		h.where = dedupe(h.where)
		at := fmt.Sprintf("%s (process %d) listens on %s", t.name, pid, strings.Join(h.where, ", "))
		auth := "it has no authentication"
		if h.keyed {
			env, err := environ(pid)
			if err != nil {
				out = append(out, Risk{uncheckedPrefix + key, "info", at + ", but whether it requires a key (" + strings.Join(t.keyEnv, ", ") +
					" or " + strings.Join(t.keyFlag, ", ") + ") is unknown: its environment could not be read"})
				continue
			}
			set := false
			for _, k := range t.keyEnv {
				set = set || envSet(env, k)
			}
			if set {
				continue
			}
			auth = "no key is set (" + strings.Join(t.keyEnv, ", ") + " or " + strings.Join(t.keyFlag, ", ") + "), so it requires none"
		}
		who := "anyone who can reach it"
		reachText := "other machines can reach it unless a firewall blocks it, which this check does not look at"
		if firewall == "none detected" {
			reachText = "no host firewall was detected, so only a firewall outside this server (the cloud's) can block it"
		}
		sev := "warning"
		if !h.wide {
			sev, who = "info", "anyone on that network who can reach it"
		}
		out = append(out, Risk{key, sev, fmt.Sprintf("%s and %s: %s can %s; %s. Bind it to 127.0.0.1, or require a key where it has one. %s",
			at, auth, who, t.what, reachText, t.note)})
	}
	return out
}
