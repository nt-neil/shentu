package tools

import (
	"bytes"
	"fmt"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
)

// aiTool is an AI or MCP tool that serves without authentication unless
// configured to require it (or cannot require it at all). Only facts read
// on this host are reported: it listens beyond loopback, and no key it
// accepts is seen. Its environment and command line are looked at for
// whether a key is set, never for the key itself.
type aiTool struct {
	name string
	// server says what the program a command line runs (progOf) serves, nil
	// when it is not the tool, or not a mode of it that serves.
	server func(prog string, module bool, args []string) *aiServer
}

// aiServer is what a tool serves in one mode.
type aiServer struct {
	what    string // what anyone who reaches it can do
	keyEnv  string // the environment variable that, set, turns authentication on; "" when it has none
	keyFlag string // the option that, given a value, turns it on
	note    string // the advisory, as it stands
	auth    string // how it stands with authentication, when not as keyEnv says
	fix     string // what to do, when not the usual
	// settle, when set, looks further (at argv, the whole command line, the
	// installed version, the environment) at a server found beyond loopback:
	// the server to report, or nil and what could not be told ("" when it is
	// not one to report).
	settle func(argv []string, environ func() ([]byte, error)) (*aiServer, string)
}

// aiTools are the tools checked. CVE-2026-155815: mcp-python-interpreter's
// HTTP transport binds 0.0.0.0:8000 with no authentication (issue #17,
// open, no fixed release). CVE-2026-156570: gpt4free's API with no
// G4F_API_KEY runs shell commands through /mcp in a container (issue
// #3652, marked unverified upstream).
var aiTools = []aiTool{
	{"mcp-python-interpreter", func(prog string, module bool, _ []string) *aiServer {
		// Its console script, its package, or the package's own files (which
		// start the same server; server.py:965 at 0e7b72b9).
		run := module && (prog == "mcp_python_interpreter" || strings.HasPrefix(prog, "mcp_python_interpreter.")) ||
			!module && (path.Base(prog) == "mcp-python-interpreter" || path.Base(path.Dir(prog)) == "mcp_python_interpreter")
		if !run {
			return nil
		}
		return &aiServer{what: "run Python code on this server (its run_python_code tool)",
			note: "CVE-2026-155815 is this (1.2.4 to 1.2.5; no release fixes it yet)"}
	}},
	{"gpt4free", g4fServer},
	{"mcp-memory-service", mcpMemoryServer},
}

// g4fValued are the options of g4f's API mode that take a value
// (g4f/cli/__init__.py:36-210 of 9.2.8), which is then no mode.
var g4fValued = map[string]bool{"--bind": true, "--port": true, "-p": true, "--model": true, "--provider": true, "--media-provider": true,
	"--proxy": true, "--workers": true, "--cookies-dir": true, "--g4f-api-key": true, "--ignored-providers": true, "--cookie-browsers": true,
	"--mcp-safe-mode": true, "--timeout": true, "--stream-timeout": true, "--ssl-keyfile": true, "--ssl-certfile": true, "--log-config": true,
	"--browser-port": true, "--browser-host": true, "--pa-repo": true, "--pa-branch": true}

// g4fServer is gpt4free 9.2.8's servers (g4f/cli/__init__.py). The mode is
// the first argument that is no option; none, or a port (g4f 8080), is api
// (main, 578-601). By default they listen on 0.0.0.0:
//
//	api, dev      port 1337 (dev 8080); key G4F_API_KEY or --g4f-api-key (27-212, 610-621)
//	gui           port 8080; no key: neither run_gui nor its routes look at one (g4f/gui/__init__.py:45)
//	mcp --http    port 8765; no key (324-368, g4f/mcp/server.py:1097)
//	tray, systray port 1337; its server is a process of its own (g4f api, its
//	              key in the environment). With no desktop it serves the API
//	              itself, and leaves its --api-key out (449-456)
//
// client, auth, pa, harness, test and version serve nothing.
func g4fServer(prog string, module bool, args []string) *aiServer {
	mode := ""
	switch {
	case module && (prog == "g4f" || prog == "g4f.cli" || prog == "g4f.cli.__main__") || !module && path.Base(prog) == "g4f":
		mode = "api"
		for i := 0; i < len(args); i++ {
			if strings.HasPrefix(args[i], "-") {
				if g4fValued[args[i]] {
					i++
				}
				continue
			}
			switch args[i] {
			case "gui", "client", "mcp", "auth", "dev", "systray", "tray", "pa", "harness", "test", "version":
				mode = args[i]
			}
			break
		}
	case module && prog == "g4f.api.run":
		mode, args = "api", nil
	case module && prog == "g4f.tray" || !module && path.Base(prog) == "g4f-tray":
		mode = "tray"
	}
	const cve = "CVE-2026-156570 reports that /mcp then runs shell commands when gpt4free runs in a container; upstream has not confirmed it (issue #3652)"
	switch mode {
	case "api", "dev":
		return &aiServer{what: "call its API, /mcp included", keyEnv: "G4F_API_KEY", keyFlag: "--g4f-api-key", note: cve}
	case "tray", "systray":
		s := &aiServer{what: "call its API, /mcp included", keyEnv: "G4F_API_KEY", note: cve}
		if flagSet(args, "--api-key") {
			s.note = "Its --api-key does not protect it: with no desktop, g4f tray starts the API without that key. " + cve
		}
		return s
	case "gui":
		return &aiServer{what: "use its web page and the API behind it", note: "Its gui mode has no key to set; its api mode serves the same page, and has one"}
	case "mcp":
		return &aiServer{what: "call its MCP tools", note: cve}
	}
	return nil
}

// isPython reports whether exe is a Python interpreter; a macOS framework
// build's is ".../Python.app/Contents/MacOS/Python".
func isPython(exe string) bool {
	b := path.Base(exe)
	return strings.HasPrefix(b, "python") || strings.HasPrefix(b, "pypy") || b == "Python"
}

// progOf is the program a command line runs: with a Python interpreter the
// module (-m) or the script, else the executable; and the arguments that
// are the program's. A path or name among those is not what runs.
func progOf(args []string) (prog string, module bool, rest []string) {
	if len(args) == 0 {
		return "", false, nil
	}
	if !isPython(args[0]) {
		return args[0], false, args[1:]
	}
	for i := 1; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			return a, false, args[i+1:]
		}
		if strings.HasPrefix(a, "--") {
			if a == "--check-hash-based-pycs" {
				i++
			}
			continue
		}
		// One-letter options, some together (-Im); m, c, W and X take the rest
		// of the word, or the next one.
		if j := strings.IndexAny(a, "mcWX"); j > 0 {
			val := a[j+1:]
			if val == "" {
				if i++; i < len(args) {
					val = args[i]
				}
			}
			switch a[j] {
			case 'm':
				return val, true, args[min(i+1, len(args)):]
			case 'c':
				return "", false, nil
			}
		}
	}
	return "", false, nil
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

// flagSet reports whether args give flag a value ("--k v" or "--k=v"). The
// value is not kept.
func flagSet(args []string, flag string) bool {
	for i, a := range args {
		if a == flag && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") || strings.HasPrefix(a, flag+"=") && len(a) > len(flag)+1 {
			return true
		}
	}
	return false
}

// someOf joins a list for a summary, cut after ten.
func someOf(l []string) string {
	sort.Strings(l)
	if l = dedupe(l); len(l) > 10 {
		return strings.Join(l[:10], ", ") + fmt.Sprintf(" and %d more", len(l)-10)
	}
	return strings.Join(l, ", ")
}

// aiNoAuthRisks are the tools of aiTools that listen beyond loopback with
// no authentication seen. cmdline gives a process's command line, environ
// its environment (/proc/PID/environ); firewall is the survey's summary.
// What could not be looked at is said: a listener whose program or command
// line cannot be read, unless it is the kernel's own (kernel: a socket
// without a process is), and what runs in containers behind docker-proxy.
//
// No key seen is a warning on more than one network, though the tool may
// have read one from a file: having none is these tools' default, the
// exposure is a fact, and the line says what was not looked at.
func aiNoAuthRisks(ports []Port, cmdline func(pid int) string, environ func(pid int) ([]byte, error), kernel bool, firewall string) []Risk {
	type hit struct {
		name      string
		srv       *aiServer
		argv      []string
		where, at []string
		wide      bool
	}
	by := map[int]*hit{}
	var unread, inDocker []string
	unowned := false
	for _, p := range ports {
		where, wide := reach(p.Addr)
		if where == "" || !strings.HasPrefix(p.Proto, "tcp") {
			continue
		}
		where = fmt.Sprintf("%s (%s/%d)", where, p.Proto, p.Port)
		if p.Process == "docker-proxy" {
			inDocker = append(inDocker, where)
			continue
		}
		if p.PID == 0 {
			if !kernel {
				unread, unowned = append(unread, where), true
			}
			continue
		}
		h := by[p.PID]
		if h == nil {
			h = &hit{}
			by[p.PID] = h
			h.argv = strings.Fields(cmdline(p.PID))
			prog, module, args := progOf(h.argv)
			for _, t := range aiTools {
				if s := t.server(prog, module, args); s != nil {
					h.name = t.name
					if s.keyFlag == "" || !flagSet(args, s.keyFlag) { // else a key is given: authentication is on
						h.srv = s
					}
					break
				}
			}
		}
		if h.name == "" && cmdline(p.PID) == "" {
			unread = append(unread, where)
		}
		h.where, h.at = append(h.where, where), append(h.at, net.JoinHostPort(p.Addr, strconv.Itoa(p.Port)))
		h.wide = h.wide || wide
	}
	pids := make([]int, 0, len(by))
	for pid, h := range by {
		if h.srv != nil {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids)
	var out []Risk
	for _, pid := range pids {
		h := by[pid]
		s := h.srv
		// Two processes of one tool are two risks, told apart by where they
		// listen: a PID would make each restart a new one.
		sort.Strings(h.at)
		key := "exposed:noauth:" + h.name + ":" + strings.Join(dedupe(h.at), ",")
		at := fmt.Sprintf("%s (process %d) listens on %s", h.name, pid, someOf(h.where))
		if s.settle != nil {
			var why string
			if s, why = s.settle(h.argv, func() ([]byte, error) { return environ(pid) }); s == nil {
				if why != "" {
					out = append(out, Risk{uncheckedPrefix + key, "info", at + ", but " + why})
				}
				continue
			}
		}
		auth, who := "it has no authentication", "anyone who can reach it"
		if s.auth != "" {
			auth = s.auth
		}
		if s.keyEnv != "" {
			keys := s.keyEnv
			if s.keyFlag != "" {
				keys += " or " + s.keyFlag
			}
			env, err := environ(pid)
			if err != nil {
				out = append(out, Risk{uncheckedPrefix + key, "info", at + ", but whether it requires a key (" + keys + ") is unknown: its environment could not be read"})
				continue
			}
			if envSet(env, s.keyEnv) {
				continue
			}
			// g4f/cookies.py:480-492 reads the .env of its cookies folder.
			auth = "no key is seen on its command line or in its environment (" + keys + "; the .env file in its cookies folder can set one too, and was not looked at)"
			who = "without a key, anyone who can reach it"
		}
		reachText := "other machines can reach it unless a firewall blocks it, which this check does not look at"
		if firewall == "none detected" {
			reachText = "no host firewall was detected, so only a firewall outside this server (the cloud's) can block it"
		}
		sev := "warning"
		if !h.wide {
			sev, who = "info", strings.Replace(who, "anyone who", "anyone on that network who", 1)
		}
		fix := "Bind it to 127.0.0.1, or require a key where it has one"
		if s.fix != "" {
			fix = s.fix
		}
		out = append(out, Risk{key, sev, fmt.Sprintf("%s and %s: %s can %s; %s. %s. %s",
			at, auth, who, s.what, reachText, fix, s.note)})
	}
	if len(unread) > 0 {
		why := "the program there, or its command line, could not be read"
		if unowned {
			why += ". If this did not run as root (sudo), run it so to see it"
		}
		out = append(out, Risk{uncheckedPrefix + "exposed:noauth", "info", "whether an AI or MCP tool without authentication listens on " + someOf(unread) + " was not checked: " + why})
	}
	if len(inDocker) > 0 {
		out = append(out, Risk{uncheckedPrefix + "exposed:noauth:containers", "info", "Docker publishes container ports on " + someOf(inDocker) +
			"; whether an AI or MCP tool without authentication runs in those containers was not checked"})
	}
	return out
}
