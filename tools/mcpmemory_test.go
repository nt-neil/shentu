package tools

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// mcpMemoryMeta is the package's METADATA in the environment at root.
func mcpMemoryMeta(root, version string) (path, body string) {
	return root + "/lib/python3.12/site-packages/mcp_memory_service-" + version + ".dist-info/METADATA",
		"Metadata-Version: 2.4\nName: mcp-memory-service\nVersion: " + version + "\n\ntext\n"
}

// mcp-memory-service, mode by mode and release by release.
func TestMCPMemoryNoAuth(t *testing.T) {
	// A key, put together at run time: it may not reach any risk.
	secret := "sk" + "-" + strings.Repeat("M", 24)
	key := "MCP_API_KEY=" + secret
	const (
		py     = "/opt/m/bin/python3 "
		own    = py + "/opt/m/bin/mcp-memory-server"
		memory = py + "/opt/m/bin/memory"
		noEnv  = "unreadable"
		none   = ""
		warn   = "warning"
		info   = "unchecked"
	)
	for _, c := range []struct {
		name, cmd, env, version, addr string
		want, has                     string
	}{
		{"own server, a key set", own, key, "11.14.0", "", warn, "even with MCP_API_KEY or OAuth set"},
		{"own server as a module", py + "-m mcp_memory_service.mcp_server", "", "11.14.0", "", warn, "CVE-2026-157279"},
		{"own server, fixed", own, "", "11.15.0", "", none, ""},
		{"own server, later", own, "", "14.0.0", "", none, ""},
		{"own server, a pre-release of the fix", own, "", "11.15.0rc1", "", info, "11.15.0 or later"},
		{"own server, version not read", own, key, "", "", info, "its installed version could not be told: make sure it is 11.15.0 or later"},
		{"own server on 127.0.0.1", own, "", "11.14.0", "127.0.0.1", none, ""},
		{"own server on 127.0.0.1, version not read", own, "", "", "127.0.0.1", none, ""},
		{"own server on ::1", own, "", "11.14.0", "::1", none, ""},

		{"SSE, a key set", memory + " server --sse --sse-host 0.0.0.0", key, "11.10.0", "", warn, "CVE-2026-157276"},
		{"SSE, environment not read", memory + " server --sse", noEnv, "11.10.0", "", warn, "no authentication in SSE mode"},
		{"SSE, fixed", memory + " server --sse", key, "11.11.0", "", none, ""},
		{"SSE on 127.0.0.1", memory + " server --sse", "", "11.10.0", "127.0.0.1", none, ""},
		{"SSE from the environment", memory + " server", "MCP_SSE_MODE=1", "11.10.0", "", warn, "CVE-2026-157276"},
		{"SSE from the environment, no command", memory, "MCP_SSE_MODE=1", "11.10.0", "", warn, "CVE-2026-157276"},
		{"SSE from the environment, old command", py + "/opt/m/bin/memory-server", "MCP_SSE_MODE=1", "11.10.0", "", warn, "CVE-2026-157276"},
		{"SSE from the environment, as a module", py + "-m mcp_memory_service.server", "MCP_SSE_MODE=1", "11.10.0", "", warn, "CVE-2026-157276"},
		{"SSE as a module, version not read", py + "-m mcp_memory_service.server", "MCP_SSE_MODE=1", "", "", info, "make sure it is 11.11.0 or later"},
		{"environment not read", memory + " server", noEnv, "11.10.0", "", info, "its environment could not be read"},
		{"mode not seen", memory + " server", "HOME=/", "11.10.0", "", info, "its .env file was not looked at"},
		{"mode not seen, fixed", memory + " server", "HOME=/", "11.11.0", "", none, ""},

		{"streamable HTTP, a key set", memory + " server --streamable-http", key, "11.10.0", "", none, ""},
		{"streamable HTTP, OAuth", memory + " server --streamable-http", "MCP_OAUTH_ENABLED=True", "11.10.0", "", none, ""},
		{"streamable HTTP, OAuth off", memory + " server --streamable-http", "MCP_OAUTH_ENABLED=false", "11.10.0", "", warn, "no key is seen in its environment"},
		{"streamable HTTP, an empty key", memory + " server --streamable-http", "MCP_API_KEY=", "11.10.0", "", warn, "no key is seen in its environment"},
		{"streamable HTTP, no key, fixed", memory + " server --streamable-http", "", "11.11.0", "", none, ""},
		{"streamable HTTP, environment not read", memory + " server --streamable-http", noEnv, "11.10.0", "", info, "MCP_API_KEY or MCP_OAUTH_ENABLED"},
		{"streamable HTTP before SSE", memory + " server --sse --streamable-http", key, "11.10.0", "", none, ""},
		{"streamable HTTP before SSE, in the environment", memory + " server --sse", key + "\x00MCP_STREAMABLE_HTTP_MODE=1", "11.10.0", "", none, ""},

		{"HTTP API, a key set, before 10.67.1", memory + " server --http", key, "10.67.0", "", warn, "CVE-2026-50027"},
		{"HTTP API, 10.66.0, environment not read", memory + " server --http", noEnv, "10.66.0", "", warn, "even with MCP_API_KEY or OAuth set"},
		{"HTTP API, a key set, 10.67.1", memory + " server --http", key, "10.67.1", "", none, ""},
		{"HTTP API, before 10.67.1, on 127.0.0.1", memory + " server --http", key, "10.66.0", "127.0.0.1", none, ""},
		{"HTTP API, anonymous and before 10.67.1", memory + " server --http", "MCP_ALLOW_ANONYMOUS_ACCESS=1", "10.66.0", "", warn, "also needs no key under /api/documents (CVE-2026-50027)"},
		{"HTTP API, version not read", py + "-m mcp_memory_service.cli.main server --http", key, "", "", info, "make sure it is 10.67.1 or later"},
		{"HTTP API, nothing read", py + "-m mcp_memory_service.cli.main server --http", noEnv, "", "", info, "10.67.1 or later; and whether it lets anyone in"},
		{"HTTP API, no key", memory + " server --http", "", "11.10.0", "", none, ""},
		{"HTTP API, anonymous", memory + " server --http", key + "\x00MCP_ALLOW_ANONYMOUS_ACCESS=true", "14.0.0", "", warn, "MCP_ALLOW_ANONYMOUS_ACCESS lets anyone in without a key"},
		{"HTTP API, anonymous off", memory + " server --http", "MCP_ALLOW_ANONYMOUS_ACCESS=false", "11.10.0", "", none, ""},
		{"HTTP API, anonymous on 127.0.0.1", memory + " server --http", "MCP_ALLOW_ANONYMOUS_ACCESS=1", "11.10.0", "127.0.0.1", none, ""},
		{"HTTP API, environment not read", memory + " server --http", noEnv, "11.10.0", "", info, "(MCP_ALLOW_ANONYMOUS_ACCESS) is unknown"},
		{"launch, in the foreground", memory + " launch --foreground", "MCP_ALLOW_ANONYMOUS_ACCESS=yes", "11.10.0", "", warn, "MCP_ALLOW_ANONYMOUS_ACCESS"},
		{"launch's server", py + "-m uvicorn mcp_memory_service.web.app:app --host 0.0.0.0", "MCP_ALLOW_ANONYMOUS_ACCESS=on", "", "", warn, "MCP_ALLOW_ANONYMOUS_ACCESS"},
		{"launch's server, no key", py + "-m uvicorn mcp_memory_service.web.app:app --host 0.0.0.0", "", "11.10.0", "", none, ""},
		{"its start script, which always listens on 0.0.0.0", py + "/srv/mcp-memory-service/scripts/server/run_server.py", "", "11.10.0", "", none, ""},

		{"another command of it", memory + " status", "", "11.10.0", "", none, ""},
		{"another program called memory", memory + " server --sse", "", "", "", none, ""},
		{"another uvicorn", py + "-m uvicorn app.main:app", "MCP_ALLOW_ANONYMOUS_ACCESS=1", "11.10.0", "", none, ""},
		{"a file with its name open", "/usr/bin/vim /opt/m/bin/mcp-memory-server", "", "11.10.0", "", none, ""},
		{"no Python program", "/usr/local/bin/mcp-memory-server", "", "", "", none, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{}
			if c.version != "" {
				p, b := mcpMemoryMeta("/opt/m", c.version)
				files[p] = b
			}
			withHost(t, treeHost{files: files})
			addr := c.addr
			if addr == "" {
				addr = "0.0.0.0"
			}
			r := aiNoAuthRisks([]Port{{Proto: "tcp", Addr: addr, Port: 8000, PID: 9, Process: "python3"}},
				func(int) string { return c.cmd },
				func(int) ([]byte, error) {
					if c.env == noEnv {
						return nil, errors.New("permission denied: " + secret)
					}
					return []byte("PATH=/usr/bin\x00" + c.env + "\x00"), nil
				}, true, "nftables")
			if c.want == none {
				if len(r) != 0 {
					t.Fatalf("reported: %+v", r)
				}
				return
			}
			k, sev := "exposed:noauth:mcp-memory-service:0.0.0.0:8000", "warning"
			if c.want == info {
				k, sev = uncheckedPrefix+k, "info"
			}
			if len(r) != 1 || r[0].Key != k || r[0].Severity != sev || !strings.Contains(r[0].Summary, c.has) {
				t.Fatalf("want %s with %q: %+v", k, c.has, r)
			}
			if strings.Contains(r[0].Summary, "MMMM") || strings.Contains(r[0].Summary, "permission denied") {
				t.Errorf("a key or a read error in the risk: %s", r[0].Summary)
			}
		})
	}
}

// mcp-memory-service-lite is the same program under another package name.
func TestMCPMemoryLite(t *testing.T) {
	for cmd, cve := range map[string]string{"memory server --sse": "11.10.0 CVE-2026-157276", "mcp-memory-server": "11.14.0 CVE-2026-157279"} {
		version, cve, _ := strings.Cut(cve, " ")
		withHost(t, treeHost{files: map[string]string{"/opt/m/lib/python3.12/site-packages/mcp_memory_service_lite-" + version + ".dist-info/METADATA": "Name: mcp-memory-service-lite\nVersion: " + version + "\n"}})
		r := aiNoAuthRisks([]Port{{Proto: "tcp", Addr: "0.0.0.0", Port: 8000, PID: 9, Process: "python3"}},
			func(int) string { return "/opt/m/bin/python3 /opt/m/bin/" + cmd }, func(int) ([]byte, error) { return nil, nil }, true, "nftables")
		if len(r) != 1 || r[0].Severity != "warning" || !strings.Contains(r[0].Summary, cve) || !strings.Contains(r[0].Summary, version) {
			t.Errorf("%s: %+v", cmd, r)
		}
	}
}

// Where the installed version is found, and when it is not told.
func TestInstalledDist(t *testing.T) {
	const own = "/bin/mcp-memory-server"
	file := func(p, version string) map[string]string {
		return map[string]string{p + "/mcp_memory_service-" + version + ".dist-info/METADATA": "Name: mcp_memory_service\nVersion: " + version + "\n"}
	}
	both := file("/opt/a/lib/python3.12/site-packages", "11.10.0")
	maps.Copy(both, file("/opt/b/lib/python3.12/site-packages", "11.15.0"))
	const site = "/opt/a/lib/python3.12/site-packages"
	lite := func(version string) map[string]string {
		return map[string]string{site + "/mcp_memory_service_lite-" + version + ".dist-info/METADATA": "Name: mcp-memory-service-lite\nVersion: " + version + "\n"}
	}
	with := func(a, b map[string]string) map[string]string {
		m := maps.Clone(a)
		maps.Copy(m, b)
		return m
	}
	from := func(body string) map[string]string {
		return with(file(site, "11.10.0"), map[string]string{site + "/mcp_memory_service-11.10.0.dist-info/direct_url.json": body})
	}
	long := strings.Repeat("1", 40)
	for _, c := range []struct {
		name, python, prog string
		module             bool
		files              map[string]string
		version            string
		found              bool
	}{
		{"the interpreter's environment", "/opt/a/bin/python3", "mcp_memory_service.server", true, file("/opt/a/lib/python3.12/site-packages", "11.10.0"), "11.10.0", true},
		{"the script's folder", "/usr/bin/python3", "/home/u/.local" + own, false, file("/home/u/.local/lib/python3.12/site-packages", "11.10.0"), "11.10.0", true},
		{"Debian's pip", "/usr/bin/python3", "/usr/local" + own, false, file("/usr/local/lib/python3.12/dist-packages", "11.10.0"), "11.10.0", true},
		{"Debian's pip, as a module", "/usr/bin/python3", "mcp_memory_service.server", true, file("/usr/local/lib/python3.12/dist-packages", "11.10.0"), "11.10.0", true},
		{"two that differ", "/opt/a/bin/python3", "/opt/b" + own, false, both, "", true},
		{"METADATA of another package", "/opt/a/bin/python3", "/opt/a" + own, false,
			map[string]string{"/opt/a/lib/python3.12/site-packages/mcp_memory_service-1.0.dist-info/METADATA": "Name: other\nVersion: 1.0\n"}, "", true},
		{"no METADATA", "/opt/a/bin/python3", "/opt/a" + own, false,
			map[string]string{"/opt/a/lib/python3.12/site-packages/mcp_memory_service-1.0.dist-info/RECORD": ""}, "", true},
		{"the lite package", "/opt/a/bin/python3", "/opt/a" + own, false, lite("11.10.0"), "11.10.0", true},
		{"both packages, one release", "/opt/a/bin/python3", "/opt/a" + own, false, with(file(site, "11.10.0"), lite("11.10.0")), "11.10.0", true},
		{"both packages, two releases", "/opt/a/bin/python3", "/opt/a" + own, false, with(file(site, "11.10.0"), lite("11.15.0")), "", true},
		{"an editable install", "/opt/a/bin/python3", "/opt/a" + own, false, from(`{"dir_info": {"editable": true}, "url": "file:///srv/m"}`), "", true},
		{"from a folder, not editable", "/opt/a/bin/python3", "/opt/a" + own, false, from(`{"dir_info": {}, "url": "file:///srv/m"}`), "11.10.0", true},
		{"direct_url.json damaged", "/opt/a/bin/python3", "/opt/a" + own, false, from(`{"dir_info`), "", true},
		{"a version too long", "/opt/a/bin/python3", "/opt/a" + own, false, file(site, long), "", true},
		{"a version with other text", "/opt/a/bin/python3", "/opt/a" + own, false, file(site, "11.10.0 https:"), "", true},
		{"not installed there", "/opt/a/bin/python3", "/opt/a" + own, false, file("/opt/b/lib/python3.12/site-packages", "11.10.0"), "", false},
		{"a path from an unknown folder", "python3", "bin/mcp-memory-server", false, file("/opt/b/lib/python3.12/site-packages", "11.10.0"), "", false},
	} {
		withHost(t, treeHost{files: c.files})
		if v, ok := installedDist(c.python, c.prog, c.module, "mcp-memory-service", "mcp-memory-service-lite"); v != c.version || ok != c.found {
			t.Errorf("%s: %q %v, want %q %v", c.name, v, ok, c.version, c.found)
		}
	}
}

// rootTree is a Linux host read as root.
type rootTree struct{ treeHost }

func (rootTree) Info() hostenv.SourceInfo { return hostenv.SourceInfo{GOOS: "linux", Elevated: true} }

// The whole survey: the port, the process, its environment and the
// installed version all come from the host's files.
func TestMCPMemorySurvey(t *testing.T) {
	h := rootTree{treeHost{files: map[string]string{
		"/proc/net/tcp": procTCPHeader +
			"   0: 00000000:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000   33        0 7 1\n" +
			"   1: 00000000:223D 00000000:0000 0A 00000000:00000000 00:00000000 00000000   33        0 8 1\n",
		"/proc/net/tcp6": procTCPHeader, "/proc/net/udp": procTCPHeader, "/proc/net/udp6": procTCPHeader,
	}, links: map[string]string{}}}
	proc := func(pid, inode, env string, args ...string) {
		h.files["/proc/"+pid+"/comm"] = "python3\n"
		h.files["/proc/"+pid+"/cmdline"] = strings.Join(args, "\x00") + "\x00"
		h.files["/proc/"+pid+"/status"] = "Name:\tpython3\nPPid:\t1\nUid:\t33\t33\t33\t33\n"
		h.files["/proc/"+pid+"/environ"] = env + "\x00"
		h.links["/proc/"+pid+"/fd/3"] = "socket:[" + inode + "]"
		h.links["/proc/"+pid+"/exe"] = "/usr/bin/python3.12"
	}
	proc("60", "7", "HOME=/", "/opt/m/bin/python3", "/opt/m/bin/mcp-memory-server")
	proc("61", "8", "MCP_SSE_MODE=1", "/opt/s/bin/python3", "/opt/s/bin/memory", "server")
	survey := func(server, sse string) map[string]string {
		p1, b1 := mcpMemoryMeta("/opt/m", server)
		p2, b2 := mcpMemoryMeta("/opt/s", sse)
		h.files[p1], h.files[p2] = b1, b2
		withHost(t, h)
		m := map[string]string{}
		for _, r := range Survey(context.Background(), &Env{}).Risks {
			if strings.Contains(r.Key, "exposed:") {
				m[r.Key] = r.Summary
			}
		}
		delete(h.files, p1)
		delete(h.files, p2)
		return m
	}
	m := survey("11.14.0", "11.10.0")
	if len(m) != 2 || !strings.Contains(m["exposed:noauth:mcp-memory-service:0.0.0.0:8000"], "CVE-2026-157279") ||
		!strings.Contains(m["exposed:noauth:mcp-memory-service:0.0.0.0:8765"], "CVE-2026-157276") {
		t.Errorf("old releases: %v", m)
	}
	if m := survey("11.15.0", "11.15.0"); len(m) != 0 {
		t.Errorf("fixed releases: %v", m)
	}
}
