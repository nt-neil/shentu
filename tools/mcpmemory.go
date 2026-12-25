package tools

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/nt-neil/shentu/hostenv"
)

// The releases of mcp-memory-service whose advisories say a network client
// is no longer let in without authentication.
const (
	mcpMemoryDocsFixed   = "10.67.1" // CVE-2026-50027
	mcpMemorySSEFixed    = "11.11.0" // CVE-2026-157276
	mcpMemoryServerFixed = "11.15.0" // CVE-2026-157279
)

// mcpMemoryUpgrade is the upgrade advised: every release named above is out.
const mcpMemoryUpgrade = "upgrade to the latest release (at least " + mcpMemoryServerFixed + ")"

// How mcp-memory-service serves (read in the sources of 10.19.0, 10.66.0,
// 10.67.1, 11.10.0, 11.11.0, 11.14.0, 11.15.0 and 14.0.0; all listen on 127.0.0.1 by default):
//
//	mcp-memory-server  streamable HTTP of its own that looks at no key and no
//	                   OAuth (mcp_server.py); 11.15.0 refuses other addresses
//	memory server      --streamable-http, else --sse, else stdio; the variables
//	                   MCP_STREAMABLE_HTTP_MODE and MCP_SSE_MODE do the same.
//	                   Before 11.11.0 SSE looks at no key, and streamable HTTP
//	                   at one only when it is set; 11.11.0 looks in both, and
//	                   refuses other addresses with neither a key nor OAuth
//	memory server --http, memory launch  the REST API and web page: a key is
//	                   required unless MCP_ALLOW_ANONYMOUS_ACCESS is on, but
//	                   before 10.67.1 never under /api/documents
const (
	mcpMemoryOwn    = "mcp-memory-server"
	mcpMemoryMCP    = "MCP" // its transport is in its environment
	mcpMemorySSE    = "SSE"
	mcpMemoryStream = "streamable HTTP"
	mcpMemoryHTTP   = "HTTP API"
)

// mcpMemoryServer is mcp-memory-service's servers. Its version and its
// environment are read (settle) only for one that listens beyond loopback.
func mcpMemoryServer(prog string, module bool, args []string) *aiServer {
	// memory and memory-server are names others use too: they count only
	// where the package is found installed.
	mode, sure := "", true
	base := path.Base(prog)
	switch {
	case module && prog == "mcp_memory_service.mcp_server" || !module && base == "mcp-memory-server":
		mode = mcpMemoryOwn
	case module && prog == "mcp_memory_service.server":
		mode = mcpMemoryMCP
	case !module && base == "memory-server":
		mode, sure = mcpMemoryMCP, false
	case module && prog == "mcp_memory_service.cli.main" || !module && base == "memory":
		mode, sure = mcpMemoryMode(args), module
	case module && prog == "mcp_memory_service.web.app",
		(module && prog == "uvicorn" || !module && base == "uvicorn") && slices.Contains(args, "mcp_memory_service.web.app:app"):
		mode = mcpMemoryHTTP
	}
	if mode == "" {
		return nil
	}
	return &aiServer{settle: func(argv []string, environ func() ([]byte, error)) (*aiServer, string) {
		if !module && !isPython(argv[0]) {
			return nil, "" // its commands are Python scripts
		}
		version, found := installedDist(argv[0], prog, module, "mcp-memory-service", "mcp-memory-service-lite")
		if !found && !sure {
			return nil, ""
		}
		return mcpMemorySettle(mode, version, environ)
	}}
}

// mcpMemoryMode is how the memory command serves, "" when it does not.
func mcpMemoryMode(args []string) string {
	i := slices.IndexFunc(args, func(a string) bool { return !strings.HasPrefix(a, "-") })
	switch {
	case i < 0:
		return mcpMemoryMCP // no command is server
	case args[i] == "launch":
		return mcpMemoryHTTP
	case args[i] != "server":
		return ""
	case slices.Contains(args, "--http"):
		return mcpMemoryHTTP
	case slices.Contains(args, "--streamable-http"):
		return mcpMemoryStream
	case slices.Contains(args, "--sse"):
		return mcpMemorySSE
	}
	return mcpMemoryMCP
}

// mcpMemorySettle is the server, when it lets anyone in; else nil, with
// what could not be told, if anything. version is "" when not read.
func mcpMemorySettle(mode, version string, environ func() ([]byte, error)) (*aiServer, string) {
	const tools = "read, add and delete its stored memories (its MCP tools)"
	unread := func(fixed string) string {
		return "its installed version could not be told: make sure it is " + fixed + " or later"
	}
	switch mode {
	case mcpMemoryOwn:
		if version == "" {
			return nil, unread(mcpMemoryServerFixed)
		}
		if compareVersions(version, mcpMemoryServerFixed) >= 0 {
			return nil, ""
		}
		return &aiServer{what: tools,
			auth: "the installed version, " + version + ", has no authentication in this mode, even with MCP_API_KEY or OAuth set",
			fix:  "Bind it to 127.0.0.1, or " + mcpMemoryUpgrade,
			note: "This is CVE-2026-157279"}, ""
	case mcpMemoryHTTP:
		old := version != "" && compareVersions(version, mcpMemoryDocsFixed) < 0
		env, err := environ()
		switch {
		case err == nil && envOn(env, "MCP_ALLOW_ANONYMOUS_ACCESS"):
			s := &aiServer{what: "use its stored memories through its web page and API",
				auth: "MCP_ALLOW_ANONYMOUS_ACCESS lets anyone in without a key",
				fix:  "Turn MCP_ALLOW_ANONYMOUS_ACCESS off and set MCP_API_KEY, or bind it to 127.0.0.1",
				note: "MCP_ANONYMOUS_SCOPE, which can limit what they may do, was not looked at"}
			if old {
				s.note += ". The installed version, " + version + ", also needs no key under /api/documents (CVE-2026-50027): " + mcpMemoryUpgrade
			}
			return s, ""
		case old:
			return &aiServer{what: "read, add and delete its stored memories through /api/documents",
				auth: "the installed version, " + version + ", has no authentication under /api/documents, even with MCP_API_KEY or OAuth set",
				fix:  "Bind it to 127.0.0.1, or " + mcpMemoryUpgrade + " and set MCP_API_KEY",
				note: "This is CVE-2026-50027"}, ""
		}
		var why []string
		if version == "" {
			why = append(why, unread(mcpMemoryDocsFixed))
		}
		if err != nil {
			why = append(why, "whether it lets anyone in without a key (MCP_ALLOW_ANONYMOUS_ACCESS) is unknown: its environment could not be read")
		}
		return nil, strings.Join(why, "; and ")
	}
	if version != "" && compareVersions(version, mcpMemorySSEFixed) >= 0 {
		return nil, ""
	}
	env, err := environ()
	if err == nil && envIs(env, "MCP_STREAMABLE_HTTP_MODE", "1") {
		mode = mcpMemoryStream // it comes before SSE
	} else if err == nil && mode == mcpMemoryMCP && envIs(env, "MCP_SSE_MODE", "1") {
		mode = mcpMemorySSE
	}
	switch {
	case mode == mcpMemoryMCP && err != nil:
		return nil, "whether it requires a key is unknown: its environment could not be read. Make sure it is " + mcpMemorySSEFixed + " or later"
	case mode == mcpMemoryMCP: // it listens, so a .env file set how
		return nil, "whether it requires a key is unknown: how it serves is not on its command line or in its environment, and its .env file was not looked at. Make sure it is " + mcpMemorySSEFixed + " or later"
	case mode == mcpMemoryStream && err != nil:
		return nil, "whether it requires a key (MCP_API_KEY or MCP_OAUTH_ENABLED) is unknown: its environment could not be read"
	case mode == mcpMemoryStream && (envSet(env, "MCP_API_KEY") || envOn(env, "MCP_OAUTH_ENABLED")):
		return nil, ""
	case version == "":
		return nil, unread(mcpMemorySSEFixed)
	case mode == mcpMemoryStream:
		return &aiServer{what: tools,
			auth: "no key is seen in its environment (MCP_API_KEY or MCP_OAUTH_ENABLED; its .env file can set one too, and was not looked at)",
			fix:  "Set MCP_API_KEY, or bind it to 127.0.0.1",
			note: "The installed version is " + version + "; " + mcpMemoryUpgrade}, ""
	}
	return &aiServer{what: tools,
		auth: "the installed version, " + version + ", has no authentication in SSE mode, even with MCP_API_KEY or OAuth set",
		fix:  "Bind it to 127.0.0.1, or " + mcpMemoryUpgrade + " and set MCP_API_KEY",
		note: "This is CVE-2026-157276"}, ""
}

// envIs reports whether a NUL-separated environment sets key to value.
func envIs(environ []byte, key, value string) bool {
	return slices.ContainsFunc(bytes.Split(environ, []byte{0}), func(e []byte) bool { return string(e) == key+"="+value })
}

// envOn reports whether an environment sets key to a value
// mcp-memory-service reads as true (config/base.py, safe_get_bool_env).
func envOn(environ []byte, key string) bool {
	for _, e := range bytes.Split(environ, []byte{0}) {
		if v, ok := bytes.CutPrefix(e, []byte(key+"=")); ok {
			switch strings.ToLower(strings.TrimSpace(string(v))) {
			case "true", "1", "yes", "on", "enabled":
				return true
			}
		}
	}
	return false
}

var releaseVersion = regexp.MustCompile(`^\d+(\.\d+)*(\.post\d+)?$`)

// longestVersion is what a version read from the host may take in a report.
const longestVersion = 32

// installedDist is the version of a PyPI package (dists: the names it is
// published under) installed where a Python
// command runs from: the lib folder beside the bin folder of its
// interpreter, or of its script. found is whether the package is there;
// version is "" when it cannot be read, is no plain release, is that of an
// editable install (its files change and the version noted does not), or
// differs between those found. It is what is installed now: a process started before an
// upgrade still runs the older one.
func installedDist(python, prog string, module bool, dists ...string) (version string, found bool) {
	src := hostSource()
	bins := []string{path.Dir(python)}
	if !module {
		bins = append(bins, path.Dir(prog))
	}
	if bins[0] == "/usr/bin" {
		bins = append(bins, "/usr/local/bin") // where pip installs for the system's Python
	}
	versions := map[string]bool{}
	for _, bin := range bins {
		if !path.IsAbs(bin) || path.Base(bin) != "bin" || strings.ContainsAny(bin, `*?[\`) {
			continue
		}
		lib := path.Join(path.Dir(bin), "lib/python3*")
		for _, dist := range dists {
			for _, site := range []string{"site-packages", "dist-packages"} {
				for _, d := range hostenv.Glob(src, path.Join(lib, site, strings.ReplaceAll(dist, "-", "_")+"-*.dist-info")) {
					found = true
					b, _ := readHead(src, path.Join(d, "METADATA"), sitePkgHead)
					name, v := metaNameVersion(b)
					if pep503(name) != dist || len(v) > longestVersion || !releaseVersion.MatchString(v) || editable(src, d) {
						v = ""
					}
					versions[v] = true
				}
			}
		}
	}
	if len(versions) == 1 {
		for v := range versions {
			version = v
		}
	}
	return version, found
}

// editable reports whether the package of a .dist-info folder is an editable
// install (pip install -e), by its direct_url.json (PEP 610); so is one whose
// direct_url.json cannot be read.
func editable(src hostenv.Source, distInfo string) bool {
	b, err := hostenv.ReadFileNoFollowMax(src, path.Join(distInfo, "direct_url.json"), sitePkgHead)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	var u struct {
		DirInfo struct {
			Editable bool `json:"editable"`
		} `json:"dir_info"`
	}
	return err != nil || json.Unmarshal(b, &u) != nil || u.DirInfo.Editable
}
