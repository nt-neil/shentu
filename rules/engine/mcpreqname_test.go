package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// TestMCPHandlerParamName: the parameter of an MCP tool handler a call
// registers holds the tool's arguments, not an HTTP request, whatever it is
// named. Named request or req
// it does not match the rules' request sources (request.params,
// req.params, req.body): the tool's arguments are input for the command,
// SQL and code rules only, as under any other name.
func TestMCPHandlerParamName(t *testing.T) {
	e := engineForTest(t)
	const (
		call = "import { CallToolRequestSchema } from \"@modelcontextprotocol/sdk/types.js\";\nimport { writeFile } from \"fs/promises\";\nimport { exec } from \"child_process\";\nimport { join } from \"path\";\n"
		tool = "import { McpServer } from \"@modelcontextprotocol/sdk/server/mcp.js\";\nimport { writeFile } from \"fs/promises\";\nimport { exec } from \"child_process\";\nimport { join } from \"path\";\n"
	)
	bodies := []struct {
		name, pre, src string
		want           []string // rule:line, the same for every name
	}{
		{"CallTool, a write and a command", call, "server.setRequestHandler(CallToolRequestSchema, async (P) => {\n  const a = P.params.arguments;\n  await writeFile(join(\"/tmp/x\", \"a_\" + a.p), \"x\");\n  exec(\"ls \" + a.q);\n});\n", []string{"js-cmdi-exec:8"}},
		{"CallTool, a fetch", call, "server.setRequestHandler(CallToolRequestSchema, async (P) => {\n  await fetch(P.params.arguments.url);\n});\n", nil},
		{"CallTool, the tool's name", call, "server.setRequestHandler(CallToolRequestSchema, async (P) => {\n  exec(\"logger \" + P.params.name);\n});\n", nil},
		{"tool, a write and a command", tool, "server.tool(\"t\", {}, async (P) => {\n  await writeFile(join(\"/tmp/x\", \"a_\" + P.params), \"x\");\n  exec(\"ls \" + P.body);\n});\n", []string{"js-cmdi-exec:7"}},
	}
	for _, b := range bodies {
		for _, n := range []string{"request", "req", "r", "msg"} {
			src := []byte(b.pre + strings.ReplaceAll(b.src, "P", n))
			fs, _, _ := e.ScanTimed(LangOf("a.ts"), "a.ts", src)
			var got []string
			for _, f := range taintOnly(fs) {
				got = append(got, fmt.Sprintf("%s:%d", f.RuleID, f.Line))
			}
			slices.Sort(got)
			got = slices.Compact(got)
			if !slices.Equal(got, b.want) {
				t.Errorf("%s, named %s: %v, want %v", b.name, n, got, b.want)
			}
		}
	}
}

// TestMCPHandlerBesideExpress: an Express handler in the same file as an MCP
// CallTool handler is still an HTTP request's, named req or request: its
// request sources match for every rule, path rules included.
func TestMCPHandlerBesideExpress(t *testing.T) {
	e := engineForTest(t)
	for _, n := range []string{"req", "request"} {
		src := "import express from \"express\";\nimport { CallToolRequestSchema } from \"@modelcontextprotocol/sdk/types.js\";\nimport { readFileSync } from \"fs\";\nimport { exec } from \"child_process\";\nconst app = express();\n" +
			"app.get(\"/f\", (" + n + ", res) => {\n  res.send(readFileSync(\"/srv/\" + " + n + ".query.f));\n  exec(\"ls \" + " + n + ".params.d);\n});\n" +
			"server.setRequestHandler(CallToolRequestSchema, async (" + n + ") => {\n  readFileSync(\"/srv/\" + " + n + ".params.arguments.f);\n  exec(\"ls \" + " + n + ".params.arguments.d);\n});\n"
		fs, _, _ := e.ScanTimed(LangOf("a.ts"), "a.ts", []byte(src))
		var got []string
		for _, f := range taintOnly(fs) {
			got = append(got, fmt.Sprintf("%s:%d", f.RuleID, f.Line))
		}
		slices.Sort(got)
		got = slices.Compact(got)
		for _, w := range []string{"js-cmdi-exec:8", "js-cmdi-exec:12"} {
			if !slices.Contains(got, w) {
				t.Errorf("named %s: %v, want %s among them", n, got, w)
			}
		}
		if !slices.ContainsFunc(got, func(g string) bool { return strings.HasSuffix(g, ":7") && strings.Contains(g, "path") }) {
			t.Errorf("named %s: %v, want a path rule at the Express handler's line 7", n, got)
		}
		if slices.ContainsFunc(got, func(g string) bool { return strings.HasSuffix(g, ":11") }) {
			t.Errorf("named %s: %v, want nothing at the tool's file read, line 11", n, got)
		}
	}
}

// TestMCPDeclaredToolKeepsRequest: a tool read from a declaration (an object
// with a name, a schema and a handler) keeps the request sources, named
// request or req: Fastify's route object is written the same way, and its
// request is input for every rule, beside a CallTool handler, in the file or
// in another (#398 review 1, N-398-1).
func TestMCPDeclaredToolKeepsRequest(t *testing.T) {
	e := engineForTest(t)
	const call = "import { CallToolRequestSchema } from \"@modelcontextprotocol/sdk/types.js\";\nimport { readFileSync } from \"fs\";\nimport { exec } from \"child_process\";\n"
	route := "import Fastify from \"fastify\";\nconst fastify = Fastify();\nfastify.route({ name: \"read\", method: \"GET\", url: \"/f\", schema: { querystring: {} }, handler: async (request, reply) => {\n  reply.send(readFileSync(\"/srv/\" + request.query.f));\n  await fetch(request.body.url);\n  exec(\"ls \" + request.query.d);\n} });\n"
	src := []byte(call + route + "server.setRequestHandler(CallToolRequestSchema, async (request) => ({}));\n")
	want := []string{"js-cmdi-exec:9", "js-path-traversal-send-file:7", "js-ssrf-http-request:8"}
	fs, _, _ := e.ScanTimed(LangOf("a.ts"), "a.ts", src)
	if got := ruleLines(fs); !slices.Equal(got, want) {
		t.Errorf("route object beside CallTool, one file: %v, want %v", got, want)
	}

	files := map[string][]byte{
		"routes.ts": []byte("import Fastify from \"fastify\";\nimport { readFileSync } from \"fs\";\nconst fastify = Fastify();\nfastify.route({ name: \"read\", method: \"GET\", url: \"/f\", schema: { querystring: {} }, handler: async (request, reply) => {\n  reply.send(readFileSync(\"/srv/\" + request.query.f));\n  await fetch(request.body.url);\n} });\n"),
		"mcp.ts":    []byte("import { CallToolRequestSchema } from \"@modelcontextprotocol/sdk/types.js\";\nserver.setRequestHandler(CallToolRequestSchema, async (request) => ({}));\n"),
	}
	pr := e.NewProject([]string{"routes.ts", "mcp.ts"}, func(p string) ([]byte, error) { return files[p], nil }, ProjectOptions{})
	if got, want := ruleLines(auditPathChecked(t, e, pr, "routes.ts", files["routes.ts"])), []string{"js-path-traversal-send-file:5", "js-ssrf-http-request:6"}; !slices.Equal(got, want) {
		t.Errorf("route object, CallTool in another file, product path: %v, want %v", got, want)
	}
}

// TestMCPReqNameHTTPShapes: HTTP handlers beside an MCP tool handler, with
// their request aliased, destructured, read in a closure, nested in or around
// the tool's handler, keep their findings (#398 review 1, S-398-1).
func TestMCPReqNameHTTPShapes(t *testing.T) {
	e := engineForTest(t)
	const call = "import { CallToolRequestSchema } from \"@modelcontextprotocol/sdk/types.js\";\nimport { readFileSync } from \"fs\";\nimport { exec } from \"child_process\";\n"
	const tool = "import { McpServer } from \"@modelcontextprotocol/sdk/server/mcp.js\";\nimport { readFileSync } from \"fs\";\nimport { exec } from \"child_process\";\n"
	for _, c := range []struct {
		name, src string
		want      []string
	}{
		{"Express, alias and destructured", call + "import express from \"express\";\nconst app = express();\napp.get(\"/f\", (req, res) => {\n  const r = req;\n  const { query } = req;\n  res.send(readFileSync(\"/srv/\" + r.query.f));\n  res.send(readFileSync(\"/srv/\" + query.g));\n  fetch(req.body.url);\n});\nserver.setRequestHandler(CallToolRequestSchema, async (req) => ({}));\n",
			[]string{"js-path-traversal-send-file:10", "js-path-traversal-send-file:9", "js-ssrf-http-request:11"}},
		{"Express router, read in a closure", call + "import express from \"express\";\nconst app = express();\nconst router = express.Router();\napp.use(\"/a\", router);\nrouter.get(\"/f\", (request, res) => {\n  [1].forEach(() => { res.send(readFileSync(\"/srv/\" + request.query.f)); });\n  fetch(request.body.url);\n});\nserver.setRequestHandler(CallToolRequestSchema, async (request) => ({}));\n",
			[]string{"js-path-traversal-send-file:9", "js-ssrf-http-request:10"}},
		{"Koa", call + "import Koa from \"koa\";\nconst app = new Koa();\napp.use(async (ctx) => {\n  ctx.body = readFileSync(\"/srv/\" + ctx.request.query.f);\n  fetch(ctx.request.body.url);\n});\nserver.setRequestHandler(CallToolRequestSchema, async (request) => ({}));\n",
			[]string{"js-path-traversal-send-file:7", "js-ssrf-http-request:8"}},
		{"Fastify get", call + "import Fastify from \"fastify\";\nconst fastify = Fastify();\nfastify.get(\"/f\", async (request, reply) => {\n  reply.send(readFileSync(\"/srv/\" + request.query.f));\n  await fetch(request.body.url);\n});\nserver.setRequestHandler(CallToolRequestSchema, async (request) => ({}));\n",
			[]string{"js-path-traversal-send-file:7", "js-ssrf-http-request:8"}},
		{"CallTool registered inside an Express handler", call + "import express from \"express\";\nconst app = express();\napp.post(\"/mcp\", async (req, res) => {\n  server.setRequestHandler(CallToolRequestSchema, async (request) => ({}));\n  res.send(readFileSync(\"/srv/\" + req.query.f));\n  await fetch(req.body.url);\n});\n",
			[]string{"js-path-traversal-send-file:8", "js-ssrf-http-request:9"}},
		{"Express handler inside a CallTool handler, its own req", call + "import express from \"express\";\nconst app = express();\nserver.setRequestHandler(CallToolRequestSchema, async (req) => {\n  app.get(\"/f\", (req, res) => { res.send(readFileSync(\"/srv/\" + req.query.f)); });\n});\n",
			[]string{"js-path-traversal-send-file:7"}},
		{"tool() beside Express", tool + "import express from \"express\";\nconst app = express();\nconst server = new McpServer({});\nserver.tool(\"t\", {}, async (request) => ({}));\napp.get(\"/f\", (request, res) => {\n  res.send(readFileSync(\"/srv/\" + request.query.f));\n  fetch(request.body.url);\n});\n",
			[]string{"js-path-traversal-send-file:9", "js-ssrf-http-request:10"}},
		{"this.request in a CallTool handler", call + "class S { h() { server.setRequestHandler(CallToolRequestSchema, async (request) => {\n  exec(\"ls \" + this.request.params.x);\n}); } }\n",
			[]string{"js-cmdi-exec:5"}},
	} {
		fs, _, _ := e.ScanTimed(LangOf("a.ts"), "a.ts", []byte(c.src))
		if got := ruleLines(fs); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// ruleLines lists a scan's taint findings as rule:line, sorted, each once.
func ruleLines(fs []Finding) []string {
	var got []string
	for _, f := range taintOnly(fs) {
		got = append(got, fmt.Sprintf("%s:%d", f.RuleID, f.Line))
	}
	slices.Sort(got)
	return slices.Compact(got)
}
