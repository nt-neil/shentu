package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// TestMCPHandlerParamName: an MCP tool handler's parameter holds the tool's
// arguments, not an HTTP request, whatever it is named. Named request or req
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
		{"declared tool, a write", tool, "export const tools = [{ name: \"t\", inputSchema: {}, handler: async (P) => {\n  await writeFile(join(\"/tmp/x\", \"a_\" + P.params.p), \"x\");\n} }];\n", nil},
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
