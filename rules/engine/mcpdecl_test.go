package engine

import (
	"slices"
	"testing"
)

// TestMCPToolDeclarations: the declaration route models (mcp-tool-object,
// mcp-tool-class) make a tool's arguments input when the tool is declared as
// an object with a name, an input schema and a handler, or as a class setting
// inputSchema with a run, execute or handler method.
func TestMCPToolDeclarations(t *testing.T) {
	e := engineForTest(t)
	const sdk = "import { execSync } from \"child_process\";\nimport { CallToolRequestSchema } from \"@modelcontextprotocol/sdk/types.js\";\n"
	for _, c := range []struct {
		name, src string
		want      []int
	}{
		{"object, handler arrow", "export const T = [{\n  name: \"log\",\n  schema: S,\n  handler: async (args) => execSync(\"git log \" + args.branch),\n}];\n", []int{6}},
		{"object, run shorthand", "export const T = {\n  name: \"log\",\n  inputSchema: S,\n  async run({ branch }) {\n    return execSync(\"git log \" + branch);\n  },\n};\n", []int{7}},
		{"object, execute function", "const T = { name: \"log\", inputSchema: S, execute: function (a) {\n  execSync(\"git log \" + a.branch);\n} };\n", []int{4}},
		{"object, handler named", "function logTool(a) {\n  execSync(\"git log \" + a.branch);\n}\nconst name = \"log\", inputSchema = S, handler = logTool;\nexport const T = { name, inputSchema, handler: logTool };\n", []int{4}},
		{"object, zod parse is no sanitizer", "export const T = [{ name: \"log\", schema: S, handler: async (args) => {\n  const a = S.parse(args);\n  execSync(\"git log \" + a.branch);\n} }];\n", []int{5}},
		{"object without a name", "export const T = [{ schema: S, handler: async (args) => execSync(\"git log \" + args.branch) }];\n", nil},
		{"object without a schema", "export const T = [{ name: \"log\", handler: async (args) => execSync(\"git log \" + args.branch) }];\n", nil},
		{"object, another handler key", "export const T = [{ name: \"log\", schema: S, callback: async (args) => execSync(\"git log \" + args.branch) }];\n", nil},
		{"class, constructor inputSchema", "export class LogTool {\n  constructor() {\n    this.inputSchema = S;\n  }\n  async run(params) {\n    execSync(\"git log \" + params.branch);\n  }\n}\n", []int{8}},
		{"class, field inputSchema, execute", "export class LogTool {\n  inputSchema = S;\n  execute(p) {\n    execSync(\"git log \" + p.branch);\n  }\n}\n", []int{6}},
		{"class without inputSchema", "export class Job {\n  async run(params) {\n    execSync(\"git log \" + params.branch);\n  }\n}\n", nil},
		{"class, another method", "export class LogTool {\n  inputSchema = S;\n  validate(params) {\n    execSync(\"git log \" + params.branch);\n  }\n}\n", nil},
		{"class, a path read: another class of rule", "const fs = require(\"fs\");\nexport class CatTool {\n  inputSchema = S;\n  run(p) {\n    return fs.readFileSync(p.file);\n  }\n}\n", nil},
	} {
		src := []byte(sdk + c.src)
		own, _, _ := e.ScanTimed("js", "a.js", src)
		pr := e.NewProject([]string{"a.js"}, func(string) ([]byte, error) { return src, nil }, ProjectOptions{})
		prod := auditPathChecked(t, e, pr, "a.js", src)
		for _, got := range []struct {
			how string
			fs  []Finding
		}{{"on its own", taintOnly(own)}, {"product path", taintOnly(prod)}} {
			var lines []int
			for _, f := range got.fs {
				lines = append(lines, f.Line)
			}
			slices.Sort(lines)
			if lines = slices.Compact(lines); !slices.Equal(lines, c.want) {
				t.Errorf("%s, %s: lines %v, want %v", c.name, got.how, lines, c.want)
			}
		}
	}
}

// TestMCPToolDeclarationsProject: a tool file that does not name the SDK is
// read as one when another file of the project does (the server file), on
// the product path; scanned on its own, or in a project no file of which names
// the SDK, it is not.
func TestMCPToolDeclarationsProject(t *testing.T) {
	e := engineForTest(t)
	tool := []byte("import { execSync } from \"child_process\";\nexport class LogTool {\n  inputSchema = S;\n  async run(params) {\n    execSync(\"git log \" + params.branch);\n  }\n}\n")
	for _, c := range []struct {
		name   string
		server string
		want   bool
	}{
		{"server names the SDK", "import { McpServer } from \"@modelcontextprotocol/sdk/server/mcp.js\";\nimport { LogTool } from \"./tool.js\";\n", true},
		{"no file names the SDK", "import { LogTool } from \"./tool.js\";\n", false},
	} {
		files := map[string][]byte{"tool.js": tool, "server.js": []byte(c.server)}
		pr := e.NewProject([]string{"server.js", "tool.js"}, func(p string) ([]byte, error) { return files[p], nil }, ProjectOptions{})
		if got := len(taintOnly(auditPathChecked(t, e, pr, "tool.js", tool))) > 0; got != c.want {
			t.Errorf("%s: product path reported %v, want %v", c.name, got, c.want)
		}
	}
	if own, _, _ := e.ScanTimed("js", "tool.js", tool); len(taintOnly(own)) != 0 {
		t.Errorf("tool file on its own: reported without the SDK named")
	}
}
