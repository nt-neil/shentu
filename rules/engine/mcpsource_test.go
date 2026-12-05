package engine

import (
	"slices"
	"testing"

	"github.com/nt-neil/shentu/rules"
)

func TestPatternNames(t *testing.T) {
	for _, c := range []struct {
		src  string
		want []string
	}{
		{"{ a, b: c, d = 1, ...e }", []string{"a", "c", "d", "e"}},
		{"{ opts: { dir }, list: [f, { g }] }", []string{"dir", "f", "g"}},
		{"{ a }: { a: string }", []string{"a"}},
		{"{ a } = {}", []string{"a"}},
		{"[x, , y]", []string{"x", "y"}},
		{"{ [k]: v }", []string{"v"}},
		{"args", nil},
	} {
		if got := patternNames(LexJS(c.src)); !slices.Equal(got, c.want) {
			t.Errorf("%q: %v, want %v", c.src, got, c.want)
		}
	}
}

// TestMCPToolArguments: the MCP route models (rules/routes/*/mcp.toml) make a
// tool's arguments input for the command, SQL and code rules, on the file on
// its own and on the product path; the tool's name, another request's
// handler, a value of another class and a parameter whose type allows no
// text are not.
func TestMCPToolArguments(t *testing.T) {
	e := engineForTest(t)
	const (
		jsTool = "import { exec } from \"child_process\";\nimport { McpServer } from \"@modelcontextprotocol/sdk/server/mcp.js\";\n"
		jsCall = "import { exec } from \"child_process\";\nimport { CallToolRequestSchema, ListToolsRequestSchema } from \"@modelcontextprotocol/sdk/types.js\";\n"
		pyFast = "import os\nfrom enum import Enum\nfrom typing import Literal\nfrom mcp.server.fastmcp import FastMCP, Context\nmcp = FastMCP(\"x\")\nclass Level(str, Enum):\n    info = \"info\"\n"
		pyLow  = "import os\nfrom mcp.server import Server\nserver = Server(\"x\")\n"
	)
	cases := []struct {
		name, path, src string
		want            []int
	}{
		{"tool, destructured", "a.ts", jsTool + "server.tool(\"ls\", { dir: z.string() }, async ({ dir }) => {\n  exec(\"ls \" + dir);\n});\n", []int{4}},
		{"tool, a parameter", "a.ts", jsTool + "server.tool(\"ls\", \"lists\", { dir: z.string() }, async (args) => {\n  exec(\"ls \" + args.dir);\n});\n", []int{4}},
		{"tool, nested, default and rest", "a.ts", jsTool + "server.tool(\"ls\", {}, async ({ o: { dir }, n = 1, ...more }: Args) => {\n  exec(\"ls \" + dir);\n  exec(\"ls \" + more.x);\n});\n", []int{4, 5}},
		{"registerTool", "a.js", jsTool + "server.registerTool(\"ls\", { inputSchema: {} }, async ({ dir }) => {\n  exec(\"ls \" + dir);\n});\n", []int{4}},
		{"tool, path read: another class", "a.js", jsTool + "const fs = require(\"fs\");\nserver.tool(\"cat\", {}, async ({ file }) => {\n  return fs.readFileSync(file);\n});\n", nil},
		{"tool, no McpServer in the file", "a.js", "import { exec } from \"child_process\";\nserver.tool(\"ls\", {}, async ({ dir }) => {\n  exec(\"ls \" + dir);\n});\n", nil},
		{"CallTool arguments", "a.ts", jsCall + "server.setRequestHandler(CallToolRequestSchema, async (call) => {\n  const { name, arguments: args } = call.params;\n  exec(\"git log \" + args.ref);\n});\n", []int{5}},
		{"CallTool, dotted schema name", "a.ts", jsCall + "server.setRequestHandler(types.CallToolRequestSchema, async (call) => {\n  exec(\"git log \" + call.params.arguments.ref);\n});\n", []int{4}},
		{"CallTool, the tool's name", "a.ts", jsCall + "server.setRequestHandler(CallToolRequestSchema, async (call) => {\n  exec(\"logger \" + call.params.name);\n});\n", nil},
		{"CallTool, the parameter destructured to arguments", "a.ts", jsCall + "server.setRequestHandler(CallToolRequestSchema, async ({ params: { name, arguments: a } }) => {\n  exec(\"git log \" + a.ref);\n});\n", []int{4}},
		{"CallTool, the parameter destructured to params", "a.ts", jsCall + "server.setRequestHandler(CallToolRequestSchema, async ({ params }: Req) => {\n  exec(\"git log \" + params.arguments.ref);\n});\n", []int{4}},
		{"CallTool, destructured to the tool's name", "a.ts", jsCall + "server.setRequestHandler(CallToolRequestSchema, async ({ params: { name } }) => {\n  exec(\"logger \" + name);\n});\n", nil},
		{"CallTool, destructured params, the tool's name", "a.ts", jsCall + "server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {\n  exec(\"logger \" + params.name);\n});\n", nil},
		{"another request's handler", "a.ts", jsCall + "server.setRequestHandler(ListToolsRequestSchema, async (call) => {\n  exec(\"git log \" + call.params.arguments.ref);\n});\n", nil},
		{"schema name as a string", "a.ts", jsCall + "server.setRequestHandler(\"CallToolRequestSchema\", async (call) => {\n  exec(\"git log \" + call.params.arguments.ref);\n});\n", nil},
		{"FastMCP text", "a.py", pyFast + "@mcp.tool()\ndef ls(path: str) -> str:\n    return os.popen(\"ls \" + path).read()\n", []int{10}},
		{"FastMCP int, bool, Literal, enum, Context", "a.py", pyFast + "@mcp.tool()\ndef tail(n: int, f: bool, unit: Literal[\"a\", \"b\"], level: Level, ctx: Context) -> str:\n    return os.popen(\"tail -n \" + str(n) + str(f) + unit + level + ctx.x).read()\n", nil},
		{"call_tool arguments", "a.py", pyLow + "@server.call_tool()\nasync def call_tool(name, arguments):\n    os.system(\"ls \" + arguments[\"path\"])\n", []int{6}},
		{"call_tool, the tool's name", "a.py", pyLow + "@server.call_tool()\nasync def call_tool(name, arguments):\n    os.system(\"logger \" + name)\n", nil},
	}
	for _, c := range cases {
		src := []byte(c.src)
		own, _, _ := e.ScanTimed(LangOf(c.path), c.path, src)
		pr := e.NewProject([]string{c.path}, func(string) ([]byte, error) { return src, nil }, ProjectOptions{})
		prod := auditPathChecked(t, e, pr, c.path, src)
		for _, got := range []struct {
			how string
			fs  []Finding
		}{{"on its own", taintOnly(own)}, {"product path", taintOnly(prod)}} {
			var lines []int
			for _, f := range got.fs {
				lines = append(lines, f.Line)
				if got.how == "on its own" {
					for _, r := range f.Routes {
						if r.Framework == "mcp" && (r.Method != "" || r.Pattern != "") {
							t.Errorf("%s: MCP route ref with method %q pattern %q: a tool has no HTTP verb or URL", c.name, r.Method, r.Pattern)
						}
					}
				}
			}
			slices.Sort(lines)
			if lines = slices.Compact(lines); !slices.Equal(lines, c.want) {
				t.Errorf("%s, %s: lines %v, want %v", c.name, got.how, lines, c.want)
			}
		}
	}
}

// TestRouteHooksStringOnly: hooks match the registering call's first argument
// as a string literal only, as before first_names: the same hook name as a
// constant, or built from a variable, is not it.
func TestRouteHooksStringOnly(t *testing.T) {
	e := engineForTest(t)
	cb := "<?php\nfunction cb($post_id, $data) { system($data['cmd']); }\n"
	for _, c := range []struct {
		reg  string
		want bool
	}{
		{"add_action('elementor/editor/after_save', 'cb', 10, 2);", true},
		{"add_action(\"elementor/editor/after_save\", 'cb', 10, 2);", true},
		{"add_action(ELEMENTOR_AFTER_SAVE, 'cb', 10, 2);", false},
		{"add_action('elementor/editor/' . $what, 'cb', 10, 2);", false},
		{"add_action('elementor/editor/after_save_x', 'cb', 10, 2);", false},
	} {
		fs, _ := e.Scan("php", "a.php", []byte(cb+c.reg+"\n"))
		if got := len(taintOnly(fs)) > 0; got != c.want {
			t.Errorf("%s: reported %v, want %v", c.reg, got, c.want)
		}
	}
}

// TestRouteEnumTyped: a FastAPI path operation's parameter annotated with an
// enum the file declares is no input; one annotated str still is.
func TestRouteEnumTyped(t *testing.T) {
	e := engineForTest(t)
	head := "import os\nimport enum\nfrom fastapi import FastAPI\napp = FastAPI()\nclass Model(str, enum.Enum):\n    a = \"a\"\n"
	for _, c := range []struct {
		param string
		want  bool
	}{
		{"name: Model", false},
		{"name: str", true},
		{"name: Model = Model.a", false},
		{"name: Optional[Model]", true}, // known issue: only a bare enum annotation is read
	} {
		src := head + "@app.get(\"/m\")\ndef m(" + c.param + "):\n    os.system(\"echo \" + name)\n"
		fs, _ := e.Scan("python", "a.py", []byte(src))
		if got := len(taintOnly(fs)) > 0; got != c.want {
			t.Errorf("%s: reported %v, want %v", c.param, got, c.want)
		}
	}
}

// memberModelEngine is the full engine with one more JS route model, without
// applies: on.message(...) handlers whose evt.data.cmd is input, and nothing
// else of evt (not evt.data as a whole, not evt.data.other).
func memberModelEngine(t *testing.T) *Engine {
	t.Helper()
	e := engineForTest(t)
	if err := e.compileRoutes([]rules.Route{{ID: "test-member", Lang: "js", Framework: "test", Register: []string{"*.message"}, Handler: -1, Params: []int{1}, Members: []string{"data.cmd"}}}); err != nil {
		t.Fatal(err)
	}
	return e
}

// TestMemberTargets: destructuring from a path whose member holds input, the
// path as a whole not, gives a target that member's value: renamed ({ a: b }),
// with a default ({ a = 1 }) and nested ({ a: { b } }). A target taken from a
// sibling member gets nothing.
func TestMemberTargets(t *testing.T) {
	e := memberModelEngine(t)
	head := "const { exec } = require(\"child_process\");\non.message(async (evt) => {\n"
	for _, c := range []struct {
		name, body string
		want       bool
	}{
		{"renamed", "  const { cmd: c } = evt.data;\n  exec(c);\n", true},
		{"renamed, a sibling", "  const { other: c } = evt.data;\n  exec(c);\n", false},
		{"default", "  const { cmd = \"ls\" } = evt.data;\n  exec(cmd);\n", true},
		{"default, a sibling", "  const { other = \"ls\" } = evt.data;\n  exec(other);\n", false},
		{"nested", "  const { data: { cmd } } = evt;\n  exec(cmd);\n", true},
		{"nested, a sibling", "  const { data: { other } } = evt;\n  exec(other);\n", false},
	} {
		fs, _ := e.Scan("js", "a.js", []byte(head+c.body+"});\n"))
		if got := len(taintOnly(fs)) > 0; got != c.want {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.want)
		}
	}
}

// TestRouteNoAppliesNoReq: a route model without applies does not make its
// handler's parameter Express's req (reqalias.go): evt.query, evt.body and
// evt.params are not req.query, req.body and req.params there.
func TestRouteNoAppliesNoReq(t *testing.T) {
	e := memberModelEngine(t)
	for _, m := range []string{"query.dir", "body.dir", "params.dir", "headers.dir", "cookies.dir"} {
		src := "const { exec } = require(\"child_process\");\non.message(async (evt) => {\n  exec(\"ls \" + evt." + m + ");\n});\n"
		if fs, _ := e.Scan("js", "a.js", []byte(src)); len(taintOnly(fs)) != 0 {
			t.Errorf("evt.%s: reported as the request's", m)
		}
	}
}

// TestRouteEnumTypedChecked: the enum exclusion holds under a framework that
// checks arguments against annotations (checks_types: FastAPI, FastMCP) only.
// Flask and Django pass the raw string: an enum-annotated parameter there is
// still input. An enum whose name the file also gives a class of another kind
// (an enum nested in a class, a top-level model of the same name) or imports
// is not taken for an enum.
func TestRouteEnumTypedChecked(t *testing.T) {
	e := engineForTest(t)
	enum := "from enum import Enum\nclass Level(str, Enum):\n    a = \"a\"\n"
	views := []byte("import os\nfrom django.http import HttpResponse\n" + enum + "def m(request, name: Level):\n    os.system(\"echo \" + name)\n    return HttpResponse()\n")
	urls := []byte("from django.urls import path\nfrom . import views\nurlpatterns = [path(\"m/<str:name>/\", views.m)]\n")
	files := map[string][]byte{"app/views.py": views, "app/urls.py": urls}
	pr := e.NewProject([]string{"app/urls.py", "app/views.py"}, func(p string) ([]byte, error) { return files[p], nil }, ProjectOptions{})
	if len(taintOnly(auditPathChecked(t, e, pr, "app/views.py", views))) == 0 {
		t.Errorf("Django view, enum-annotated parameter: not reported")
	}
	for _, c := range []struct {
		name, src string
		want      bool
	}{
		{"Flask", "import os\nfrom flask import Flask\napp = Flask(__name__)\n" + enum + "@app.route(\"/m/<name>\")\ndef m(name: Level):\n    os.system(\"echo \" + name)\n", true},
		{"FastAPI", "import os\nfrom fastapi import FastAPI\napp = FastAPI()\n" + enum + "@app.get(\"/m\")\ndef m(name: Level):\n    os.system(\"echo \" + name)\n", false},
		{"FastAPI, a nested enum and a top-level model of the name", "import os\nfrom enum import Enum\nfrom pydantic import BaseModel\nfrom fastapi import FastAPI\napp = FastAPI()\nclass Outer:\n    class Level(Enum):\n        a = \"a\"\nclass Level(BaseModel):\n    a: str\n@app.get(\"/m\")\ndef m(name: Level):\n    os.system(\"echo \" + name.a)\n", true},
		{"FastAPI, an enum of the name and an import of it", "import os\nfrom fastapi import FastAPI\nfrom .models import (\n    Level,\n)\napp = FastAPI()\n" + enum + "@app.get(\"/m\")\ndef m(name: Level):\n    os.system(\"echo \" + name)\n", true},
		{"FastMCP", "import os\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP(\"x\")\n" + enum + "@mcp.tool()\ndef m(name: Level) -> str:\n    return os.popen(\"echo \" + name).read()\n", false},
	} {
		fs, _ := e.Scan("python", "a.py", []byte(c.src))
		if got := len(taintOnly(fs)) > 0; got != c.want {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.want)
		}
	}
}
