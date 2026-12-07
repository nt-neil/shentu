package engine

import (
	"fmt"
	"slices"
	"testing"
)

// A function run later (gevent.spawn, threading.Thread, asyncio.to_thread,
// executor.submit, loop.run_in_executor) is followed as the call it makes:
// input passed on reaches its sink; constants, other arguments, other
// functions of those names and what is not written out do not.
func TestPyDeferredCalls(t *testing.T) {
	e := engineForTest(t)
	const head = "import os, threading, asyncio, gevent\nfrom concurrent.futures import ThreadPoolExecutor\nfrom flask import request\n\ndef bg(cmd, n=0):\n    os.system(cmd)\n\n"
	const sink = "a.py:6"
	for _, c := range []struct {
		name, body string
		want       bool
	}{
		{"gevent.spawn", "def v():\n    gevent.spawn(bg, request.args.get('c'))\n", true},
		{"from gevent import spawn as sp", "from gevent import spawn as sp\ndef v():\n    sp(bg, request.args.get('c'))\n", true},
		{"Thread(target=, args=())", "def v():\n    c = request.args.get('c')\n    threading.Thread(target=bg, args=(c,)).start()\n", true},
		{"Thread by place", "def v():\n    c = request.args.get('c')\n    threading.Thread(None, bg, None, [c]).start()\n", true},
		{"Thread kwargs written out", "from threading import Thread\ndef v():\n    c = request.args.get('c')\n    Thread(target=bg, kwargs={'cmd': c}).start()\n", true},
		{"executor.submit", "def v():\n    ex = ThreadPoolExecutor()\n    ex.submit(bg, request.args.get('c'))\n", true},
		{"loop.run_in_executor", "async def v():\n    loop = asyncio.get_running_loop()\n    await loop.run_in_executor(None, bg, request.args.get('c'))\n", true},
		{"asyncio.to_thread", "async def v():\n    await asyncio.to_thread(bg, request.args.get('c'))\n", true},
		{"neutral: a constant", "def v():\n    c = request.args.get('c')\n    gevent.spawn(bg, 'ls', c)\n", false},
		{"neutral: input in Thread's name only", "def v():\n    c = request.args.get('c')\n    threading.Thread(target=bg, args=('ls',), name=c).start()\n", false},
		{"neutral: a spawn of the file's own", "def spawn(f, x):\n    return x\ndef v():\n    spawn(bg, request.args.get('c'))\n", false},
		{"neutral: submit of something not a function", "def v():\n    form = get_form()\n    form.submit(request.args.get('c'), bg)\n", false},
		{"neutral: args not written out", "def v():\n    a = (request.args.get('c'),)\n    threading.Thread(target=bg, args=a).start()\n", false},
		{"neutral: to_thread not asyncio's", "def to_thread(f, x):\n    return x\ndef v():\n    to_thread(bg, request.args.get('c'))\n", false},
		{"Thread assigned, then started", "def v():\n    c = request.args.get('c')\n    t = threading.Thread(target=bg, args=(c,))\n    t.start()\n", true},
		{"neutral: the file's own class with submit", "class Form:\n    def submit(self, handler, data):\n        return data\ndef v():\n    form = Form()\n    form.submit(bg, request.args.get('c'))\n", false},
		{"neutral: self.submit of the file's own", "class Q:\n    def submit(self, f, x):\n        return x\n    def go(self):\n        self.submit(bg, request.args.get('c'))\n", false},
		{"neutral: the file's own run_in_executor", "class L:\n    def run_in_executor(self, e, f, x):\n        return x\ndef v():\n    L().run_in_executor(None, bg, request.args.get('c'))\n    l = L()\n    l.run_in_executor(None, bg, request.args.get('c'))\n", false},
		{"neutral: gevent's spawn defined again", "from gevent import spawn\ndef spawn(f, x):\n    return x\ndef v():\n    spawn(bg, request.args.get('c'))\n", false},
		{"not rewritten: args conditional", "def v():\n    c = request.args.get('c')\n    threading.Thread(target=bg, args=(c,) if c else ('x',)).start()\n", false},
		{"not rewritten: args sliced", "def v():\n    c = request.args.get('c')\n    threading.Thread(target=bg, args=(c, 1)[0:1]).start()\n", false},
		{"not rewritten: kwargs conditional", "def v():\n    c = request.args.get('c')\n    threading.Thread(target=bg, kwargs={'cmd': c} if c else {'cmd': 'x'}).start()\n", false},
		{"not rewritten: kwargs merged", "def v():\n    c = request.args.get('c')\n    threading.Thread(target=bg, kwargs={'cmd': c} | {}).start()\n", false},
	} {
		fs, err := e.Scan("python", "a.py", []byte(head+c.body))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := slices.ContainsFunc(fs, func(f Finding) bool {
			return f.RuleID == "python-cmdi-shell" && fmt.Sprintf("%s:%d", f.Path, f.Line) == sink
		})
		if got != c.want {
			t.Errorf("%s: reported %v, want %v (%v)", c.name, got, c.want, fs)
		}
	}
	// A Thread is no value of its function: t.name is not what get returns.
	fs, _ := e.Scan("python", "a.py", []byte(head+"def get():\n    return request.args.get('c')\ndef v():\n    t = threading.Thread(target=get)\n    t.start()\n    os.system(t.name)\n"))
	if slices.ContainsFunc(fs, func(f Finding) bool { return f.RuleID == "python-cmdi-shell" && f.Line == 13 }) {
		t.Errorf("t = Thread(target=get): os.system(t.name) reported: %v", fs)
	}
	// In another file: reported at its sink, the deferred call as via.
	files := map[string]string{
		"tasks.py": "import os\n\ndef bg(cmd):\n    os.system(cmd)\n",
		"app.py":   "import gevent\nfrom flask import request\nfrom tasks import bg\n\ndef v():\n    gevent.spawn(bg, request.args.get('c'))\n",
	}
	pr := e.NewProject([]string{"app.py", "tasks.py"}, func(p string) ([]byte, error) { return []byte(files[p]), nil }, ProjectOptions{})
	if !slices.ContainsFunc(auditPathChecked(t, e, pr, "app.py", []byte(files["app.py"])), func(f Finding) bool {
		return f.RuleID == "python-cmdi-shell" && f.Path == "tasks.py" && f.Line == 4
	}) {
		t.Error("across files: tasks.py:4 not reported")
	}
}

// The function and its "(" take the line the call starts on, as a direct
// call written there (a finding's via names that line); the arguments and ")"
// keep theirs, so lines never go back.
func TestPyDeferredLines(t *testing.T) {
	for _, c := range []struct{ name, src string }{
		{"gevent.spawn over lines", "import gevent\ndef v():\n    gevent.spawn(\n        bg,\n        x)\n"},
		{"Thread target on a later line", "import threading\ndef v():\n    threading.Thread(\n        target=bg,\n        args=(x,)).start()\n"},
		{"Thread assigned over lines", "import threading\ndef v():\n    t = threading.Thread(\n        target=bg,\n        args=(x,))\n"},
	} {
		toks := pyDeferred(LexPython(c.src))
		k := slices.IndexFunc(toks, func(t Token) bool { return t.Text == "bg" })
		x := slices.IndexFunc(toks, func(t Token) bool { return t.Text == "x" })
		if k < 0 || x < 0 || !toks[k+1].op("(") || toks[k].Line != 3 || toks[k+1].Line != 3 || toks[x].Line != 5 {
			t.Errorf("%s: %v", c.name, toks)
		}
		for i := 1; i < len(toks); i++ {
			if toks[i].Line < toks[i-1].Line {
				t.Errorf("%s: lines go back at %d: %v", c.name, i, toks)
				break
			}
		}
	}
}
