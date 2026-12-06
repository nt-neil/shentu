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
	} {
		fs, err := e.Scan("python", "a.py", []byte(head+c.body))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := slices.ContainsFunc(fs, func(f Finding) bool { return f.RuleID == "python-cmdi-shell" && fmt.Sprintf("%s:%d", f.Path, f.Line) == sink })
		if got != c.want {
			t.Errorf("%s: reported %v, want %v (%v)", c.name, got, c.want, fs)
		}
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
