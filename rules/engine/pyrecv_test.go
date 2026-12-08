package engine

import (
	"slices"
	"testing"
)

// TestPyReceiverWithTupleModule: the receiver conditions (receiver_from,
// receiver) read what a with statement binds (with X() as x, async with
// too), a tuple assignment item by item (a, b = X, Y), and mod.Engine() as
// an object of another class.
func TestPyReceiverWithTupleModule(t *testing.T) {
	e := engineForTest(t)
	const (
		jinja = "python-code-eval-jinja-unsandboxed"
		mongo = "python-nosqli-mongo-query"
		jh    = "import jinja2\nimport mylib\n"
		mh    = "from flask import request\nfrom pymongo import MongoClient\n"
	)
	for _, r := range []struct {
		name, rule, src string
		want            []int
	}{
		{"with jinja2 Environment as e", jinja, jh + "def f(value):\n    with jinja2.Environment() as e:\n        e.from_string(value)\n", []int{5}},
		{"with another class as env", jinja, jh + "def f(value):\n    with Other() as env:\n        env.from_string(value)\n", nil},
		{"async with mod.Class() as env", jinja, jh + "async def f(value):\n    async with mylib.Engine() as env:\n        env.from_string(value)\n", nil},
		{"with two items, the second jinja2", jinja, jh + "def f(value):\n    with open('a') as fh, jinja2.Environment() as e:\n        e.from_string(value)\n", []int{5}},
		{"env = mod.Class()", jinja, jh + "def f(value):\n    env = mylib.Engine()\n    env.from_string(value)\n", nil},
		{"env = mod.make_env(): by name", jinja, jh + "def f(value):\n    env = mylib.make_env()\n    env.from_string(value)\n", []int{5}},
		{"env = mod.Class().child: an attribute, by name", jinja, jh + "def f(value):\n    env = mylib.App().env\n    env.from_string(value)\n", []int{5}},
		{"tuple, jinja2 at the name's place", jinja, jh + "def f(value):\n    e, x = jinja2.Environment(), 1\n    e.from_string(value)\n", []int{5}},
		{"tuple, another class at the name's place", jinja, jh + "def f(value):\n    x, env = jinja2.Environment(), Other()\n    env.from_string(value)\n", nil},
		{"tuple, another class first", jinja, jh + "def f(value):\n    env, x = Other(), jinja2.Environment()\n    env.from_string(value)\n", nil},
		{"tuple from one call: by name", jinja, jh + "def f(value):\n    env, x = make()\n    env.from_string(value)\n", []int{5}},
		{"import jinja2 as j2, env = j2.Environment()", jinja, "import jinja2 as j2\ndef f(value):\n    env = j2.Environment()\n    env.from_string(value)\n", []int{4}},
		{"import jinja2 as j2, with j2.Environment() as env", jinja, "import jinja2 as j2\ndef f(value):\n    with j2.Environment() as env:\n        env.from_string(value)\n", []int{4}},
		{"import jinja2 as jj, t = jj.Environment(): not a receiver name", jinja, "import jinja2 as jj\ndef f(value):\n    t = jj.Environment()\n    t.from_string(value)\n", []int{4}},
		{"import mylib as j2, env = j2.Environment()", jinja, "import mylib as j2\ndef f(value):\n    env = j2.Environment()\n    env.from_string(value)\n", nil},
		{"tuple in parentheses, another class at the name's place", jinja, jh + "def f(value):\n    (env, n) = (Other(), 0)\n    env.from_string(value)\n", nil},
		{"tuple in parentheses, jinja2 at the name's place", jinja, jh + "def f(value):\n    (e, n) = (jinja2.Environment(), 0)\n    e.from_string(value)\n", []int{5}},
		{"tuple with a trailing comma, another class at the name's place", jinja, jh + "def f(value):\n    env, n, = Other(), 0\n    env.from_string(value)\n", nil},
		{"tuple with trailing commas, jinja2 at the name's place", jinja, jh + "def f(value):\n    e, n, = jinja2.Environment(), 0,\n    e.from_string(value)\n", []int{5}},
		{"nested tuple, another class at the name's place", jinja, jh + "def f(value):\n    (env, n), m = (Other(), 0), 1\n    env.from_string(value)\n", nil},
		{"nested tuple, jinja2 at the name's place", jinja, jh + "def f(value):\n    (n, e), m = (0, jinja2.Environment()), 1\n    e.from_string(value)\n", []int{5}},
		{"nested tuple, the inner item one call: by name", jinja, jh + "def f(value):\n    (env, n), m = make(), 1\n    env.from_string(value)\n", []int{5}},
		{"a name in parentheses, another class", jinja, jh + "def f(value):\n    (env) = Other()\n    env.from_string(value)\n", nil},
		{"a name in parentheses, jinja2", jinja, jh + "def f(value):\n    (e) = jinja2.Environment()\n    e.from_string(value)\n", []int{5}},
		{"a tuple of one, another class", jinja, jh + "def f(value):\n    env, = Other(),\n    env.from_string(value)\n", nil},
		{"a list of one, another class", jinja, jh + "def f(value):\n    [env] = [Other()]\n    env.from_string(value)\n", nil},
		{"a tuple of one from a call: by name", jinja, jh + "def f(value):\n    env, = make()\n    env.from_string(value)\n", []int{5}},
		{"a tuple of one from a call returning Other: by name", jinja, jh + "def f(value):\n    env, = Other()\n    env.from_string(value)\n", []int{5}},
		{"tuple from a list, another class at the name's place", jinja, jh + "def f(value):\n    env, n = [Other(), 0]\n    env.from_string(value)\n", nil},
		{"list target, jinja2 at the name's place", jinja, jh + "def f(value):\n    [n, e] = [0, jinja2.Environment()]\n    e.from_string(value)\n", []int{5}},
		{"mongo: with MongoClient() as client", mongo, mh + "@app.route('/a', methods=['POST'])\ndef a():\n    with MongoClient() as client:\n        client.shop.users.find_one(request.get_json())\n", []int{6}},
		{"mongo: with open() as fh", mongo, mh + "@app.route('/a', methods=['POST'])\ndef a():\n    with open('x') as fh:\n        fh.find(request.get_json())\n", nil},
		{"mongo: tuple, the client at the name's place", mongo, mh + "@app.route('/a', methods=['POST'])\ndef a():\n    client, n = MongoClient(), 0\n    client.shop.users.find_one(request.get_json())\n", []int{6}},
		{"mongo: tuple, a string at the name's place", mongo, mh + "@app.route('/a', methods=['POST'])\ndef a():\n    c, s = MongoClient(), 'text'\n    s.find(request.get_json())\n", nil},
	} {
		fs, err := e.Scan("python", "app.py", []byte(r.src))
		if err != nil {
			t.Fatal(err)
		}
		var got []int
		for _, f := range fs {
			if f.RuleID == r.rule {
				got = append(got, f.Line)
			}
		}
		slices.Sort(got)
		got = slices.Compact(got)
		if !slices.Equal(got, r.want) {
			t.Errorf("%s: reported %v, want %v", r.name, got, r.want)
		}
	}
}
