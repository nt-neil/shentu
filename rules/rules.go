// Package rules holds Shentu's own rules for injection-class vulnerabilities in
// application code (PHP, Python, JavaScript). Each rule is one TOML file at
// rules/<lang>/<class>/<id>.toml; the format and the way rules are added are in
// README.md. Package rules/engine applies them; rules_test.go checks the format.
package rules

import (
	"embed"
	"fmt"
	"io/fs"
	"strings"

	"github.com/BurntSushi/toml"
)

//go:embed */*/*.toml
var files embed.FS

// Rule describes one source-to-sink pattern: user input (Sources) that reaches a
// dangerous call (Sinks) without passing through a sanitizer is a finding. A rule
// with no sources is about how a call is made (a weak cipher, a password written
// in the code): every sink call whose argument conditions hold is a finding.
type Rule struct {
	ID         string   `toml:"id"`
	Lang       string   `toml:"lang"`
	Class      string   `toml:"class"`
	CWE        string   `toml:"cwe"`
	Severity   string   `toml:"severity"`
	Tier       string   `toml:"tier"` // "info" (the default): shown in app_code_audit and chat only; "alert": also in the patrol report; "reference" (no sources only): listed last, counted in one line of the daily report, never given to attack detection
	Title      string   `toml:"title"`
	Frameworks []string `toml:"frameworks"`
	// Receivers (PHP method sinks): the names of the library the sinks belong
	// to, its classes, namespaces and functions (MongoDB, CI_Model, db_select),
	// and its Composer packages (an entry with a "/": mongodb/mongodb). A
	// method sink then does not count in a project that never names one of
	// them (in its PHP, its composer.json or composer.lock, or a vendor/
	// path), whose own classes declare a method of that name, and whose every
	// file was read to its end: the call is the project's own method
	// ($Db->find() of a plugin's SQL helper). See Project.ownMethodOnly.
	Receivers []string `toml:"receivers"`
	// RouteInput false: a route handler's parameters are not this rule's
	// input, only its sources are (a rule for the Host header: the query a
	// route model makes input is not the host).
	RouteInput *bool        `toml:"route_input"`
	Sources    []string     `toml:"sources"`
	Sinks      []string     `toml:"sinks"`
	Sanitizers []string     `toml:"sanitizers"`
	Text       []string     `toml:"text"`        // entries of Sources or Sinks matched inside string literals
	Args       []Args       `toml:"args"`        // conditions on a sink call's arguments
	SourceArgs []SourceArgs `toml:"source_args"` // sources that are input only with a given argument
	Fix        string       `toml:"fix"`
	Refs       []string     `toml:"refs"`
	Samples    []Sample     `toml:"samples"`

	// RouteMembers: of the members a route model makes input (Express req.query,
	// req.params), only these are this rule's (a rule for a query object: a
	// path parameter is always a string). Unset: all of them.
	RouteMembers []string `toml:"route_members"`
	// RouteNot: values under those members that are not this rule's input,
	// written member.name (headers.host: the Host header, which another rule
	// takes), read as req.headers.host or req.headers['host'].
	RouteNot []string `toml:"route_not"`
	// RouteOnly: with it, a route model's input is this rule's only for these
	// values, written as in route_not, whatever the handler's parameter is
	// called (the Host header under (r, s) => r.headers.host, which another
	// rule leaves with route_not); route_input = false does not turn it off.
	RouteOnly []string `toml:"route_only"`
	// YieldsTo: rules (of the same language and CWE) this one leaves a sink
	// to when both report it: a finding of this rule is left out where one of
	// them reports the same line through the same sink call, one call holding
	// the other (DB::raw(...) inside DB::select(...)). Another sink on that
	// line, or a sink the analysis did not see written out (a function's
	// summary, a text sink), still reports.
	YieldsTo []string `toml:"yields_to"`

	// ChainNot: calls the chain form of the rule's receiver.method( sinks may
	// not go through (chain.go): they make another object, another rule's
	// (httpx.AsyncClient().get( is an async client's call, not httpx.get().
	ChainNot []string `toml:"chain_not"`

	// RoutesNot: route models (by id) whose handlers' input is not this
	// rule's: another rule is for it (wp-shortcode's attributes are
	// php-xss-shortcode-attribute's).
	RoutesNot []string `toml:"routes_not"`

	File string `toml:"-"` // path inside rules/, set by Load
}

// Args describes which argument of a sink call carries the attack, and when the
// call is or is not dangerous because of its other arguments.
type Args struct {
	Sinks    []string `toml:"sinks"`    // the rule's sinks this applies to; empty means all
	Arg      *int     `toml:"arg"`      // the argument (from 1) that must be tainted; 0 is the receiver; nil is any
	Name     string   `toml:"name"`     // that argument's parameter name, for PHP named (name: $x) and Python keyword (name=x) arguments
	When     []string `toml:"when"`     // the call is a sink only if one of these is among its arguments
	Unless   []string `toml:"unless"`   // the call is not a sink if one of these is among its arguments
	Whole    bool     `toml:"whole"`    // the argument must be the input itself, not a literal holding a part of it
	Leading  bool     `toml:"leading"`  // the input must be at the start of the argument; a fixed prefix makes the call safe
	Context  []string `toml:"context"`  // output sinks: only input written in one of these HTML contexts counts (html, attr, url, js)
	Markup   bool     `toml:"markup"`   // with context: only input written after markup in the same value ('<p>' + x); a body with none may be JSON or text
	Literal  bool     `toml:"literal"`  // the argument (arg, or the value of a when option) must be a non-empty string literal
	Key      string   `toml:"key"`      // the argument is an object, dict or array: only the value under this key counts (any case)
	Keys     bool     `toml:"keys"`     // an argument that is an array, object or dict literal counts by its keys only, not its values
	MinLen   int      `toml:"min_len"`  // with literal: the string must be at least this long
	Exclude  []string `toml:"exclude"`  // with literal: a string matching one of these regular expressions (any case) does not count
	Receiver []string `toml:"receiver"` // a method sink counts only when its receiver, followed through the file's assignments and annotations, holds one of these
	// Handle (with receiver, for a function sink): the argument (from 1) that
	// holds the handle the call works on (fwrite($fp, ...): 1). The call counts
	// only when that argument, followed back through the file's assignments
	// ($fp = fsockopen(...), $this->fp = stream_socket_client(...)), was made by
	// one of receiver. A handle whose origin the file does not show counts as
	// none: not reported.
	Handle int `toml:"handle"`
	// NotReceiver: a method sink does not count on an object surely made by
	// one of these classes: new Class(...), or a name every assignment of the
	// file gives such an object ($q = new WP_Query; $q->query($args)). A
	// receiver the file says nothing about still counts. An entry written as a
	// variable ($wpdb) names the object itself: WordPress's global wpdb.
	NotReceiver []string `toml:"not_receiver"`
	// NotLiteral: the argument arg names must not be one (literal's opposite):
	// a command or template made from a value the code does not write out.
	NotLiteral bool `toml:"not_literal"`
	// FixedExt: the argument arg names does not count when it ends with a fixed
	// extension: a string written out ('.png') or a variable only ever given
	// one ($ext = '.jpg' ... $ext = '.gif'), so the stored name's type is the
	// code's choice ($basename . '-image' . $ext).
	FixedExt bool `toml:"fixed_ext"`
	// NotArray (PHP): the argument arg names does not count when it is an
	// array on every path that gives it input (array(...), [...], a value
	// written by key, explode()): maybe_unserialize() returns a non-string as is.
	NotArray bool `toml:"not_array"`
	// BoundKeys (PHP): the argument does not count when it is an array whose
	// every element sits under a string literal key, its value no array
	// literal and no expression object: a query builder binds those values
	// (where(['status' => $in]), $c['p.no'] = $in; where($c)).
	BoundKeys bool `toml:"bound_keys"`
	// NamedAll (PHP): when the argument arg or name names is not in a call and
	// some argument is passed by name, every argument counts: one passed by
	// name may be the URL under any name (redirect(status: 302, to: $url)).
	// Without it such a call has no argument that counts, as a call without
	// the argument at all.
	NamedAll bool `toml:"named_all"`
	// HostKeys (PHP): when the argument is an array literal ([...] or
	// array(...)) whose keys are all written out as strings, with no spread,
	// only the values under these keys count: a route array
	// (['action' => 'edit', $id]) builds a URL on this site, and only a key
	// such as _host changes where it points. Any other argument is read
	// whole, as without it.
	HostKeys []string `toml:"host_keys"`
	// ReceiverFrom (Python method sinks): the call counts on a receiver the
	// file shows made by one of these (env = jinja2.Environment(), or
	// Environment imported from jinja2), followed as receiver is. A receiver
	// the file shows made by a class of another name (Engine()) does not
	// count; one the file shows nothing about counts when its last name is
	// one of ReceiverNames (env, app.jinja_env).
	ReceiverFrom []string `toml:"receiver_from"`
	// ReceiverNames: see ReceiverFrom.
	ReceiverNames []string `toml:"receiver_names"`
	// IdentPlaceholder (a prepare()-style sink, without arg): a value after the
	// format counts only when the format, written in the first argument, puts
	// its placeholder inside backticks (`%s`, `%2$s`): an identifier there.
	IdentPlaceholder bool `toml:"ident_placeholder"`
	// UnlessAfter: the SQL text (or other text) does not count when every
	// value from the input in it comes after one of these texts (any case)
	// in a string written in the call: "... ORDER BY $col" is
	// php-sqli-orderby-identifier's, which reports it at that text.
	UnlessAfter []string `toml:"unless_after"`
	// UnlessAt narrows where unless looks: "start", only at the start of the
	// argument (arg, or the first): a Server-Sent Events line "data: " + x;
	// "top", only as an element or key of the argument itself (arg, or any
	// one), not inside what it holds: TypeORM's { relations: [...] }, not
	// { projection: { relations: 1 } }. Empty: anywhere among the arguments.
	UnlessAt string `toml:"unless_at"`
	// WhenAt narrows where when looks: "top", only as an argument itself
	// (arg, or any one: Python's verify=False, a PHP named argument) or as an
	// element or key of a literal argument ({ rejectUnauthorized: false }),
	// not inside what either holds (json=dict(verify=False), g(a, verify=False)).
	// Empty: anywhere among the arguments.
	WhenAt string `toml:"when_at"`
	// UnlessContentType: the call is not a sink once the response's
	// Content-Type was set to one of these on every path before it, in the
	// same function (res.setHeader("Content-Type", "text/event-stream"),
	// res.type(...), res.writeHead(200, {...})): a
	// Server-Sent Events stream is read by EventSource, not rendered.
	UnlessContentType []string `toml:"unless_content_type"`
	// UnlessImports: a method sink does not count in a file importing one of
	// these modules (import ... from 'typeorm', require('typeorm')), unless the
	// file also names one of UnlessImportsNot (an identifier or an imported
	// module) or the receiver does: a TypeORM repository's find() on an SQL
	// database binds its where as parameters, its MongoRepository does not.
	UnlessImports    []string `toml:"unless_imports"`
	UnlessImportsNot []string `toml:"unless_imports_not"`
	// UnlessSubscript: the argument does not count when it is, as a whole, one
	// item of one of these (request.files["f"]): an uploaded file's stream,
	// which zipfile.ZipFile reads as a file object, not a path. Written in the
	// call only, not through a variable.
	UnlessSubscript []string `toml:"unless_subscript"`
}

// SourceArgs makes call sources input only when an argument is one of a few
// strings: Joomla's $input->get($name, $default, 'raw') returns the raw value,
// while the default filter ('cmd') leaves only safe characters.
type SourceArgs struct {
	Sources []string `toml:"sources"` // the rule's call sources this applies to
	Arg     int      `toml:"arg"`     // the argument (from 1) that must be a string literal
	Values  []string `toml:"values"`  // the values (any case) that make the call a source; any other value, or none, does not; "*": any string literal; "!x": never x; "?": an argument that is not a string literal
}

// Sample is a minimal, self-written snippet: "vulnerable" must be reported, "safe" must not.
type Sample struct {
	Kind    string `toml:"kind"`
	Code    string `toml:"code"`
	Note    string `toml:"note"`
	Dialect string `toml:"dialect"` // js rules only: "ts" or "tsx" when the sample is TypeScript
}

// Load parses every rule file. Unknown keys are an error, so a typo in a field
// name cannot silently drop it.
func Load() ([]Rule, error) {
	var out []Rule
	err := fs.WalkDir(files, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".toml") || strings.HasPrefix(path, "routes/") {
			return err
		}
		b, err := files.ReadFile(path)
		if err != nil {
			return err
		}
		var r Rule
		md, err := toml.Decode(string(b), &r)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if extra := md.Undecoded(); len(extra) > 0 {
			return fmt.Errorf("%s: unknown keys %v", path, extra)
		}
		if !md.IsDefined("sources") {
			return fmt.Errorf("%s: sources must be present (use [] for a rule about how a call is made, not about input)", path)
		}
		if !md.IsDefined("sanitizers") {
			return fmt.Errorf("%s: sanitizers must be present (use [] when nothing makes input safe for these sinks)", path)
		}
		if r.Tier == "" {
			r.Tier = "info"
		}
		r.File = path
		out = append(out, r)
		return nil
	})
	return out, err
}

// Route is a framework's route model (rules/routes/<lang>/<framework>.toml):
// how the framework hands request data to the application's own functions,
// so that their parameters count as input for every rule of the language,
// without each rule listing them as sources.
//
// A handler is found three ways: a call registering it (Register: the
// handler is argument Handler, or the value of Key in that argument);
// a decorator above it (Decorator, Python); or a method of that name in a
// class extending Extends. Its parameters carrying input are Params (from
// 1; empty: all), or with Template only those named in the route's path
// (the first argument: Flask <name>, FastAPI and Laravel {name}); Members
// limits the input to those members of the parameter (Express req.query).
type Route struct {
	ID        string   `toml:"id"`
	Lang      string   `toml:"lang"`
	Framework string   `toml:"framework"`
	Title     string   `toml:"title"`
	Register  []string `toml:"register"`  // calls registering a handler: add_shortcode, Route::get, *.get (any receiver)
	Decorator []string `toml:"decorator"` // decorators marking the function under them: *.route
	Extends   string   `toml:"extends"`   // with Method: a method of a class extending this one (WP_Widget::widget)
	Method    string   `toml:"method"`
	Handler   int      `toml:"handler"`  // the argument (from 1) holding the handler; -1: the last
	Key       string   `toml:"key"`      // the handler is this key of that argument (register_rest_route's 'callback')
	Path      bool     `toml:"path"`     // the call counts only when its first argument is a path ('/...')
	Hooks     []string `toml:"hooks"`    // the call counts only when its first argument is one of these string literals, exactly (not with path)
	Params    []int    `toml:"params"`   // the handler's parameters (from 1) carrying input; empty: all
	Template  bool     `toml:"template"` // only the parameters the path template names
	Members   []string `toml:"members"`  // only these members of the parameters (query, params, body)
	// NamedMembers: for a parameter of that name, these members instead (Koa's
	// ctx under an Express-like registration: ctx.body is the response, the
	// request's body is ctx.request.body).
	NamedMembers map[string][]string `toml:"named_members"`
	Requires     []string            `toml:"requires"`   // the model applies to a file naming one of these (an import: fastapi)
	Exclude      []string            `toml:"exclude"`    // a parameter declared with one of these is no input (Depends)
	Bound        bool                `toml:"bound"`      // a parameter declared with a class type is an object the framework looked up (Laravel route model binding), no input
	Sources      []string            `toml:"sources"`    // further sources (get_settings_for_display), for the rules the model is for
	InClasses    []string            `toml:"in_classes"` // a source called on $this counts only in a class extending one of these; on another object ($widget->), everywhere
	ThisOnly     bool                `toml:"this_only"`  // a source counts only on $this or $this->parent (an Elementor skin's widget), not on another object ($section->get_settings(): a settings page's)
	Clears       []string            `toml:"clears"`     // calls returning what the framework itself stored for an id (get_attached_file(): a path it wrote), not the request's input
	ClearsFor    []string            `toml:"clears_for"` // the rule classes Clears is for (path-traversal): a stored value may still be one an attacker wrote, so not for every class
	Applies      []string            `toml:"applies"`    // the request's roots ($_POST, req.body): a rule all of whose sources are one field under them (a password) is not one the model is for
	Note         string              `toml:"note"`
	Refs         []string            `toml:"refs"`
	Samples      []Sample            `toml:"samples"`

	// FirstNames: the call counts only when its first argument is one of these
	// names, written as a name (CallToolRequestSchema, types.CallToolRequestSchema),
	// not a string (not with path or hooks).
	FirstNames []string `toml:"first_names"`
	// Classes: the model's input is for rules of these classes only (an MCP
	// tool's arguments: cmdi, sqli, code-eval); empty: every rule it takes.
	Classes []string `toml:"classes"`
	// ChecksTypes: the framework checks each argument against its parameter's
	// annotation before the handler runs (FastAPI, FastMCP), so a parameter
	// annotated with an enum the file declares holds one of its values. Flask
	// and Django pass the raw string whatever the annotation says.
	ChecksTypes bool `toml:"checks_types"`

	// A declaration model (JavaScript) finds a handler by what declares it, not
	// by a call registering it (an MCP tool kept in a table or a class, called
	// through it by name). ObjectKeys: an object literal holding a key of each
	// entry ("schema|inputSchema": either), whose ObjectHandlers key holds the
	// handler, a function or a method. ClassMembers: a class setting each of
	// these (a field, or this.x = in its constructor), whose ClassMethods are
	// handlers. Requires is then met by a name in any file of the project (a
	// file scanned on its own: in it): the server and its tools may be apart.
	ObjectKeys     []string `toml:"object_keys"`
	ObjectHandlers []string `toml:"object_handlers"`
	ClassMembers   []string `toml:"class_members"`
	ClassMethods   []string `toml:"class_methods"`

	File string `toml:"-"`
}

// check refuses a route model whose fields contradict each other.
func (r Route) check() error {
	if r.Path && len(r.Hooks) > 0 {
		return fmt.Errorf("path and hooks both name the first argument; use one")
	}
	if len(r.Hooks) > 0 && len(r.Register) == 0 {
		return fmt.Errorf("hooks without register")
	}
	if len(r.FirstNames) > 0 && (r.Path || len(r.Hooks) > 0) {
		return fmt.Errorf("first_names, path and hooks all name the first argument; use one")
	}
	if len(r.FirstNames) > 0 && len(r.Register) == 0 {
		return fmt.Errorf("first_names without register")
	}
	for _, h := range r.Hooks {
		if strings.TrimSpace(h) == "" || h != strings.TrimSpace(h) {
			return fmt.Errorf("hooks: %q is not a hook name", h)
		}
	}
	if (len(r.ObjectKeys) > 0) != (len(r.ObjectHandlers) > 0) {
		return fmt.Errorf("object_keys and object_handlers go together")
	}
	if (len(r.ClassMembers) > 0) != (len(r.ClassMethods) > 0) {
		return fmt.Errorf("class_members and class_methods go together")
	}
	if r.Declares() {
		if r.Lang != "js" {
			return fmt.Errorf("declarations are read in JavaScript only")
		}
		if len(r.Register) > 0 || len(r.Decorator) > 0 || r.Extends != "" {
			return fmt.Errorf("a declaration model registers nothing: no register, decorator or extends")
		}
		if len(r.Requires) == 0 {
			return fmt.Errorf("a declaration model needs requires: any table with a handler key would do otherwise")
		}
	}
	return nil
}

// Declares reports whether the model finds handlers by declaration
// (object_keys, class_members).
func (r Route) Declares() bool { return len(r.ObjectKeys) > 0 || len(r.ClassMembers) > 0 }

// LoadRoutes parses the route models. As with rules, unknown keys are an error.
func LoadRoutes() ([]Route, error) {
	var out []Route
	err := fs.WalkDir(files, "routes", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".toml") {
			return err
		}
		b, err := files.ReadFile(path)
		if err != nil {
			return err
		}
		var f struct {
			Route []Route `toml:"route"`
		}
		md, err := toml.Decode(string(b), &f)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if extra := md.Undecoded(); len(extra) > 0 {
			return fmt.Errorf("%s: unknown keys %v", path, extra)
		}
		for i := range f.Route {
			f.Route[i].File = path
			if err := f.Route[i].check(); err != nil {
				return fmt.Errorf("%s: route %s: %w", path, f.Route[i].ID, err)
			}
		}
		out = append(out, f.Route...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, checkRouteClasses(out)
}

// checkRouteClasses refuses a route model whose classes name no class of a
// rule of its language (a typo would silently give the model's input to no
// rule), as an unknown when_at is refused.
func checkRouteClasses(rs []Route) error {
	var known map[string]map[string]bool // lang → classes
	for _, r := range rs {
		if len(r.Classes) == 0 {
			continue
		}
		if known == nil {
			all, err := Load()
			if err != nil {
				return err
			}
			known = map[string]map[string]bool{}
			for _, x := range all {
				if known[x.Lang] == nil {
					known[x.Lang] = map[string]bool{}
				}
				known[x.Lang][x.Class] = true
			}
		}
		for _, c := range r.Classes {
			if !known[r.Lang][c] {
				return fmt.Errorf("%s: route %s: classes: no %s rule is of class %q", r.File, r.ID, r.Lang, c)
			}
		}
	}
	return nil
}
