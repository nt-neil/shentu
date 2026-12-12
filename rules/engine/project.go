package engine

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// A Project follows calls across the files of one source tree. NewProject
// indexes every file once: the functions and classes it declares (with each
// class's parent), and how it names other files: PHP include/require targets,
// namespace and use lines and composer.json PSR-4 prefixes; Python import and
// from-import; JavaScript require and import. Scanning a file then resolves a
// call that names no function of its own file through the index and uses the
// callee's summary, computed in the callee's file (interproc.go):
//
//   - a plain call: the function of that name in an imported module, in an
//     included file, or in the only file declaring it;
//   - Class::m(), $this->m() or parent::m() of an inherited method, and
//     $x->m() after $x = new Class(...): the method in the class's file, up the
//     parent chain;
//   - module.f() after import module or require('./module').
//
// The index holds names and paths, never code. It is cached by file content
// (CacheFile), so a later scan indexes only the files that changed. Files,
// tokens kept parsed, heap and time are capped; past a cap the project stops
// following calls across files, scans each file on its own as before, and
// Stopped tells why. A Project is not safe for concurrent use.
type Project struct {
	e                    *Engine
	opt                  ProjectOptions
	files                map[string]*fileIndex
	sinkRules            map[string]bool     // rules a sink of which some indexed file may hold (fileIndex.Sinks)
	bySuffix             map[string][]string // "pkg/mod.py", "mod.py" → paths
	byClean              map[string]string   // cleaned slash path → path
	read                 func(string) ([]byte, error)
	funcs                map[string]map[string][]string // lang → top-level function name → paths
	classes              map[string]map[string][]string // lang → class name (short and qualified) → paths
	impls                map[string][]implRef           // PHP: interface, qualified in lower case ("?name": named in a file of several namespaces) → the classes implementing it
	ifaces               map[string]bool                // PHP: the interfaces the project declares, qualified in lower case (not those of a file of several namespaces): an interface with no method has no classIndex to be found by
	psr4                 []psr4Prefix
	declared             map[string]map[string][]string // lang → function or method name (PHP: lower case) → paths
	ctx                  map[string]*fileCtx
	lru                  []string
	resident             int
	sums                 map[ruleFile]*summaries
	kept                 map[ruleFile]*keptSums            // what was worked out of files no longer kept parsed
	costs                map[[2]string]int                 // firstCost: {rule, summary id} → what the summary cost the first time
	incl                 map[string][]string               // memo of includes()
	fnMemo               map[[2]string]string              // memo of function(): {from, name} → file
	hooks                map[string][]hookSite             // PHP hook name → its registrations in the project's files, by path (hooks.go)
	stores               map[string][]storeSite            // PHP "kind\x00key" → the writes of the request under it, by path (storekeys.go)
	storedBy             map[string]map[string][]StoreSite // rule id → those of stores storing input for it (storedFor)
	seen                 map[string]bool                   // findings already returned: rule, path, line
	stopped              string
	byMachine            bool                       // stopped by the clock or the heap: where depends on the machine
	stopCut              Cut                        // why calls stopped crossing files (CutProject, with CutClock or CutProjectWork)
	work                 int                        // the work of the files' calls passes so far, against opt.MaxWork
	unsteady             bool                       // the current scan met a file it could not read, or parse in time
	unread               map[string]bool            // files that could not be read, or parsed in time, since indexed
	skip                 map[string]bool            // ScanCallsPart: rules to leave out
	part                 []string                   // ... rules followed to their end in this scan
	partCut              bool                       // ... one of them cut short by a cap
	partAt               string                     // ... the rule the clock cut short
	shadow               map[string]shadowState     // nameShadowed, by file, name and receiver
	members              map[string]bool            // memberWritten: the Members of every file
	declModels           map[string]bool            // declUsed: the Declared of every file
	lexFile              string                     // tokensOf: the file last lexed again, and its tokens
	lexToks              []Token                    // ...
	stops                []Stop                     // stopAt: where flows were stopped (Stop n is stops[n-1])
	stopIdx              map[Stop]int32             // ... their numbers
	evid                 map[string]int32           // the last ScanCallsPart: rule, path, line → the stop its sink was reached through
	deps                 map[string]map[string]bool // file → files its functions' calls were followed into
	nestjs               bool                       // some JavaScript file imports NestJS (reqalias.go nestFile)
	koa                  bool                       // some JavaScript file imports Koa (reqalias.go koaFile)
	laravel              bool                       // some PHP file uses a class of Illuminate (callbacks.go laravelRequest)
	named                map[string]bool            // receivers names some PHP file names (fileIndex.Named)
	wpdbG, otherG        map[string]bool            // PHP globals some file gives $wpdb (true while no file gives them anything else), and those some file gives anything else (fileIndex.WpdbG, OtherG)
	pkgs                 map[string]bool            // Composer packages composer.json or composer.lock requires, or a vendor/ path holds (lower case)
	gap                  bool                       // some file was not indexed to its end (unreadable, too big, the file or time limit)
	gapLang              map[string]bool            // languages (baseLang) of single files the caller left out (ProjectOptions.IncompleteLangs)
	methodsOnce          sync.Once
	methods              map[string]bool          // methods the project's classes declare (lower case): ownMethodOnly
	routeTo              map[string][]routeTarget // file → its functions other files register as handlers (routes.go)
	stack                []*sumFrame              // summaries being worked out, the first asked first (sumstack.go)
	held                 map[*summaries]map[string]heldSum
	unsure               bool   // the last resolution met a name it could not pin to one file
	ambig                string // ... a PHP function declared in several files
	deadline             time.Time
	depth                int
	implHops             int // calls method resolved through an interface's one implementation (implOf), counted for summary
	heapAt               time.Time
	shrunk               time.Time // when the caches were last let go of (ok)
	scanning             string    // the file being scanned: its caches stay
	shrinkEvery, okCalls int       // tests: let the caches go every shrinkEvery checks
	shrinkAll            bool      // ... summaries and relevance too
}

// ProjectOptions are the caps of a Project. Zero values take the defaults.
type ProjectOptions struct {
	CacheFile string        // index cache, written with mode 0600; "" keeps none
	MaxFiles  int           // files indexed (default 30,000)
	MaxTokens int           // tokens kept parsed in memory at once (default 3,000,000)
	MaxHeap   uint64        // heap in use past which calls stop crossing files (default 1 GiB)
	MaxWork   int           // work of following calls across files, all files' calls passes together (default DefaultProjectWork): checked before each file, past it calls stop crossing files (CutProjectWork)
	MaxTime   time.Duration // a safety net for indexing and following calls (default 15 minutes), well past what MaxWork takes on an ordinary machine (CutClock)
	// Packages: Composer packages the caller found installed and did not
	// pass (vendor/<vendor>/<package>, lower case), for the rules' receivers.
	Packages []string
	// Incomplete: the caller left out what any rule's files may be in (a
	// folder it skips, one too deep, its own caps, a walk cut short,
	// composer.lock or vendor/ not read): the project then holds no "never
	// named" for the rules' receivers (Project.ownMethodOnly).
	Incomplete bool
	// IncompleteLangs: languages (LangOf) of single files the caller left out
	// (too big, not read, no regular file): the same, for the rules of those
	// languages only. A PHP rule's receivers still hold when a minified
	// script over the caller's size limit was left out.
	IncompleteLangs []string
}

// DefaultProjectWork is ProjectOptions.MaxWork's default. Every project of E7
// and cvebench that finished within the 90 seconds it replaces did under 600M;
// WordPress (2,148 files) needs more than 750M, where 880 of its files stopped
// following calls, and finishes under 1.5G, with the same findings at 3G and
// no rise in memory (about 1.3 GB either way).
const DefaultProjectWork = 1_500_000_000

// indexVersion changes whenever fileIndex changes, so an old cache is ignored.
// 10: Limited means the work cap or the token limit, no longer the 3-second
// clock, so a file an old cache did not mark may now be cut.
// 11: Named (receivers) and RefFuncs (not_array).
// 12: Members (memberWrites).
// 13: JavaScript Imports hold members a declaration takes from a module
// (indexJSMemberAliases), and require('./m').f is no longer the module.
// 14: JavaScript Aliases (the Imports indexJSMemberAliases adds) and MemberOn
// (the module of each member write).
// 15: Hooks (add_filter / add_action registrations, hooks.go).
// 16: RetClass (rettypes.go).
// 17: Uses keeps the alias of use Foo\Bar as Baz (it kept Bar), every item
// of a group use and of use A, B; and no use function / use const; MultiNS.
// 21: WpdbG, OtherG (globals given $wpdb, lex_wpdbglobal.go).
// 22: Stores (writes of the request under a literal key, storekeys.go).
// 23: Stores keep what a character whitelist lets through (charkeep.go).
const indexVersion = "23"

type fileIndex struct {
	Hash      string            `json:"h"`
	Lang      string            `json:"l"`
	Funcs     []string          `json:"f,omitempty"` // top-level functions (and closures assigned to a name)
	Classes   []classIndex      `json:"c,omitempty"`
	Namespace string            `json:"ns,omitempty"`
	Uses      map[string]string `json:"u,omitempty"` // PHP: short class name → qualified name
	// MultiNS: a PHP file with more than one namespace. Uses and Namespace
	// hold for one of them only, so a name in it is not resolved through
	// them (N-363-r2-1, S-363-r2-1): Uses is dropped, its classes are known
	// by their short name, and only a name written in full (\A\K) resolves.
	MultiNS  bool              `json:"mn,omitempty"`
	Includes []string          `json:"n,omitempty"`  // PHP: include/require targets as written, relative paths
	Imports  map[string]imp    `json:"i,omitempty"`  // Python, JS: local name → module and name in it; JS re-exports too ("*1": export * from)
	Default  string            `json:"d,omitempty"`  // JS: the name of the default export
	Limited  bool              `json:"x,omitempty"`  // could not be read to the end: not used for calls
	Empty    []string          `json:"e,omitempty"`  // top-level functions with an empty body (stubs: noop.php)
	Guarded  []string          `json:"g,omitempty"`  // PHP: "f:name" / "c:name" (lower case) declared under if (!function_exists / !class_exists)
	Laravel  bool              `json:"lv,omitempty"` // PHP: names Illuminate (any case, any use form: use Illuminate\{...}, \Illuminate\...)
	Named    []string          `json:"rn,omitempty"` // PHP: the rules' receivers names the file names (recvNamed), lower case
	RefFuncs []string          `json:"rf,omitempty"` // PHP: top-level functions with a parameter by reference, lower case (mayTakeRef)
	Routes   []routeRef        `json:"rt,omitempty"` // registrations naming a handler, maybe in another file (routes.go)
	Sinks    []string          `json:"s,omitempty"`  // rules some sink of which the file may hold (sinkNames): one no file holds finds nothing across files
	Members  []string          `json:"mw,omitempty"` // JavaScript and Python: names the file writes as a member (memberWrites): bound anywhere to something else, maybe (nameShadowed)
	Aliases  []string          `json:"ma,omitempty"` // JavaScript: the Imports names indexJSMemberAliases added (const f = m.f)
	MemberOn []string          `json:"mo,omitempty"` // JavaScript: "name\x00module" for each member write, the module as written when the object is require('m') or a module the file imports whole, "" for any other object (jsMemberWriteModules)
	Hooks    []hookRef         `json:"hk,omitempty"` // PHP: add_filter / add_action registrations with a literal hook and a named callback (hooks.go)
	Stores   []storeRef        `json:"st,omitempty"` // PHP: writes of the request under a literal key (storekeys.go)
	RetClass map[string]string `json:"rc,omitempty"` // PHP: function or method key → the class every return of it makes, qualified (rettypes.go)
	Declared []string          `json:"dq,omitempty"` // JavaScript: declaration route models (object_keys, class_members) whose requires the file names (Project.declUsed)
	WpdbG    []string          `json:"wg,omitempty"` // PHP: global variables the file gives $wpdb, and nothing else (wpdbGlobalFacts)
	OtherG   []string          `json:"og,omitempty"` // PHP: global variables the file gives anything else
	Ifaces   []string          `json:"if,omitempty"` // PHP: the interfaces the file declares, by name
	Impls    []implDecl        `json:"im,omitempty"` // PHP: each class, enum or anonymous class the file declares with "implements"
}

// implDecl is a PHP class declared with "implements": its name ("" for an
// anonymous class), its parent as written, whether it is abstract, and each
// interface qualified (lower case), or "?name" in a file of several
// namespaces, where the use clauses that would qualify it are not known.
type implDecl struct {
	Class    string   `json:"c,omitempty"`
	Parent   string   `json:"p,omitempty"`
	Abstract bool     `json:"a,omitempty"`
	Ifaces   []string `json:"i"`
}

type classIndex struct {
	Name    string   `json:"n"`
	Parent  string   `json:"p,omitempty"`
	Methods []string `json:"m,omitempty"`
}

// imp is one imported name: the module as written (".mod", "pkg.mod",
// "./mod") and the name inside it ("" for the module itself).
type imp struct {
	Module string `json:"m"`
	Name   string `json:"n,omitempty"`
}

type psr4Prefix struct{ ns, dir string }

type fileCtx struct {
	lang   string
	tree   []*stmt
	ff     *fileFuncs
	tokens int
	rdefs  map[string][][]Token // Python: what the file's names hold, for the receiver condition (receiver.go)
	hprops *handleProps         // PHP, with a handle rule: which receivers the file's $this->x assignments call (handle.go)
	rcls   map[string][]string  // PHP: variables bound only to new objects, for not_receiver (receiver.go)
	ifacts map[string]bool      // JavaScript: the imports and names unless_imports looks for (imports.go)
	defs   map[string]string    // PHP: define('NAME', 'text') in the file (context.go)
	decs   map[string]bool      // PHP: the decoders the file calls (charkeep.go)
}

// NewProject indexes the files at paths. read returns a file's content; paths
// are what findings will name (relative ones are fine).
func (e *Engine) NewProject(paths []string, read func(string) ([]byte, error), opt ProjectOptions) *Project {
	if opt.MaxFiles <= 0 {
		opt.MaxFiles = 30_000
	}
	if opt.MaxTokens <= 0 {
		opt.MaxTokens = 3_000_000
	}
	if opt.MaxHeap == 0 {
		opt.MaxHeap = 1 << 30
	}
	if opt.MaxTime <= 0 {
		opt.MaxTime = 15 * time.Minute
	}
	if opt.MaxWork <= 0 {
		opt.MaxWork = DefaultProjectWork
	}
	p := &Project{e: e, opt: opt, read: read, files: map[string]*fileIndex{}, bySuffix: map[string][]string{}, byClean: map[string]string{},
		funcs: map[string]map[string][]string{}, classes: map[string]map[string][]string{}, impls: map[string][]implRef{}, ifaces: map[string]bool{}, declared: map[string]map[string][]string{},
		ctx: map[string]*fileCtx{}, sums: map[ruleFile]*summaries{}, kept: map[ruleFile]*keptSums{}, costs: map[[2]string]int{}, seen: map[string]bool{},
		incl: map[string][]string{}, fnMemo: map[[2]string]string{}, deps: map[string]map[string]bool{}, unread: map[string]bool{}, sinkRules: map[string]bool{}, named: map[string]bool{}, wpdbG: map[string]bool{}, otherG: map[string]bool{}, pkgs: map[string]bool{},
		deadline: time.Now().Add(opt.MaxTime), gap: opt.Incomplete, gapLang: map[string]bool{}}
	for _, l := range opt.IncompleteLangs {
		if l == "" {
			p.gap = true // no language named: every rule's
		}
		p.gapLang[baseLang(l)] = true
	}
	for _, k := range opt.Packages {
		p.pkgs[strings.ToLower(k)] = true
	}
	key := e.indexKey()
	cache := loadIndexCache(opt.CacheFile, key)
	fresh := map[string]*fileIndex{}
	n := 0
	for _, f := range paths {
		full := LangOf(f) // jsx, ts and tsx lex on their own and index as js
		lang := baseLang(full)
		p.vendorPkg(f)
		if lang == "" {
			if base := path.Base(filepath.ToSlash(f)); base == "composer.json" || base == "composer.lock" {
				if b, err := read(f); err == nil {
					p.readComposer(f, b)
				} else {
					p.gap = true
				}
			}
			continue
		}
		if n++; n > opt.MaxFiles {
			p.stop("the project has more than the file limit", 0)
			p.gap = true
			break
		}
		if time.Now().After(p.deadline) {
			p.stop("indexing ran out of time", CutClock)
			p.byMachine, p.gap = true, true
			break
		}
		b, err := read(f)
		if err != nil {
			p.gap = true
			continue
		}
		sum := sha256.Sum256(b)
		h := hex.EncodeToString(sum[:])
		fi := cache[f]
		if fi == nil || fi.Hash != h || fi.Lang != lang {
			fi = safeIndex(e, full, b)
			fi.Hash = h
		}
		fresh[f] = fi
		p.add(f, fi)
	}
	saveIndexCache(opt.CacheFile, key, fresh)
	p.resolveRoutes()
	p.indexHooks()
	p.indexStores()
	return p
}

// declaredElsewhere reports whether a function or method of that name is
// declared in another file of the project.
func (p *Project) declaredElsewhere(lang, name, file string) bool {
	if p.stopped != "" {
		return false // calls no longer cross files
	}
	if lang == "php" {
		name = strings.ToLower(name)
	}
	for _, f := range p.declared[lang][name] {
		if f != file {
			return true
		}
	}
	return false
}

// importedRelative reports whether the call at t[i] names something the file
// imports from a module of its own project (./m, .mod): the call goes there,
// found or not.
func (p *Project) importedRelative(file string, t []Token, i int) bool {
	fi := p.files[file]
	if fi == nil || p.stopped != "" {
		return false
	}
	name := t[i].Text
	if i >= 2 && memberOp(fi.Lang == "php", t[i-1]) {
		name = t[i-2].Text // db.q(): the module db
	}
	m, ok := fi.Imports[name]
	return ok && strings.HasPrefix(m.Module, ".")
}

// dep records that a call in file from was followed into file to.
func (p *Project) dep(from, to string) {
	if to == "" || to == from {
		return
	}
	if p.deps[from] == nil {
		p.deps[from] = map[string]bool{}
	}
	p.deps[from][to] = true
}

// Deps lists the files whose functions calls in file f's functions were
// followed into, by any scan of the project so far. A result that followed
// calls from f depends on these files, theirs on their own Deps, and all of
// them on the names the project declares (IndexDigest).
func (p *Project) Deps(f string) []string {
	var out []string
	for g := range p.deps[f] {
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}

// IndexDigest is a digest of what the project declares in one language: its
// files' paths and names (functions, classes, includes, imports), not their
// code, and for PHP the composer.json PSR-4 prefixes. Calls are resolved
// through these, so a result that followed calls holds while the digest of its
// language stays the same and its Deps' content does too.
func (p *Project) IndexDigest(lang string) string {
	h := sha256.New()
	var paths []string
	for f := range p.files {
		paths = append(paths, f)
	}
	sort.Strings(paths)
	for _, f := range paths {
		fi := *p.files[f]
		if fi.Lang != lang {
			fmt.Fprintf(h, "%q\n", f) // other languages' files still name modules (bySuffix)
			continue
		}
		fi.Hash = ""
		b, _ := json.Marshal(fi)
		fmt.Fprintf(h, "%q %s\n", f, b)
	}
	if lang == "php" {
		var ps []string
		for _, x := range p.psr4 {
			ps = append(ps, fmt.Sprintf("psr4 %q %q\n", x.ns, x.dir))
		}
		sort.Strings(ps) // read from a JSON object: no order of their own
		for _, x := range ps {
			h.Write([]byte(x))
		}
		for _, k := range slices.Sorted(maps.Keys(p.pkgs)) {
			fmt.Fprintf(h, "pkg %q\n", k) // ownMethodOnly
		}
		fmt.Fprintf(h, "gap %v %v\n", p.gap, slices.Sorted(maps.Keys(p.gapLang)))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Unsteady reports whether the last scan met a file it could not read (gone
// or changed since it was indexed) or parse in time: its result holds for
// this audit but is not one to keep for the next.
func (p *Project) Unsteady() bool { return p.unsteady }

// NamesComplete reports whether the project knows every name its code and
// packages give, so a rule's receivers may find a method its own (no gap, no
// file unread, not stopped; see ownMethodOnly). cvebench counts the cases
// where it is false.
func (p *Project) NamesComplete() bool { return !p.gap && p.stopped == "" && len(p.unread) == 0 }

// NamesCompleteFor is NamesComplete for the rules of one language (php,
// python, js): a single file of another language left out does not count.
func (p *Project) NamesCompleteFor(lang string) bool {
	return p.NamesComplete() && !p.gapLang[baseLang(lang)]
}

// Stopped tells why calls stopped crossing files, or "" when they did not.
func (p *Project) Stopped() string { return p.stopped }

func (p *Project) stop(reason string, c Cut) {
	if p.stopped == "" {
		p.stopped, p.stopCut = reason, CutProject|c
	}
}

// wpdbNames is the globals every file of the project gives $wpdb when it
// gives them anything, none when some write is not known (wpdbGlobalFacts).
func (p *Project) wpdbNames() map[string]bool {
	if p.otherG["*"] {
		return nil
	}
	return p.wpdbG
}

func (p *Project) add(f string, fi *fileIndex) {
	p.files[f] = fi
	for _, m := range fi.Imports {
		p.nestjs = p.nestjs || baseLang(fi.Lang) == "js" && slices.Contains(nestModules, m.Module)
		p.koa = p.koa || baseLang(fi.Lang) == "js" && slices.Contains(koaModules, m.Module)
	}
	p.laravel = p.laravel || baseLang(fi.Lang) == "php" && fi.Laravel
	for _, n := range fi.Named {
		p.named[n] = true
	}
	if fi.Limited {
		p.gap = true // not read to its end: what it names is not known
	}
	s := path.Clean(filepath.ToSlash(f))
	p.byClean[s] = f
	for {
		p.bySuffix[s] = append(p.bySuffix[s], f)
		i := strings.Index(s, "/")
		if i < 0 {
			break
		}
		s = s[i+1:]
	}
	if fi.Limited {
		if fi.Lang == "php" {
			p.otherG["*"] = true // its writes are not known: no global is taken for $wpdb
		}
		return
	}
	for _, id := range fi.Sinks {
		p.sinkRules[id] = true
	}
	for _, n := range fi.WpdbG {
		p.wpdbG[n] = p.wpdbG[n] || !p.otherG[n]
	}
	for _, n := range fi.OtherG {
		p.otherG[n], p.wpdbG[n] = true, false
	}
	if p.funcs[fi.Lang] == nil {
		p.funcs[fi.Lang] = map[string][]string{}
		p.classes[fi.Lang] = map[string][]string{}
	}
	if p.declared[fi.Lang] == nil {
		p.declared[fi.Lang] = map[string][]string{}
	}
	// once per file: a name declared twice in it (if/else) is still that file's
	once := func(m map[string][]string, n string) {
		if l := m[n]; len(l) == 0 || l[len(l)-1] != f {
			m[n] = append(l, f)
		}
	}
	declare := func(n string) {
		if fi.Lang == "php" {
			n = strings.ToLower(n)
		}
		once(p.declared[fi.Lang], n)
	}
	for _, fn := range fi.Funcs {
		once(p.funcs[fi.Lang], fn)
		declare(fn)
	}
	for _, c := range fi.Classes {
		for _, m := range c.Methods {
			declare(m)
		}
	}
	for _, c := range fi.Classes {
		name, q := c.Name, fi.Namespace+`\`+c.Name
		if fi.Lang == "php" {
			name, q = strings.ToLower(name), strings.ToLower(q) // PHP class names ignore case
		}
		once(p.classes[fi.Lang], name)
		if fi.Namespace != "" && !fi.MultiNS { // in a file of several namespaces, by short name only
			once(p.classes[fi.Lang], q)
		}
	}
	if !fi.MultiNS {
		for _, n := range fi.Ifaces {
			p.ifaces[phpQualified(fi, n)] = true
		}
	}
	for _, d := range fi.Impls {
		// An abstract class (the container cannot make one; a subclass is what
		// it gives), a test double, a class under vendor/, or one matched by
		// short name only: it counts, so that another is not the only one, but
		// is not the class a call runs.
		other := d.Abstract || testPath(strings.ToLower(f)) || strings.Contains("/"+filepath.ToSlash(f), "/vendor/")
		for _, k := range d.Ifaces {
			p.impls[k] = append(p.impls[k], implRef{f, d.Class, d.Parent, other || strings.HasPrefix(k, "?")})
		}
	}
}

// implRef is a class implementing an interface: its file, name and parent;
// other: it is not the class the container gives (implDecl).
type implRef struct {
	file, class, parent string
	other               bool
}

func (p *Project) readComposer(f string, b []byte) {
	var c struct {
		Autoload struct {
			PSR4 map[string]any `json:"psr-4"`
		} `json:"autoload"`
		Require    map[string]any `json:"require"`
		RequireDev map[string]any `json:"require-dev"`
		Packages   []struct {
			Name string `json:"name"`
		} `json:"packages"`
		PackagesDev []struct {
			Name string `json:"name"`
		} `json:"packages-dev"`
	}
	if json.Unmarshal(b, &c) != nil {
		p.gap = true // what it requires is not known
		return
	}
	for _, m := range []map[string]any{c.Require, c.RequireDev} {
		for k := range m {
			p.pkgs[strings.ToLower(k)] = true
		}
	}
	for _, x := range append(c.Packages, c.PackagesDev...) {
		p.pkgs[strings.ToLower(x.Name)] = true // composer.lock
	}
	if path.Base(filepath.ToSlash(f)) != "composer.json" {
		return
	}
	dir := path.Dir(filepath.ToSlash(f))
	for _, ns := range slices.Sorted(maps.Keys(c.Autoload.PSR4)) {
		var dirs []string
		switch v := c.Autoload.PSR4[ns].(type) {
		case string:
			dirs = []string{v}
		case []any:
			for _, x := range v {
				if s, ok := x.(string); ok {
					dirs = append(dirs, s)
				}
			}
		}
		for _, d := range dirs {
			p.psr4 = append(p.psr4, psr4Prefix{strings.TrimSuffix(ns, `\`), path.Join(dir, d)})
		}
	}
	// the longest prefix first, as Composer's autoloader tries them (App\Http\
	// before App\), whatever order composer.json lists them in; one prefix's
	// directories keep their order
	slices.SortStableFunc(p.psr4, func(a, b psr4Prefix) int {
		if c := cmp.Compare(len(b.ns), len(a.ns)); c != 0 {
			return c
		}
		return strings.Compare(a.ns, b.ns)
	})
}

// safeIndex is indexFile; a panic leaves the file out of calls (Limited) rather
// than stopping the scan.
func safeIndex(e *Engine, lang string, src []byte) (fi *fileIndex) {
	defer func() {
		if recover() != nil {
			fi = &fileIndex{Lang: baseLang(lang), Limited: true}
		}
	}()
	return indexFile(e, lang, src)
}

// indexFile reads one file's declarations and the names it imports. lang is
// the file's own (LangOf); the index keeps the base language (baseLang).
func indexFile(e *Engine, lang string, src []byte) *fileIndex {
	b := newBudget(e.Limits)
	toks := lex(lang, string(src), b)
	lang = baseLang(lang)
	fi := &fileIndex{Lang: lang}
	if b.hit {
		fi.Limited = true
		return fi
	}
	names := nameSet(toks, map[string]bool{})
	if lang == "php" {
		var obj bool
		if fi.WpdbG, fi.OtherG, obj = wpdbGlobalFacts(toks); obj {
			names["$wpdb"] = true // a global used as an object may be $wpdb (Project.wpdbG)
		}
	}
	for _, r := range e.byLang[lang] {
		if sinkNames(r, names, src) {
			fi.Sinks = append(fi.Sinks, r.rule.ID)
		}
	}
	tree := parse(lang, toks, b)
	classes := map[string]*classIndex{}
	var order []string
	funcs := collectFuncs(tree, lang)
	for _, key := range slices.Sorted(maps.Keys(funcs)) { // in key order: a class declared twice takes its parent from the same declaration every time
		name := key[strings.LastIndex(key, ":")+1:]
		infos := funcs[key]
		for _, x := range infos {
			if x.f.class == "" {
				if !x.f.method && !x.local {
					fi.Funcs = append(fi.Funcs, name)
					if lang == "php" && slices.ContainsFunc(x.f.params, func(t Token) bool { return t.op("&") }) {
						fi.RefFuncs = append(fi.RefFuncs, strings.ToLower(name))
					}
					if stubBody(x.f.body) && x.f.name != "" && len(infos) == 1 {
						fi.Empty = append(fi.Empty, name)
					}
				}
				continue
			}
			c := classes[x.f.class]
			if c == nil {
				c = &classIndex{Name: x.f.class, Parent: x.f.parent}
				classes[x.f.class] = c
				order = append(order, x.f.class)
			}
			c.Methods = append(c.Methods, name)
		}
	}
	sort.Strings(fi.Funcs)
	fi.RefFuncs = slices.Compact(slices.Sorted(slices.Values(fi.RefFuncs)))
	sort.Strings(fi.Empty)
	sort.Strings(order)
	for _, n := range order {
		sort.Strings(classes[n].Methods)
		fi.Classes = append(fi.Classes, *classes[n])
	}
	switch lang {
	case "php":
		indexPHP(toks, fi)
		fi.Named = recvNamed(e, toks)
		fi.Guarded = guardedDecls(tree)
		fi.Routes = e.routeRefs(lang, tree)
		fi.Hooks = hookRefs(tree)
		fi.Stores = storeRefs(tree)
		fi.RetClass = qualifyRet(retClasses(toks, funcs), fi)
	case "python":
		indexPython(toks, fi)
		fi.Routes = e.routeRefs(lang, tree)
		fi.Members = memberWrites(toks)
	case "js":
		indexJS(toks, fi)
		fi.Members = memberWrites(toks)
		fi.MemberOn = jsMemberWriteModules(toks, fi)
		for _, c := range e.routes[lang] {
			if c.r.Declares() && namesAny(toks, c.requires) {
				fi.Declared = append(fi.Declared, c.r.ID)
			}
		}
	}
	if b.hit || b.limited {
		fi.Limited = true
	}
	return fi
}

// guardedDecls lists the functions ("f:name") and classes ("c:name"), in lower
// case, declared inside if (!function_exists('name')) or if (!class_exists('Name')).
func guardedDecls(tree []*stmt) []string {
	set := map[string]bool{}
	var walk func(ss []*stmt, guards map[string]bool, depth int)
	walk = func(ss []*stmt, guards map[string]bool, depth int) {
		if depth > maxNest {
			return
		}
		for _, s := range ss {
			if s.fn != nil && s.fn.name != "" {
				if s.fn.class == "" && !s.fn.method && guards["f:"+strings.ToLower(s.fn.name)] {
					set["f:"+strings.ToLower(s.fn.name)] = true
				}
				if s.fn.class != "" && guards["c:"+strings.ToLower(s.fn.class)] {
					set["c:"+strings.ToLower(s.fn.class)] = true
				}
				continue // a function's body declares nothing the file declares
			}
			inner := guards
			if s.kind == sIf {
				if g := existsGuards(s.toks); len(g) > 0 {
					inner = maps.Clone(guards)
					if inner == nil {
						inner = map[string]bool{}
					}
					maps.Copy(inner, g)
				}
			}
			walk(s.body, inner, depth+1)
			walk(s.els, guards, depth+1)
		}
	}
	walk(tree, nil, 0)
	out := slices.Sorted(maps.Keys(set))
	return out
}

// indexUses records in fi.Uses the classes one use statement names, from
// t[i]: every item of use A\B, C as D; and of use A\{B, C as D} (N-363-4),
// by its alias or last name; function and const items of a group are left
// out. A trait use with a block (use T { a as b; }) is not recorded.
func indexUses(t []Token, i int, fi *fileIndex) {
	name := func(j int) (string, int) { // a qualified name, not past "as"
		var b strings.Builder
		for ; j < len(t) && (t[j].Kind == Ident && !wordFold(t[j], "as") || t[j].op(`\`)); j++ {
			b.WriteString(t[j].Text)
			if t[j].Kind == Ident && j+1 < len(t) && t[j+1].Kind == Ident && !wordFold(t[j+1], "as") {
				return b.String(), j + 1
			}
		}
		return b.String(), j
	}
	alias := func(j int) (string, int) {
		if j+1 < len(t) && wordFold(t[j], "as") && t[j+1].Kind == Ident {
			return t[j+1].Text, j + 2
		}
		return "", j
	}
	add := func(q, as string) {
		q = strings.Trim(q, `\`)
		if q == "" {
			return
		}
		if as == "" {
			as = q[strings.LastIndex(q, `\`)+1:]
		}
		if fi.Uses == nil {
			fi.Uses = map[string]string{}
		}
		fi.Uses[strings.ToLower(as)] = q // PHP class names ignore case
	}
	for i < len(t) {
		q, j := name(i)
		if q == "" || j >= len(t) {
			return
		}
		if t[j].op("{") {
			if !strings.HasSuffix(q, `\`) {
				return // use T { a as b; }: a trait's block
			}
			for j++; j < len(t) && !t[j].op("}") && !t[j].op(";"); {
				skip := wordFold(t[j], "function") || wordFold(t[j], "const")
				if skip {
					j++
				}
				item, k := name(j)
				as, k := alias(k)
				if item == "" || k == j {
					return
				}
				if !skip {
					add(q+item, as)
				}
				if j = k; j < len(t) && t[j].op(",") {
					j++
				}
			}
			return
		}
		as, k := alias(j)
		add(q, as)
		if k >= len(t) || !t[k].op(",") {
			return
		}
		i = k + 1
	}
}

// existsGuards reads !function_exists('f') and !class_exists('C') in a condition.
func existsGuards(t []Token) map[string]bool {
	var g map[string]bool
	for i := 1; i+2 < len(t); i++ {
		kind := ""
		switch strings.ToLower(t[i].Text) {
		case "function_exists":
			kind = "f:"
		case "class_exists":
			kind = "c:"
		}
		j := i - 1
		if j > 0 && t[j].op(`\`) {
			j-- // !\function_exists(
		}
		if kind == "" || t[i].Kind != Ident || !t[j].op("!") || !t[i+1].op("(") || t[i+2].Kind != Str || len(t[i+2].Parts) > 0 {
			continue
		}
		if g == nil {
			g = map[string]bool{}
		}
		g[kind+strings.ToLower(strings.TrimPrefix(t[i+2].Text, `\`))] = true
	}
	return g
}

func indexPHP(t []Token, fi *fileIndex) {
	seenNS := false
	decls := map[string]int{} // class declarations by name
	var impls []int           // where "implements" stands: read once Uses and Namespace are known
	defer func() {
		for _, i := range impls {
			fi.Impls = append(fi.Impls, implDeclAt(t, i, fi))
		}
		if fi.MultiNS { // a name declared twice in a file of several namespaces names no one class (N-363-r3-2)
			fi.Classes = slices.DeleteFunc(fi.Classes, func(c classIndex) bool { return decls[strings.ToLower(c.Name)] > 1 })
		}
	}()
	for i := 0; i < len(t); i++ {
		tk := t[i]
		if tk.Kind == Ident && strings.EqualFold(tk.Text, "Illuminate") {
			fi.Laravel = true
		}
		if tk.Kind != Ident || i > 0 && memberOp(true, t[i-1]) {
			continue
		}
		switch strings.ToLower(tk.Text) {
		case "class":
			if i+1 < len(t) && t[i+1].Kind == Ident && !(i > 0 && wordFold(t[i-1], "new")) {
				decls[strings.ToLower(t[i+1].Text)]++
			}
		case "interface":
			if i+1 < len(t) && t[i+1].Kind == Ident {
				fi.Ifaces = append(fi.Ifaces, t[i+1].Text)
			}
		case "implements":
			impls = append(impls, i)
		case "namespace":
			if seenNS {
				fi.MultiNS, fi.Uses = true, nil
			}
			seenNS = true
			if fi.Namespace == "" {
				fi.Namespace = strings.Trim(qualifiedName(t, i+1), `\`)
			}
		case "use":
			// use Foo\Bar; use Foo\Bar as Baz, Qux; use Foo\{A, B as C}; (inside a
			// class, a trait use). use function / use const name no class (N-363-1).
			if fi.MultiNS || i+1 < len(t) && (wordFold(t[i+1], "function") || wordFold(t[i+1], "const")) {
				continue
			}
			indexUses(t, i+1, fi)
		case "include", "include_once", "require", "require_once":
			// The last string literal of the statement that names a PHP file:
			// __DIR__ . '/inc/a.php', dirname(__FILE__) . '/a.php', 'a.php'.
			// A variable in the path ($dir . '/run.php') leaves the folder unknown:
			// such an include is marked "?" and counts only where the file name is unique.
			last, varying := "", false
			for j := i + 1; j < len(t) && !t[j].op(";") && t[j].Line-tk.Line < 3; j++ {
				if t[j].Kind == Str && len(t[j].Parts) == 0 && LangOf(t[j].Text) == "php" { // .php, .inc, .phtml, .php5
					last = t[j].Text
				} else if t[j].Kind == Var || t[j].Kind == Str && len(t[j].Parts) > 0 {
					varying = true
				}
			}
			if last != "" {
				inc := strings.TrimPrefix(last, "/")
				if varying {
					inc = "?" + inc
				}
				fi.Includes = append(fi.Includes, inc)
			}
		}
	}
}

// implDeclAt reads the class header around the "implements" at t[i]:
// class A extends B implements S, \N\T {, enum E: string implements S {,
// new class(...) implements S {.
func implDeclAt(t []Token, i int, fi *fileIndex) implDecl {
	var d implDecl
	for k := i - 1; k >= 0 && i-k < 64; k-- {
		if t[k].op("{") || t[k].op("}") || t[k].op(";") {
			break
		}
		if wordFold(t[k], "extends") && k+1 < i {
			d.Parent = qualifiedName(t, k+1)
		}
		if wordFold(t[k], "class") || wordFold(t[k], "enum") {
			d.Abstract = k > 0 && wordFold(t[k-1], "abstract")
			if k+1 < len(t) && t[k+1].Kind == Ident && !wordFold(t[k+1], "extends") && !wordFold(t[k+1], "implements") && !(k > 0 && wordFold(t[k-1], "new")) {
				d.Class = t[k+1].Text
			}
			break
		}
	}
	for j := i + 1; j < len(t) && !t[j].op("{") && !t[j].op(";"); j++ {
		if t[j].Kind != Ident && !t[j].op(`\`) {
			continue
		}
		n := qualifiedName(t, j)
		for j+1 < len(t) && (t[j+1].Kind == Ident || t[j+1].op(`\`)) {
			j++
		}
		if fi.MultiNS {
			d.Ifaces = append(d.Ifaces, "?"+strings.ToLower(n[strings.LastIndex(n, `\`)+1:]))
		} else {
			d.Ifaces = append(d.Ifaces, phpQualified(fi, n))
		}
	}
	return d
}

// phpQualified is a class name as written in a file, qualified the way PHP
// resolves it there (use clauses, then the namespace), in lower case.
func phpQualified(fi *fileIndex, n string) string {
	if q, ok := strings.CutPrefix(n, `\`); ok {
		return strings.ToLower(q)
	}
	first, rest, sub := strings.Cut(n, `\`)
	if u := fi.Uses[strings.ToLower(first)]; u != "" {
		if sub {
			u += `\` + rest
		}
		return strings.ToLower(u)
	}
	if fi.Namespace != "" {
		n = fi.Namespace + `\` + n
	}
	return strings.ToLower(n)
}

func indexPython(t []Token, fi *fileIndex) {
	add := func(local, module, name string) {
		if fi.Imports == nil {
			fi.Imports = map[string]imp{}
		}
		fi.Imports[local] = imp{module, name}
	}
	dotted := func(i int) (string, int) { // a.b.c, .mod, ..pkg.mod: names and dots alternate
		var b strings.Builder
		for ; i < len(t) && (t[i].Kind == Ident || t[i].op(".")); i++ {
			if t[i].Kind == Ident && i > 0 && t[i-1].Kind == Ident && b.Len() > 0 || t[i].word("import") { // from . import x: the module is "."
				break
			}
			b.WriteString(t[i].Text)
		}
		return b.String(), i
	}
	for i := 0; i < len(t); i++ {
		if i > 0 && t[i-1].Kind != Newline && t[i-1].Kind != Indent && t[i-1].Kind != Dedent {
			continue
		}
		switch {
		case t[i].word("import"):
			for j := i + 1; j < len(t) && t[j].Kind != Newline; {
				m, k := dotted(j)
				if m == "" {
					break
				}
				local := strings.SplitN(m, ".", 2)[0]
				if k+1 < len(t) && t[k].word("as") && t[k+1].Kind == Ident {
					local, k = t[k+1].Text, k+2
					add(local, m, "")
				} else {
					add(local, local, "")
				}
				if k < len(t) && t[k].op(",") {
					k++
				}
				j = k
			}
		case t[i].word("from"):
			m, k := dotted(i + 1)
			if k >= len(t) || !t[k].word("import") {
				continue
			}
			for j := k + 1; j < len(t) && t[j].Kind != Newline; j++ {
				if t[j].Kind != Ident {
					continue
				}
				local := t[j].Text
				if j+2 < len(t) && t[j+1].word("as") && t[j+2].Kind == Ident {
					local = t[j+2].Text
					add(local, m, t[j].Text)
					j += 2
					continue
				}
				add(local, m, t[j].Text)
			}
		}
	}
}

func indexJS(t []Token, fi *fileIndex) {
	add := func(local, module, name string) {
		if fi.Imports == nil {
			fi.Imports = map[string]imp{}
		}
		fi.Imports[local] = imp{module, name}
	}
	defer indexJSMemberAliases(t, fi, add)
	for i := 0; i < len(t); i++ {
		switch {
		// const x = require('./m'); const {a, b: c} = require('./m');
		case t[i].word("require") && i+3 < len(t) && t[i+1].op("(") && t[i+2].Kind == Str && t[i+3].op(")") && i >= 2 && t[i-1].op("=") &&
			(i+4 >= len(t) || !t[i+4].op(".")): // require('./m').f: a member, not the module (indexJSMemberAliases)
			mod := t[i+2].Text
			switch lhs := t[i-2]; {
			case lhs.Kind == Ident:
				add(lhs.Text, mod, "")
			case lhs.op("}"):
				open := openOf(t, i-2)
				for _, part := range splitTop(t[open+1:i-2], isComma) {
					if len(part) == 1 && part[0].Kind == Ident {
						add(part[0].Text, mod, part[0].Text)
					} else if len(part) == 3 && part[1].op(":") && part[0].Kind == Ident && part[2].Kind == Ident {
						add(part[2].Text, mod, part[0].Text)
					}
				}
			}
		// export default function q() {}; export default q;
		case t[i].word("export") && i+1 < len(t) && t[i+1].word("default"):
			j := i + 2
			if j < len(t) && t[j].word("async") {
				j++
			}
			if j+1 < len(t) && (t[j].word("function") || t[j].word("class")) && t[j+1].Kind == Ident {
				fi.Default = t[j+1].Text
			} else if j < len(t) && t[j].Kind == Ident && (j+1 >= len(t) || t[j+1].op(";") || t[j+1].Line > t[j].Line) {
				fi.Default = t[j].Text
			}
		// export {a, b as c} from './m'; export * from './m'
		case t[i].word("export") && i+1 < len(t) && (t[i+1].op("{") || t[i+1].op("*")):
			j := i + 1
			if t[j].op("{") {
				j = closeOf(t, j)
			}
			if j < 0 || j+2 >= len(t) || !t[j+1].word("from") || t[j+2].Kind != Str {
				continue
			}
			mod := t[j+2].Text
			if t[i+1].op("*") {
				add(fmt.Sprintf("*%d", len(fi.Imports)+1), mod, "")
				continue
			}
			for _, part := range splitTop(t[i+2:j], isComma) {
				if len(part) == 1 && part[0].Kind == Ident {
					add(part[0].Text, mod, part[0].Text)
				} else if len(part) == 3 && part[1].word("as") && part[0].Kind == Ident && part[2].Kind == Ident {
					add(part[2].Text, mod, part[0].Text)
				}
			}
		// module.exports = require('./impl')
		case t[i].word("module") && i+7 < len(t) && t[i+1].op(".") && t[i+2].word("exports") && t[i+3].op("=") &&
			t[i+4].word("require") && t[i+5].op("(") && t[i+6].Kind == Str && t[i+7].op(")"):
			add(fmt.Sprintf("*%d", len(fi.Imports)+1), t[i+6].Text, "")
		// import x from './m'; import {a, b as c} from './m'; import * as x from './m';
		case t[i].word("import") && (i == 0 || !t[i-1].op(".")):
			j := i + 1
			for j < len(t) && !t[j].word("from") && !t[j].op(";") && t[j].Kind != Str && j-i < 64 {
				j++
			}
			if j+1 >= len(t) || !t[j].word("from") || t[j+1].Kind != Str {
				continue
			}
			mod := t[j+1].Text
			spec := t[i+1 : j]
			for k := 0; k < len(spec); k++ {
				switch {
				case spec[k].op("*") && k+2 < len(spec) && spec[k+1].word("as"):
					add(spec[k+2].Text, mod, "")
					k += 2
				case spec[k].op("{"):
					c := closeOf(spec, k)
					for _, part := range splitTop(spec[k+1:max(k+1, c)], isComma) {
						if len(part) == 1 && part[0].Kind == Ident {
							add(part[0].Text, mod, part[0].Text)
						} else if len(part) == 3 && part[1].word("as") {
							add(part[2].Text, mod, part[0].Text)
						}
					}
					k = c
				case spec[k].Kind == Ident:
					add(spec[k].Text, mod, "default")
				}
			}
		}
	}
}

// ---- resolution ----

// summary returns the summary of the function a call reaches in another file.
func (p *Project) summary(a *analysis, c callee) *summary {
	hops := p.implHops
	f, name := p.resolve(a, c)
	if f == "" {
		return nil
	}
	if p.implHops != hops {
		// Reached only because the interface has one implementation in the
		// project: a summary of it that its caps cut is not followed, as before
		// the call was followed at all, and so does not leave the asker
		// unfinished (a framework's container or application class).
		lim, deep, h := a.b.limited, a.b.deep, 0
		if a.heights != nil {
			h = *a.heights
		}
		if s := p.summaryAt(a, f, name); s == nil || !s.capped {
			return s
		}
		a.b.limited, a.b.deep = lim, deep
		if a.heights != nil {
			*a.heights = h
		}
		return nil
	}
	return p.summaryAt(a, f, name)
}

// summaryAt is the summary of name in file f, worked out for a.
func (p *Project) summaryAt(a *analysis, f, name string) *summary {
	x := p.analysisFor(a, f)
	if x == nil || x.sc == nil {
		return nil
	}
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxSumDepth {
		a.b.tooDeepFor(CutCallDepth)
		return nil
	}
	if x.sc.busy[name] {
		// A cycle across files: the summary asked for is being worked out below.
		// It counts as doing nothing for now; every summary above it on the way
		// here joins the cycle, which its first member settles (sumstack.go).
		p.cycleTo(p.frameOf(x.sc, name))
		return &summary{}
	}
	return x.summaryOf(name) // worked out in a budget of its own (own): kept whoever asked // name is the key in that file (Class::m for a method)
}

// ruleFile keys the summaries of one rule in one file.
type ruleFile struct {
	rule, file string
	lib        bool // library mode: which functions get a summary differs (relevance.go), so its summaries are its own
}

// keptSums is what the project keeps of a rule's summaries of a file it lets
// go of: what working them out again would charge again, so that the work a
// scan is charged, and so where its caps fall, does not depend on which files
// the project held. done goes when memory is short (shrink(true)); the other
// two are small and stay.
type keptSums struct {
	done   map[string]*summary
	retUnk map[string]uint8
	keyed  map[string]*summary
}

func keptOf(sc *summaries) *keptSums {
	return &keptSums{done: sc.done, retUnk: sc.retUnk, keyed: sc.keyed}
}

// restore puts back into sc what was kept of it.
func (k *keptSums) restore(sc *summaries) {
	if k.done != nil {
		sc.done = k.done
	}
	sc.retUnk, sc.keyed = k.retUnk, k.keyed
}

// firstCost is what summary id of rule cost the first time it was worked out:
// worked out again, after the memory cap let it go, it is the same summary,
// and is paid for at that cost though what it reads (returnsUnknown) may be
// ready this time. Library mode's summaries are other summaries (ruleFile.lib).
func (p *Project) firstCost(rule, id string, lib bool, cost int) int {
	if lib {
		id = "lib\x00" + id
	}
	k := [2]string{rule, id}
	if c, ok := p.costs[k]; ok {
		return c
	}
	p.costs[k] = cost
	return cost
}

// analysisFor returns an analysis of file f for the same rule, sharing the
// caller's budget and the project's summaries of f.
func (p *Project) analysisFor(a *analysis, f string) *analysis {
	ctx := p.context(f)
	if ctx == nil {
		return nil
	}
	p.dep(a.file, f)
	key := ruleFile{a.r.rule.ID, f, p.e.Library}
	sc, ok := p.sums[key]
	if !ok {
		sc = newSummaries(ctx.ff)
		if sc != nil {
			sc.lib = p.e.Library
		}
		if k := p.kept[key]; sc != nil && k != nil {
			k.restore(sc) // worked out before the file was let go
			delete(p.kept, key)
		}
		p.sums[key] = sc
	}
	return &analysis{r: a.r, php: ctx.lang == "php", py: ctx.lang == "python", js: ctx.lang == "js", b: a.b,
		kw: keywords[ctx.lang], seen: map[loc]bool{}, sc: sc, proj: p, file: f, rdefs: ctx.rdefs, hprops: ctx.hprops, rcls: ctx.rcls, ifacts: ctx.ifacts, defs: ctx.defs, decs: ctx.decs, nest: a.nest, heights: a.heights}
}

// context returns the parsed file, parsing it if it is not kept.
func (p *Project) context(f string) *fileCtx {
	if c, ok := p.ctx[f]; ok {
		return c
	}
	fi := p.files[f]
	if fi == nil || fi.Limited || !p.ok() {
		return nil
	}
	if p.unread[f] {
		p.unsteady = true
		return nil
	}
	src, err := p.read(f)
	if err != nil {
		p.unread[f], p.unsteady = true, true // gone or changed since it was indexed
		return nil
	}
	b := newBudget(p.e.Limits)
	toks := lex(LangOf(f), string(src), b)
	if b.hit {
		if b.timeHit {
			p.unread[f], p.unsteady = true, true
		}
		return nil
	}
	if fi.Lang == "php" {
		toks = globalWpdb(toks, p.wpdbNames())
	}
	c := &fileCtx{lang: fi.Lang, tree: parse(fi.Lang, toks, b), tokens: len(toks), rdefs: fileRecvDefs(fi.Lang, toks), hprops: p.e.fileHandleProps(fi.Lang, toks), rcls: fileRecvClasses(fi.Lang, toks), ifacts: p.e.importFacts(fi.Lang, toks), defs: phpDefines(fi.Lang, toks)}
	if fi.Lang == "php" {
		c.decs = fileDecoders(toks)
	}
	if b.hit {
		p.unread[f], p.unsteady = true, true // the tree was cut short, by the clock or the work cap
	}
	c.ff = newFileFuncs(collectFuncs(c.tree, fi.Lang), fi.Lang)
	p.keep(f, c)
	return c
}

func (p *Project) keep(f string, c *fileCtx) {
	if old, ok := p.ctx[f]; ok { // parsed for another file's call, now scanned itself
		p.resident -= old.tokens
		p.lru = slices.DeleteFunc(p.lru, func(x string) bool { return x == f })
	}
	p.ctx[f] = c
	p.lru = append(p.lru, f)
	p.resident += c.tokens
	for i := 0; p.resident > p.opt.MaxTokens && i < len(p.lru)-1; {
		old := p.lru[i]
		if p.inUse(old) {
			i++ // a summary of it is being worked out: its summaries stay where they are
			continue
		}
		p.lru = slices.Delete(p.lru, i, i+1)
		if oc, ok := p.ctx[old]; ok {
			p.resident -= oc.tokens
			delete(p.ctx, old)
			// Keep what was worked out, drop the tree: the summaries are small and
			// computing them again is what costs. The map itself is kept, so what
			// is still written to it (a cycle being settled) is kept too.
			for k, sc := range p.sums {
				if k.file == old {
					p.kept[k] = keptOf(sc)
					delete(p.sums, k)
				}
			}
		}
	}
}

// inUse reports whether a summary of file f is being worked out (on the stack).
func (p *Project) inUse(f string) bool {
	if f == p.scanning {
		return true
	}
	for _, fr := range p.stack {
		if fr.a.file == f {
			return true
		}
		for _, m := range fr.members { // held until its cycle is settled
			if m.a.file == f {
				return true
			}
		}
	}
	return false
}

// ok checks the time and heap caps; once one is passed, calls stop crossing files.
func (p *Project) ok() bool {
	if p.stopped != "" {
		return false
	}
	if time.Now().After(p.deadline) {
		p.stop("following calls across files ran out of time", CutClock)
		p.byMachine = true
		return false
	}
	// The heap is read at most every 100ms, and without stopping the program
	// (runtime/metrics; ReadMemStats stops the world and cost more than the scan).
	if p.shrinkEvery > 0 { // tests: let the caches go often, at fixed points
		if p.okCalls++; p.okCalls%p.shrinkEvery == 0 {
			p.shrink(p.shrinkAll)
		}
	}
	if now := time.Now(); now.Sub(p.heapAt) > 100*time.Millisecond {
		p.heapAt = now
		// What the last GC found in use, not what is allocated since: with Go's
		// memory limit at the cap (app_code_audit), the heap fills up to it with
		// garbage before each GC, which is no reason to let caches go, still
		// less to stop.
		live := heapLive()
		// Past half the cap the parsed files go, past 70% after that the
		// summaries and relevance too: being the same whoever works them out
		// (own, relevance.go), they come back the same, only later. The parsed
		// files first: they are most of the memory, and parsing one again is
		// cheap, while summaries let go of in the middle of a chain of them are
		// worked out again many times over. What is still over 70% of the cap
		// after both, and a GC, stops calls crossing files: it is what the
		// files and summaries in use take (a chain of calls through large
		// files), and with less room the GC would run all the time (Go's
		// memory limit is the cap: at 512 MB, 80% in use cost a third of the
		// CPU) and the caches go and come back without end.
		if live > p.opt.MaxHeap/10*5 && (now.Sub(p.shrunk) > time.Second || live > p.opt.MaxHeap) {
			p.shrunk = now
			p.shrink(false)
			runtime.GC()
			if live = heapLive(); live > p.opt.MaxHeap/10*7 {
				p.shrink(true)
				runtime.GC()
				live = heapLive()
			}
			if live > p.opt.MaxHeap/10*7 {
				p.stop("following calls across files reached the memory limit", 0)
				p.byMachine = true
				return false
			}
		}
	}
	return true
}

func heapLive() uint64 {
	sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return sample[0].Value.Uint64()
}

// shrink lets go of the parsed files and, with all, of every other cache
// that can be worked out again: summaries and relevance, and the summaries
// kept for files let go of. Not those of a file being scanned or whose
// summary is being worked out.
func (p *Project) shrink(all bool) {
	for f, c := range p.ctx {
		if p.inUse(f) {
			continue
		}
		p.resident -= c.tokens
		delete(p.ctx, f)
	}
	p.lru = slices.DeleteFunc(p.lru, func(f string) bool { _, ok := p.ctx[f]; return !ok })
	if !all {
		// The summaries stay, with the file's functions: a file parsed again
		// gets them back (analysisFor), as when the LRU lets it go (keep).
		for k, sc := range p.sums {
			if !p.inUse(k.file) {
				p.kept[k] = keptOf(sc)
				delete(p.sums, k)
			}
		}
		return
	}
	// The finished summaries go, and are paid for at their first cost when
	// worked out again (firstCost); what returnsUnknown and keyedSinks found
	// stays, small next to them.
	for k, sc := range p.sums {
		if !p.inUse(k.file) {
			p.kept[k] = &keptSums{retUnk: sc.retUnk, keyed: sc.keyed}
			delete(p.sums, k)
		}
	}
	for _, k := range p.kept {
		k.done = nil
	}
}

// resolve finds the file and the function name a call in a's file reaches.
func (p *Project) resolve(a *analysis, c callee) (string, string) {
	f, name, unsure, ambig := p.target(a, c)
	if f == "" && ambig != "" {
		// Several files declare it and none is included: unsure only if one of
		// them matters to the rule.
		for _, cand := range p.funcs["php"][ambig] {
			if x := p.analysisFor(a, cand); x != nil && x.sc != nil && len(x.sc.funcs[ambig]) > 0 && x.relevant(ambig) {
				unsure = true
				break
			}
		}
	}
	if f == "" && unsure {
		cause := CutAmbiguous // the call may reach another file: the file's result says calls were not followed
		if strings.HasPrefix(ambig, "$") {
			cause = CutCallableVar // $callback(...): which closure it holds is not known here
		}
		a.b.tooDeepFor(cause)
	}
	return f, name
}

// target is resolve without asking, of a name several files declare (ambig),
// whether one of them matters to the rule: relevance.go reads a file's calls
// with it, as asking would read those files' calls, and through them maybe
// this file's again, half read.
func (p *Project) target(a *analysis, c callee) (f, name string, unsure bool, ambig string) {
	p.unsure, p.ambig = false, ""
	f, name = p.resolve1(a, c)
	p.dep(a.file, f) // also when the answer about f comes from a memo
	unsure, ambig = p.unsure, p.ambig
	p.unsure, p.ambig = false, ""
	return f, name, unsure, ambig
}

func (p *Project) resolve1(a *analysis, c callee) (string, string) {
	from := p.files[a.file]
	if from == nil || !p.ok() {
		return "", ""
	}
	lang := from.Lang
	switch {
	case c.recv == "":
		if m, ok := from.Imports[c.name]; ok && m.Name != "" { // from mod import f; const {f} = require('./m')
			if f := p.module(a.file, lang, m.Module, m.Name); f != "" {
				if g, n := p.exported(f, m.Name, 0); g != "" {
					return g, n
				}
			}
		}
		name := c.name
		if lang == "php" && !strings.HasPrefix(name, "$") {
			name = strings.ToLower(name) // PHP function names ignore case; the index keeps them in lower case
		}
		if lang != "php" {
			return "", "" // Python and JavaScript reach another file's function only through an import
		}
		return p.function(a.file, from, name), name
	case c.recv == "this" || c.recv == "parent":
		if a.parent == "" {
			return "", ""
		}
		return p.method(a.file, from, a.parent, c.name, 0)
	}
	if m, ok := from.Imports[c.recv]; ok && m.Name == "" { // import mod; mod.f()  /  const m = require('./m'); m.f()
		if f := p.module(a.file, lang, m.Module, ""); f != "" {
			return p.exported(f, c.name, 0)
		}
		return "", ""
	}
	cls := c.recv
	if strings.HasPrefix(cls, "$") || lang != "php" && a.types[cls] != "" {
		cls = a.types[cls] // $x = new Foo(); $x->m()
	}
	if cls == "" {
		return "", ""
	}
	return p.method(a.file, from, cls, c.name, 0)
}

// indexJSMemberAliases adds the names a declaration takes from a module
// imported whole, after the imports themselves (so the order of the file does
// not matter): const f = m.f; const { f, g: h } = m; and const f =
// require('./m').f. A call of f then reaches the module's f as m.f() does. Only
// a member read alone counts (m.f, not m.f(x) or m.f.bind(m)); a name of a
// nested object (const { a: { f } } = m) is not followed.
//
// Only where the file cannot make the name another function: the declaration
// is a const at the top of the module, the alias is otherwise only called (f(...)),
// and the module's name is declared once, by a top-level const or import * as,
// and otherwise only read (m.x, or the right side of a destructuring), never
// assigned to (m = ..., m.f = ...), declared again, nor a parameter. Any other
// use of either name and the file has no alias of the module (fail closed: the
// call is then not followed, as before aliases were read). So too when the
// file names the module more than once: another handle on it can change its
// members.
func indexJSMemberAliases(t []Token, fi *fileIndex, add func(local, module, name string)) {
	whole := func(ns Token) (string, bool) {
		m, ok := fi.Imports[ns.Text]
		return m.Module, ok && ns.Kind == Ident && m.Name == ""
	}
	tok := func(k int) Token {
		if k < 0 || k >= len(t) {
			return Token{}
		}
		return t[k]
	}
	ends := func(k int) bool { return k >= len(t) || t[k].op(";") || t[k].op(",") || t[k].Line > t[k-1].Line }
	// depth[k]: brackets open before t[k]
	depth := make([]int, len(t))
	d := 0
	for k, tk := range t {
		if tk.op("}") || tk.op(")") || tk.op("]") {
			d--
		}
		depth[k] = d
		if tk.op("{") || tk.op("(") || tk.op("[") {
			d++
		}
	}
	type alias struct {
		local, module, name string
		at                  int    // the local name's token in its declaration
		ns                  string // the module's local name ("" for require('./m').f)
	}
	var found []alias
	for i := 0; i+3 < len(t); i++ {
		if !t[i].word("const") || depth[i] != 0 || i > 0 && t[i-1].op(".") {
			continue
		}
		switch {
		// const f = m.f
		case t[i+1].Kind == Ident && t[i+2].op("=") && i+5 < len(t) && t[i+4].op(".") && t[i+5].Kind == Ident && ends(i+6):
			if mod, ok := whole(t[i+3]); ok {
				found = append(found, alias{t[i+1].Text, mod, t[i+5].Text, i + 1, t[i+3].Text})
			}
		// const f = require('./m').f
		case t[i+1].Kind == Ident && t[i+2].op("=") && i+8 < len(t) && t[i+3].word("require") && t[i+4].op("(") && t[i+5].Kind == Str &&
			t[i+6].op(")") && t[i+7].op(".") && t[i+8].Kind == Ident && ends(i+9):
			found = append(found, alias{t[i+1].Text, t[i+5].Text, t[i+8].Text, i + 1, ""})
		// const { f, g: h } = m
		case t[i+1].op("{"):
			c := closeOf(t, i+1)
			if c < 0 || c+2 >= len(t) || !t[c+1].op("=") || !ends(c+3) {
				continue
			}
			mod, ok := whole(t[c+2])
			if !ok {
				continue
			}
			from := i + 2
			for k := i + 2; k <= c; k++ {
				if k < c && !(t[k].op(",") && depth[k] == depth[i+1]+1) {
					continue
				}
				switch n := k - from; {
				case n == 1 && t[from].Kind == Ident:
					found = append(found, alias{t[from].Text, mod, t[from].Text, from, t[c+2].Text})
				case n == 3 && t[from+1].op(":") && t[from].Kind == Ident && t[from+2].Kind == Ident:
					found = append(found, alias{t[from+2].Text, mod, t[from].Text, from + 2, t[c+2].Text})
				}
				from = k + 1
			}
		}
	}
	// called: every other use of the alias is a call of it
	called := func(a alias) bool {
		for k, tk := range t {
			if k == a.at || tk.Kind != Ident || tk.Text != a.local || tok(k-1).op(".") || tok(k-1).op("?.") {
				continue
			}
			if !tok(k+1).op("(") || tok(k-1).word("function") {
				return false
			}
		}
		return true
	}
	// readOnly: the module's name is declared once at the top and otherwise read
	readOnly := func(ns string) bool {
		decls := 0
		for k, tk := range t {
			if tk.Kind != Ident || tk.Text != ns || tok(k-1).op(".") || tok(k-1).op("?.") {
				continue
			}
			switch prev, next := tok(k-1), tok(k+1); {
			case prev.word("const") && depth[k] == 0 && next.op("=") || prev.Text == "as" && tok(k-2).op("*") && depth[k] == 0:
				decls++
			case next.op(".") && !(tok(k+2).Kind == Ident && tok(k+3).op("=")): // m.x, not m.x = ...
			case prev.op("=") && tok(k-2).op("}") && ends(k+1): // const { ... } = m
			default:
				return false
			}
		}
		return decls == 1
	}
	// once: the module is named once in the file (one require(), import or
	// export ... from of it). A second handle on the same module object can
	// change its members (const h2 = require('./m'); h2.f = ..., or
	// require('./m').f = ...) where the alias's name does not show it.
	unquote := func(s string) string { return strings.Trim(s, "'\"`") }
	named := map[string]int{}
	for k, tk := range t {
		if tk.Kind == Str && (tok(k-1).op("(") && (tok(k-2).word("require") || tok(k-2).word("import")) || tok(k-1).word("from")) {
			named[unquote(tk.Text)]++
		}
	}
	for _, a := range found {
		if _, taken := fi.Imports[a.local]; taken { // an import of that name holds
			continue
		}
		if named[unquote(a.module)] == 1 && called(a) && (a.ns == "" || readOnly(a.ns)) {
			add(a.local, a.module, a.name)
			fi.Aliases = append(fi.Aliases, a.local)
		}
	}
}

// ownExports is jsMemberWriteModules's module for a write on the file's own
// exports (exports.f =, module.exports.f =): no other module.
const ownExports = "\x01exports"

// jsMemberWriteModules lists the members a JavaScript file may write, as
// "name\x00module" ("*" for any member): the module as written when the
// object is require('m') or a name the file imports whole (const m =
// require('./m')), ownExports for exports and module.exports, "" for any
// other object, which may be the module under another name. Read as fail
// closed for a module object (review 1 of #338, N-338-1):
//   - a write is x.name or x["name"] with any assignment operator (=, +=,
//     &&=, ||=, ??=...), ++ or --, delete, or x.name inside a { } or [ ]
//     that is assigned to (a destructuring target);
//   - x[key] written with a key that is no string literal writes any member;
//   - a module object used other than by reading or calling a member of it,
//     or declaring a name for it (passed to defineProperty, Reflect.set,
//     Object.assign or any function, spread, returned, assigned on), may
//     have any member written.
func jsMemberWriteModules(t []Token, fi *fileIndex) []string {
	var out []string
	seen := map[string]bool{}
	put := func(name, mod string) {
		if k := name + "\x00" + mod; !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	at := func(k int) Token {
		if k < 0 || k >= len(t) {
			return Token{}
		}
		return t[k]
	}
	assigns := func(tk Token) bool {
		if tk.Kind != Op || !strings.HasSuffix(tk.Text, "=") {
			return false
		}
		switch tk.Text {
		case "==", "===", "!=", "!==", "<=", ">=", "=>":
			return false
		}
		return true
	}
	// a module object at t[k..e): require('m') or a name imported whole;
	// the module as written, and where it ends
	moduleAt := func(k int) (string, int, bool) {
		switch {
		case at(k).word("require") && at(k+1).op("(") && at(k+2).Kind == Str && at(k+3).op(")") && !at(k-1).op("."):
			return at(k + 2).Text, k + 4, true
		case at(k).Kind == Ident && !at(k-1).op(".") && !at(k-1).op("?."):
			if m, ok := fi.Imports[at(k).Text]; ok && m.Name == "" {
				return m.Module, k + 1, true
			}
		}
		return "", 0, false
	}
	// destructuring target: the innermost { or [ before k closes and is assigned to
	assignedGroup := func(k int) bool {
		depth := 0
		for q := k - 1; q >= 0; q-- {
			switch {
			case t[q].op(")") || t[q].op("]") || t[q].op("}"):
				depth++
			case (t[q].op("(") || t[q].op("[") || t[q].op("{")) && depth > 0:
				depth--
			case t[q].op("{") || t[q].op("["):
				c := closeOf(t, q)
				for c >= 0 && at(c+1).op(")") {
					c++
				}
				return c >= 0 && assigns(at(c+1)) && at(c+1).Text == "="
			case t[q].op("("):
				return false
			}
		}
		return false
	}
	for i := 0; i < len(t); i++ {
		// the object's module, for a member access at i (x.name / x[...])
		objMod := func(obj int) string {
			switch {
			case at(obj).word("exports") && (!at(obj-1).op(".") || at(obj-2).word("module") && !at(obj-3).op(".")):
				return ownExports // exports.f =, module.exports.f =: this file's own module
			case at(obj).op(")") && at(obj-1).Kind == Str && at(obj-2).op("(") && at(obj-3).word("require") && !at(obj-4).op("."):
				return at(obj - 1).Text // require('./m').f =
			case at(obj).Kind == Ident && !at(obj-1).op(".") && !at(obj-1).op("?."):
				if m, ok := fi.Imports[at(obj).Text]; ok && m.Name == "" {
					return m.Module // m.f = after const m = require('./m')
				}
			}
			return ""
		}
		switch {
		case t[i].Kind == Ident && i > 0 && (t[i-1].op(".") || t[i-1].op("?.")):
			if assigns(at(i+1)) || at(i+1).op("++") || at(i+1).op("--") || at(i-3).word("delete") || at(i-2).op("++") || at(i-2).op("--") ||
				(at(i+1).op(",") || at(i+1).op("}") || at(i+1).op("]")) && assignedGroup(i) {
				put(t[i].Text, objMod(i-2))
			}
		case t[i].op("[") && i > 0:
			c := closeOf(t, i)
			if c < 0 {
				continue
			}
			if assigns(at(c+1)) || at(c+1).op("++") || at(c+1).op("--") || at(i-2).word("delete") ||
				(at(c+1).op(",") || at(c+1).op("}") || at(c+1).op("]")) && assignedGroup(c) {
				if c == i+2 && t[i+1].Kind == Str && len(t[i+1].Parts) == 0 {
					put(t[i+1].Text, objMod(i-1))
				} else {
					put("*", objMod(i-1)) // m[k] = ...: any member
				}
			}
		}
		// a module object used other than through a member
		if mod, e, ok := moduleAt(i); ok {
			next := at(e)
			declares := at(i-1).op("=") && (at(i-3).word("const") || at(i-3).word("let") || at(i-3).word("var") || at(i-2).op("}") || at(i-2).op("]"))
			names := at(i-1).word("const") || at(i-1).word("let") || at(i-1).word("var") || at(i-1).word("as") || at(i-1).word("import")
			if !next.op(".") && !next.op("?.") && !next.op("[") && !declares && !names {
				put("*", mod)
			}
		}
	}
	return out
}

// aliasMemberWritten reports whether name, a member alias of file f (const
// name = m.name, Aliases), may be written by the project: a write of that
// member, or of any member ("*", jsMemberWriteModules), in any file, f and
// the module's own file included, on that module or the file its export is
// declared in (through re-exports), on an object that is no
// module, or on a module that does not resolve. A write on another module, or
// on a file's own exports (exports.name = defines the module's export), does
// not count. When the alias's own module does not resolve, every write of the
// name counts (fail closed).
func (p *Project) aliasMemberWritten(f, name string) bool {
	fi := p.files[f]
	if fi == nil || !slices.Contains(fi.Aliases, name) {
		return false
	}
	m := fi.Imports[name]
	mod := p.module(f, fi.Lang, m.Module, "")
	decl := "" // the file that declares the export, through re-exports
	if mod != "" {
		decl, _ = p.exported(mod, m.Name, 0)
	}
	for _, h := range slices.Sorted(maps.Keys(p.files)) {
		hi := p.files[h]
		if hi == nil {
			continue
		}
		for _, w := range hi.MemberOn {
			n, spec, _ := strings.Cut(w, "\x00")
			if n != m.Name && n != "*" || spec == ownExports {
				continue // another name, or the file's own exports (the module's file defines its exports so)
			}
			if spec == "" || mod == "" {
				return true
			}
			if g := p.module(h, hi.Lang, spec, ""); g == "" || g == mod || g == decl {
				return true
			}
		}
	}
	return false
}

// exported finds where the name a module exports is declared: in the module,
// or through its re-exports (export {q} from './impl', export * from,
// module.exports = require('./impl')); "default" is the default export.
func (p *Project) exported(f, name string, depth int) (string, string) {
	fi := p.files[f]
	if fi == nil || depth > 5 {
		return "", ""
	}
	if name == "default" {
		if fi.Default == "" {
			return "", ""
		}
		name = fi.Default
	}
	if p.declares(f, name) {
		return f, name
	}
	if m, ok := fi.Imports[name]; ok && m.Name != "" {
		if g := p.module(f, fi.Lang, m.Module, m.Name); g != "" {
			return p.exported(g, m.Name, depth+1)
		}
		return "", ""
	}
	var stars []string
	for k := range fi.Imports {
		if strings.HasPrefix(k, "*") {
			stars = append(stars, k)
		}
	}
	sort.Strings(stars)
	for _, k := range stars {
		if g := p.module(f, fi.Lang, fi.Imports[k].Module, ""); g != "" {
			if r, n := p.exported(g, name, depth+1); r != "" {
				return r, n
			}
		}
	}
	return "", ""
}

func (p *Project) declares(f, name string) bool {
	fi := p.files[f]
	if fi == nil {
		return false
	}
	php := fi.Lang == "php"
	for _, n := range fi.Funcs {
		if n == name || php && strings.EqualFold(n, name) {
			return true
		}
	}
	for _, c := range fi.Classes {
		for _, m := range c.Methods {
			if m == name || php && strings.EqualFold(m, name) {
				return true
			}
		}
	}
	return false
}

// function finds the file declaring a plain function: one the file includes,
// else the only one declaring it.
func (p *Project) function(from string, fi *fileIndex, name string) string {
	mk := [2]string{from, name}
	if f, ok := p.fnMemo[mk]; ok {
		if f == "?" {
			p.ambig = name
			return ""
		}
		return f
	}
	f := p.function1(from, fi, name)
	p.fnMemo[mk] = f
	if f == "?" {
		p.ambig = name
		return ""
	}
	return f
}

func (p *Project) function1(from string, fi *fileIndex, name string) string {
	cands := p.funcs[fi.Lang][name]
	switch len(cands) {
	case 0:
		return ""
	case 1:
		if cands[0] == from {
			return ""
		}
		return cands[0]
	}
	for _, inc := range p.includes(from, fi, 3) {
		for _, c := range cands {
			if c == inc {
				return c
			}
		}
	}
	if c := p.preferred(fi.Lang, name, cands); c != "" {
		if c == from {
			return ""
		}
		return c
	}
	return "?" // declared in several files and none included: ambiguous
}

// preferred picks, among files declaring a function, the one that runs: a
// stub with an empty body (WordPress's noop.php, for load-scripts.php) adds
// nothing, and one declared under if (!function_exists(...)) is a fallback,
// used only when no other file declared the function first (pluggable.php,
// cache-compat.php). "" when that leaves no single file.
func (p *Project) preferred(lang, name string, cands []string) string {
	pick := func(keep func(*fileIndex) bool) []string {
		var out []string
		for _, c := range cands {
			if fi := p.files[c]; fi != nil && keep(fi) {
				out = append(out, c)
			}
		}
		return out
	}
	if full := pick(func(fi *fileIndex) bool { return !slices.Contains(fi.Empty, name) }); len(full) > 0 {
		cands = full
	}
	if len(cands) > 1 && lang == "php" {
		g := "f:" + strings.ToLower(name)
		if first := pick(func(fi *fileIndex) bool { return !slices.Contains(fi.Guarded, g) }); len(first) > 0 {
			cands = first
		}
	}
	if len(cands) == 1 {
		return cands[0]
	}
	return ""
}

// includes lists the files a PHP file includes, to the given depth.
func (p *Project) includes(from string, fi *fileIndex, depth int) []string {
	if out, ok := p.incl[from]; ok {
		return out
	}
	out := p.includes1(from, fi, depth)
	p.incl[from] = out
	return out
}

func (p *Project) includes1(from string, fi *fileIndex, depth int) []string {
	var out []string
	seen := map[string]bool{from: true}
	var walk func(f string, fi *fileIndex, d int)
	walk = func(f string, fi *fileIndex, d int) {
		if d == 0 || fi == nil {
			return
		}
		for _, inc := range fi.Includes {
			t := ""
			if rest, ok := strings.CutPrefix(inc, "?"); ok {
				t = p.unique(rest)
			} else if t = p.byPath(path.Join(path.Dir(filepath.ToSlash(f)), inc)); t == "" {
				t = p.unique(inc)
			}
			if t != "" && !seen[t] {
				seen[t] = true
				out = append(out, t)
				walk(t, p.files[t], d-1)
			}
		}
	}
	walk(from, fi, depth)
	return out
}

// method finds the file of a class that declares method, following parents,
// and the method's key there (Class::method).
func (p *Project) method(from string, fi *fileIndex, class, method string, depth int) (string, string) {
	if depth > 5 || class == "" {
		return "", ""
	}
	f, ci := p.class(from, fi, class)
	switch {
	case f != "":
		was := f
		if f, ci = p.implOf(f, ci); f != "" && f != was {
			p.implHops++
		}
	case fi.Lang == "php" && !fi.MultiNS: // an interface with no method, which has no classIndex
		if q := phpQualified(fi, class); p.ifaces[q] {
			if f, ci = p.implNamed(q, class[strings.LastIndex(class, `\`)+1:]); f != "" {
				p.implHops++
			}
		}
	}
	if f == "" {
		return "", ""
	}
	php := p.files[f] != nil && p.files[f].Lang == "php"
	for _, m := range ci.Methods {
		if m == method || php && strings.EqualFold(m, method) {
			if php {
				return f, strings.ToLower(ci.Name) + "::" + strings.ToLower(method)
			}
			return f, ci.Name + "::" + method
		}
	}
	return p.method(f, p.files[f], ci.Parent, method, depth+1)
}

// implOf: where the class found is a PHP interface (a parameter typed
// S $service, which the framework's container fills), the one class of the
// project implementing it, whose method the call runs. With none or several
// (or one named in a file of several namespaces, or an interface extending
// it), no class: the call is not followed, as before. Anything else is the
// class itself.
func (p *Project) implOf(f string, ci classIndex) (string, classIndex) {
	fi := p.files[f]
	if fi == nil || fi.Lang != "php" || !slices.ContainsFunc(fi.Ifaces, func(n string) bool { return strings.EqualFold(n, ci.Name) }) {
		return f, ci
	}
	q := ci.Name
	if fi.Namespace != "" {
		q = fi.Namespace + `\` + q
	}
	if fi.MultiNS {
		return "", classIndex{} // which namespace the interface is in is not known
	}
	return p.implNamed(strings.ToLower(q), ci.Name)
}

// implNamed: the one class implementing the interface q (qualified, lower
// case) of that short name, or none: an abstract class, a test double, a
// class under vendor/ or one of a file of several namespaces makes another
// not the only one, and is not that class itself.
func (p *Project) implNamed(q, name string) (string, classIndex) {
	refs := append(slices.Clip(p.impls[q]), p.impls["?"+strings.ToLower(name)]...)
	if len(refs) != 1 || refs[0].class == "" || refs[0].other {
		return "", classIndex{}
	}
	r := refs[0]
	if g, c := p.classIn(r.file, r.class); g != "" {
		return g, c
	}
	return r.file, classIndex{Name: r.class, Parent: r.parent} // no method of its own: its parent's
}

// class finds the file declaring a class as named in file from.
func (p *Project) class(from string, fi *fileIndex, name string) (string, classIndex) {
	lang := fi.Lang
	full := strings.HasPrefix(name, `\`) // \KK, \Lib\K: no use clause, no namespace (N-363-r2-2)
	name = strings.TrimPrefix(name, `\`)
	q, viaUse := name, false
	if lang == "php" {
		if fi.MultiNS && !full {
			return "", classIndex{} // which namespace's use clauses hold here is not known
		}
		short := name[strings.LastIndex(name, `\`)+1:]
		switch {
		case full:
		case fi.Uses[strings.ToLower(short)] != "" && !strings.Contains(name, `\`):
			q, viaUse = fi.Uses[strings.ToLower(short)], true
		case !strings.Contains(name, `\`) && fi.Namespace != "":
			q = fi.Namespace + `\` + name
		}
		name = q[strings.LastIndex(q, `\`)+1:] // the class's own name: use Lib\K as KK names K
	} else if m, ok := fi.Imports[name]; ok && m.Name != "" {
		if f := p.module(from, lang, m.Module, ""); f != "" {
			return p.classIn(f, m.Name)
		}
	}
	kq, kn := q, name
	if lang == "php" {
		kq, kn = strings.ToLower(q), strings.ToLower(name)
	}
	cands := p.classes[lang][kq]
	if full && lang == "php" && !strings.Contains(q, `\`) { // \K: a class of no namespace, not one of that short name in some namespace
		var global []string
		for _, c := range cands {
			if cf := p.files[c]; cf != nil && cf.Namespace == "" {
				global = append(global, c)
			}
		}
		cands = global
	}
	if len(cands) == 0 && !viaUse && !full { // \K, \B\K is that class or none (N-363-r3-1) // a name use made full is that class or none (vendor/): not one of the same short name (N-363-2)
		cands = p.classes[lang][kn]
	}
	if len(cands) > 1 && lang == "php" {
		if f := p.psr4Path(q); f != "" {
			cands = []string{f}
		} else {
			for _, inc := range p.includes(from, fi, 3) { // require 'a/Db.php'; Db::run()
				if slices.Contains(cands, inc) {
					cands = []string{inc}
					break
				}
			}
		}
		if len(cands) > 1 { // one declared under if (!class_exists(...)) is a fallback
			g := "c:" + strings.ToLower(name)
			var first []string
			for _, c := range cands {
				if cf := p.files[c]; cf != nil && !slices.Contains(cf.Guarded, g) {
					first = append(first, c)
				}
			}
			if len(first) == 1 {
				cands = first
			}
		}
	}
	if len(cands) != 1 {
		for _, c := range cands {
			if c == from {
				return p.classIn(c, name)
			}
		}
		if len(cands) > 1 {
			p.unsure = true // a class of this name in several files, none of them sure
		}
		return "", classIndex{}
	}
	return p.classIn(cands[0], name)
}

func (p *Project) classIn(f, name string) (string, classIndex) {
	if fi := p.files[f]; fi != nil {
		for _, c := range fi.Classes {
			if c.Name == name || fi.Lang == "php" && strings.EqualFold(c.Name, name) {
				return f, c
			}
		}
	}
	return "", classIndex{}
}

// psr4Path is the file composer's PSR-4 autoload would load for a class.
func (p *Project) psr4Path(q string) string {
	for _, x := range p.psr4 {
		if rest, ok := strings.CutPrefix(q, x.ns+`\`); ok {
			if f := p.byPath(path.Join(x.dir, strings.ReplaceAll(rest, `\`, "/")+".php")); f != "" {
				return f
			}
		}
	}
	return ""
}

// module finds the file of an imported module, or of name inside a package.
func (p *Project) module(from, lang, mod, name string) string {
	dir := path.Dir(filepath.ToSlash(from))
	switch lang {
	case "python":
		rel := strings.TrimLeft(mod, ".")
		base := ""
		if dots := len(mod) - len(rel); dots > 0 {
			base = dir
			for i := 1; i < dots; i++ {
				base = path.Dir(base)
			}
		}
		p1 := path.Join(base, strings.ReplaceAll(rel, ".", "/"))
		for _, c := range []string{p1 + ".py", p1 + "/__init__.py", path.Join(p1, name) + ".py"} {
			if base != "" {
				if f := p.byPath(c); f != "" {
					return f
				}
			} else if f := p.unique(c); f != "" {
				return f
			} else if cs := p.pyTop(c); len(cs) == 1 && !p.pyBesideOther(from, dir, c, cs[0]) {
				return cs[0]
			} else if len(cs) > 0 || p.pyBeside(from, dir, c) {
				p.unsure = true // two util.py: which one the import means depends on sys.path
				return ""
			}
		}
		if base != "" {
			p.unsure = true // a relative import of a module the project does not have
		}
	case "js":
		if !strings.HasPrefix(mod, ".") {
			return "" // a package from node_modules
		}
		p1 := path.Join(dir, mod)
		cs := []string{p1, p1 + ".js", p1 + ".mjs", p1 + ".cjs", p1 + ".jsx", p1 + ".ts", p1 + ".tsx", p1 + ".mts", p1 + ".cts",
			p1 + "/index.js", p1 + "/index.jsx", p1 + "/index.ts", p1 + "/index.tsx"}
		if ext := path.Ext(p1); ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs" {
			// TypeScript imports the file it compiles to: './util.js' is util.ts.
			s := strings.TrimSuffix(p1, ext)
			cs = append(cs, s+strings.NewReplacer(".js", ".ts", ".jsx", ".tsx", ".mjs", ".mts", ".cjs", ".cts").Replace(ext))
			if ext == ".js" {
				cs = append(cs, s+".tsx")
			}
		}
		for _, c := range cs {
			if f := p.byPath(c); f != "" {
				return f
			}
		}
		p.unsure = true // a relative module the project does not have
	}
	return ""
}

// byPath returns the indexed file at exactly this path.
func (p *Project) byPath(s string) string { return p.byClean[path.Clean(s)] }

// unique returns the one indexed file whose path ends with s.
// pyBeside reports whether a file ending with module path s sits in dir, the
// importing file's own directory (on sys.path when that file runs as a script).
// The importing file itself does not count when dir is a package (has
// __init__.py): a package's module is not run as a script, and its absolute
// import of its own name (django/utils/html.py: import html) is the standard
// library's, never itself. Outside a package it counts: run as a script, the
// file would import itself.
func (p *Project) pyBeside(from, dir, s string) bool {
	return p.pyBesideOther(from, dir, s, "")
}

// pyBesideOther is pyBeside for a file other than top: with lib/helpers.py the
// only top-level one and app/helpers.py beside app/views.py, import helpers
// may mean either (app/ on sys.path when views.py runs as a script).
func (p *Project) pyBesideOther(from, dir, s, top string) bool {
	in := path.Clean(path.Join(dir, path.Dir(s)))
	pkg := p.byPath(path.Join(dir, "__init__.py")) != ""
	return slices.ContainsFunc(p.bySuffix[path.Clean(s)], func(f string) bool {
		return f != top && path.Dir(f) == in && !(pkg && f == path.Clean(filepath.ToSlash(from)))
	})
}

// pyTop returns the files ending with module path s that an absolute import
// can mean: not inside a package (a directory with __init__.py), whose module
// is imported by its package's name. So with django/utils/json.py and
// django/core/serializers/json.py, import json from a file elsewhere means
// neither (the standard library's): no file, and no doubt about which. One
// beside the importing file may still be loaded, when that file runs as a
// script (pyBeside): that stays unsure.
func (p *Project) pyTop(s string) []string {
	var out []string
	for _, f := range p.bySuffix[path.Clean(s)] {
		prefix := strings.TrimSuffix(strings.TrimSuffix(f, path.Clean(s)), "/")
		if prefix == "" || p.byPath(path.Join(prefix, "__init__.py")) == "" {
			out = append(out, f)
		}
	}
	return out
}

func (p *Project) unique(s string) string {
	if c := p.bySuffix[path.Clean(s)]; len(c) == 1 {
		return c[0]
	}
	return ""
}

// ---- index cache ----

type indexCache struct {
	Version string                `json:"v"`
	Files   map[string]*fileIndex `json:"files"`
}

// indexKey names what a file's index depends on besides its content: the
// index format, the engine's build (the code that reads files into an index),
// the route models (Routes) and the limits (Limited). A cache written under
// another key is not used.
func (e *Engine) indexKey() string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	enc.Encode(engineBuild())
	enc.Encode(e.Limits)
	for _, lang := range slices.Sorted(maps.Keys(e.byLang)) {
		for _, r := range e.byLang[lang] {
			enc.Encode([]any{r.rule.ID, r.rule.Sinks, r.rule.Text, r.rule.Receivers}) // fileIndex.Sinks, fileIndex.Named
		}
	}
	for _, lang := range slices.Sorted(maps.Keys(e.routes)) {
		for _, c := range e.routes[lang] {
			enc.Encode(c.r)
		}
	}
	return indexVersion + "-" + hex.EncodeToString(h.Sum(nil))
}

// engineBuild names the engine's code: the version of its module in the
// binary (a release), or for a build from a checkout its commit and whether
// it had changes, and then also the binary's size and time, which change with
// any rebuild of changed code.
var engineBuild = sync.OnceValue(func() string {
	const mod = "github.com/nt-neil/shentu"
	var parts []string
	if bi, ok := debug.ReadBuildInfo(); ok {
		if bi.Main.Path == mod {
			parts = append(parts, bi.Main.Version)
		}
		for _, d := range bi.Deps {
			if d.Path == mod {
				parts = append(parts, d.Version)
				if d.Replace != nil {
					parts = append(parts, d.Replace.Path, d.Replace.Version)
				}
			}
		}
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" || s.Key == "vcs.modified" {
				parts = append(parts, s.Value)
			}
		}
	}
	if len(parts) == 0 || slices.Contains(parts, "(devel)") || slices.Contains(parts, "true") || slices.Contains(parts, "") {
		if exe, err := os.Executable(); err == nil {
			if info, err := os.Stat(exe); err == nil {
				parts = append(parts, fmt.Sprint(info.Size(), info.ModTime().UnixNano()))
			}
		}
	}
	return strings.Join(parts, " ")
})

func loadIndexCache(name, key string) map[string]*fileIndex {
	if name == "" {
		return nil
	}
	b, err := os.ReadFile(name)
	if err != nil {
		return nil
	}
	var c indexCache
	if json.Unmarshal(b, &c) != nil || c.Version != key {
		return nil
	}
	return c.Files
}

// saveIndexCache writes the index with mode 0600 (it names the application's
// files and functions), replacing the old one in one step.
func saveIndexCache(name, key string, files map[string]*fileIndex) {
	if name == "" {
		return
	}
	b, err := json.Marshal(indexCache{Version: key, Files: files})
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(name), ".codeindex-")
	if err != nil {
		return
	}
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return
	}
	if tmp.Close() != nil {
		return
	}
	ok = os.Rename(tmp.Name(), name) == nil
}

// stubBody reports whether a function's body adds nothing to follow: empty, or
// one return of a constant (WordPress's noop.php: function is_admin() { return
// true; }), so that among files declaring the function the one with a body is
// followed (preferred).
func stubBody(body []*stmt) bool {
	if len(body) == 0 {
		return true
	}
	if len(body) != 1 || len(body[0].body) > 0 {
		return false
	}
	t := body[0].toks
	if len(t) > 0 && t[len(t)-1].op(";") {
		t = t[:len(t)-1]
	}
	if len(t) == 1 && t[0].word("return") {
		return true
	}
	if len(t) != 2 || !t[0].word("return") {
		return false
	}
	v := t[1]
	return v.Kind == Num || v.Kind == Str && len(v.Parts) == 0 || v.Kind == Ident && (strings.EqualFold(v.Text, "true") || strings.EqualFold(v.Text, "false") || strings.EqualFold(v.Text, "null"))
}
