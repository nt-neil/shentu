package engine

import (
	"errors"
	"time"
)

// Kind is the kind of a token.
type Kind uint8

const (
	Ident   Kind = iota // names and keywords
	Var                 // PHP variable, with its "$"
	Num                 // number literal
	Str                 // string literal (also PHP backtick commands and JS regex literals)
	Op                  // punctuation and operators
	Newline             // Python: end of a logical line
	Indent              // Python: the block gets deeper
	Dedent              // Python: the block ends
	Func                // a function literal the parser took out of an expression
)

// Token flags.
const (
	FlagOpen      uint16 = 1 << iota // the string or comment has no end (only accepted in rule patterns)
	FlagShell                        // PHP `command`
	FlagRegex                        // JS /regex/
	FlagNL                           // first token on its line (JS statement ends)
	FlagMultiline                    // JS /regex/m: ^ and $ match at every line
	FlagModule                       // JS: a Node core module (fs, child_process, vm) after normalizeModules
	FlagFold                         // in a PHP pattern: a function or method name, which PHP matches in any case (SYSTEM( is system()
	FlagQualified                    // PHP \ right after a name, as in A\file or namespace\file: a qualified name goes on
	flagCtxShift  = 8                // PHP echo or print after inline HTML: bits 8-10 hold the HTML context it writes into (htmlctx.go)
)

// flagStrClosed marks a PHP echo or print in a quoted string of a <script> body
// that the text after its block closes on the line (htmlctx.go).
const flagStrClosed uint16 = 1 << 11

// flagPHPSingle marks a PHP '...' string, whose only escapes are \\ and \';
// flagPHPNowdoc a nowdoc, which has none. Other PHP strings ("...", heredoc)
// have the double-quoted escapes. Their Text keeps the escapes as written.
const (
	flagPHPSingle uint16 = 1 << 12
	flagPHPNowdoc uint16 = 1 << 13
)

// Token is one lexical unit. Comments are dropped. A string literal keeps its raw
// content in Text (between the quotes, escapes untouched); its interpolations
// ("$x", "{$x}", f"{x}", `${x}`) are lexed as code into Parts.
type Token struct {
	Kind  Kind
	Flags uint16
	Line  int
	Text  string
	Parts []Part
	Fn    int // Func: index into the statement's function literals
}

// Part is an interpolation inside a string literal: Off is its byte offset in the
// string's Text, Toks the code it holds.
type Part struct {
	Off  int
	Toks []Token
}

func (t Token) is(kind Kind, text string) bool { return t.Kind == kind && t.Text == text }
func (t Token) op(text string) bool            { return t.Kind == Op && t.Text == text }
func (t Token) word(text string) bool          { return t.Kind == Ident && t.Text == text }

// Limits bound the work done on one file, so a huge or hostile file cannot stall a scan.
type Limits struct {
	MaxTokens int           // tokens per file, counting those inside string interpolations
	MaxWork   int           // lexing, parsing and analysis of one file, all rules together, in units of work (tokens scanned): where it cuts depends on the file only (CutWork)
	MaxTime   time.Duration // a safety net for what work does not count, well past the time MaxWork takes on an ordinary machine (CutClock)
	// MaxCallWork caps the work of following one rule's calls in one file
	// (tokens read, summaries included). Unlike MaxTime it does not depend on how
	// busy the machine is, so the same code gives the same result every time;
	// and being per rule, more rules do not leave each one less. In a project
	// following calls across files is capped as well (ProjectOptions.MaxWork).
	MaxCallWork int
}

// DefaultLimits suit ordinary application files; the caller also caps file size.
// MaxCallWork is about a second of one rule's work on a busy machine (~10M units
// a second). MaxWork was set at low load against the 3 seconds MaxTime was:
// every E7 and cvebench file whose first pass took under them did under 55M.
var DefaultLimits = Limits{MaxTokens: 300_000, MaxWork: 60_000_000, MaxTime: 30 * time.Second, MaxCallWork: 10_000_000}

// ErrLimit means a file hit Limits (tokens, time or nesting) and was only partly
// analysed; what was found is still returned.
var ErrLimit = errors.New("engine: file too large, too slow or too deeply nested to analyse")

// ErrPartial means a string or comment runs to the end of the file without being
// closed, so the code after its start was read as text and not analysed.
// ErrCalls means the file was checked function by function to the end, but
// following its calls into other functions or files was cut short by a limit:
// what calls would have added may be missing.
var ErrCalls = errors.New("engine: calls were not followed to the end; the file was checked function by function")

var ErrPartial = errors.New("engine: unterminated string or comment, rest of the file not analysed")

// ErrMinified comes joined with ErrLimit or ErrPartial when a JavaScript file
// that stopped early is minified or bundled (see Minified): generated code, not
// the application's own.
var ErrMinified = errors.New("engine: minified JavaScript")

const maxNest = 24 // interpolation and block nesting; deeper code is read flat or skipped

type budget struct {
	tokens   int
	maxTok   int
	deadline time.Time
	work     int             // units of work done: tokens scanned by the parser and the analysis
	next     int             // work at which the clock is read again
	hit      bool            // over tokens, work or time: stop
	maxWork  int             // work cap (0: none)
	workCut  Cut             // the cause maxWork stands for: CutWork for a file, CutCallWork (the default) for a rule's calls
	sumWork  int             // the work cap of each summary, worked out in a budget of its own (own)
	charged  map[string]bool // summaries whose cost this budget paid, by file and key (used)
	paid     int             // the work those costs came to
	timeHit  bool            // hit because time ran out: the result depends on the machine
	limited  bool            // something was skipped (nesting too deep): keep going, report ErrLimit
	limits   int             // how many times limited was set, so a caller can tell whether one stretch of work set it (ScanCallsPart's Complete)
	unsure   int             // calls resolved to a function whose name may hold another (boundOnce): no cut, but not Complete
	deep     Cut             // why limited, when a caller said (tooDeepFor); none: nesting
	partial  bool            // an unterminated string or comment swallowed the rest of the file
}

func newBudget(l Limits) *budget {
	if l.MaxTokens <= 0 {
		l.MaxTokens = DefaultLimits.MaxTokens
	}
	if l.MaxTime <= 0 {
		l.MaxTime = DefaultLimits.MaxTime
	}
	if l.MaxWork <= 0 {
		l.MaxWork = DefaultLimits.MaxWork
	}
	return &budget{maxTok: l.MaxTokens, maxWork: l.MaxWork, workCut: CutWork, deadline: time.Now().Add(l.MaxTime)}
}

// token counts one token; false once the cap is hit.
func (b *budget) token() bool {
	if b == nil {
		return true
	}
	b.tokens++
	if b.tokens > b.maxTok {
		b.hit = true
	}
	return !b.hit
}

func (b *budget) hitLimit() bool { return b != nil && b.hit }

// charge accounts for n units of work (one per token scanned) and reads the clock
// every few thousand units; false once time is up.
func (b *budget) charge(n int) bool {
	if b == nil {
		return true
	}
	if b.hit {
		return false
	}
	b.work += n
	if b.maxWork > 0 && b.work > b.maxWork {
		b.hit = true
		return false
	}
	if b.work >= b.next {
		b.next = b.work + 4096
		if time.Now().After(b.deadline) {
			b.hit, b.timeHit = true, true
		}
	}
	return !b.hit
}

// step is one unit of work in a parser or analysis loop.
func (b *budget) step() bool { return b.charge(1) }

// tooDeep records that nesting was cut short (read flat or skipped).
func (b *budget) tooDeep() {
	if b != nil {
		b.limited = true
		b.limits++
	}
}

// notSure records a call whose callee is not surely the function followed
// (boundOnce): the result stands, but it proves no check (CallsPart.Complete).
func (b *budget) notSure() {
	if b != nil {
		b.unsure++
	}
}

// tooDeepFor is tooDeep with the cause (cut.go), for a cap other than nesting.
func (b *budget) tooDeepFor(c Cut) {
	if b != nil {
		b.limited = true
		b.limits++
		b.deep |= c
	}
}

func (b *budget) unterminated() {
	if b != nil {
		b.partial = true
	}
}

// scanner is the cursor shared by the three lexers.
type scanner struct {
	src   string
	pos   int
	line  int
	nl    bool // next token starts a line
	toks  []Token
	b     *budget
	depth int // interpolation nesting

	ctl        []bool // JS: for each open "(", whether it starts an if/while/for header
	afterCtl   bool   // JS: the last ")" closed such a header
	ts         bool   // TypeScript: "x!" is a postfix operator
	jsx        bool   // .jsx, .tsx: follow JSX elements, so "</Name" closes one
	jsxStack   []byte // JSX: open tags, children and braces (see jsxOp)
	jsxClosing bool   // JSX: inside "</...>"
	jsxLost    bool   // JSX: nesting too deep to follow: plain JavaScript from here

	hs      htmlScan // PHP: the inline HTML read so far, and the literal text echo wrote (htmlctx.go)
	htmlCtx uint8    // PHP: 1 + the context the current code block writes into, 0 outside one
	inEcho  bool     // PHP: in an echo or print statement
	echoPar int      // PHP: brackets open in it
	strEcho []int    // PHP: the echo and print tokens of the current block written into a quoted string of a <script> body
	strBad  bool     // PHP: literal text the block wrote holds a quote, a backslash or a line break
}

func (s *scanner) peek(off int) byte {
	if s.pos+off < len(s.src) {
		return s.src[s.pos+off]
	}
	return 0
}

func (s *scanner) has(prefix string) bool {
	return len(s.src)-s.pos >= len(prefix) && s.src[s.pos:s.pos+len(prefix)] == prefix
}

func (s *scanner) emit(t Token) bool {
	if s.nl {
		t.Flags |= FlagNL
		s.nl = false
	}
	if s.htmlCtx != 0 {
		s.echoText(&t)
	}
	s.toks = append(s.toks, t)
	return s.b.token()
}

// advance moves over n bytes, counting newlines.
func (s *scanner) advance(n int) {
	end := s.pos + n
	if end > len(s.src) {
		end = len(s.src)
	}
	for ; s.pos < end; s.pos++ {
		if s.src[s.pos] == '\n' {
			s.line++
		}
	}
}

// skipLine moves to the newline ending the line (not past it).
func (s *scanner) skipLine() {
	for s.pos < len(s.src) && s.src[s.pos] != '\n' {
		s.pos++
	}
}

// skipBlockComment moves past "*/", or to the end when there is none.
func (s *scanner) skipBlockComment() {
	s.advance(2)
	for s.pos < len(s.src) {
		if s.has("*/") {
			s.pos += 2
			return
		}
		s.advance(1)
	}
	s.b.unterminated()
}

func isIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func isIdentChar(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// ident reads a name made of identifier characters (plus extra bytes such as '$' in JS).
func (s *scanner) ident(extra string) string {
	start := s.pos
	for s.pos < len(s.src) {
		c := s.src[s.pos]
		if !isIdentChar(c) && !containsByte(extra, c) {
			break
		}
		s.pos++
	}
	return s.src[start:s.pos]
}

// number reads a numeric literal loosely: identifier characters and '.', plus a
// sign after an exponent.
func (s *scanner) number() string {
	start := s.pos
	hex := s.has("0x") || s.has("0X")
	for s.pos < len(s.src) {
		c := s.src[s.pos]
		switch {
		case isIdentChar(c), c == '.' && isDigit(s.peek(1)):
		case (c == '+' || c == '-') && !hex && s.pos > start && (s.src[s.pos-1] == 'e' || s.src[s.pos-1] == 'E'):
		default:
			return s.src[start:s.pos]
		}
		s.pos++
	}
	return s.src[start:s.pos]
}

// operator reads the longest operator from ops (sorted longest first), or one byte.
func (s *scanner) operator(ops []string) string {
	for _, o := range ops {
		if s.has(o) {
			s.pos += len(o)
			return o
		}
	}
	s.pos++
	return s.src[s.pos-1 : s.pos]
}

func containsByte(set string, c byte) bool {
	for i := 0; i < len(set); i++ {
		if set[i] == c {
			return true
		}
	}
	return false
}
