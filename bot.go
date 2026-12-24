package main

// shentu bot: talk to Shentu from Telegram.
//
// Pairing is the security boundary, so it has several independent locks:
//   - only root on the server can start it (`shentu bot pair` writes the code);
//   - the code is 8 random characters, valid for 10 minutes, single use, and void
//     after 5 wrong tries; only its SHA-256 is stored;
//   - a correct code only creates a pending request: root must still approve it
//     with y on the server terminal, so a leaked code alone is not enough;
//   - one Telegram user in one private chat; groups, forwards and bots are ignored;
//   - strangers get no reply at all, and every pairing change is notified.
// Control tools are off unless [bot] allow_control = true, and each one then needs
// a ✅ press from the paired user on that exact request within 5 minutes.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/nt-neil/shentu/internal/netfail"
	"github.com/nt-neil/shentu/internal/osutil"
	"github.com/nt-neil/shentu/tools"
)

var telegramBotAPI = "https://api.telegram.org" // replaced in tests

const (
	pairCodeTTL     = 10 * time.Minute
	pairMaxTries    = 5
	confirmTimeout  = 5 * time.Minute
	maxCodeFails    = 5
	botHistoryLimit = 20
)

type pendingPair struct {
	ChatID   int64     `json:"chat_id"`
	UserID   int64     `json:"user_id"`
	UserName string    `json:"user_name"`
	At       time.Time `json:"at"`
}

type botState struct {
	ChatID      int64        `json:"chat_id,omitempty"`
	UserID      int64        `json:"user_id,omitempty"`
	UserName    string       `json:"user_name,omitempty"`
	PairedAt    time.Time    `json:"paired_at,omitempty"`
	CodeHash    string       `json:"code_hash,omitempty"`
	CodeExpires time.Time    `json:"code_expires,omitempty"`
	CodeTries   int          `json:"code_tries,omitempty"`
	Pending     *pendingPair `json:"pending,omitempty"`
	Offset      int64        `json:"offset,omitempty"`
	OffsetBot   string       `json:"offset_bot,omitempty"` // the bot (id) Offset is of: each counts its own updates

	Levels     [4]int                  `json:"levels"`                // what the service last ran with
	TOTPSecret string                  `json:"totp_secret,omitempty"` // confirm = 2
	TOTPLast   uint64                  `json:"totp_last,omitempty"`   // last time step used, never accepted again
	CodeFails  int                     `json:"code_fails,omitempty"`  // wrong codes since the last right one; 5 pause the bot
	Action     *pendingAction          `json:"action,omitempty"`      // confirm = 1: waiting for `shentu bot approve`
	Paused     string                  `json:"paused,omitempty"`      // why the bot stopped (lockdown, token leak)
	ToDelete   []sentMsg               `json:"to_delete,omitempty"`   // answers = 1..3: deleted after 24h
	Day        string                  `json:"day,omitempty"`         // protection = 1: answers counted per day
	DayCount   int                     `json:"day_count,omitempty"`
	CanAct     bool                    `json:"can_act,omitempty"`  // the service, as it last started, may change the firewall (interaction >= 3, CAP_NET_ADMIN)
	Buttons    map[string]*buttonSet   `json:"buttons,omitempty"`  // proposal buttons offered, by dispatch id
	Feedback   map[string]*feedbackSet `json:"feedback,omitempty"` // feedback buttons offered, by dispatch id
}

// unpair forgets the paired account, any pairing under way, its one-time
// code app and an action waiting for approval.
func (s *botState) unpair() {
	s.ChatID, s.UserID, s.UserName, s.Pending, s.CodeHash = 0, 0, "", nil, ""
	s.TOTPSecret, s.TOTPLast, s.Action = "", 0, nil
}

// botOffFile holds when Shentu itself last removed the pairing
// (unpairNotTelegram). Not in bot.json: a bot of an older version that still
// runs after an update writes that file again without fields it does not know.
const botOffFile = "bot-off-at"

type pendingAction struct {
	Nonce    string    `json:"nonce"`
	Tool     string    `json:"tool"`
	Preview  string    `json:"preview"`
	At       time.Time `json:"at"`
	Expires  time.Time `json:"expires"`
	Decided  bool      `json:"decided"`
	Approved bool      `json:"approved"`
}

type sentMsg struct {
	Chat int64     `json:"chat"`
	ID   int64     `json:"id"`
	At   time.Time `json:"at"`
}

// withBotState loads bot.json under an exclusive lock, lets fn change it and saves it.
// The bot service and `shentu bot pair` both write the file.
func withBotState(dir string, fn func(*botState) error) error {
	if err := ensureStateDir(dir); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, "bot.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := osutil.Lock(lock); err != nil {
		return err
	}
	defer osutil.Unlock(lock)
	st := &botState{}
	p := filepath.Join(dir, "bot.json")
	if b, err := os.ReadFile(p); err == nil {
		json.Unmarshal(b, st)
	}
	if err := fn(st); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

func hashCode(code string) string {
	h := sha256.Sum256([]byte(strings.ToUpper(strings.TrimSpace(code))))
	return hex.EncodeToString(h[:])
}

func newPairCode() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // no 0/O, 1/I
	b := make([]byte, 8)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			panic(err)
		}
		b[i] = alphabet[n.Int64()]
	}
	return string(b)
}

func botToken(cfg *Config) string {
	if cfg.Bot.TelegramToken != "" {
		return cfg.Bot.TelegramToken
	}
	// Fall back to the bot of a telegram:// notify URL.
	if u, err := url.Parse(cfg.Notify.URL); err == nil && u.Scheme == "telegram" {
		t := u.User.Username()
		if pw, ok := u.User.Password(); ok {
			t += ":" + pw
		}
		return t
	}
	return ""
}

// respawned: what runs the bot's service there starts it again also after it
// ended without an error (daemon(8); cron; OpenRC's supervise-daemon:
// systemd_linux.go). systemd, launchd and Windows do not.
var respawned = runtime.GOOS == "freebsd" || runtime.GOOS == "openbsd"

// respawnCheck is how often a bot that waits there reads the settings.
var respawnCheck = 30 * time.Second

// unpairNotTelegram removes the bot's pairing where the settings say for
// certain that the channel is not Telegram and that the bot has no token of
// its own; in doubt (kind "" and an error) nothing is changed. The bot does
// this when it starts, and every patrol.
func unpairNotTelegram(cfg *Config, actor string) (kind, who string, err error) {
	if kind, err = channelNotTelegram(configPath(), cfg.StateDir); err != nil {
		return "", "", err
	}
	var st botState // read without its lock: most often there is nothing to do
	if b, err := os.ReadFile(filepath.Join(cfg.StateDir, "bot.json")); err != nil {
		return "", "", err
	} else if json.Unmarshal(b, &st) == nil && st.UserID == 0 && st.ChatID == 0 && st.Pending == nil && st.CodeHash == "" {
		return kind, "", nil
	}
	why := "the notification channel is " + kind + ", not Telegram, and [bot] telegram_token is not set"
	fmt.Println("shentu " + actor + ": " + why + ". Removing the paired account.")
	who, err = unpairBot(cfg, actor)
	if err == nil && who != "" {
		if werr := os.WriteFile(filepath.Join(cfg.StateDir, botOffFile), []byte(time.Now().Format(time.RFC3339)), 0o600); werr != nil {
			fmt.Fprintln(os.Stderr, "shentu "+actor+": the daily report will not say so:", werr)
			newAuditLog(cfg.StateDir).write(logEntry{Actor: actor, Tool: "bot_off", Args: "the notice for the daily report", Error: "the daily report will not say so: " + werr.Error()})
		}
	}
	e := logEntry{Actor: actor, Tool: "bot_off", Args: why, OK: err == nil}
	if err != nil {
		e.Error = err.Error()
		err = fmt.Errorf("could not remove the paired account: %w; run: %s", err, botUnpairCmd(cfg))
	} else if who != "" {
		fmt.Println("shentu " + actor + ": removed the paired account " + who + ".")
	}
	newAuditLog(cfg.StateDir).write(e)
	return kind, who, err
}

// botUnpairCmd is the command that removes the pairing when Shentu could not.
// Where the services' account writes bot.json, service install first gives it
// back the files it cannot write: typed by root, bot unpair runs as it too.
func botUnpairCmd(cfg *Config) string {
	unpair := asAdmin("shentu bot unpair")
	if cfg != nil && servicesOwn(cfg.StateDir) {
		return asAdmin("shentu service install") + " && " + unpair
	}
	return unpair
}

// botUnpairFailedSection says in the daily report that it could not.
func botUnpairFailedSection(cfg *Config, err error) string {
	why, unpair := cutLine(mask(err.Error())), botUnpairCmd(cfg)
	if stop := botStopCmd(); stop != "" {
		return fmt.Sprintf(dt(isZh(cfg), "bot_unpair_failed"), why, stop, unpair)
	}
	return fmt.Sprintf(dt(isZh(cfg), "bot_unpair_failed_own"), why, unpair)
}

// botUnpairedSection says in the daily report that the pairing was removed
// in the last day.
func botUnpairedSection(cfg *Config, now time.Time) string {
	var st botState
	if b, err := os.ReadFile(filepath.Join(cfg.StateDir, "bot.json")); err != nil || json.Unmarshal(b, &st) != nil || st.UserID != 0 {
		return ""
	}
	b, _ := os.ReadFile(filepath.Join(cfg.StateDir, botOffFile))
	if at, err := time.Parse(time.RFC3339, string(b)); err != nil || now.Sub(at) > 25*time.Hour {
		return ""
	}
	stop := botStopCmd()
	if stop == "" {
		return dt(isZh(cfg), "bot_unpaired_own")
	}
	return fmt.Sprintf(dt(isZh(cfg), "bot_unpaired"), stop)
}

// botWithoutToken ends a bot that has no token: without an error, so that it
// is not started again, where it is certain that it is to have none.
func botWithoutToken(ctx context.Context, cfg *Config) error {
	noToken := errors.New("no Telegram bot token: set [bot] telegram_token or a telegram:// notify url")
	if _, err := os.Lstat(filepath.Join(cfg.StateDir, "bot.json")); errors.Is(err, fs.ErrNotExist) {
		return noToken // no bot ran here
	}
	if _, _, err := unpairNotTelegram(cfg, "bot"); err != nil {
		return fmt.Errorf("%w (%v)", noToken, err)
	}
	fmt.Println("shentu bot: stopped. To use it again, choose Telegram in: " + asAdmin("shentu setup"))
	for respawned { // ending would start it again: wait until the settings change instead
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(respawnCheck):
		}
		// Not loadConfig: this process keeps the variables it started with.
		// The next one reads them anew.
		if _, err := channelNotTelegram(configPath(), cfg.StateDir); err != nil {
			return nil
		}
	}
	return nil
}

// channelNotTelegram names the notification channel ("none" without one), or
// says why it is not certain that it is not Telegram and that the bot has no
// token of its own. Everything is read from the files now: a service may
// have loaded its settings long ago. A ${VAR} counts only when the env file
// and this process have the same value for it.
func channelNotTelegram(path, stateDir string) (string, error) {
	if load, err := trustConfig(path); err != nil {
		return "", err
	} else if !load {
		return "", errors.New("the configuration is not read")
	}
	var f struct {
		StateDir *string `toml:"state_dir"`
		Notify   struct {
			URL *string `toml:"url"`
		} `toml:"notify"`
		Bot struct {
			TelegramToken *string `toml:"telegram_token"`
		} `toml:"bot"`
	}
	dir := filepath.Dir(path)
	read := false
	for _, p := range append([]string{path}, setupFiles(dir)...) {
		b, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			_, err = toml.Decode(string(b), &f)
		}
		if err != nil {
			return "", fmt.Errorf("cannot read %s: %w", p, err)
		}
		read = true
	}
	if !read {
		return "", errors.New("no configuration file at " + path)
	}
	inFile := map[string]string{}
	b, err := os.ReadFile(filepath.Join(dir, "env"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	for _, l := range envLines(string(b)) {
		if v, ok := inFile[l[0]]; ok && v != l[1] {
			return "", errors.New("the env file sets " + l[0] + " twice")
		}
		inFile[l[0]] = l[1]
	}
	expand := func(what, s string) (string, error) {
		for _, m := range envRef.FindAllStringSubmatch(s, -1) {
			if v := inFile[m[1]]; v == "" {
				return "", errors.New(what + " uses " + m[1] + ", which is not set in the env file")
			} else if v != os.Getenv(m[1]) {
				return "", errors.New(what + " uses " + m[1] + ", which changed in the env file since this program started")
			}
		}
		return expandEnv(s), nil
	}
	// The pairing is in the state folder of these settings, not of older ones.
	def := &Config{StateDir: "/var/lib/shentu"}
	osDefaults(def)
	if f.StateDir != nil {
		if def.StateDir, err = expand("state_dir", *f.StateDir); err != nil {
			return "", err
		}
	}
	if def.StateDir != stateDir {
		return "", errors.New("state_dir changed since this program started")
	}
	if f.Bot.TelegramToken != nil {
		return "", errors.New("[bot] telegram_token is there")
	}
	if f.Notify.URL == nil || *f.Notify.URL == "" {
		return "none", nil
	}
	now, err := expand("[notify] url", *f.Notify.URL)
	if err != nil {
		return "", err
	}
	if u, err := url.Parse(now); err == nil {
		switch u.Scheme {
		case "ntfy", "http", "https":
			return u.Scheme, nil
		}
	}
	return "", errors.New("[notify] url is Telegram's, or not one Shentu knows")
}

// botCommand runs `shentu bot`, `shentu bot pair`, `shentu bot unpair` or `shentu bot status`.
func botCommand(ctx context.Context, cfg *Config, env *tools.Env, args []string) error {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	if sub != "" && !privileged() {
		return privilegeError("bot " + sub)
	}
	audit := newAuditLog(cfg.StateDir)
	switch sub {
	case "":
		token := botToken(cfg)
		if token == "" {
			return botWithoutToken(ctx, cfg)
		}
		b := &bot{cfg: cfg, env: env, token: token, api: telegramBotAPI, hc: &http.Client{Timeout: 70 * time.Second}, log: audit, archive: newDispatchStore(cfg)}
		return b.run(ctx)
	case "pair":
		return botPair(ctx, cfg, env, audit, bufio.NewReader(os.Stdin), os.Stdout)
	case "unpair":
		var who string
		err := withBotState(cfg.StateDir, func(s *botState) error {
			who = fmt.Sprintf("%s (id %d)", s.UserName, s.UserID)
			s.unpair()
			return nil
		})
		if err != nil {
			return err
		}
		audit.write(logEntry{Actor: "bot", Tool: "bot_unpair", Args: who, OK: true})
		tools.Notify(ctx, env, nt(isZh(cfg), "unpaired_title"), fmt.Sprintf(nt(isZh(cfg), "unpaired_body"), who), "warning")
		fmt.Println("Unpaired. The bot now ignores everyone until you pair again.")
		return nil
	case "status":
		return withBotState(cfg.StateDir, func(s *botState) error {
			if s.UserID == 0 {
				fmt.Println("Not paired.")
			} else {
				fmt.Printf("Paired with %s (user id %d) since %s.\n", s.UserName, s.UserID, s.PairedAt.Format(time.RFC3339))
			}
			if s.Paused != "" {
				fmt.Println("Paused:", s.Paused, onServer("(resume with: sudo shentu bot resume)"))
			}
			fmt.Print(describeLevels(botLevels(cfg), false))
			if cfg.Bot.Confirm == 2 && s.TOTPSecret == "" {
				fmt.Println(onServer("No one-time code app enrolled yet: sudo shentu bot totp"))
			}
			return nil
		})
	case "approve":
		return botApprove(cfg, bufio.NewReader(os.Stdin), os.Stdout)
	case "pair-confirmed": // setup's, as the services' account: who it is comes on stdin
		var p confirmedPair
		if err := json.NewDecoder(io.LimitReader(os.Stdin, 64<<10)).Decode(&p); err != nil || p.Chat == 0 {
			return errors.New("shentu bot pair-confirmed is run by shentu setup; to pair, run shentu bot pair")
		}
		return pairConfirmed(cfg, p)
	case "unpair-setup": // setup's, as the services' account: whose pairing it was goes to stdout
		who, err := unpairBot(cfg, "setup")
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(who)
	case "totp":
		return botTOTP(cfg, bufio.NewReader(os.Stdin), os.Stdout)
	case "resume":
		err := withBotState(cfg.StateDir, func(s *botState) error { s.Paused, s.CodeFails = "", 0; return nil })
		if err == nil {
			audit.write(logEntry{Actor: "bot", Tool: "bot_resume", OK: true})
			fmt.Println("Resumed. " + botRestartHint)
		}
		return err
	}
	return errors.New("usage: shentu bot [pair|unpair|status|approve|totp|resume]")
}

// confirmedPair is the Telegram user setup paired: they sent its code and
// the administrator said it is them.
type confirmedPair struct {
	Chat int64  `json:"chat"`
	Who  string `json:"who"`
}

func pairConfirmed(cfg *Config, p confirmedPair) error {
	err := withBotState(cfg.StateDir, func(s *botState) error {
		s.ChatID, s.UserID, s.UserName, s.PairedAt, s.Pending, s.CodeHash, s.Paused = p.Chat, p.Chat, p.Who, time.Now(), nil, "", ""
		return nil
	})
	if err != nil {
		return err
	}
	newAuditLog(cfg.StateDir).write(logEntry{Actor: "setup", Tool: "bot_pair", Args: fmt.Sprintf("%s (id %d)", p.Who, p.Chat), Confirmed: true, OK: true})
	return nil
}

// botPair writes a new code, waits for the bot service to receive it, then asks root.
func botPair(ctx context.Context, cfg *Config, env *tools.Env, audit *auditLog, in *bufio.Reader, out io.Writer) error {
	code := newPairCode()
	err := withBotState(cfg.StateDir, func(s *botState) error {
		s.CodeHash, s.CodeExpires, s.CodeTries, s.Pending = hashCode(code), time.Now().Add(pairCodeTTL), 0, nil
		return nil
	})
	if err != nil {
		return err
	}
	audit.write(logEntry{Actor: "bot", Tool: "bot_pair_code", OK: true})
	fmt.Fprintf(out, "In a private chat with your bot, send within 10 minutes:\n\n    /pair %s\n\n%s. Waiting…\n", code, botRunningHint)
	deadline := time.Now().Add(pairCodeTTL)
	for time.Now().Before(deadline) {
		var p *pendingPair
		withBotState(cfg.StateDir, func(s *botState) error { p = s.Pending; return nil })
		if p != nil {
			fmt.Fprintf(out, "\nTelegram user %q (user id %d) wants to pair. Allow? [y/N] ", p.UserName, p.UserID)
			line, _ := in.ReadString('\n')
			ok, noApp := answeredYes(line), false
			withBotState(cfg.StateDir, func(s *botState) error {
				if ok && s.Pending != nil && s.Pending.UserID == p.UserID {
					if p.UserID != s.UserID { // another account sets up its own code app
						s.unpair()
					}
					s.ChatID, s.UserID, s.UserName, s.PairedAt = p.ChatID, p.UserID, p.UserName, time.Now()
				}
				s.Pending, s.CodeHash = nil, ""
				noApp = s.TOTPSecret == ""
				return nil
			})
			who := fmt.Sprintf("%s (id %d)", p.UserName, p.UserID)
			if !ok {
				audit.write(logEntry{Actor: "bot", Tool: "bot_pair", Args: who, Error: "declined on the server"})
				fmt.Fprintln(out, "Declined. Run `shentu bot pair` again for a new code.")
				return nil
			}
			audit.write(logEntry{Actor: "bot", Tool: "bot_pair", Args: who, Confirmed: true, OK: true})
			tools.Notify(ctx, env, nt(isZh(cfg), "paired_title"), fmt.Sprintf(nt(isZh(cfg), "paired_body"), who), "warning")
			fmt.Fprintln(out, "Paired.")
			if noApp && cfg.Bot.Interaction >= 3 && cfg.Bot.Confirm == 2 {
				fmt.Fprintln(out, "Now set up the one-time code app: "+asAdmin("shentu bot totp")+". Until then actions are refused.")
			}
			// Tell the user in Telegram too; their last message there was "code accepted".
			if token := botToken(cfg); token != "" {
				b := &bot{cfg: cfg, token: token, api: telegramBotAPI, hc: &http.Client{Timeout: 30 * time.Second}}
				b.send(ctx, p.ChatID, welcome(botLevels(cfg), b.zh()), nil)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	withBotState(cfg.StateDir, func(s *botState) error { s.CodeHash = ""; return nil })
	return errors.New("no pairing request within 10 minutes; the code has expired")
}

// --- Telegram ---

type tgUser struct {
	ID       int64  `json:"id"`
	IsBot    bool   `json:"is_bot"`
	Username string `json:"username"`
	First    string `json:"first_name"`
}

type tgMessage struct {
	MessageID int64   `json:"message_id"`
	From      *tgUser `json:"from"`
	Chat      struct {
		ID   int64
		Type string
	} `json:"chat"`
	Text          string          `json:"text"`
	ForwardOrigin json.RawMessage `json:"forward_origin"`
	ForwardFrom   json.RawMessage `json:"forward_from"`
	ViaBot        json.RawMessage `json:"via_bot"`
}

type tgUpdate struct {
	UpdateID int64      `json:"update_id"`
	Message  *tgMessage `json:"message"`
	Callback *struct {
		ID      string     `json:"id"`
		From    tgUser     `json:"from"`
		Data    string     `json:"data"`
		Message *tgMessage `json:"message"`
	} `json:"callback_query"`
}

type bot struct {
	cfg   *Config
	env   *tools.Env
	token string
	api   string
	hc    *http.Client
	log   *auditLog

	mu      sync.Mutex
	busy    bool
	history []message
	histFor string // pairing the history belongs to (user id + paired time)
	// histDispatch: the latest dispatch of a turn still in history, so a control
	// call in a later turn may act on its reports: strict confirmation, and its id in the log.
	histDispatch string
	waiting      map[string]chan bool // confirmation nonce -> answer
	ignoreAt     map[int64]time.Time  // last audit entry per ignored chat
	codeWait     chan string          // confirm = 2: the next 6-digit message from the paired user
	sugNonce     string               // the buttons under the latest answer
	sugText      []string             // what each of those buttons asks
	canAct       bool                 // interaction >= 3 and the service holds CAP_NET_ADMIN
	stop         context.CancelFunc   // /lockdown and a token leak stop the service
	archive      proposalArchive      // the dispatch archive, for proposal buttons
}

func (b *bot) zh() bool {
	return strings.Contains(b.cfg.Language, "中文") || strings.HasPrefix(strings.ToLower(b.cfg.Language), "zh")
}

func (b *bot) call(ctx context.Context, method string, payload, out any) error {
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, "POST", b.api+"/bot"+b.token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return errors.New("telegram: bad request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.hc.Do(req)
	if err != nil { // by kind only: a proxy's host:port or Telegram's address would be in it
		return fmt.Errorf("telegram %s: %w", method, netfail.Wrap(err))
	}
	defer resp.Body.Close()
	var r struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&r)
	if !r.OK {
		return fmt.Errorf("telegram %s: HTTP %d %s", method, resp.StatusCode, strings.ReplaceAll(r.Description, b.token, "***"))
	}
	if out != nil {
		return json.Unmarshal(r.Result, out)
	}
	return nil
}

func (b *bot) send(ctx context.Context, chat int64, text string, keyboard any) (int64, error) {
	return b.sendAs(ctx, chat, text, keyboard, false)
}

// sendRich sends model output formatted as HTML, and falls back to plain text when
// Telegram cannot parse it. Messages that show an exact command stay plain (send).
func (b *bot) sendRich(ctx context.Context, chat int64, text string) (int64, error) {
	return b.sendAs(ctx, chat, text, nil, true)
}

func (b *bot) sendAs(ctx context.Context, chat int64, text string, keyboard any, rich bool) (int64, error) {
	var last int64
	parts := tools.Chunks(text, 3500) // room for the HTML tags
	for i, part := range parts {
		p := map[string]any{"chat_id": chat, "text": part, "disable_web_page_preview": true}
		if keyboard != nil && i == len(parts)-1 { // buttons go under the last part
			p["reply_markup"] = keyboard
		}
		var m tgMessage
		err := errors.New("plain")
		if rich {
			p["text"], p["parse_mode"] = mdToTelegramHTML(part), "HTML"
			err = b.call(ctx, "sendMessage", p, &m)
		}
		if err != nil {
			p["text"] = part
			delete(p, "parse_mode")
			if err := b.call(ctx, "sendMessage", p, &m); err != nil {
				return 0, err
			}
		}
		last = m.MessageID
		if b.cfg.Bot.Answers <= 3 && m.MessageID != 0 {
			withBotState(b.cfg.StateDir, func(s *botState) error {
				s.ToDelete = append(s.ToDelete, sentMsg{chat, m.MessageID, time.Now()})
				return nil
			})
		}
	}
	return last, nil
}

func (b *bot) run(ctx context.Context) error {
	b.waiting, b.ignoreAt = map[string]chan bool{}, map[int64]time.Time{}
	if b.cfg.Bot.Interaction <= 1 {
		fmt.Println("shentu bot: [bot] interaction = 1 (notifications only), so the bot reads no messages. Exiting.")
		return nil
	}
	var paused string
	withBotState(b.cfg.StateDir, func(s *botState) error { paused = s.Paused; return nil })
	if paused != "" {
		fmt.Println(onServer("shentu bot: paused (" + paused + "). Resume with: sudo shentu bot resume"))
		return nil
	}
	ctx, b.stop = context.WithCancel(ctx)
	defer b.stop()
	b.noteLevelChanges(ctx)
	b.canAct = b.cfg.Bot.Interaction >= 3 && netAdmin()
	// The patrol offers automatic dispatches' buttons only to a service that can act on them,
	// and only while it runs: a stopped service would leave the buttons unanswered.
	withBotState(b.cfg.StateDir, func(s *botState) error { s.CanAct = b.canAct; return nil })
	defer withBotState(b.cfg.StateDir, func(s *botState) error { s.CanAct = false; return nil })
	if b.cfg.Bot.Interaction >= 3 && !b.canAct {
		fmt.Fprintln(os.Stderr, "shentu bot: interaction >= 3 but the service cannot change the firewall ("+netAdminWhy()+"); "+netAdminFix+". Answering questions only.")
	}
	if err := b.call(ctx, "deleteWebhook", map[string]any{}, nil); err != nil {
		return err
	}
	// The Menu button lists the commands; failing only loses the menu.
	b.call(ctx, "setMyCommands", map[string]any{"commands": []map[string]string{
		{"command": "new", "description": b.t("cmd_new")}, {"command": "usage", "description": b.t("cmd_usage")},
		{"command": "lockdown", "description": b.t("cmd_lockdown")},
	}}, nil)
	fmt.Println(onServer("shentu bot: listening (pair with `sudo shentu bot pair`)"))
	backoff := time.Second
	lastLeakAlert := time.Time{}
	me, _, _ := strings.Cut(b.token, ":") // the bot's id
	for ctx.Err() == nil {
		b.deleteDue(ctx)
		var offset, handled int64
		withBotState(b.cfg.StateDir, func(s *botState) error {
			// Another bot's offset may be past all of this one's updates: it
			// would answer nothing. From 0, Telegram gives those not confirmed.
			switch s.OffsetBot {
			case me:
				offset = s.Offset
			case "": // no bot named with it: this bot's or another's
				handled = s.Offset
			}
			return nil
		})
		var ups []tgUpdate
		err := b.call(ctx, "getUpdates", map[string]any{"offset": offset, "timeout": 50, "allowed_updates": []string{"message", "callback_query"}}, &ups)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			fmt.Fprintln(os.Stderr, "shentu bot:", err)
			// 409: another program is reading this bot's updates, so the token is in other hands.
			if strings.Contains(err.Error(), "HTTP 409") {
				switch b.cfg.Bot.Protection {
				case 1, 2:
					b.pause(context.Background(), "another program is using this bot's token (Telegram 409); revoke it in @BotFather")
					return nil
				case 3:
					if time.Since(lastLeakAlert) > time.Hour {
						lastLeakAlert = time.Now()
						tools.Notify(ctx, b.env, b.t("leak_title"), b.t("leak_body"), "critical")
					}
				}
			}
			select { // up to 5 minutes: a stop does not wait for it
			case <-ctx.Done():
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 5*time.Minute)
			continue
		}
		backoff = time.Second
		for _, u := range ups {
			// Close below the old offset it was this bot's: Telegram gives the
			// last answer (100 updates at most) again, handled before.
			if u.UpdateID >= handled || u.UpdateID < handled-100 {
				b.handle(ctx, u)
			}
			withBotState(b.cfg.StateDir, func(s *botState) error { s.Offset, s.OffsetBot = u.UpdateID+1, me; return nil })
		}
	}
	return nil
}

func (b *bot) handle(ctx context.Context, u tgUpdate) {
	var st botState
	withBotState(b.cfg.StateDir, func(s *botState) error { st = *s; return nil })
	if c := u.Callback; c != nil {
		b.call(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": c.ID}, nil)
		nonce, answer, ok := strings.Cut(c.Data, ":")
		if !ok || st.UserID == 0 || c.From.ID != st.UserID || c.Message == nil || c.Message.Chat.ID != st.ChatID {
			b.ignored(0, "callback from someone who is not the paired user")
			return
		}
		if strings.HasPrefix(answer, "b") {
			if ref, err := parseProposalRef(c.Data); err == nil {
				b.pressProposal(ctx, st, ref)
				return
			}
		}
		if strings.HasPrefix(answer, "f") {
			if ref, err := parseFeedbackRef(c.Data); err == nil {
				b.pressFeedback(ctx, st, ref)
				return
			}
		}
		b.mu.Lock()
		if strings.HasPrefix(answer, "s") && nonce == b.sugNonce && b.busy {
			// A suggestion pressed while busy stays for later: it is not used up.
			word := b.busyWord(st, true)
			b.mu.Unlock()
			b.send(ctx, st.ChatID, b.t(word), nil)
			return
		}
		ch := b.waiting[nonce]
		delete(b.waiting, nonce)
		var ask string
		if i, err := strconv.Atoi(strings.TrimPrefix(answer, "s")); strings.HasPrefix(answer, "s") && err == nil &&
			nonce == b.sugNonce && i >= 0 && i < len(b.sugText) {
			ask = b.sugText[i]
			b.sugNonce, b.sugText = "", nil // each set of buttons works once
		}
		b.mu.Unlock()
		if ch != nil {
			ch <- answer == "y"
		}
		if ask != "" {
			// A suggestion button is the same as typing it: it goes through every check below.
			b.call(ctx, "editMessageReplyMarkup", map[string]any{"chat_id": st.ChatID, "message_id": c.Message.MessageID,
				"reply_markup": map[string]any{"inline_keyboard": [][]any{}}}, nil)
			b.send(ctx, st.ChatID, "» "+ask, nil)
			m := &tgMessage{From: &c.From, Text: ask}
			m.Chat.ID, m.Chat.Type = c.Message.Chat.ID, "private"
			b.handle(ctx, tgUpdate{Message: m})
		}
		return
	}
	m := u.Message
	if m == nil || m.From == nil || m.From.IsBot || len(m.ForwardOrigin) > 0 || len(m.ForwardFrom) > 0 || len(m.ViaBot) > 0 {
		return
	}
	if m.Chat.Type != "private" {
		b.ignored(m.Chat.ID, "not a private chat")
		return
	}
	text := strings.TrimSpace(m.Text)
	if st.UserID == 0 || m.From.ID != st.UserID || m.Chat.ID != st.ChatID {
		if strings.HasPrefix(text, "/pair ") {
			b.tryPair(ctx, m, strings.TrimPrefix(text, "/pair "))
			return
		}
		b.ignored(m.Chat.ID, "not paired")
		return
	}
	if text == "/lockdown" {
		b.send(ctx, m.Chat.ID, b.t("lockdown"), nil)
		withBotState(b.cfg.StateDir, func(s *botState) error { s.unpair(); return nil })
		b.pause(ctx, "locked down from Telegram by the paired user")
		return
	}
	b.mu.Lock()
	wait := b.codeWait
	b.mu.Unlock()
	if wait != nil && len(text) == 6 && strings.Trim(text, "0123456789") == "" {
		select {
		case wait <- text:
		default:
		}
		return
	}
	if !openNow(b.cfg.Bot.Protection, time.Now()) {
		b.send(ctx, m.Chat.ID, b.t("closed"), nil)
		return
	}
	if b.cfg.Bot.Protection == 1 {
		over := false
		withBotState(b.cfg.StateDir, func(s *botState) error {
			if d := time.Now().Format("2006-01-02"); s.Day != d {
				s.Day, s.DayCount = d, 0
			}
			s.DayCount++
			over = s.DayCount > strictDailyLimit
			return nil
		})
		if over {
			b.send(ctx, m.Chat.ID, b.t("limit"), nil)
			return
		}
	}
	if text == "/usage" {
		r := usageReport(b.cfg.StateDir, time.Now(), b.zh())
		if l := budgetLine(b.cfg, time.Now(), b.zh()); l != "" {
			r = l + "\n\n" + r
		}
		b.send(ctx, m.Chat.ID, "📊 "+r, nil)
		return
	}
	if text == "/attacks" {
		b.send(ctx, m.Chat.ID, attacksBrief(b.cfg, time.Now(), b.zh()), nil)
		return
	}
	if text == "/new" {
		b.mu.Lock()
		b.history, b.histDispatch = nil, ""
		b.mu.Unlock()
		b.send(ctx, m.Chat.ID, b.t("new"), nil)
		return
	}
	if text == "" { // a photo, sticker, voice note or file: the model only reads text
		b.send(ctx, m.Chat.ID, b.t("text_only"), nil)
		return
	}
	b.mu.Lock()
	// A new pairing never sees the previous user's conversation.
	if who := fmt.Sprintf("%d@%d", st.UserID, st.PairedAt.UnixNano()); b.histFor != who {
		b.history, b.histFor, b.histDispatch = nil, who, ""
	}
	if b.busy {
		word := b.busyWord(st, false)
		b.mu.Unlock()
		b.send(ctx, m.Chat.ID, b.t(word), nil) // what waits is not sent again
		return
	}
	b.busy = true
	b.mu.Unlock()
	go b.answer(ctx, m.Chat.ID, text)
}

// busyWord is the reply while an answer is running, by what it waits for:
// the authenticator code, the confirmation button, the server's approval,
// or nothing (still working). press is for a button pressed meanwhile,
// which stays for later. b.mu is held.
func (b *bot) busyWord(st botState, press bool) string {
	server := st.Action != nil && time.Now().Before(st.Action.Expires) // a stale one (a crash) waits for nothing
	waiting := b.codeWait != nil || len(b.waiting) > 0 || server
	switch {
	case press && waiting:
		return "busy_press"
	case press:
		return "busy_later"
	case b.codeWait != nil:
		return "busy_code"
	case len(b.waiting) > 0:
		return "busy_confirm"
	case server:
		return "busy_server"
	}
	return "busy"
}

// tryPair checks a /pair code. A correct code only records a pending request for root.
func (b *bot) tryPair(ctx context.Context, m *tgMessage, code string) {
	accepted := false
	withBotState(b.cfg.StateDir, func(s *botState) error {
		if s.CodeHash == "" || time.Now().After(s.CodeExpires) || s.CodeTries >= pairMaxTries {
			return nil
		}
		if subtle.ConstantTimeCompare([]byte(hashCode(code)), []byte(s.CodeHash)) != 1 {
			s.CodeTries++
			if s.CodeTries >= pairMaxTries {
				s.CodeHash = ""
			}
			return nil
		}
		name := m.From.Username
		if name == "" {
			name = m.From.First
		}
		s.Pending = &pendingPair{ChatID: m.Chat.ID, UserID: m.From.ID, UserName: name, At: time.Now()}
		s.CodeHash = "" // single use
		accepted = true
		return nil
	})
	if !accepted {
		b.ignored(m.Chat.ID, "wrong, expired or used pairing code")
		return
	}
	b.log.write(logEntry{Actor: "bot", Tool: "bot_pair_request", Args: fmt.Sprintf("user id %d", m.From.ID), OK: true})
	b.send(ctx, m.Chat.ID, b.t("accepted"), nil)
}

// ignored records a refused message, at most once an hour per chat. Strangers get no reply.
func (b *bot) ignored(chat int64, why string) {
	b.mu.Lock()
	last := b.ignoreAt[chat]
	if time.Since(last) < time.Hour {
		b.mu.Unlock()
		return
	}
	b.ignoreAt[chat] = time.Now()
	b.mu.Unlock()
	b.log.write(logEntry{Actor: "bot", Tool: "bot_ignored", Args: fmt.Sprintf("chat %d", chat), Error: why})
}

func (b *bot) answer(ctx context.Context, chat int64, text string) {
	defer func() { b.mu.Lock(); b.busy = false; b.mu.Unlock() }()
	skills := loadSkills(filepath.Join(filepath.Dir(configPath()), "skills"))
	env := *b.env
	env.Remote = true // a Telegram request: no override of safety checks
	a := &agent{
		cfg: b.cfg, llm: newLLM(b.cfg), env: &env, skills: skills,
		allowControl: b.canAct, actor: "bot", log: b.log, canDispatch: true,
		confirm:       func(tool, preview string) bool { return b.confirm(ctx, chat, tool, preview, false) },
		confirmStrict: func(tool, preview string) bool { return b.confirm(ctx, chat, tool, preview, true) },
	}
	b.mu.Lock()
	owner := b.histFor // the pairing this answer belongs to
	a.lastDispatch = b.histDispatch
	prior := a.lastDispatch
	hist := append([]message{{Role: "system", Content: systemPrompt(b.cfg, skills) + answerRule(b.cfg.Bot.Answers, b.zh())}}, b.history...)
	b.mu.Unlock()
	hist = append(hist, message{Role: "user", Content: text})
	status, _ := b.send(ctx, chat, b.t("working"), nil)
	prog := &botProgress{b: b, chat: chat, msg: status, start: time.Now()}
	a.progress = prog.step
	b.call(ctx, "sendChatAction", map[string]any{"chat_id": chat, "action": "typing"}, nil)
	answer, msgs, err := a.run(ctx, hist)
	if err == nil && strings.TrimSpace(answer) == "" {
		err = errNoAnswer
	}
	prog.finish(ctx, err == nil)
	if err != nil {
		// The full error is in the audit log; the chat gets its first part only
		// (an LLM error body can echo the whole prompt).
		var reserved errBudgetReserved
		switch {
		case errors.As(err, &reserved):
			held := kTokens(reserved.tokens) + " tokens"
			if reserved.byCost {
				held = fmt.Sprintf(b.t("budget_reserved_cost"), reserved.cost)
			}
			b.send(ctx, chat, fmt.Sprintf(b.t("budget_reserved"), held, int(reserveTTL().Minutes()))+"\n"+budgetLine(b.cfg, time.Now(), b.zh()), nil)
			return
		case errors.Is(err, errBudget):
			b.send(ctx, chat, b.t("budget_out")+"\n"+budgetLine(b.cfg, time.Now(), b.zh()), nil)
			return
		case errors.Is(err, errReservations):
			b.send(ctx, chat, b.t("budget_unsure")+"\n"+tools.Cut(mask(err.Error()), 300), nil)
			return
		}
		short, _, _ := strings.Cut(err.Error(), ": {")
		b.send(ctx, chat, b.t("error")+tools.Cut(mask(short), 200)+b.t("error_hint"), nil)
		return
	}
	answer, next := splitSuggestions(strings.TrimSpace(answer))
	if n := maxAnswer(b.cfg.Bot.Answers); n > 0 {
		answer = tools.Cut(answer, n) // the level is a promise, kept in code
	}
	var kb any
	if len(next) > 0 && b.cfg.Bot.Answers >= 2 {
		nb := make([]byte, 8)
		rand.Read(nb)
		nonce := hex.EncodeToString(nb)
		var rows [][]map[string]string
		for i, q := range next {
			rows = append(rows, []map[string]string{{"text": q, "callback_data": fmt.Sprintf("%s:s%d", nonce, i)}})
		}
		kb = map[string]any{"inline_keyboard": rows}
		b.mu.Lock()
		b.sugNonce, b.sugText = nonce, next
		b.mu.Unlock()
	}
	b.sendAs(ctx, chat, answer, kb, true)
	if a.lastDispatch != prior { // this turn dispatched: its proposals, under the answer
		b.offerProposals(ctx, chat, a.lastDispatch, owner, originTelegram)
		b.offerFeedback(ctx, chat, a.lastDispatch, owner, originTelegram)
	}
	var keep []message // keep plain turns only, so tool output does not pile up
	for _, m := range msgs[1:] {
		if (m.Role == "user" || m.Role == "assistant") && len(m.ToolCalls) == 0 && m.Content != "" {
			keep = append(keep, m)
		}
	}
	b.mu.Lock()
	if b.histFor == owner { // the pairing changed while this answer ran: drop it
		b.history = keep[max(0, len(keep)-botHistoryLimit):]
		if a.lastDispatch != "" {
			b.histDispatch = a.lastDispatch
		}
	}
	b.mu.Unlock()
}

// confirm applies [bot] confirm: 1 approve on the server, 2 ✅ and a one-time code,
// 3 ✅ only, 4 none. strict (an action after sub-agent reports) never skips the
// button: level 4 becomes 3. Every approved action is notified.
func (b *bot) confirm(ctx context.Context, chat int64, tool, preview string, strict bool) bool {
	ok := false
	switch b.cfg.Bot.Confirm {
	case 1:
		ok = b.confirmOnServer(ctx, chat, tool, preview)
	case 2:
		ok = b.confirmButton(ctx, chat, tool, preview) && b.confirmCode(ctx, chat)
	case 3:
		ok = b.confirmButton(ctx, chat, tool, preview)
	default:
		if strict {
			ok = b.confirmButton(ctx, chat, tool, preview)
			break
		}
		ok = true
	}
	if ok {
		title, body := approvedNotice(b.zh(), tool, preview)
		tools.Notify(ctx, b.env, title, body, "warning")
	} else {
		b.send(ctx, chat, b.t("cancelled"), nil)
	}
	return ok
}

// confirmButton shows the exact command with ✅/❌ and waits for the paired user to press one.
func (b *bot) confirmButton(ctx context.Context, chat int64, tool, preview string) bool {
	nb := make([]byte, 12)
	rand.Read(nb)
	nonce := hex.EncodeToString(nb)
	ch := make(chan bool, 1)
	b.mu.Lock()
	b.waiting[nonce] = ch
	b.mu.Unlock()
	defer func() { b.mu.Lock(); delete(b.waiting, nonce); b.mu.Unlock() }()
	kb := map[string]any{"inline_keyboard": [][]map[string]string{{
		{"text": b.t("run"), "callback_data": nonce + ":y"},
		{"text": b.t("cancel"), "callback_data": nonce + ":n"},
	}}}
	id, err := b.send(ctx, chat, fmt.Sprintf(b.t("confirm"), tool, printable(preview)), kb)
	if err != nil {
		return false
	}
	ok := false
	select {
	case ok = <-ch:
	case <-time.After(confirmTimeout):
	case <-ctx.Done():
	}
	// Show the outcome on the prompt itself and take the buttons away.
	outcome := b.t("settled_no")
	if ok {
		outcome = b.t("settled_yes")
	}
	b.call(context.Background(), "editMessageText", map[string]any{"chat_id": chat, "message_id": id,
		"text": fmt.Sprintf(b.t("confirm"), tool, printable(preview)) + "\n\n" + outcome, "disable_web_page_preview": true}, nil)
	return ok
}

// confirmCode asks for the authenticator code; three wrong codes or 2 minutes cancel.
func (b *bot) confirmCode(ctx context.Context, chat int64) bool {
	var secret string
	var last uint64
	withBotState(b.cfg.StateDir, func(s *botState) error { secret, last = s.TOTPSecret, s.TOTPLast; return nil })
	if secret == "" {
		b.send(ctx, chat, b.t("no_totp"), nil)
		return false
	}
	ch := make(chan string, 1)
	b.mu.Lock()
	b.codeWait = ch
	b.mu.Unlock()
	defer func() { b.mu.Lock(); b.codeWait = nil; b.mu.Unlock() }()
	b.send(ctx, chat, b.t("ask_code"), nil)
	deadline := time.After(2 * time.Minute)
	for tries := 0; tries < 3; tries++ {
		select {
		case code := <-ch:
			if step, ok := totpCheck(secret, code, last, time.Now()); ok {
				withBotState(b.cfg.StateDir, func(s *botState) error { s.TOTPLast, s.CodeFails = step, 0; return nil })
				return true
			}
			b.log.write(logEntry{Actor: "bot", Tool: "bot_code", Error: "wrong one-time code"})
			// Failures add up across requests, so asking again and again cannot guess the code.
			fails := 0
			withBotState(b.cfg.StateDir, func(s *botState) error { s.CodeFails++; fails = s.CodeFails; return nil })
			if fails >= maxCodeFails {
				b.pause(ctx, fmt.Sprintf("%d wrong one-time codes in a row; someone may be guessing", fails))
				return false
			}
			if tries < 2 {
				b.send(ctx, chat, b.t("wrong_code"), nil)
			}
		case <-deadline:
			return false
		case <-ctx.Done():
			return false
		}
	}
	return false
}

// confirmOnServer records the action and waits up to 5 minutes for `shentu bot approve`.
func (b *bot) confirmOnServer(ctx context.Context, chat int64, tool, preview string) bool {
	nonce := randomHex(12)
	withBotState(b.cfg.StateDir, func(s *botState) error {
		s.Action = &pendingAction{Nonce: nonce, Tool: tool, Preview: preview, At: time.Now(), Expires: time.Now().Add(confirmTimeout)}
		return nil
	})
	defer withBotState(b.cfg.StateDir, func(s *botState) error {
		if s.Action != nil && s.Action.Nonce == nonce {
			s.Action = nil
		}
		return nil
	})
	b.send(ctx, chat, fmt.Sprintf(b.t("on_server"), tool, printable(preview)), nil)
	for end := time.Now().Add(confirmTimeout); time.Now().Before(end); {
		var a *pendingAction
		withBotState(b.cfg.StateDir, func(s *botState) error { a = s.Action; return nil })
		if a == nil || a.Nonce != nonce {
			return false
		}
		if a.Decided {
			return a.Approved
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
	return false
}

// pause stops the bot until root runs `shentu bot resume`, and says why.
func (b *bot) pause(ctx context.Context, why string) {
	withBotState(b.cfg.StateDir, func(s *botState) error { s.Paused = why; return nil })
	b.log.write(logEntry{Actor: "bot", Tool: "bot_pause", Error: why})
	tools.Notify(ctx, b.env, b.t("paused_title"), why+"\n"+b.t("paused_hint"), "critical")
	if b.stop != nil {
		b.stop()
	}
}

// deleteDue removes answers older than 24 hours (answers = 1..3). Telegram allows a
// bot to delete its own messages for 48 hours.
func (b *bot) deleteDue(ctx context.Context) {
	var due []sentMsg
	withBotState(b.cfg.StateDir, func(s *botState) error {
		var keep []sentMsg
		for _, m := range s.ToDelete {
			if time.Since(m.At) > 24*time.Hour {
				due = append(due, m)
			} else {
				keep = append(keep, m)
			}
		}
		s.ToDelete = keep
		return nil
	})
	for _, m := range due {
		b.call(ctx, "deleteMessage", map[string]any{"chat_id": m.Chat, "message_id": m.ID}, nil)
	}
}

var botText = map[string][2]string{ // English, Chinese
	"accepted":              {"Code accepted. Approve the request on the server terminal to finish pairing.", "已收到配對碼。請在伺服器終端機核准這個要求，才會完成配對。"},
	"new":                   {"OK, new conversation.", "好，開始新的對話。"},
	"busy":                  {"Still working on the previous question.", "上一個問題還在處理中，請稍候。"},
	"busy_code":             {"Please send the 6-digit code from your authenticator app first. This message was not read; send it again afterwards.", "請先傳送驗證器上的 6 位數密碼。這則訊息沒有被讀取，之後請再傳一次。"},
	"busy_server":           {"An action is waiting for approval on the server (sudo shentu bot approve). This message was not read; send it again afterwards.", "有一個動作正在等伺服器核准（sudo shentu bot approve）。這則訊息沒有被讀取，之後請再傳一次。"},
	"busy_press":            {"Please answer what is waiting above first; the button stays, press it again afterwards.", "請先處理上面正在等待的事項；按鈕還在，之後再按一次。"},
	"busy_later":            {"Still working on the previous question; the button stays, press it again afterwards.", "上一個問題還在處理中；按鈕還在，稍後再按一次。"},
	"busy_confirm":          {"Please answer the confirmation above first (✅ or ❌). This message was not read; send it again afterwards.", "請先回覆上面的確認（✅ 或 ❌）。這則訊息沒有被讀取，處理完確認後請再傳一次。"},
	"error":                 {"Error: ", "發生錯誤："},
	"settled_yes":           {"✅ Confirmed.", "✅ 你已確認。"},
	"settled_no":            {"❌ Not run (cancelled or timed out).", "❌ 沒有執行（已取消或逾時）。"},
	"cmd_new":               {"Start a fresh conversation", "開始新的對話"},
	"budget_out":            {"⛔ This month's AI budget is used up, so I cannot answer. Patrol alerts still come. To raise it, run on the server: sudo shentu budget --cost <amount>", "⛔ 這個月的 AI 預算已經用完，暫時不能回答。巡邏告警照常會送出。要提高上限，請在伺服器執行：sudo shentu budget --cost <金額>"},
	"budget_reserved":       {"Other dispatches in progress have reserved %s, so this month's remaining AI budget is not enough to answer. A reservation is released within about %d minutes; please try again later.", "其他進行中的派遣預留了 %s，本月剩餘預算不夠回答；預留最多約 %d 分鐘就會釋放，請稍後再試。"},
	"budget_reserved_cost":  {"$%.4f of the monthly cost limit", "每月金額上限中的 $%.4f"},
	"budget_unsure":         {"The AI budget reservations shared by dispatches cannot be trusted, so nothing is asked of the model. On the server, check the file below (it must be a 0600 file of the shentu service's user), or move it aside to reset it:", "派遣共用的 AI 預算預留檔不可信，所以沒有詢問模型。請到伺服器上檢查下面這個檔案（必須是 shentu 服務使用者的 0600 檔），或把它移開重設："},
	"cmd_usage":             {"Model use and cost", "AI 用量與費用"},
	"cmd_lockdown":          {"Emergency stop: unpair and stop the bot", "緊急關閉：解除配對並停止 bot"},
	"working":               {"⏳ Working…", "⏳ 處理中…"},
	"done":                  {"✅ Done (%d checks, %ds)", "✅ 完成（查了 %d 項，%d 秒）"},
	"failed":                {"⚠️ Stopped (%d checks, %ds)", "⚠️ 中斷（查了 %d 項，%d 秒）"},
	"error_hint":            {"\nPlease ask again. Details are in the log on the server.", "\n請再問一次；詳細內容記在伺服器的紀錄裡。"},
	"text_only":             {"I can only read text messages for now; photos, voice notes and files are not supported.", "我目前只看得懂文字訊息，圖片、語音和檔案還不支援，請改用文字問我。"},
	"run":                   {"✅ Run", "✅ 執行"},
	"cancel":                {"❌ Cancel", "❌ 取消"},
	"confirm":               {"⚠️ %s wants to run:\n%s\n\nValid for 5 minutes.", "⚠️ %s 要執行：\n%s\n\n5 分鐘內有效。"},
	"cancelled":             {"Cancelled.", "已取消。"},
	"prop_title":            {"Sub-agent proposals (dispatch %s). A button runs every check again and asks you to confirm:", "子 Agent 的建議（派遣 %s）。按下按鈕會重新檢查一次，再請你確認："},
	"prop_title_auto":       {"Proposals of an automatic incident check (dispatch %s). A button runs every check again and asks you to confirm:", "自動事件調查的建議（派遣 %s）。按下按鈕會重新檢查一次，再請你確認："},
	"prop_unsaved":          {"Not blocked: the bot's state could not be saved. Handle it on the server with shentu chat.", "沒有封鎖：狀態無法儲存，請到伺服器上用 shentu chat 處理。"},
	"prop_failed":           {"Not blocked: the block did not succeed. Details are in the log on the server.", "沒有封鎖：封鎖沒有成功，詳細原因記在伺服器的紀錄裡。"},
	"prop_noact":            {"no button: the bot service cannot change the firewall (interaction < 3 or no CAP_NET_ADMIN)", "不提供按鈕：bot 服務不能改防火牆（interaction < 3 或沒有 CAP_NET_ADMIN）"},
	"prop_button":           {"button below", "見下方按鈕"},
	"prop_more":             {"no button: at most 5 buttons", "不提供按鈕：最多 5 顆"},
	"prop_nobutton":         {"no button: %s", "不提供按鈕：%s"},
	"prop_block":            {"Block %s", "封鎖 %s"},
	"prop_gone":             {"This button no longer works.", "這個按鈕已經失效。"},
	"prop_checking":         {"Checking %s again before asking you to confirm…", "正在重新檢查 %s，接著會請你確認…"},
	"fb_ask":                {"Was the sub-agents' report (dispatch %s) right? Your answer only goes into the weekly numbers; nothing changes by itself.", "子 Agent 這次的回報（派遣 %s）對嗎？你的回答只會算進每週統計，不會自動改變任何設定。"},
	"fb_useful":             {"👍 Useful", "👍 有用"},
	"fb_false":              {"👎 False positive", "👎 誤報"},
	"fb_thanks":             {"Noted, thank you.", "已記錄，謝謝。"},
	"prop_refused":          {"Not blocked: %s cannot be blocked from Telegram now: %s", "沒有封鎖：%s 現在不能從 Telegram 封鎖，原因：%s"},
	"prop_blocked":          {"Blocked %s.", "已封鎖 %s。"},
	"prop_again":            {"The button can be pressed again.", "按鈕之後還可以再按。"},
	"prop_blocked_cut":      {"Blocked %s; the connections already made with it were cut.", "已封鎖 %s，既有連線已中斷。"},
	"prop_blocked_nocut":    {"Blocked %s, but the connections already made with it were not cut (%s): they are paused while the block lasts and go on when it ends.", "已封鎖 %s，但既有連線沒有中斷（%s）：封鎖期間暫停，封鎖結束後會繼續。"},
	"prop_blocked_pf":       {"Blocked %s; the connections already made with it were cut. When it ends, it is lifted up to 30 minutes late.", "已封鎖 %s，既有連線已中斷。到期後最多晚 30 分鐘解除。"},
	"prop_blocked_pf_nocut": {"Blocked %s, but the connections already made with it were not cut: they go on until they close. When it ends, it is lifted up to 30 minutes late.", "已封鎖 %s，但既有連線沒有中斷，會持續到連線結束。到期後最多晚 30 分鐘解除。"},
	"lockdown":              {"🔒 Locked down. The bot is unpaired and stopped; re-enable it on the server.", "🔒 已緊急關閉。bot 已解除配對並停止，要重新開啟請到伺服器操作。"},
	"closed":                {"Outside the hours set on the server (08:00–20:00).", "現在不在伺服器設定的開放時段（08:00–20:00）。"},
	"limit":                 {"Today's limit of answers is reached.", "今天的回答次數已達上限。"},
	"no_totp":               {"No one-time code app is set up. On the server run: sudo shentu bot totp", "還沒有設定動態密碼。請在伺服器執行：sudo shentu bot totp"},
	"ask_code":              {"Send the 6-digit code from your authenticator app (2 minutes).", "請傳送驗證器 App 上的 6 位數動態密碼（2 分鐘內）。"},
	"wrong_code":            {"Wrong code, try again.", "密碼不對，請再試一次。"},
	"on_server":             {"⚠️ %s wants to run:\n%s\n\nApprove it on the server within 5 minutes: sudo shentu bot approve", "⚠️ %s 要執行：\n%s\n\n請在 5 分鐘內到伺服器核准：sudo shentu bot approve"},
	"paused_title":          {"Telegram bot paused", "Telegram bot 已暫停"},
	"paused_hint":           {"Resume on the server: sudo shentu bot resume", "要恢復請到伺服器執行：sudo shentu bot resume"},
	"leak_title":            {"Bot token may be leaked", "bot token 可能外洩"},
	"leak_body":             {"Another program is reading this bot's messages. Revoke the token in @BotFather.", "有其他程式在讀這個 bot 的訊息。請到 @BotFather 撤銷並更換 token。"},
	"levels_changed":        {"Telegram bot settings changed", "Telegram bot 的設定改了"},
	"levels_now":            {"From now on:", "從現在起："},
	"levels_hint":           {"If you did not change this, check who can log in to the server.", "如果不是你改的，請檢查有誰能登入這台伺服器。"},
}

// t returns a fixed bot message in the configured language (Chinese or English).
func (b *bot) t(key string) string {
	if b.zh() {
		return onServer(botText[key][1])
	}
	return onServer(botText[key][0])
}

// toolLabels name the tools in the progress message.
var toolLabels = map[string][2]string{
	"site_profile": {"server layout", "勘查伺服器設定"}, "ssh_logins": {"SSH logins", "SSH 登入紀錄"},
	"listening_ports": {"open ports", "對外連接埠"}, "processes": {"running processes", "執行中的程序"},
	"accounts_audit": {"accounts and keys", "帳號與金鑰"}, "package_vulns": {"package vulnerabilities", "套件漏洞"},
	"app_vulns": {"app dependencies", "應用程式套件漏洞"}, "cert_expiry": {"certificates", "憑證到期日"},
	"file_changes": {"changed files", "最近改動的檔案"}, "log_search": {"logs", "搜尋系統紀錄"},
	"block_ip": {"block IP", "封鎖 IP"}, "unblock_ip": {"unblock IP", "解除封鎖 IP"},
	"notify": {"notification", "發送通知"}, "use_skill": {"playbook", "查閱處理步驟"},
	"dispatch":                {"sub-agents", "派出子 agent"},
	"attack_attempts":         {"attack attempts", "攻擊嘗試"},
	"app_code_audit":          {"app code audit", "應用程式程式碼檢查"},
	"sub:patrol":              {"sub-agent: patrol", "子 agent：巡檢"},
	"sub:surface":             {"sub-agent: attack surface", "子 agent：漏洞面"},
	"sub:attack":              {"sub-agent: attacks", "子 agent：攻擊偵測"},
	"sub:incident":            {"sub-agent: incident", "子 agent：事件調查"},
	"sub_incomplete:patrol":   {"patrol not finished", "巡檢未完成"},
	"sub_incomplete:surface":  {"attack surface not finished", "漏洞面未完成"},
	"sub_incomplete:attack":   {"attacks not finished", "攻擊偵測未完成"},
	"sub_incomplete:incident": {"incident not finished", "事件調查未完成"},
}

// botProgress turns the placeholder message into a live list of what the agent is
// checking, like a status line, and marks it done at the end.
type botProgress struct {
	b     *bot
	chat  int64
	msg   int64
	start time.Time
	steps []string // the last progressShown steps
	count int      // all steps
	last  time.Time
}

// progressShown bounds the progress message (Telegram allows 4096 characters).
const progressShown = 12

func (p *botProgress) label(tool string) string {
	i := 0
	if p.b.zh() {
		i = 1
	}
	if l, ok := toolLabels[tool]; ok {
		return l[i]
	}
	// A name the model made up (it may come from text in a log) is not shown.
	return [2]string{"unknown tool", "未知工具"}[i]
}

func (p *botProgress) step(tool string) {
	p.steps = append(p.steps, p.label(tool))
	p.count++
	if len(p.steps) > progressShown {
		p.steps = p.steps[len(p.steps)-progressShown:]
	}
	if p.msg == 0 || time.Since(p.last) < time.Second { // Telegram limits edits; the next step shows them all
		return
	}
	p.last = time.Now()
	var b strings.Builder
	b.WriteString(p.b.t("working"))
	for i, s := range p.steps {
		mark := "✓ "
		if i == len(p.steps)-1 {
			mark = "… "
		}
		b.WriteString("\n" + mark + s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p.b.call(ctx, "editMessageText", map[string]any{"chat_id": p.chat, "message_id": p.msg, "text": b.String()}, nil)
	p.b.call(ctx, "sendChatAction", map[string]any{"chat_id": p.chat, "action": "typing"}, nil)
}

func (p *botProgress) finish(ctx context.Context, ok bool) {
	if p.msg == 0 {
		return
	}
	key := "done"
	if !ok {
		key = "failed"
	}
	text := fmt.Sprintf(p.b.t(key), p.count, int(time.Since(p.start).Seconds()))
	if len(p.steps) > 0 {
		sep := ", "
		if p.b.zh() {
			sep = "、"
		}
		text += "\n" + strings.Join(p.steps, sep)
	}
	p.b.call(ctx, "editMessageText", map[string]any{"chat_id": p.chat, "message_id": p.msg, "text": text}, nil)
}

// splitSuggestions takes the "» " lines the model adds at the end (see answerRule)
// off the answer: at most 3, each short enough for a button.
func splitSuggestions(answer string) (string, []string) {
	lines := strings.Split(answer, "\n")
	var next []string
	for len(lines) > 0 {
		l := strings.TrimSpace(lines[len(lines)-1])
		if l == "" && len(next) > 0 {
			lines = lines[:len(lines)-1]
			continue
		}
		q, ok := strings.CutPrefix(l, "» ")
		if !ok {
			break
		}
		if q = strings.TrimSpace(q); q != "" {
			next = append([]string{tools.Cut(q, 40)}, next...)
		}
		lines = lines[:len(lines)-1]
	}
	if len(next) > 3 {
		next = next[len(next)-3:]
	}
	return strings.TrimSpace(strings.Join(lines, "\n")), next
}
