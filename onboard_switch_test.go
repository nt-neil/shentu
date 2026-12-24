package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nt-neil/shentu/tools"
)

// settingsDir makes dir a folder whose settings Shentu reads: on Windows
// only one that administrators alone can change, which trustConfig makes.
func settingsDir(t *testing.T, dir string) {
	t.Helper()
	if _, err := trustConfig(filepath.Join(dir, "shentu.toml")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Setup run again on a host whose channel, and bot, was Telegram: with
// another channel, or none, the bot is stopped and its account unpaired;
// a bot with a token of its own, and one whose channel is kept, are not
// touched. What could not be done is said, with the commands.
func TestSetupLeavesTelegram(t *testing.T) {
	prev, prevStop := http.DefaultTransport, stopBot
	t.Cleanup(func() { http.DefaultTransport, stopBot = prev, prevStop })
	http.DefaultTransport = transportFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/fail") {
			return nil, errors.New("unreachable")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	})
	const old = "telegram://111:x@telegram?chats=7"
	for _, c := range []struct {
		name, in, toml  string
		had             string // the channel before; Telegram when empty, "-" for none
		noBot           bool   // no bot ran here
		stop            error
		paired          bool // after
		stops           int
		url, unfinished string
	}{
		{name: "ntfy", in: "y\n4\nnew\n", stops: 1, url: "ntfy://ntfy.sh/new"},
		{name: "skip", in: "y\n5\n", stops: 1},
		{name: "kept", in: "n\n", paired: true, url: old},
		{name: "kept, written by hand", in: "n\n", had: "Telegram://111:x@telegram?chats=7", paired: true, url: "Telegram://111:x@telegram?chats=7"},
		{name: "ntfy kept, bot left on", in: "n\n", had: "ntfy://ntfy.sh/a", stops: 1, url: "ntfy://ntfy.sh/a"},
		{name: "no channel, bot left on", in: "5\n", had: "-", stops: 1},
		{name: "ntfy kept, own token", in: "n\n", had: "ntfy://ntfy.sh/a", toml: "[bot]\ntelegram_token = \"222:y\"\n", paired: true, url: "ntfy://ntfy.sh/a"},
		{name: "new one failed", in: "y\n4\nfail\nn\n", paired: true, url: old},
		{name: "own token", in: "y\n4\nnew\n", toml: "[bot]\ntelegram_token = \"222:y\"\n", paired: true, url: "ntfy://ntfy.sh/new"},
		{name: "no bot", in: "y\n5\n", noBot: true},
		{name: "not stopped", in: "y\n5\n", stop: errors.New("busy"), stops: 1, unfinished: botStopCmd()},
	} {
		t.Run(c.name, func(t *testing.T) {
			tmp, _ := filepath.EvalSymlinks(t.TempDir())
			dir, state := filepath.Join(tmp, "etc"), filepath.Join(tmp, "state")
			settingsDir(t, dir)
			t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
			t.Setenv("NOTIFY_URL", "")
			os.WriteFile(filepath.Join(dir, "shentu.toml"), []byte("state_dir = '"+state+"'\n"+c.toml), 0o600)
			os.WriteFile(filepath.Join(dir, "setup.toml"), []byte("[notify]\nurl = \"${NOTIFY_URL}\"\n\n[bot]\ninteraction = 3\n"), 0o600)
			os.WriteFile(filepath.Join(dir, "env"), []byte("OTHER=1\nNOTIFY_URL="+cmp.Or(c.had, old)+"\n"), 0o600)
			if c.had == "-" {
				os.WriteFile(filepath.Join(dir, "env"), []byte("OTHER=1\n"), 0o600)
			}
			if !c.noBot {
				if err := withBotState(state, func(s *botState) error { s.UserID, s.ChatID, s.UserName = 7, 7, "@ci"; return nil }); err != nil {
					t.Fatal(err)
				}
			}
			stops := 0
			stopBot = func(ctx context.Context) error {
				stops++
				if ctx.Err() != nil {
					t.Error("stopped with a context that Ctrl-C ended")
				}
				return c.stop
			}
			ctx, cancel := context.WithCancel(context.Background())
			if c.name == "skip" {
				cancel() // Ctrl-C at a question
			}
			defer cancel()

			w := &wiz{}
			if err := w.notifyStep(ctx, bufio.NewReader(strings.NewReader(c.in)), "English"); err != nil {
				t.Fatal(err)
			}
			if stops != c.stops {
				t.Errorf("the bot was stopped %d times, want %d", stops, c.stops)
			}
			if c.noBot {
				if _, err := os.Lstat(state); err == nil {
					t.Error("a state folder was made")
				}
			} else {
				var st botState
				if err := withBotState(state, func(s *botState) error { st = *s; return nil }); err != nil {
					t.Fatal(err)
				}
				if (st.UserID == 7 && st.ChatID == 7) != c.paired || !c.paired && (st.UserID != 0 || st.ChatID != 0) {
					t.Errorf("paired with %d in chat %d, want paired %v", st.UserID, st.ChatID, c.paired)
				}
			}
			if got := strings.Join(w.unfinished, "\n"); (c.unfinished == "") != (got == "") || !strings.Contains(got, c.unfinished) {
				t.Errorf("unfinished: %q, want %q in it", w.unfinished, c.unfinished)
			}
			env, _ := os.ReadFile(filepath.Join(dir, "env"))
			want := "OTHER=1\n"
			if c.url != "" {
				want += "NOTIFY_URL=" + c.url + "\n"
			}
			if string(env) != want {
				t.Errorf("env file %q, want %q", env, want)
			}
		})
	}
}

// Notifications only, chosen for a bot that was paired: the same, also for
// a bot with its own token, and where setup does not stop the service
// itself (FreeBSD and OpenBSD: botOffNote).
func TestSetupNotificationsOnly(t *testing.T) {
	prevStop, prevNote := stopBot, botOffNote
	t.Cleanup(func() { stopBot, botOffNote = prevStop, prevNote })
	for _, c := range []struct {
		name, toml string
		note, stop error
	}{
		{name: "stopped"},
		{name: "own token", toml: "[bot]\ntelegram_token = \"222:y\"\n"},
		{name: "service left to the user", note: platformNote{en: "remove it", zh: "請移除"}},
		{name: "not stopped", stop: platformNote{en: "busy", zh: "忙碌"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			tmp, _ := filepath.EvalSymlinks(t.TempDir())
			dir, state := filepath.Join(tmp, "etc"), filepath.Join(tmp, "state")
			settingsDir(t, dir)
			t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
			os.WriteFile(filepath.Join(dir, "shentu.toml"), []byte("state_dir = '"+state+"'\n"+c.toml), 0o600)
			if err := withBotState(state, func(s *botState) error { s.UserID, s.ChatID, s.UserName = 7, 7, "@ci"; return nil }); err != nil {
				t.Fatal(err)
			}
			stops := 0
			stopBot, botOffNote = func(context.Context) error { stops++; return c.stop }, c.note
			w := &wiz{zh: true, tgChat: 8, tgWho: "@new"}
			block := w.chooseInteraction(context.Background(), bufio.NewReader(strings.NewReader("1\n")))
			if !strings.Contains(block, "interaction = 1\n") || w.startBot || stops != 1 {
				t.Errorf("block %q, start %v, stopped %d times", block, w.startBot, stops)
			}
			var st botState
			if err := withBotState(state, func(s *botState) error { st = *s; return nil }); err != nil {
				t.Fatal(err)
			}
			if st.UserID != 0 || st.ChatID != 0 {
				t.Errorf("still paired with %d", st.UserID)
			}
			if got := strings.Join(w.unfinished, "\n"); (got != "") != (c.stop != nil) || c.stop != nil && (!strings.Contains(got, botStopCmd()) || !strings.Contains(got, "忙碌")) {
				t.Errorf("unfinished: %q", w.unfinished)
			}
		})
	}
}

// Telegram set up with another account: the one before is unpaired before
// the levels are asked, and what then fails is said, not passed over.
func TestSetupAnotherTelegramAccount(t *testing.T) {
	prevStop, prevStart := stopBot, startBot
	t.Cleanup(func() { stopBot, startBot = prevStop, prevStart })
	host := func(t *testing.T) string {
		tmp, _ := filepath.EvalSymlinks(t.TempDir())
		dir, state := filepath.Join(tmp, "etc"), filepath.Join(tmp, "state")
		settingsDir(t, dir)
		t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
		os.WriteFile(filepath.Join(dir, "shentu.toml"), []byte("state_dir = '"+state+"'\n"), 0o600)
		if err := withBotState(state, func(s *botState) error { s.UserID, s.ChatID, s.UserName = 7, 7, "@old"; return nil }); err != nil {
			t.Fatal(err)
		}
		return state
	}
	paired := func(t *testing.T, state string) (id int64) {
		if err := withBotState(state, func(s *botState) error { id = s.UserID; return nil }); err != nil {
			t.Fatal(err)
		}
		return id
	}
	stops := 0
	stopBot = func(context.Context) error { stops++; return nil }
	startBot = func(context.Context, *Config) error { return errors.New("no service here") }

	t.Run("before the levels", func(t *testing.T) {
		state := host(t)
		w := &wiz{tgChat: 8, tgWho: "@new"}
		withBotState(state, func(s *botState) error { s.TOTPSecret = "OLD"; return nil })
		var at int64 = -1
		secret := "not asked"
		in := bufio.NewReader(readerFunc(func(p []byte) (int, error) {
			if at < 0 {
				at = paired(t, state) // the first question
				withBotState(state, func(s *botState) error { secret = s.TOTPSecret; return nil })
			}
			return copy(p, "1\n"), nil
		}))
		w.newTelegram(context.Background(), in)
		if secret != "" { // botTOTP saves a new one only when its code was typed right
			t.Errorf("the code app of the account before is kept: %q", secret)
		}
		if at != 0 || w.was != "@old (id 7)" {
			t.Errorf("paired with %d when the levels are asked; before: %q", at, w.was)
		}
	})
	t.Run("whole step", func(t *testing.T) {
		state := host(t)
		prevHTTP, prevCode := http.DefaultTransport, typedCode
		t.Cleanup(func() { http.DefaultTransport, typedCode = prevHTTP, prevCode })
		typedCode = func() string { return "ABCD2345" }
		t.Setenv("SHENTU_BOT_TOKEN", "222:"+"T")
		t.Setenv("NOTIFY_URL", "")
		http.DefaultTransport = transportFunc(func(r *http.Request) (*http.Response, error) {
			body := `{"ok":true,"result":{"username":"b","message_id":1}}`
			if strings.HasSuffix(r.URL.Path, "/getUpdates") {
				body = `{"ok":true,"result":[{"update_id":4,"message":{"text":"ABCD2345","chat":{"id":8,"type":"private"},"from":{"username":"new"}}}]}`
			}
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		})
		n, at, file := 0, int64(-1), ""
		in := bufio.NewReader(readerFunc(func(p []byte) (int, error) {
			n++
			if n == 3 { // the first level
				at = paired(t, state)
				b, _ := os.ReadFile(filepath.Join(configDir(), "setup.toml"))
				file = string(b)
			}
			return copy(p, map[int]string{1: "1\n", 2: "y\n", 3: "2\n"}[min(n, 4)]+map[bool]string{true: "\n"}[n > 3]), nil
		}))
		if err := (&wiz{}).notifyStep(context.Background(), in, "English"); err != nil {
			t.Fatal(err)
		}
		if at != 0 || !strings.Contains(file, "${NOTIFY_URL}") {
			t.Errorf("when the levels are asked: paired with %d, setup.toml %q", at, file)
		}
		if id := paired(t, state); id != 8 {
			t.Errorf("paired with %d at the end, want 8", id)
		}
	})
	t.Run("not paired", func(t *testing.T) {
		state := host(t)
		stops = 0
		w := &wiz{tgChat: 8, tgWho: "@new"}
		os.Remove(filepath.Join(state, "bot.json"))
		os.Mkdir(filepath.Join(state, "bot.json"), 0o700) // cannot be written
		w.chooseInteraction(context.Background(), bufio.NewReader(strings.NewReader("2\n\n\n")))
		if stops != 1 || w.startBot || len(w.unfinished) == 0 || !strings.Contains(strings.Join(w.unfinished, "\n"), "Could not pair") {
			t.Errorf("stopped %d times, start %v, unfinished %q", stops, w.startBot, w.unfinished)
		}
	})
	t.Run("not started", func(t *testing.T) {
		host(t)
		w := &wiz{}
		w.startBotService(context.Background())
		if !slices.Equal(w.unfinished, []string{"Could not start the bot: no service here"}) {
			t.Errorf("unfinished %q", w.unfinished)
		}
	})
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// A bot that starts without a token: the pairing goes only where the files
// say for certain that the channel is not Telegram and that the bot has no
// token of its own. In doubt it stays, and the bot ends with an error.
func TestBotWithoutToken(t *testing.T) {
	prev := respawned
	t.Cleanup(func() { respawned = prev })
	respawned = false
	const viaEnv = "[notify]\nurl = \"${NOTIFY_URL}\"\n"
	for _, c := range []struct {
		name, main, setup, env string
		unpaired               bool
	}{
		{name: "ntfy", setup: viaEnv, env: "ntfy://ntfy.sh/a", unpaired: true},
		{name: "webhook", setup: viaEnv, env: "https://hooks.slack.com/services/x", unpaired: true},
		{name: "none", setup: "language = \"English\"\n", unpaired: true},
		{name: "empty in shentu.toml", main: "[notify]\nurl = \"\"\n", unpaired: true},
		{name: "variable not set", setup: viaEnv},
		{name: "telegram without its token", main: "[notify]\nurl = \"telegram://${NOTIFY_TOKEN_X}@telegram?chats=7\"\n"},
		{name: "own token empty", main: "[bot]\ntelegram_token = \"\"\n", setup: viaEnv, env: "ntfy://ntfy.sh/a"},
		{name: "own token's variable not set", main: "[bot]\ntelegram_token = \"${NOTIFY_TOKEN_X}\"\n"},
		{name: "unknown scheme", setup: viaEnv, env: "tg://x"},
		{name: "setup.toml broken", setup: "[notify\n"},
		{name: "setup.toml unreadable", setup: "dir"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tmp, _ := filepath.EvalSymlinks(t.TempDir())
			dir, state := filepath.Join(tmp, "etc"), filepath.Join(tmp, "state")
			settingsDir(t, dir)
			t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
			t.Setenv("NOTIFY_URL", c.env)
			os.WriteFile(filepath.Join(dir, "env"), []byte("NOTIFY_URL="+c.env+"\n"), 0o600)
			os.WriteFile(filepath.Join(dir, "shentu.toml"), []byte("state_dir = '"+state+"'\n"+c.main), 0o600)
			if c.setup == "dir" {
				os.Mkdir(filepath.Join(dir, "setup.toml"), 0o700)
			} else if c.setup != "" {
				os.WriteFile(filepath.Join(dir, "setup.toml"), []byte(c.setup), 0o600)
			}
			if err := withBotState(state, func(s *botState) error { s.UserID, s.ChatID, s.UserName = 7, 7, "@ci"; return nil }); err != nil {
				t.Fatal(err)
			}
			cfg := &Config{StateDir: state}
			cfg.Notify.URL = c.env
			if c.name == "setup.toml broken" {
				if _, err := loadConfig(configPath()); err == nil {
					t.Error("loaded") // the bot command ends there
				}
			} else if got, err := loadConfig(configPath()); err != nil {
				t.Fatal(err)
			} else {
				cfg = got
			}
			err := botCommand(context.Background(), cfg, nil, nil)
			var id int64
			withBotState(state, func(s *botState) error { id = s.UserID; return nil })
			if (err == nil) != c.unpaired || (id == 0) != c.unpaired {
				t.Errorf("err %v, paired with %d; want unpaired %v", err, id, c.unpaired)
			}
			var log []string
			for _, e := range auditLines(t, state) {
				log = append(log, e.Tool)
			}
			if c.unpaired && !slices.Equal(log, []string{"bot_unpair", "bot_off"}) || !c.unpaired && len(log) != 0 {
				t.Errorf("audit: %v", log)
			}
		})
	}
}

// A service that loaded its settings long ago: the files as they are now
// decide, and a value that changed since counts as doubt.
func TestUnpairReadsFilesNow(t *testing.T) {
	const viaEnv = "[notify]\nurl = \"${NOTIFY_URL}\"\n"
	const tg = "telegram://111:x@telegram?chats=7"
	for _, c := range []struct {
		name, main, env, proc string // proc: NOTIFY_URL when the program started
		state                 bool   // state_dir changed
		unpaired              bool
	}{
		{name: "the same", main: viaEnv, env: "ntfy://ntfy.sh/a", proc: "ntfy://ntfy.sh/a", unpaired: true},
		{name: "url now Telegram", main: "[notify]\nurl = \"" + tg + "\"\n", proc: "ntfy://ntfy.sh/a"},
		{name: "env file now Telegram", main: viaEnv, env: tg, proc: "ntfy://ntfy.sh/a"},
		{name: "env file now Telegram, none before", main: viaEnv, env: tg},
		{name: "env file without it", main: viaEnv, proc: "ntfy://ntfy.sh/a"},
		{name: "own token now", main: "[bot]\ntelegram_token = \"111:x\"\n"},
		{name: "another state folder now", state: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			tmp, _ := filepath.EvalSymlinks(t.TempDir())
			dir, state := filepath.Join(tmp, "etc"), filepath.Join(tmp, "state")
			settingsDir(t, dir)
			t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
			t.Setenv("NOTIFY_URL", c.proc)
			now := state
			if c.state {
				now += "2"
			}
			os.WriteFile(filepath.Join(dir, "shentu.toml"), []byte("state_dir = '"+now+"'\n"+c.main), 0o600)
			if c.env != "" {
				os.WriteFile(filepath.Join(dir, "env"), []byte("NOTIFY_URL="+c.env+"\n"), 0o600)
			}
			if err := withBotState(state, func(s *botState) error { s.UserID, s.ChatID = 7, 7; return nil }); err != nil {
				t.Fatal(err)
			}
			old := &Config{StateDir: state} // as loaded when it started
			old.Notify.URL = c.proc
			kind, _, err := unpairNotTelegram(old, "patrol")
			var id int64
			withBotState(state, func(s *botState) error { id = s.UserID; return nil })
			if (id == 0) != c.unpaired || (kind != "" && err == nil) != c.unpaired {
				t.Errorf("kind %q, err %v, paired with %d; want unpaired %v", kind, err, id, c.unpaired)
			}
		})
	}
}

// Where ending would only start the bot again, it waits until it is stopped,
// or until the settings change: the next one reads them.
func TestBotWithoutTokenWaits(t *testing.T) {
	prev, prevCheck := respawned, respawnCheck
	t.Cleanup(func() { respawned, respawnCheck = prev, prevCheck })
	respawned, respawnCheck = true, 20*time.Millisecond
	tmp, _ := filepath.EvalSymlinks(t.TempDir())
	dir, state := filepath.Join(tmp, "etc"), filepath.Join(tmp, "state")
	settingsDir(t, dir)
	t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
	t.Setenv("NOTIFY_URL", "ntfy://ntfy.sh/a")
	os.WriteFile(filepath.Join(dir, "shentu.toml"), []byte("state_dir = '"+state+"'\n[notify]\nurl = \"${NOTIFY_URL}\"\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "env"), []byte("NOTIFY_URL=ntfy://ntfy.sh/a\n"), 0o600)
	if err := withBotState(state, func(s *botState) error { s.UserID = 7; return nil }); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := botCommand(ctx, &Config{StateDir: state}, nil, nil); err != nil || ctx.Err() == nil {
		t.Errorf("ended with %v before it was stopped (%v)", err, ctx.Err())
	}

	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go func() {
		time.Sleep(100 * time.Millisecond)
		os.WriteFile(filepath.Join(dir, "env"), []byte("NOTIFY_URL=telegram://111:x@telegram?chats=7\n"), 0o600)
	}()
	if err := botCommand(ctx, &Config{StateDir: state}, nil, nil); err != nil || ctx.Err() != nil {
		t.Errorf("Telegram set up again: ended with %v (%v), want it to end for the next one", err, ctx.Err())
	}
}

// A host where no bot was ever paired: whatever the service manager
// answers, setup ends as done and speaks of no account of before.
func TestSetupNoBotBefore(t *testing.T) {
	prev, prevStop := http.DefaultTransport, stopBot
	t.Cleanup(func() { http.DefaultTransport, stopBot = prev, prevStop })
	http.DefaultTransport = transportFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	})
	for _, state := range []string{"none", "bot.json without an account"} {
		for name, stop := range map[string]error{"stopped": nil, "failed": errors.New("systemctl: not found"), "no service": errBotNoService} {
			for path, run := range map[string]func(*wiz) error{
				"notifications only": func(w *wiz) error {
					w.tgChat, w.tgWho = 8, "@new"
					w.newTelegram(context.Background(), bufio.NewReader(strings.NewReader("\n")))
					return nil
				},
				"ntfy": func(w *wiz) error {
					return w.notifyStep(context.Background(), bufio.NewReader(strings.NewReader("4\nnew\n")), "English")
				},
				"skip": func(w *wiz) error {
					return w.notifyStep(context.Background(), bufio.NewReader(strings.NewReader("5\n")), "English")
				},
			} {
				t.Run(state+"/"+name+"/"+path, func(t *testing.T) {
					tmp, _ := filepath.EvalSymlinks(t.TempDir())
					dir, sd := filepath.Join(tmp, "etc"), filepath.Join(tmp, "state")
					settingsDir(t, dir)
					t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
					t.Setenv("NOTIFY_URL", "")
					os.WriteFile(filepath.Join(dir, "shentu.toml"), []byte("state_dir = '"+sd+"'\n"), 0o600)
					if state != "none" {
						if err := withBotState(sd, func(*botState) error { return nil }); err != nil {
							t.Fatal(err)
						}
					}
					stopBot = func(context.Context) error { return stop }
					w := &wiz{}
					var err error
					out := stdoutOf(t, func() { err = run(w) })
					if err != nil || len(w.unfinished) != 0 {
						t.Errorf("err %v, unfinished %q", err, w.unfinished)
					}
					if strings.Contains(out, "can no longer operate") || strings.Contains(out, "can still operate") {
						t.Errorf("speaks of an account of before:\n%s", out)
					}
				})
			}
		}
	}
}

// The patrol removes the pairing too, by the same rule; the daily report
// says so for a day.
func TestPatrolUnpairs(t *testing.T) {
	for _, c := range []struct {
		name, main string
		dry, off   bool
	}{
		{name: "no channel", off: true},
		{name: "dry run", dry: true},
		{name: "in doubt", main: "[notify]\nurl = \"${NOTIFY_TOKEN_X}\"\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tmp, _ := filepath.EvalSymlinks(t.TempDir())
			dir, state := filepath.Join(tmp, "etc"), filepath.Join(tmp, "state")
			settingsDir(t, dir)
			t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
			os.WriteFile(filepath.Join(dir, "shentu.toml"), []byte("state_dir = '"+state+"'\n"+c.main), 0o600)
			if err := withBotState(state, func(s *botState) error { s.UserID, s.ChatID, s.UserName = 7, 7, "@ci"; return nil }); err != nil {
				t.Fatal(err)
			}
			cfg := &Config{StateDir: state}
			ctx, cancel := context.WithCancel(context.Background())
			cancel() // the checks are not what is tested
			patrol(ctx, cfg, &tools.Env{HTTP: &http.Client{}}, false, c.dry, false)
			var id int64
			withBotState(state, func(s *botState) error { id = s.UserID; return nil })
			if (id == 0) != c.off {
				t.Errorf("paired with %d, want unpaired %v", id, c.off)
			}
			// A bot of v0.5.9 still runs: it writes the file again with the fields it knows.
			var known struct {
				ChatID   int64  `json:"chat_id,omitempty"`
				UserID   int64  `json:"user_id,omitempty"`
				UserName string `json:"user_name,omitempty"`
				Offset   int64  `json:"offset,omitempty"`
			}
			p := filepath.Join(state, "bot.json")
			b, _ := os.ReadFile(p)
			if err := json.Unmarshal(b, &known); err != nil {
				t.Fatal(err)
			}
			b, _ = json.Marshal(known)
			os.WriteFile(p, b, 0o600)
			if s := botUnpairedSection(cfg, time.Now()); (s != "") != c.off || c.off && !strings.Contains(s, botStopCmd()) {
				t.Errorf("daily report: %q", s)
			}
			if s := botUnpairedSection(cfg, time.Now().Add(26*time.Hour)); s != "" {
				t.Errorf("a day later: %q", s)
			}
			withBotState(state, func(s *botState) error { s.UserID = 8; return nil })
			if s := botUnpairedSection(cfg, time.Now()); s != "" {
				t.Errorf("paired again: %q", s)
			}
		})
	}
}

// The pairing removed while the bot runs: the bot's own writes do not bring
// it back, and the account is not answered.
func TestUnpairedWhileBotRuns(t *testing.T) {
	b, _ := levelBot(t, nil, [4]int{2, 2, 2, 2})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	polls, sent := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/getUpdates") {
			if strings.HasSuffix(r.URL.Path, "/sendMessage") {
				sent++
			}
			w.Write([]byte(`{"ok":true,"result":{"message_id":1}}`))
			return
		}
		switch polls++; polls {
		case 1: // the bot has read its state and waits for messages
			if who, err := unpairBot(b.cfg, "patrol"); err != nil || who == "" {
				t.Errorf("unpair: %q %v", who, err)
			}
			sent = 0 // the bot's welcome, before
			fmt.Fprintf(w, `{"ok":true,"result":[{"update_id":5,"message":{"message_id":1,"from":{"id":%d},"chat":{"id":%d,"type":"private"},"text":"/usage"}}]}`, pairedUser, pairedChat)
		case 2:
			w.Write([]byte(`{"ok":true,"result":[]}`))
		default:
			cancel()
			w.Write([]byte(`{"ok":true,"result":[]}`))
		}
	}))
	defer srv.Close()
	b.api, b.hc = srv.URL, srv.Client()
	b.run(ctx)
	var st botState
	withBotState(b.cfg.StateDir, func(s *botState) error { st = *s; return nil })
	if polls < 3 || st.Offset != 6 {
		t.Fatalf("%d polls, offset %d: the bot did not go on", polls, st.Offset)
	}
	if st.UserID != 0 || st.ChatID != 0 || sent != 0 {
		t.Errorf("paired with %d in chat %d, %d messages sent", st.UserID, st.ChatID, sent)
	}
}

// Unpairing forgets the one-time code app and an action that waits. Paired
// again, confirm = 2 refuses until the app is set up again.
func TestUnpairForgetsCodeApp(t *testing.T) {
	b, tg := levelBot(t, nil, [4]int{3, 4, 2, 2})
	withBotState(b.cfg.StateDir, func(s *botState) error {
		s.TOTPSecret, s.TOTPLast = "OLD", 9
		s.Action = &pendingAction{Nonce: "n", Tool: "block_ip", Expires: time.Now().Add(time.Minute)}
		return nil
	})
	if _, err := unpairBot(b.cfg, "setup"); err != nil {
		t.Fatal(err)
	}
	var st botState
	withBotState(b.cfg.StateDir, func(s *botState) error { st = *s; return nil })
	if st.TOTPSecret != "" || st.TOTPLast != 0 || st.Action != nil {
		t.Errorf("kept: secret %q, last %d, action %+v", st.TOTPSecret, st.TOTPLast, st.Action)
	}
	pairDirectly(t, b)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if b.confirmCode(ctx, pairedChat) || ctx.Err() != nil {
		t.Errorf("without a code app: accepted, or a code asked for (%v)", ctx.Err())
	}
	if n := len(tg.sent()); n == 0 || tg.sent()[n-1]["text"] != b.t("no_totp") {
		t.Errorf("sent %v, want how to set the app up", tg.sent())
	}
}

// When the pairing was removed could not be written down: the pairing is
// removed all the same, and the audit log says the daily report will not.
func TestUnpairedNoticeNotKept(t *testing.T) {
	tmp, _ := filepath.EvalSymlinks(t.TempDir())
	dir, state := filepath.Join(tmp, "etc"), filepath.Join(tmp, "state")
	settingsDir(t, dir)
	t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
	os.WriteFile(filepath.Join(dir, "shentu.toml"), []byte("state_dir = '"+state+"'\n"), 0o600)
	if err := withBotState(state, func(s *botState) error { s.UserID, s.ChatID = 7, 7; return nil }); err != nil {
		t.Fatal(err)
	}
	os.Mkdir(filepath.Join(state, botOffFile), 0o700)
	if _, who, err := unpairNotTelegram(&Config{StateDir: state}, "patrol"); err != nil || who == "" {
		t.Errorf("who %q, err %v", who, err)
	}
	n := 0
	for _, e := range auditLines(t, state) {
		if e.Tool == "bot_off" && !e.OK && strings.Contains(e.Error, "daily report") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d audit entries on the notice, want 1", n)
	}
}

// A pairing that could not be removed is said, and logged as failed.
func TestUnpairFailed(t *testing.T) {
	tmp, _ := filepath.EvalSymlinks(t.TempDir())
	dir, state := filepath.Join(tmp, "etc"), filepath.Join(tmp, "state")
	settingsDir(t, dir)
	t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
	os.WriteFile(filepath.Join(dir, "shentu.toml"), []byte("state_dir = '"+state+"'\n"), 0o600)
	if err := withBotState(state, func(s *botState) error { s.UserID, s.ChatID = 7, 7; return nil }); err != nil {
		t.Fatal(err)
	}
	os.Mkdir(filepath.Join(state, "bot.json.tmp"), 0o700) // the new file cannot be written
	kind, _, err := unpairNotTelegram(&Config{StateDir: state}, "patrol")
	if kind != "none" || err == nil {
		t.Errorf("kind %q, err %v", kind, err)
	}
	if log := auditLines(t, state); len(log) != 1 || log[0].Tool != "bot_off" || log[0].OK || log[0].Error == "" {
		t.Errorf("audit: %+v", log)
	}
	prev := stopBot
	t.Cleanup(func() { stopBot = prev })
	stopBot = func(context.Context) error { return errBotNoService }
	os.Remove(filepath.Join(state, "bot.lock")) // it fails before whose pairing it is was read
	os.Mkdir(filepath.Join(state, "bot.lock"), 0o700)
	w := &wiz{}
	out := stdoutOf(t, func() { w.botOff(context.Background(), true) })
	if got := strings.Join(w.unfinished, "\n"); strings.Contains(out+got, "was stopped") || !strings.Contains(got, asAdmin("shentu bot unpair")) {
		t.Errorf("without a service: %q\n%s", got, out)
	}
}

// Skipped, but the url is written in shentu.toml itself: said, not ended as
// done. Settings that cannot be read are not taken for none: a channel kept
// for that leaves the bot as it is.
func TestSetupChannelNotSetups(t *testing.T) {
	prev, prevStop := http.DefaultTransport, stopBot
	t.Cleanup(func() { http.DefaultTransport, stopBot = prev, prevStop })
	http.DefaultTransport = transportFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("unreachable") })
	stops := 0
	stopBot = func(context.Context) error { stops++; return nil }
	for _, c := range []struct{ name, main, in, env, want string }{
		{"url in shentu.toml", "[notify]\nurl = \"ntfy://ntfy.sh/a\"\n", "y\n5\n", "", "notifications still go to"},
		{"unreadable", "[notify\n", "4\nx\nn\n", "NOTIFY_URL=ntfy://ntfy.sh/a\n", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			tmp, _ := filepath.EvalSymlinks(t.TempDir())
			dir := filepath.Join(tmp, "etc")
			settingsDir(t, dir)
			t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
			t.Setenv("NOTIFY_URL", "")
			os.WriteFile(filepath.Join(dir, "shentu.toml"), []byte("state_dir = '"+filepath.Join(tmp, "state")+"'\n"+c.main), 0o600)
			os.WriteFile(filepath.Join(dir, "env"), []byte("OTHER=1\n"+c.env), 0o600)
			w := &wiz{}
			if err := w.notifyStep(context.Background(), bufio.NewReader(strings.NewReader(c.in)), "English"); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(w.unfinished, "\n"); !strings.Contains(got, c.want) || c.want == "" && got != "" {
				t.Errorf("unfinished %q, want %q in it", got, c.want)
			}
			if stops != 0 {
				t.Errorf("the bot was stopped %d times", stops)
			}
			if b, _ := os.ReadFile(filepath.Join(dir, "env")); string(b) != "OTHER=1\n"+c.env {
				t.Errorf("env file %q", b)
			}
		})
	}
}

// An offset without a bot's id does not say whose it is. What is close below
// it was this bot's, handled before the update: a /lockdown is not run twice.
func TestBotOffsetWithoutBot(t *testing.T) {
	for id, again := range map[int64]bool{899: false, 800: false, 700: true, 900: true} {
		b, _ := levelBot(t, nil, [4]int{2, 2, 2, 2})
		var st botState
		if err := withBotState(b.cfg.StateDir, func(s *botState) error { s.Offset, s.OffsetBot = 900, ""; st = *s; return nil }); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		n := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/getUpdates") {
				w.Write([]byte(`{"ok":true,"result":true}`))
				return
			}
			if n++; n == 1 {
				fmt.Fprintf(w, `{"ok":true,"result":[{"update_id":%d,"message":{"message_id":1,"from":{"id":%d},"chat":{"id":%d,"type":"private"},"text":"/lockdown"}}]}`, id, st.UserID, st.ChatID)
				return
			}
			cancel()
			w.Write([]byte(`{"ok":true,"result":[]}`))
		}))
		b.api, b.hc = srv.URL, srv.Client()
		b.run(ctx)
		cancel()
		srv.Close()
		paused := ""
		withBotState(b.cfg.StateDir, func(s *botState) error { paused = s.Paused; return nil })
		if (paused != "") != again {
			t.Errorf("update %d after offset 900: paused %q, want handled %v", id, paused, again)
		}
	}
}

// Each bot counts its own updates: the offset kept from another bot is not
// used, or a new bot whose count is lower would answer nothing.
func TestBotOffsetOfAnotherBot(t *testing.T) {
	for of, want := range map[string]int64{"1": 900, "111": 0, "": 0} {
		b, _ := levelBot(t, nil, [4]int{2, 2, 2, 2}) // its token is 1:T
		if err := withBotState(b.cfg.StateDir, func(s *botState) error { s.Offset, s.OffsetBot = 900, of; return nil }); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var got []int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/getUpdates") {
				w.Write([]byte(`{"ok":true,"result":true}`))
				return
			}
			var q struct{ Offset int64 }
			json.NewDecoder(r.Body).Decode(&q)
			got = append(got, q.Offset)
			if len(got) == 1 {
				w.Write([]byte(`{"ok":true,"result":[{"update_id":950}]}`))
				return
			}
			cancel()
			w.Write([]byte(`{"ok":true,"result":[]}`))
		}))
		b.api, b.hc = srv.URL, srv.Client()
		b.run(ctx)
		cancel()
		srv.Close()
		if len(got) < 2 || got[0] != want || got[1] != 951 {
			t.Errorf("offset of bot %q: asked from %v, want %d, then 951", of, got, want)
		}
	}
}

// The bot running before that could not be stopped: said in the wizard's
// language with the command to try again, and counted as not finished.
func TestBotNotStoppedSaid(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "etc")
	settingsDir(t, dir)
	t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
	os.WriteFile(filepath.Join(dir, "shentu.toml"), nil, 0o600)
	prev := startBot
	t.Cleanup(func() { startBot = prev })
	startBot = func(context.Context, *Config) error { return botNotStopped{errors.New("lock held")} }
	for zh, want := range map[bool]string{false: "could not be stopped", true: "停不下來"} {
		w := &wiz{zh: zh}
		stdoutOf(t, func() { w.startBotService(context.Background()) })
		got := strings.Join(w.unfinished, "\n")
		if !strings.Contains(got, want) || !strings.Contains(got, "lock held") || !strings.Contains(got, asAdmin("shentu service install --bot")) || zh && strings.Contains(got, "stopped") {
			t.Errorf("zh %v: %q", zh, got)
		}
	}
}
