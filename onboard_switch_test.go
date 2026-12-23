package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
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
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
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
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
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
		var at int64 = -1
		in := bufio.NewReader(readerFunc(func(p []byte) (int, error) {
			if at < 0 {
				at = paired(t, state) // the first question
			}
			return copy(p, "1\n"), nil
		}))
		w.newTelegram(context.Background(), in)
		if at != 0 || w.was != "@old (id 7)" {
			t.Errorf("paired with %d when the levels are asked; before: %q", at, w.was)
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
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
			t.Setenv("NOTIFY_URL", c.env)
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
			if c.unpaired && !slices.Equal(log, []string{"bot_off", "bot_unpair"}) || !c.unpaired && len(log) != 0 {
				t.Errorf("audit: %v", log)
			}
		})
	}
}

// Where ending would only start the bot again, it waits until it is stopped.
func TestBotWithoutTokenWaits(t *testing.T) {
	prev := respawned
	t.Cleanup(func() { respawned = prev })
	respawned = true
	tmp, _ := filepath.EvalSymlinks(t.TempDir())
	t.Setenv("SHENTU_CONFIG", filepath.Join(tmp, "shentu.toml"))
	state := filepath.Join(tmp, "state")
	os.WriteFile(filepath.Join(tmp, "shentu.toml"), []byte("state_dir = '"+state+"'\n"), 0o600)
	if err := withBotState(state, func(s *botState) error { s.UserID = 7; return nil }); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := botCommand(ctx, &Config{StateDir: state}, nil, nil); err != nil || ctx.Err() == nil {
		t.Errorf("ended with %v before it was stopped (%v)", err, ctx.Err())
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
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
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
			t.Setenv("SHENTU_CONFIG", filepath.Join(tmp, "shentu.toml"))
			state := filepath.Join(tmp, "state")
			os.WriteFile(filepath.Join(tmp, "shentu.toml"), []byte("state_dir = '"+state+"'\n"+c.main), 0o600)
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
			if s := botUnpairedSection(cfg, time.Now()); (s != "") != c.off || c.off && !strings.Contains(s, botStopCmd()) {
				t.Errorf("daily report: %q", s)
			}
			if s := botUnpairedSection(cfg, time.Now().Add(26*time.Hour)); s != "" {
				t.Errorf("a day later: %q", s)
			}
		})
	}
}

// The offset of before v0.6.0 does not say whose it is. What is close below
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
