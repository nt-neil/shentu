package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	})
	const old = "telegram://111:x@telegram?chats=7"
	for _, c := range []struct {
		name, in, toml  string
		noBot           bool // no bot ran here
		stop            error
		paired          bool // after
		stops           int
		url, unfinished string
	}{
		{name: "ntfy", in: "y\n4\nnew\n", stops: 1, url: "ntfy://ntfy.sh/new"},
		{name: "skip", in: "y\n5\n", stops: 1},
		{name: "kept", in: "n\n", paired: true, url: old},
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
			os.WriteFile(filepath.Join(dir, "env"), []byte("OTHER=1\nNOTIFY_URL="+old+"\n"), 0o600)
			if !c.noBot {
				if err := withBotState(state, func(s *botState) error { s.UserID, s.ChatID, s.UserName = 7, 7, "@ci"; return nil }); err != nil {
					t.Fatal(err)
				}
			}
			stops := 0
			stopBot = func(context.Context) error { stops++; return c.stop }

			w := &wiz{}
			if err := w.notifyStep(context.Background(), bufio.NewReader(strings.NewReader(c.in)), "English"); err != nil {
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
			if (c.unfinished == "") != (w.unfinished == "") || !strings.Contains(w.unfinished, c.unfinished) {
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
			if (w.unfinished != "") != (c.stop != nil) || c.stop != nil && (!strings.Contains(w.unfinished, botStopCmd()) || !strings.Contains(w.unfinished, "忙碌")) {
				t.Errorf("unfinished: %q", w.unfinished)
			}
		})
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
