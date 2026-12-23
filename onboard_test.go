package main

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nt-neil/shentu/tools"
)

// waitForStart accepts only "/start <code>" from a person in a private chat.
func TestWaitForStart(t *testing.T) {
	var mu sync.Mutex
	served := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !strings.HasSuffix(r.URL.Path, "/getUpdates") || served {
			w.Write([]byte(`{"ok":true,"result":[]}`))
			return
		}
		served = true
		w.Write([]byte(`{"ok":true,"result":[
			{"update_id":1,"message":{"text":"/start ABCD2345","chat":{"id":-5,"type":"group"},"from":{"username":"g"}}},
			{"update_id":2,"message":{"text":"/start wrong","chat":{"id":6,"type":"private"},"from":{"username":"x"}}},
			{"update_id":3,"message":{"text":"/start ABCD2345","chat":{"id":7,"type":"private"},"from":{"is_bot":true,"username":"b"}}},
			{"update_id":4,"message":{"text":"/start ABCD2345","chat":{"id":8,"type":"private"},"from":{"username":"owner"}}}]}`))
	}))
	defer srv.Close()
	tg := &telegramClient{api: srv.URL, token: "1:T", hc: srv.Client()}
	for text, want := range map[string]bool{"ABCD2345": true, "abcd-2345": true, " /start ABCD2345": true, "abcd 2345": true, "ABCD234": false, "/start": false} {
		if codeMatches(text, "ABCD2345") != want {
			t.Errorf("codeMatches(%q) != %v", text, want)
		}
	}
	chat, who, err := waitForStart(context.Background(), tg, "ABCD2345", 5*time.Second)
	if err != nil || chat != 8 || who != "@owner" {
		t.Errorf("waitForStart = %d %q %v, want 8 @owner", chat, who, err)
	}
	if _, _, err := waitForStart(context.Background(), tg, "ABCD2345", 1500*time.Millisecond); err == nil {
		t.Errorf("no matching /start must time out")
	}
}

// Setup run again with another channel: the first report goes to the new one,
// not to the one the env file had when setup started; and what setup runs gets the new one from the environment.
func TestSetupChangedChannel(t *testing.T) {
	tmp, _ := filepath.EvalSymlinks(t.TempDir())
	dir := filepath.Join(tmp, "etc")
	settingsDir(t, dir)
	t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
	t.Setenv("NOTIFY_URL", "")
	os.WriteFile(filepath.Join(dir, "shentu.toml"), nil, 0o644)
	os.WriteFile(filepath.Join(dir, "setup.toml"), []byte("[notify]\nurl = \"${NOTIFY_URL}\"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "env"), []byte("NOTIFY_URL=ntfy://ntfy.sh/old\n"), 0o600)
	var sent []string
	prev := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = prev })
	http.DefaultTransport = roundTrip(func(r *http.Request) (*http.Response, error) {
		sent = append(sent, r.URL.Host+r.URL.Path)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	})

	cfg, err := loadConfig(configPath()) // as the wizard does first
	if err != nil || cfg.Notify.URL != "ntfy://ntfy.sh/old" {
		t.Fatalf("before: %v %v", cfg, err)
	}
	u, err := (&wiz{}).chooseNotify(context.Background(), bufio.NewReader(strings.NewReader("4\nnew\n")))
	if err != nil || u != "ntfy://ntfy.sh/new" {
		t.Fatalf("chooseNotify: %q %v", u, err)
	}
	if cfg, err = loadConfig(configPath()); err != nil {
		t.Fatal(err)
	}
	env := &tools.Env{NotifyURL: cfg.Notify.URL, HTTP: &http.Client{}}
	if err := tools.Notify(context.Background(), env, "report", "first", "info"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"ntfy.sh/new", "ntfy.sh/new"}; !slices.Equal(sent, want) {
		t.Errorf("sent to %v, want %v (the test message, then the report)", sent, want)
	}
	if got := os.Getenv("NOTIFY_URL"); got != "ntfy://ntfy.sh/new" {
		t.Errorf("what setup runs gets NOTIFY_URL %q", got)
	}
}

// Both at once: from Telegram to another channel, or none. A report sent with
// the settings read again, as setup does for its first one, goes to the new
// channel, and the bot's account is unpaired.
func TestSetupChangedChannelWithBot(t *testing.T) {
	prev, prevStop := http.DefaultTransport, stopBot
	t.Cleanup(func() { http.DefaultTransport, stopBot = prev, prevStop })
	for in, want := range map[string]string{"y\n4\nnew\n": "ntfy://ntfy.sh/new", "y\n5\n": ""} {
		tmp, _ := filepath.EvalSymlinks(t.TempDir())
		dir, state := filepath.Join(tmp, "etc"), filepath.Join(tmp, "state")
		settingsDir(t, dir)
		t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
		t.Setenv("NOTIFY_URL", "")
		os.WriteFile(filepath.Join(dir, "shentu.toml"), []byte("state_dir = '"+state+"'\n"), 0o600)
		os.WriteFile(filepath.Join(dir, "setup.toml"), []byte("[notify]\nurl = \"${NOTIFY_URL}\"\n"), 0o600)
		os.WriteFile(filepath.Join(dir, "env"), []byte("NOTIFY_URL=telegram://111:x@telegram?chats=7\n"), 0o600)
		if err := withBotState(state, func(s *botState) error { s.UserID, s.ChatID = 7, 7; return nil }); err != nil {
			t.Fatal(err)
		}
		stops := 0
		stopBot = func(context.Context) error { stops++; return nil }
		var sent []string
		http.DefaultTransport = roundTrip(func(r *http.Request) (*http.Response, error) {
			sent = append(sent, r.URL.Host+r.URL.Path)
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
		})
		if err := (&wiz{}).notifyStep(context.Background(), bufio.NewReader(strings.NewReader(in)), "English"); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadConfig(configPath()) // as the wizard does before the report
		if err != nil || cfg.Notify.URL != want || os.Getenv("NOTIFY_URL") != want {
			t.Fatalf("%q: the channel is %q, the environment has %q, want %q (%v)", in, cfg.Notify.URL, os.Getenv("NOTIFY_URL"), want, err)
		}
		if want != "" {
			if err := tools.Notify(context.Background(), &tools.Env{NotifyURL: cfg.Notify.URL, HTTP: &http.Client{}}, "report", "first", "info"); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(sent, []string{"ntfy.sh/new", "ntfy.sh/new"}) {
				t.Errorf("sent to %v", sent)
			}
		}
		id := int64(-1)
		withBotState(state, func(s *botState) error { id = s.UserID; return nil })
		if id != 0 || stops != 1 {
			t.Errorf("%q: paired with %d, the bot was stopped %d times", in, id, stops)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// setup.toml overrides shentu.toml, and the notify URL itself stays in env.
func TestSetupTomlOverrides(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
	os.WriteFile(filepath.Join(dir, "shentu.toml"), []byte("language = \"English\"\n[notify]\nurl = \"\"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "env"), []byte("NOTIFY_URL=ntfy://ntfy.sh/x\n"), 0o600)
	os.Unsetenv("NOTIFY_URL")
	t.Cleanup(func() { os.Unsetenv("NOTIFY_URL") })
	if err := writeSetup("繁體中文", true, ""); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "setup.toml"))
	if strings.Contains(string(b), "ntfy.sh") {
		t.Errorf("the notify URL was written to setup.toml instead of the env file")
	}
	cfg, err := loadConfig(configPath())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Language != "繁體中文" || cfg.Notify.URL != "ntfy://ntfy.sh/x" {
		t.Errorf("language %q, notify %q", cfg.Language, cfg.Notify.URL)
	}
}
