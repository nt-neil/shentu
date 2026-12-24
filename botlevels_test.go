package main

import (
	"bufio"
	"context"
	"encoding/base32"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestTOTP(t *testing.T) {
	// RFC 6238 test vector (SHA-1): T = 59 s → 94287082, of which the last 6 digits.
	if got := totpCode([]byte("12345678901234567890"), 1); got != "287082" {
		t.Errorf("totpCode = %s, want 287082", got)
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	now := time.Unix(59, 0)
	step, ok := totpCheck(secret, "287082", 0, now)
	if !ok {
		t.Fatal("valid code refused")
	}
	if _, ok := totpCheck(secret, "287082", step, now); ok {
		t.Errorf("a code was accepted twice")
	}
	if _, ok := totpCheck(secret, "000000", 0, now); ok {
		t.Errorf("wrong code accepted")
	}
}

func levelBot(t *testing.T, model *hostileModel, levels [4]int) (*bot, *fakeTelegram) {
	b, tg := testBot(t, model, levels[0] >= 3)
	b.cfg.Bot.Interaction, b.cfg.Bot.Answers, b.cfg.Bot.Confirm, b.cfg.Bot.Protection = levels[0], levels[1], levels[2], levels[3]
	pairDirectly(t, b)
	return b, tg
}

// blockDecision returns the audit entry of block_ip once the answer that
// made it, or declined it, is over: each caller has let it reach its end.
func blockDecision(t *testing.T, b *bot) *logEntry {
	answered(t, b)
	for _, e := range auditLines(t, b.cfg.StateDir) {
		if e.Tool == "block_ip" {
			return &e
		}
	}
	return nil
}

// waitFor waits until cond holds, checking it every 10 ms, or fails the test.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// confirm = 1: Telegram only proposes; the action waits for `shentu bot approve`.
func TestBotConfirmOnServer(t *testing.T) {
	stubGate(t, nil) // the gate allows: this tests the confirmation (U1 asks only what the gate would let through)
	if runtime.GOOS == "windows" {
		t.Skip("no control tool runs on Windows (the MVP is read-only; block_ip refuses there), so this confirm flow cannot start")
	}
	for _, approve := range []string{"n\n", "y\n"} {
		model := &hostileModel{replies: []string{call("block_ip", `{"ip":"203.0.113.9","reason":"x"}`), done}}
		b, tg := levelBot(t, model, [4]int{3, 4, 1, 2})
		b.handle(context.Background(), msg(pairedUser, pairedChat, "private", "block it"))
		var waiting bool
		for i := 0; i < 150 && !waiting; i++ {
			withBotState(b.cfg.StateDir, func(s *botState) error { waiting = s.Action != nil; return nil })
			time.Sleep(20 * time.Millisecond)
		}
		if !waiting {
			t.Fatal("no action waited for the server")
		}
		for _, s := range tg.sent() {
			if _, ok := s["reply_markup"]; ok {
				t.Errorf("confirm = 1 offered a Telegram button")
			}
		}
		var out strings.Builder
		botApprove(b.cfg, bufio.NewReader(strings.NewReader(approve)), &out)
		e := blockDecision(t, b)
		if e == nil || e.Confirmed != (approve == "y\n") {
			t.Errorf("approve %q: decision %+v", strings.TrimSpace(approve), e)
		}
	}
}

// confirm = 2: ✅ alone is not enough; the authenticator code is required.
func TestBotConfirmNeedsCode(t *testing.T) {
	stubGate(t, nil) // the gate allows: this tests the confirmation (U1 asks only what the gate would let through)
	model := &hostileModel{replies: []string{call("block_ip", `{"ip":"203.0.113.9","reason":"x"}`), done}}
	b, tg := levelBot(t, model, [4]int{3, 4, 2, 2})
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	withBotState(b.cfg.StateDir, func(s *botState) error { s.TOTPSecret = secret; return nil })
	ctx := context.Background()
	b.handle(ctx, msg(pairedUser, pairedChat, "private", "block it"))
	nonce := ""
	waitFor(t, "the ✅ button", func() bool {
		for _, s := range tg.sent() {
			if rm, ok := s["reply_markup"].(map[string]any); ok {
				data := rm["inline_keyboard"].([]any)[0].([]any)[0].(map[string]any)["callback_data"].(string)
				nonce, _, _ = strings.Cut(data, ":")
			}
		}
		return nonce != ""
	})
	var u tgUpdate
	u.Callback = &struct {
		ID      string     `json:"id"`
		From    tgUser     `json:"from"`
		Data    string     `json:"data"`
		Message *tgMessage `json:"message"`
	}{ID: "q", From: tgUser{ID: pairedUser}, Data: nonce + ":y", Message: msg(pairedUser, pairedChat, "private", "").Message}
	b.handle(ctx, u)
	// Each code goes in once the bot asks for one and has taken the one before:
	// a code sent while the last one is still unread would be dropped.
	codeTaken := func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.codeWait != nil && len(b.codeWait) == 0
	}
	for _, wrong := range []string{"000000", "111111", "222222"} {
		waitFor(t, "the bot to ask for a code", codeTaken)
		b.handle(ctx, msg(pairedUser, pairedChat, "private", wrong))
	}
	e := blockDecision(t, b)
	if e == nil || e.Confirmed {
		t.Errorf("✅ and three wrong codes must not run the action: %+v", e)
	}
}

// confirm = 4 runs at once, but it is still logged and the model is still told.
func TestBotConfirmNone(t *testing.T) {
	stubGate(t, nil) // the gate allows: this tests the confirmation (U1 asks only what the gate would let through)
	if runtime.GOOS == "windows" {
		t.Skip("no control tool runs on Windows (the MVP is read-only; block_ip refuses there), so this confirm flow cannot start")
	}
	model := &hostileModel{replies: []string{call("block_ip", `{"ip":"203.0.113.9","reason":"x"}`), done}}
	b, tg := levelBot(t, model, [4]int{3, 4, 4, 2})
	b.handle(context.Background(), msg(pairedUser, pairedChat, "private", "block it"))
	e := blockDecision(t, b)
	if e == nil || !e.Confirmed {
		t.Errorf("confirm = 4 did not run: %+v", e)
	}
	for _, s := range tg.sent() {
		if _, ok := s["reply_markup"]; ok {
			t.Errorf("confirm = 4 still asked")
		}
	}
}

// answers = 1 and 2 are capped in code, whatever the model writes.
func TestBotAnswerCap(t *testing.T) {
	long := strings.Repeat("x", 5000)
	model := &hostileModel{replies: []string{`{"role":"assistant","content":"` + long + `"}`}}
	b, tg := levelBot(t, model, [4]int{2, 1, 2, 2})
	b.handle(context.Background(), msg(pairedUser, pairedChat, "private", "status?"))
	for i := 0; i < 150; i++ {
		for _, s := range tg.sent() {
			if txt, _ := s["text"].(string); strings.HasPrefix(txt, "xxx") {
				if n := len([]rune(txt)); n > 401 {
					t.Errorf("answers = 1 sent %d characters", n)
				}
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no answer sent")
}

// /lockdown works for the paired user only, unpairs and pauses.
func TestBotLockdown(t *testing.T) {
	b, _ := levelBot(t, &hostileModel{replies: []string{done}}, [4]int{2, 2, 2, 2})
	withBotState(b.cfg.StateDir, func(s *botState) error { s.TOTPSecret = "OLD"; return nil })
	b.handle(context.Background(), msg(2002, 2002, "private", "/lockdown"))
	var st botState
	withBotState(b.cfg.StateDir, func(s *botState) error { st = *s; return nil })
	if st.Paused != "" || st.UserID == 0 {
		t.Fatalf("a stranger's /lockdown took effect")
	}
	b.handle(context.Background(), msg(pairedUser, pairedChat, "private", "/lockdown"))
	withBotState(b.cfg.StateDir, func(s *botState) error { st = *s; return nil })
	if st.Paused == "" || st.UserID != 0 || st.TOTPSecret != "" {
		t.Errorf("lockdown did not unpair and pause: %+v", st)
	}
}

// A 409 (someone else reads this bot's updates) pauses at protection 1–2, not at 3.
func TestBotTokenLeak(t *testing.T) {
	for prot, wantPause := range map[int]bool{2: true, 3: false} {
		b, _ := levelBot(t, nil, [4]int{2, 2, 2, prot})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/getUpdates") {
				w.WriteHeader(409)
				w.Write([]byte(`{"ok":false,"description":"Conflict: terminated by other getUpdates request"}`))
				return
			}
			w.Write([]byte(`{"ok":true,"result":true}`))
		}))
		b.api, b.hc = srv.URL, srv.Client()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		b.run(ctx)
		cancel()
		srv.Close()
		var st botState
		withBotState(b.cfg.StateDir, func(s *botState) error { st = *s; return nil })
		if (st.Paused != "") != wantPause {
			t.Errorf("protection %d: paused = %q", prot, st.Paused)
		}
	}
}

// Telegram answers with errors only: a stop during the wait before the next
// try ends the bot at once, not after that wait.
func TestBotStopsWhileItWaits(t *testing.T) {
	b, _ := levelBot(t, nil, [4]int{2, 2, 2, 2})
	failed := make(chan bool, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/getUpdates") {
			w.WriteHeader(502)
			w.Write([]byte(`{"ok":false,"description":"Bad Gateway"}`))
			failed <- true
			return
		}
		w.Write([]byte(`{"ok":true,"result":true}`))
	}))
	defer srv.Close()
	b.api, b.hc = srv.URL, srv.Client()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- b.run(ctx) }()
	for range 2 { // after the second error it waits 2 seconds
		select {
		case <-failed:
		case <-time.After(20 * time.Second):
			t.Fatal("the bot did not ask for messages")
		}
	}
	time.Sleep(200 * time.Millisecond) // the answer is read, the wait has begun
	cancel()
	select {
	case err := <-ended:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(time.Second):
		t.Error("still running a second after it was stopped")
		<-ended
	}
}

// Interaction 1 reads nothing at all, and raising a level is logged.
func TestBotLevelsAtStart(t *testing.T) {
	b, tg := levelBot(t, nil, [4]int{1, 2, 2, 2})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b.run(ctx)
	if len(tg.calls) != 0 {
		t.Errorf("interaction = 1 still called Telegram: %v", tg.calls)
	}
	b2, _ := levelBot(t, nil, [4]int{3, 3, 4, 3})
	b2.noteLevelChanges(context.Background())
	found := false
	for _, e := range auditLines(t, b2.cfg.StateDir) {
		found = found || e.Tool == "bot_levels"
	}
	if !found {
		t.Errorf("raised levels were not logged")
	}
}

func TestBotUnitHasNoNetAdmin(t *testing.T) {
	b, _ := os.ReadFile("packaging/shentu-bot.service")
	for _, l := range strings.Split(string(b), "\n") {
		if (strings.HasPrefix(l, "CapabilityBoundingSet=") || strings.HasPrefix(l, "AmbientCapabilities=")) && (strings.Contains(l, "CAP_NET_ADMIN") || strings.Contains(l, "CAP_NET_RAW")) {
			t.Errorf("the bot unit grants CAP_NET_ADMIN or CAP_NET_RAW; only the setup drop-in for interaction 3-4 may")
		}
	}
}

// Wrong codes add up across requests: five in a row pause the bot.
func TestBotCodeFailuresPause(t *testing.T) {
	b, _ := levelBot(t, &hostileModel{replies: []string{done}}, [4]int{3, 4, 2, 2})
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	withBotState(b.cfg.StateDir, func(s *botState) error { s.TOTPSecret, s.CodeFails = secret, 3; return nil })
	ctx := context.Background()
	done := make(chan bool)
	go func() { done <- b.confirmCode(ctx, pairedChat) }()
	for _, c := range []string{"000000", "111111"} {
		for i := 0; i < 100; i++ {
			b.mu.Lock()
			w := b.codeWait
			b.mu.Unlock()
			if w != nil {
				w <- c
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if <-done {
		t.Fatal("wrong codes were accepted")
	}
	var st botState
	withBotState(b.cfg.StateDir, func(s *botState) error { st = *s; return nil })
	if st.Paused == "" {
		t.Errorf("five wrong codes in total did not pause the bot (fails = %d)", st.CodeFails)
	}
}

// The chat gets plain sentences, not level numbers; confirm is left out when the chat cannot act.
func TestWelcomeIsPlain(t *testing.T) {
	w := welcome([4]int{3, 2, 3, 2}, true)
	for _, want := range []string{"解除封鎖某個 IP，或封鎖有查證證據的 IP", "重點摘要", "按 ✅ 才會執行", "立刻暫停", "/lockdown"} {
		if !strings.Contains(w, want) {
			t.Errorf("welcome lacks %q:\n%s", want, w)
		}
	}
	if strings.Contains(w, ": 3") || strings.Contains(w, "(") {
		t.Errorf("welcome shows level numbers:\n%s", w)
	}
	if strings.Contains(welcome([4]int{2, 2, 3, 2}, true), "要動手的操作") {
		t.Errorf("question-only chat is told about confirming actions")
	}
	if got := levelLines([4]int{3, 4, 3, 2}, []int{1}, false); strings.Count(got, "•") != 1 {
		t.Errorf("change notice lists unchanged ranges: %q", got)
	}
}
