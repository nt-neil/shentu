package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

// stdoutOf runs f and gives what it printed.
func stdoutOf(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	prev := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	defer func() { os.Stdout = prev }()
	f()
	w.Close()
	os.Stdout = prev
	return <-done
}

// N-373-1: a terminal whose echo cannot be turned off is not asked for a
// secret (API key, webhook URL, bot token): the error says which variable
// to set, nothing is read, and no prompt claims the input is hidden. A
// pipe or file is read, asked without "hidden"; the variable wins.
func TestAskSecretFailClosed(t *testing.T) {
	prevT, prevE := secretTerminal, secretEcho
	t.Cleanup(func() { secretTerminal, secretEcho = prevT, prevE })
	for _, v := range []string{"SHENTU_API_KEY", "SHENTU_NOTIFY_URL", "SHENTU_BOT_TOKEN"} {
		t.Setenv(v, "")
	}
	secret := "sk-" + "test-" + strings.Repeat("x", 8) // made at run time
	entries := []struct {
		name, env string
		run       func(in *bufio.Reader) error
	}{
		{"API key", "SHENTU_API_KEY", func(in *bufio.Reader) error {
			return setupHosted(context.Background(), in, "anthropic", "")
		}},
		{"webhook URL", "SHENTU_NOTIFY_URL", func(in *bufio.Reader) error {
			_, err := (&wiz{}).webhook(in, "Slack", "https://hooks.slack.com/services/")
			return err
		}},
		{"bot token", "SHENTU_BOT_TOKEN", func(in *bufio.Reader) error {
			_, err := (&wiz{}).telegram(context.Background(), in)
			return err
		}},
	}
	for _, e := range entries {
		t.Run(e.name, func(t *testing.T) {
			secretTerminal = func() bool { return true }
			secretEcho = func() (func(), error) { return nil, errors.New("stty: not a tty") }
			in := bufio.NewReader(strings.NewReader(secret + "\n"))
			var err error
			out := stdoutOf(t, func() { err = e.run(in) })
			if err == nil || !strings.Contains(err.Error(), e.env) {
				t.Errorf("echo cannot be turned off: %v, want a refusal naming %s", err, e.env)
			}
			if rest, _ := in.ReadString('\n'); rest != secret+"\n" {
				t.Errorf("the secret was read: %q left", rest)
			}
			if strings.Contains(out, "hidden") || strings.Contains(out, secret) {
				t.Errorf("printed %q", out)
			}
		})
	}
	// A pipe: asked without "hidden", read.
	secretTerminal = func() bool { return false }
	secretEcho = func() (func(), error) { t.Error("echo changed for a pipe"); return func() {}, nil }
	var got string
	var err error
	out := stdoutOf(t, func() {
		got, err = askSecret(bufio.NewReader(strings.NewReader(secret+"\n")), "Key (input hidden): ", "Key: ", "SHENTU_API_KEY", "refused")
	})
	if err != nil || got != secret || strings.Contains(out, "hidden") {
		t.Errorf("pipe: %q, %v, printed %q", got, err, out)
	}
	// A terminal whose echo turns off: hidden, read, echo turned on again.
	secretTerminal = func() bool { return true }
	on := false
	secretEcho = func() (func(), error) { return func() { on = true }, nil }
	out = stdoutOf(t, func() {
		got, err = askSecret(bufio.NewReader(strings.NewReader(secret+"\n")), "Key (input hidden): ", "Key: ", "SHENTU_API_KEY", "refused")
	})
	if err != nil || got != secret || !on || !strings.Contains(out, "hidden") {
		t.Errorf("terminal: %q, %v, echo on again %v, printed %q", got, err, on, out)
	}
	// The variable: not asked at all.
	t.Setenv("SHENTU_API_KEY", secret)
	secretEcho = func() (func(), error) { t.Error("asked though the variable is set"); return func() {}, nil }
	if got, err = askSecret(bufio.NewReader(strings.NewReader("")), "h", "p", "SHENTU_API_KEY", "refused"); err != nil || got != secret {
		t.Errorf("variable: %q, %v", got, err)
	}
}
