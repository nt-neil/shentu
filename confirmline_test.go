package main

import (
	"bufio"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A confirmation piped from Windows PowerShell 5.1 starts with a UTF-8 byte
// order mark (seen on GitHub's runners, 12-09: b'\xef\xbb\xbfy\r\n'). One
// leading mark is dropped; every other answer reads as before.
func TestAnsweredYesBOM(t *testing.T) {
	const bom = "\ufeff"
	for line, want := range map[string]bool{
		bom + "y\r\n":       true,
		bom + "y\n":         true,
		bom + "n\r\n":       false,
		bom:                 false,
		bom + "\r\n":        false,
		bom + bom + "y\r\n": false,
		"y" + bom + "\r\n":  false,
		" " + bom + "y\n":   false,
		// as before
		"y\n":   true,
		"y\r\n": true,
		"Y\n":   true,
		" y \n": true,
		"n\n":   false,
		"":      false,
		"\n":    false,
		"yes\n": false,
		"ｙ\n":   false,
	} {
		if got := answeredYes(line); got != want {
			t.Errorf("%q: %v, want %v", line, got, want)
		}
	}
}

// The approval the server's operator types for a Telegram proposal
// (confirm = 1), piped from Windows PowerShell: approved with the mark,
// declined for n with it.
func TestBotApproveBOM(t *testing.T) {
	for in, want := range map[string]bool{"\ufeffy\r\n": true, "\ufeffn\r\n": false, "\ufeff\ufeffy\r\n": false} {
		// not made here: Shentu makes its state directory (on Windows with its ACL), as testBot
		tmp, _ := filepath.EvalSymlinks(t.TempDir())
		cfg := &Config{StateDir: filepath.Join(tmp, "state")}
		if err := withBotState(cfg.StateDir, func(s *botState) error {
			s.Action = &pendingAction{Nonce: "n1", Tool: "block_ip", Preview: "x", At: time.Now(), Expires: time.Now().Add(time.Minute)}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := botApprove(cfg, bufio.NewReader(strings.NewReader(in)), io.Discard); err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		var a pendingAction
		withBotState(cfg.StateDir, func(s *botState) error { a = *s.Action; return nil })
		if !a.Decided || a.Approved != want {
			t.Errorf("%q: decided %v approved %v, want approved %v", in, a.Decided, a.Approved, want)
		}
	}
}

// shentu setup's questions (yesNo): one leading mark dropped, the rest as
// before (Enter takes the default, y and yes are yes).
func TestSetupYesNoBOM(t *testing.T) {
	const bom = "\ufeff"
	for _, def := range []bool{false, true} {
		for line, want := range map[string]bool{
			bom + "y\r\n":       true,
			bom + "yes\r\n":     true,
			bom + "n\r\n":       false,
			bom + "\r\n":        def,
			bom + bom + "y\r\n": false,
			"y" + bom + "\r\n":  false,
			" " + bom + "y\n":   false,
			// as before
			"y\n":   true,
			"yes\n": true,
			"Y\n":   true,
			"n\n":   false,
			"\n":    def,
			"":      def,
			"ｙ\n":   false,
		} {
			if got := (&wiz{}).yesNo(bufio.NewReader(strings.NewReader(line)), "q?", def); got != want {
				t.Errorf("default %v, %q: %v, want %v", def, line, got, want)
			}
		}
	}
}
