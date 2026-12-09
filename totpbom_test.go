package main

import (
	"bufio"
	"encoding/base32"
	"io"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

// shentu bot totp with the code piped from Windows PowerShell 5.1, which
// starts it with a UTF-8 byte order mark: one leading mark is dropped, the
// code is checked as before.
func TestBotTOTPBOM(t *testing.T) {
	const bom = "\ufeff"
	for _, c := range []struct {
		name, pre, post string
		want            bool
	}{
		{"bom+code", bom, "\r\n", true},
		{"code", "", "\r\n", true},
		{"two boms", bom + bom, "\r\n", false},
		{"bom after", "", bom + "\r\n", false},
		{"space then bom", " " + bom, "\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			tmp, _ := filepath.EvalSymlinks(t.TempDir())
			cfg := &Config{StateDir: filepath.Join(tmp, "state")}
			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			done := make(chan error, 1)
			go func() { done <- botTOTP(cfg, bufio.NewReader(inR), outW); outW.Close() }()
			// the key is printed before the prompt; answer with its current code
			re := regexp.MustCompile(`secret=([A-Z2-7]+)&`)
			sc := bufio.NewReader(outR)
			var secret string
			for secret == "" {
				l, err := sc.ReadString('\n')
				if err != nil {
					t.Fatalf("no key printed: %v", err)
				}
				if m := re.FindStringSubmatch(l); m != nil {
					secret = m[1]
				}
			}
			raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
			if err != nil {
				t.Fatal(err)
			}
			go io.Copy(io.Discard, sc)
			code := totpCode(raw, uint64(time.Now().Unix()/30))
			io.WriteString(inW, c.pre+code+c.post)
			inW.Close()
			err = <-done
			if got := err == nil; got != c.want {
				t.Errorf("%s: enrolled %v (%v), want %v", c.name, got, err, c.want)
			}
			var saved string
			withBotState(cfg.StateDir, func(s *botState) error { saved = s.TOTPSecret; return nil })
			if (saved == secret) != c.want {
				t.Errorf("%s: saved secret %v, want %v", c.name, saved == secret, c.want)
			}
		})
	}
}
