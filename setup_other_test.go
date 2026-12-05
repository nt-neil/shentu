//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// S-373-5: rewriting a file keeps a stricter mode the administrator set,
// never a looser one, and through a link replaces the link's target and
// keeps the link.
func TestWriteConfigFileKeepsModeAndLink(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "llm.toml")
	if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeConfigFile(p, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("stricter 0600 became %v", fi.Mode().Perm())
	}
	os.Chmod(p, 0o666)
	if err := writeConfigFile(p, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Errorf("looser 0666 became %v, want 0644", fi.Mode().Perm())
	}
	target := filepath.Join(d, "real.toml")
	os.WriteFile(target, []byte("old"), 0o640)
	link := filepath.Join(d, "setup.toml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := writeConfigFile(link, []byte("through"), 0o644); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced: %v %v", fi.Mode(), err)
	}
	if b, _ := os.ReadFile(target); string(b) != "through" {
		t.Errorf("target holds %q", b)
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o640 {
		t.Errorf("target mode %v, want 0640", fi.Mode().Perm())
	}
	if m, _ := filepath.Glob(filepath.Join(d, "*.tmp")); len(m) != 0 {
		t.Errorf("left %v", m)
	}
}
