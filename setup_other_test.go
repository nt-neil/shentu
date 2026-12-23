//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// S-373-5: rewriting llm.toml or setup.toml keeps a stricter mode the
// administrator set, never a looser one; env is always 0600.
func TestWriteConfigFileMode(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "llm.toml")
	if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeConfigFile(p, []byte("new"), 0o644, false); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("stricter 0600 became %v", fi.Mode().Perm())
	}
	os.Chmod(p, 0o666)
	if err := writeConfigFile(p, []byte("new"), 0o644, false); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Errorf("looser 0666 became %v, want 0644", fi.Mode().Perm())
	}
	e := filepath.Join(d, "env")
	os.WriteFile(e, []byte("A=1\n"), 0o400)
	if err := writeConfigFile(e, []byte("A=2\n"), 0o600, true); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(e); fi.Mode().Perm() != 0o600 {
		t.Errorf("env %v, want 0600", fi.Mode().Perm())
	}
	if m, _ := filepath.Glob(filepath.Join(d, "*.tmp")); len(m) != 0 {
		t.Errorf("left %v", m)
	}
}

// N-373-3 L1: env, llm.toml or setup.toml in the configuration folder is a
// link to a file elsewhere: refused, nothing written through it, the link
// left. L2: someone keeps planting <name>.tmp as a link to a third file
// while setup writes: the key never reaches it.
func TestSetupRefusesLinks(t *testing.T) {
	base := t.TempDir()
	cfgDir, other := filepath.Join(base, "etc-shentu"), filepath.Join(base, "elsewhere")
	for _, d := range []string{cfgDir, other} {
		os.MkdirAll(d, 0o755)
	}
	t.Setenv("SHENTU_CONFIG", filepath.Join(cfgDir, "shentu.toml"))
	t.Setenv("OPENAI_API_KEY", "")                     // setEnv sets it in this process: put back after
	key := "sk-" + "test-" + strconv.Itoa(os.Getpid()) // made at run time
	for _, name := range []string{"env", "llm.toml", "setup.toml"} {
		target := filepath.Join(other, name)
		os.WriteFile(target, []byte("# theirs\n"), 0o644)
		link := filepath.Join(cfgDir, name)
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		var err error
		switch name {
		case "env":
			err = setEnv("OPENAI_API_KEY", key)
		case "llm.toml":
			err = writeLLM("https://api.openai.com/v1", "m", "OPENAI_API_KEY")
		case "setup.toml":
			err = writeSetup("en", false, "")
		}
		if err == nil || !strings.Contains(err.Error(), "is a link") {
			t.Errorf("%s as a link: %v, want refused", name, err)
		}
		if b, _ := os.ReadFile(target); string(b) != "# theirs\n" {
			t.Errorf("%s: written through the link: %q", name, b)
		}
		if l, err := os.Readlink(link); err != nil || l != target {
			t.Errorf("%s: the link was replaced: %q %v", name, l, err)
		}
		os.Remove(link)
	}
	victim := filepath.Join(other, "victim")
	os.WriteFile(victim, []byte("victim\n"), 0o644)
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		for !stop.Load() {
			os.Symlink(victim, filepath.Join(cfgDir, "env.tmp"))
		}
		close(done)
	}()
	for i := 0; i < 300; i++ {
		if err := setEnv("OPENAI_API_KEY", key); err != nil {
			t.Fatal(err)
		}
	}
	stop.Store(true)
	<-done
	if v, _ := os.ReadFile(victim); strings.Contains(string(v), key) {
		t.Error("the key reached a third file through a planted env.tmp link")
	}
	if b, _ := os.ReadFile(filepath.Join(cfgDir, "env")); !strings.Contains(string(b), key) {
		t.Errorf("env holds %q", b)
	}
}

// N-373-3: /etc/shentu must be root's alone, as on Windows: a link, a
// folder another user owns, or one group or others may write is refused.
func TestPrepareConfigDirTrusted(t *testing.T) {
	prev := configOwner
	t.Cleanup(func() { configOwner = prev })
	configOwner = os.Geteuid() // "root" in this test
	base := t.TempDir()
	dir := filepath.Join(base, "shentu")
	t.Setenv("SHENTU_CONFIG", filepath.Join(dir, "shentu.toml"))
	if err := prepareConfigDir(); err != nil {
		t.Fatalf("new folder: %v", err)
	}
	os.Chmod(dir, 0o775)
	if err := prepareConfigDir(); err == nil || !strings.Contains(err.Error(), "may write") {
		t.Errorf("group-writable: %v", err)
	}
	os.Chmod(dir, 0o755)
	configOwner = os.Geteuid() + 1
	if err := prepareConfigDir(); err == nil || !strings.Contains(err.Error(), "does not own") {
		t.Errorf("another owner: %v", err)
	}
	configOwner = os.Geteuid()
	real := filepath.Join(base, "real")
	os.Mkdir(real, 0o755)
	os.Remove(dir)
	os.Symlink(real, dir)
	if err := prepareConfigDir(); err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("link: %v", err)
	}
}

// S-373-r3-2: setup starts by removing the new files an earlier run left
// (env.<digits>.tmp may hold an old key): only regular files with those
// names that root owns; links, other names, folders and others' files stay.
func TestCleanSetupTemps(t *testing.T) {
	prev := configOwner
	t.Cleanup(func() { configOwner = prev })
	configOwner = os.Geteuid()
	d := t.TempDir()
	other := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(other, []byte("x"), 0o600)
	for _, n := range []string{"env.123.tmp", "llm.toml.4.tmp", "setup.toml.987654.tmp", "env.tmp", "shentu.toml.1.tmp", "env.12a.tmp"} {
		os.WriteFile(filepath.Join(d, n), []byte("old"), 0o600)
	}
	os.Symlink(other, filepath.Join(d, "env.55.tmp"))
	os.Mkdir(filepath.Join(d, "setup.toml.7.tmp"), 0o700)
	cleanSetupTemps(d)
	gone := map[string]bool{"env.123.tmp": true, "llm.toml.4.tmp": true, "setup.toml.987654.tmp": true}
	for _, n := range []string{"env.123.tmp", "llm.toml.4.tmp", "setup.toml.987654.tmp", "env.tmp", "shentu.toml.1.tmp", "env.12a.tmp", "env.55.tmp", "setup.toml.7.tmp"} {
		_, err := os.Lstat(filepath.Join(d, n))
		if gone[n] != (err != nil) {
			t.Errorf("%s: removed %v, want %v", n, err != nil, gone[n])
		}
	}
	if _, err := os.Stat(other); err != nil {
		t.Error("the link's target was removed")
	}
	// Someone else's file of that name stays.
	os.WriteFile(filepath.Join(d, "env.9.tmp"), []byte("x"), 0o600)
	configOwner = os.Geteuid() + 1
	cleanSetupTemps(d)
	if _, err := os.Lstat(filepath.Join(d, "env.9.tmp")); err != nil {
		t.Error("a file root does not own was removed")
	}
}
