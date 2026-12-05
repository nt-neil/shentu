package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/tools"
)

// 1d: [tools] admin_networks is read with the configuration; one entry that
// is not a network stops loading it (no patrol, bot or setup runs on a
// list it could not read), naming the entry.
func TestConfigAdminNetworks(t *testing.T) {
	t.Cleanup(func() { tools.SetAdminNetworks(nil) })
	dir := t.TempDir()
	p := filepath.Join(dir, "shentu.toml")
	t.Setenv("SHENTU_CONFIG", p)
	os.WriteFile(p, []byte("[tools]\nadmin_networks = [\"203.0.113.0/24\", \"198.51.100.7\"]\n"), 0o644)
	cfg, err := loadConfig(p)
	if err != nil || len(cfg.Tools.AdminNetworks) != 2 {
		t.Fatalf("valid: %v %+v", err, cfg)
	}
	os.WriteFile(p, []byte("[tools]\nadmin_networks = [\"0.0.0.0/0\"]\n"), 0o644)
	if _, err := loadConfig(p); err != nil {
		t.Errorf("0.0.0.0/0 is warned about, not refused: %v", err)
	}
	os.WriteFile(p, []byte("[tools]\nadmin_networks = [\"203.0.113.0/24\", \"203.0.113.0/40\"]\n"), 0o644)
	if _, err := loadConfig(p); err == nil || !strings.Contains(err.Error(), "admin_networks") || !strings.Contains(err.Error(), "203.0.113.0/40") {
		t.Errorf("invalid: %v", err)
	}
}
