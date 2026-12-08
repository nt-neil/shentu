package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/tools"
)

// [tools] block_max_per_hour and block_max_per_day: 30 and 200 unless set,
// 0 taken (no cap), a negative one stops loading the configuration.
func TestConfigBlockRate(t *testing.T) {
	t.Cleanup(func() { tools.SetBlockRate(30, 200) })
	p := filepath.Join(t.TempDir(), "shentu.toml")
	t.Setenv("SHENTU_CONFIG", p)
	os.WriteFile(p, []byte("[tools]\n"), 0o644)
	cfg, err := loadConfig(p)
	if err != nil || cfg.Tools.BlockMaxPerHour != 30 || cfg.Tools.BlockMaxPerDay != 200 {
		t.Fatalf("defaults: %v %+v", err, cfg.Tools)
	}
	os.WriteFile(p, []byte("[tools]\nblock_max_per_hour = 0\nblock_max_per_day = 5\n"), 0o644)
	if cfg, err := loadConfig(p); err != nil || cfg.Tools.BlockMaxPerHour != 0 || cfg.Tools.BlockMaxPerDay != 5 {
		t.Errorf("0 and 5: %v %+v", err, cfg.Tools)
	}
	os.WriteFile(p, []byte("[tools]\nblock_max_per_hour = -1\n"), 0o644)
	if _, err := loadConfig(p); err == nil || !strings.Contains(err.Error(), "block_max_per_hour") {
		t.Errorf("negative: %v", err)
	}
}
