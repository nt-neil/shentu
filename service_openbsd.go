package main

import (
	"context"

	"github.com/nt-neil/shentu/tools"
)

// serviceCommand runs the patrol from root's crontab and the bot from rc.d
// (service_obsd.go).
func serviceCommand(ctx context.Context, cfg *Config, _ *tools.Env, args []string) error {
	return obsdService(ctx, cfg, args)
}
