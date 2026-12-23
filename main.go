// Go's own DNS resolver (static builds) sends no EDNS(0) record, as glibc does
// not: some DNS forwarders (VMware's NAT DNS among them) answer an EDNS query
// with the OPT record in place of the last answer, so every lookup said "no
// such host". Shentu's answers are small; a cut one is asked again over TCP.
//
//go:debug netedns0=0

// Shentu is a small security assistant for Linux servers: an LLM with a set of
// security tools and playbooks (skills). See README.md.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/nt-neil/shentu/tools"
)

var version = "dev"

const usage = `shentu — security assistant for Linux servers

Usage:
  shentu setup                choose the LLM: download a local model, or enter an API key
               [--local] [--provider anthropic|openai|openrouter|appletoken] [--model NAME] [--yes]
  shentu chat [question]      ask in plain language; with a question, answer once and exit
  shentu patrol [--daily]     run the checks once and notify on new findings (for a systemd timer)
  shentu detect [--since 24h] [--json]  read and judge the web logs now, list attack attempts (sends and saves nothing)
                [--dry-run]   print the report instead of sending it
  shentu log-trust suggest    print what to change so that more web logs can back a block (changes nothing)
  shentu survey               survey this server (services, exposure, stacks, SSH, firewall) and save it as the baseline
  shentu bot [pair|unpair|status|approve|totp|resume]
                              answer questions from Telegram (a systemd service); pair one user first
                approve       show the action proposed from Telegram and run it or not (confirm = 1)
                totp          enrol an authenticator app; actions from Telegram then ask for its code (confirm = 2)
                resume        unpause the bot after /lockdown, then restart the service
  sudo shentu dispatch repair move unreadable lines of the sub-agent dispatch archive aside (*.jsonl.bad),
                              so automatic incident checks resume without waiting for the file to age out
  sudo shentu dispatch stats [--days 7] [--json]
                              sub-agent numbers by role, operator feedback, and suggestions to review (changes nothing)
  shentu usage                model calls, tokens and cost: today, last 7 and 30 days
  shentu budget [--cost USD] [--tokens N] [--off]
                              optional monthly AI limit: alert at 80%, stop calling the model at 100%
  shentu version

Config: /etc/shentu/shentu.toml (override with SHENTU_CONFIG)
`

// commands are the commands main runs; a test checks that every one main's
// switch handles is here.
var commands = []string{"version", "--version", "setup", "chat", "survey", "bot", "budget", "usage", "patrol", "detect", "service", "log-trust", "dispatch"}

func knownCommand(cmd string) bool { return slices.Contains(commands, cmd) }

func configPath() string {
	if p := os.Getenv("SHENTU_CONFIG"); p != "" {
		return p
	}
	return defaultConfigPath()
}

// printUsage prints the usage for help (help, --help, -h) to stdout and
// returns 0; for a missing or unknown command, to stderr and returns 2.
func printUsage(cmd string, stdout, stderr io.Writer) int {
	u := strings.Replace(usage, "/etc/shentu/shentu.toml", defaultConfigPath(), 1) // the same text on Unix
	if runtime.GOOS == "windows" {
		u = strings.Replace(u, "  shentu version\n", "  shentu service install|uninstall|start|stop|status [--bot]\n"+
			"                              run patrol as a Windows service (LocalSystem): every 30 minutes, daily report at 09:00;\n"+
			"                              --bot: the Telegram bot as its own service (ShentuBot)\n  shentu version\n", 1)
	}
	if runtime.GOOS == "freebsd" {
		u = strings.Replace(u, "  shentu version\n", "  shentu service install|uninstall|start|stop|status [--bot]\n"+
			"                              as root: patrol every 30 minutes and the daily report at 09:00 (cron);\n"+
			"                              --bot: the Telegram bot (rc.d, shentu_bot)\n  shentu version\n", 1)
	}
	if runtime.GOOS == "openbsd" {
		u = strings.Replace(u, "  shentu version\n", "  shentu service install|uninstall|start|stop|status [--bot]\n"+
			"                              as root: patrol every 30 minutes and the daily report at 09:00 (root's crontab);\n"+
			"                              --bot: the Telegram bot (rc.d, shentu_bot); stop it with service stop --bot\n"+
			"                              (rcctl stop alone is undone within 5 minutes)\n"+
			"  shentu service install|uninstall|status --pf\n"+
			"                              as root: name pf's anchor \"shentu\" in /etc/pf.conf, for block_ip\n"+
			"                              (asks for yes first; uninstall --pf takes it out)\n  shentu version\n", 1)
	}
	if runtime.GOOS == "darwin" { // sudo with the full path (S-378-1); the long one's text on its own line
		u = onServer(strings.Replace(u, "  sudo shentu dispatch repair move", "  sudo shentu dispatch repair\n                              move", 1))
	}
	if cmd == "help" || cmd == "--help" || cmd == "-h" {
		fmt.Fprint(stdout, u)
		return 0
	}
	fmt.Fprint(stderr, u)
	return 2
}

func main() {
	if len(os.Args) < 2 {
		os.Exit(printUsage("", os.Stdout, os.Stderr))
	}
	// shentu --confine, and commands typed as root where OpenRC runs the
	// services as Shentu's account (confine_linux.go): before anything, the
	// signals too. It runs this binary again, which knows nothing of a
	// SIGTERM caught here before that: the bot would go on after a stop.
	all, err := confineFirst(os.Args[1:])
	if err != nil {
		fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd, args := all[0], all[1:]
	// Before the config: help and a mistyped command need none.
	if cmd == "help" || cmd == "--help" || cmd == "-h" || !knownCommand(cmd) {
		os.Exit(printUsage(cmd, os.Stdout, os.Stderr))
	}
	if cmd == "version" || cmd == "--version" {
		fmt.Println("shentu", version)
		return
	}
	if cmd == "log-trust" { // reads the host only: no configuration
		if err := logTrustCommand(ctx, args, os.Stdout); err != nil {
			fatal(err)
		}
		return
	}
	if cmd == "setup" {
		if err := setup(ctx, args); err != nil {
			fatal(err)
		}
		return
	}
	if cmd == "dispatch" { // before the config and the state, which a user who is not root may not read
		if err := dispatchPreflight(args, privileged(), runtime.GOOS); err != nil {
			fatal(err)
		}
	}
	cfg, err := loadConfig(configPath())
	if err != nil {
		fatal(err)
	}
	tools.SetWebUsers(cfg.Tools.WebUsers)
	tools.SetAuditLimits(cfg.Tools.AuditMaxMemoryMB, cfg.Tools.AuditWorkers)
	tools.SetCacheDir(filepath.Join(cfg.StateDir, "cache"))
	tools.SetStateDir(cfg.StateDir)
	env := envFor(cfg)
	switch cmd {
	case "chat":
		if err = stateReady(cfg.StateDir); err == nil {
			err = chat(ctx, cfg, env, strings.Join(args, " "))
		}
	case "survey":
		var p tools.SiteProfile
		p, err = survey(ctx, cfg, env)
		if err == nil {
			b, _ := json.MarshalIndent(p, "", "  ")
			fmt.Println(string(b))
		}
	case "bot":
		if len(args) == 0 { // serving: once at start, not on every command (S-R-5)
			warnAutoBudget(cfg)
			warnAutoNotify(cfg)
		}
		if err = stateReady(cfg.StateDir); err == nil {
			err = botCommand(ctx, cfg, env, args)
		}
	case "budget":
		err = budgetCommand(cfg, args)
	case "usage":
		if privileged() {
			if err := auditLogCheck(cfg.StateDir); err != nil {
				fmt.Fprintln(os.Stderr, "shentu: warning: actions and model usage are not being recorded:", err)
			}
		}
		fmt.Println(usageReport(cfg.StateDir, time.Now(), strings.Contains(cfg.Language, "中文") || strings.HasPrefix(strings.ToLower(cfg.Language), "zh")))
	case "patrol":
		fs := flag.NewFlagSet("patrol", flag.ExitOnError)
		daily := fs.Bool("daily", false, "always send a full daily report")
		dry := fs.Bool("dry-run", false, "print the report, do not notify")
		showChecked := fs.Bool("show-checked", false, "also report the code findings moved to checked (a check of the input seen across files, nothing cut), marked [checked_by file:line]; without -dry-run they are pushed as before")
		fs.Parse(args)
		if *daily { // once a day; the daily report says it too
			warnAutoBudget(cfg)
			warnAutoNotify(cfg)
		}
		err = patrol(ctx, cfg, env, *daily, *dry, *showChecked)
	case "detect":
		fs := flag.NewFlagSet("detect", flag.ExitOnError)
		since := fs.Duration("since", 24*time.Hour, "list groups seen within this long")
		asJSON := fs.Bool("json", false, "print JSON")
		fs.Parse(args)
		if err = stateReady(cfg.StateDir); err == nil {
			err = detectStateDir(cfg.StateDir, privileged())
		}
		if err == nil {
			err = detectCommand(ctx, cfg, *since, *asJSON, os.Stdout)
		}
	case "service":
		err = serviceCommand(ctx, cfg, env, args)
	case "dispatch":
		if err = stateReady(cfg.StateDir); err == nil {
			err = dispatchCommand(cfg, args, privileged())
		}
	default:
		os.Exit(printUsage(cmd, os.Stdout, os.Stderr))
	}
	if err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "shentu:", err)
	os.Exit(1)
}

// chat is the interactive assistant. Control tools are offered only here, and
// every one of them waits for the operator to type y.
func chat(ctx context.Context, cfg *Config, env *tools.Env, question string) error {
	in := bufio.NewReader(os.Stdin)
	skills := loadSkills(filepath.Join(filepath.Dir(configPath()), "skills"))
	a := &agent{
		cfg: cfg, llm: newLLM(cfg), env: env, skills: skills,
		allowControl: true, actor: "chat", log: newAuditLog(cfg.StateDir), canDispatch: true,
		confirm: func(tool, preview string) bool {
			fmt.Printf("\n⚠️  %s wants to run:\n    %s\nAllow? [y/N] ", tool, printable(preview))
			line, _ := in.ReadString('\n')
			return answeredYes(line)
		},
	}
	if !privileged() {
		fmt.Fprintln(os.Stderr, unprivilegedNote)
	}
	msgs := []message{{Role: "system", Content: systemPrompt(cfg, skills)}}
	ask := func(q string) error {
		msgs = append(msgs, message{Role: "user", Content: q})
		fmt.Fprintln(os.Stderr, "…thinking")
		answer, hist, err := a.run(ctx, msgs)
		msgs = hist
		if err != nil {
			return err
		}
		fmt.Printf("\n%s\n\n", strings.TrimSpace(answer))
		return nil
	}
	if question != "" {
		return ask(question)
	}
	fmt.Println("Shentu chat. Ask about this server's security; type exit to quit.")
	for {
		fmt.Print("> ")
		line, err := in.ReadString('\n')
		q := strings.TrimSpace(line)
		if q == "exit" || q == "quit" || (err != nil && q == "") {
			return nil
		}
		if q == "" {
			continue
		}
		if err := ask(q); err != nil {
			if errors.Is(err, context.Canceled) {
				return nil
			}
			fmt.Fprintln(os.Stderr, "error:", err)
		}
	}
}

// printable replaces non-printable characters (ESC, CR, newlines, bidi overrides…) so text from the
// model cannot redraw the terminal and disguise what the operator confirms.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) || r == 0x2028 || r == 0x2029 {
			return '?'
		}
		return r
	}, s)
}

// survey runs the site survey and stores it as the baseline that patrol compares with.
func survey(ctx context.Context, cfg *Config, env *tools.Env) (tools.SiteProfile, error) {
	if err := ensureStateDir(cfg.StateDir); err != nil {
		return tools.SiteProfile{}, err
	}
	st := loadState(cfg.StateDir)
	st.Profile = tools.Survey(ctx, env)
	return st.Profile, st.save(cfg.StateDir)
}

// envFor is the tools' Env from the configuration: the commander's, and
// so the sub-agents' (they copy it).
func envFor(cfg *Config) *tools.Env {
	return &tools.Env{
		LogPaths:    cfg.Tools.LogPaths,
		WatchPaths:  cfg.Tools.WatchPaths,
		CertTargets: cfg.Tools.CertTargets,
		AppPaths:    cfg.Tools.AppPaths,
		NotifyURL:   cfg.Notify.URL,
		HTTP:        &http.Client{Timeout: 30 * time.Second},
	}
}
