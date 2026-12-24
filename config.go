package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/nt-neil/shentu/tools"
)

// Config is /etc/shentu/shentu.toml.
type Config struct {
	LLM struct {
		BaseURL   string `toml:"base_url"`
		Model     string `toml:"model"`
		APIKeyEnv string `toml:"api_key_env"`
		MaxSteps  int    `toml:"max_steps"`
		MaxTokens int    `toml:"max_tokens"`
		Timeout   string `toml:"timeout"`
	} `toml:"llm"`
	Notify struct {
		URL string `toml:"url"`
	} `toml:"notify"`
	// Optional monthly limit on model use (0: none). At 80% an alert goes out; at 100%
	// the model is not called until the next month, and patrols send raw findings.
	Budget struct {
		MonthlyCost   float64 `toml:"monthly_cost"`   // in the provider's currency (AppleToken: USD); needs a provider that reports cost
		MonthlyTokens int     `toml:"monthly_tokens"` // input + output + reasoning tokens
	} `toml:"budget"`
	// Telegram interaction: four ranges, each a level from 1 (safest) to 4.
	Bot struct {
		TelegramToken string `toml:"telegram_token"` // default: the bot of a telegram:// notify url
		Interaction   int    `toml:"interaction"`    // 1 notifications only, 2 questions, 3 + unblock, block with verified evidence, 4 + every control tool
		Answers       int    `toml:"answers"`        // 1 problem or not, 2 summary, 3 full (deleted after 24h), 4 full and kept
		Confirm       int    `toml:"confirm"`        // actions: 1 approve on the server, 2 ✅ + one-time code, 3 ✅, 4 none
		Protection    int    `toml:"protection"`     // 1 strict, 2 standard, 3 loose, 4 off
	} `toml:"bot"`
	Tools struct {
		LogPaths    []string `toml:"log_paths"`
		WatchPaths  []string `toml:"watch_paths"`
		CertTargets []string `toml:"cert_targets"`
		WebUsers    []string `toml:"web_users"`
		AppPaths    []string `toml:"app_paths"`
		// The networks this server is managed from (CIDR or single
		// addresses): block_ip never blocks an address in them.
		AdminNetworks []string `toml:"admin_networks"`
		// How many addresses Shentu itself may block for a remote request
		// (Telegram: its buttons and its chat) in an hour and in a day; 0 is
		// no cap; at the cap the buttons still show, a press is refused. Blocks
		// from the server's terminal are counted, never refused. These
		// bound Shentu's own blocks, not anyone's traffic.
		BlockMaxPerHour int `toml:"block_max_per_hour"`
		BlockMaxPerDay  int `toml:"block_max_per_day"`
		// app_code_audit's memory (MB) and files scanned at once; 0 sizes them to
		// the machine. The service's systemd MemoryMax= and CPUQuota= still apply.
		AuditMaxMemoryMB int `toml:"audit_max_memory_mb"`
		AuditWorkers     int `toml:"audit_workers"`
	} `toml:"tools"`
	Patrol struct {
		SSHThreshold int    `toml:"ssh_threshold"`
		Cooldown     string `toml:"cooldown"`
	} `toml:"patrol"`
	// Sub-agents. AutoIncident: an L3 alert dispatches the read-only incident
	// sub-agent on its own (at most 3 a day, none without a monthly budget
	// or past 80% of it). Off by default.
	Agents struct {
		AutoIncident bool `toml:"auto_incident"`
		// The sub-agents' own model; unset, they use [llm]. One outside this host needs a monthly budget.
		BaseURL   string `toml:"base_url"`
		Model     string `toml:"model"`
		APIKeyEnv string `toml:"api_key_env"`
		// What the sub-agents' model costs per million tokens, in [budget] monthly_cost's
		// currency: with them, a dispatch reserves what it may cost (R2).
		PricePerMTokIn  float64 `toml:"price_per_mtok_in"`
		PricePerMTokOut float64 `toml:"price_per_mtok_out"`
	} `toml:"agents"`
	StateDir string `toml:"state_dir"`
	Language string `toml:"language"`
}

func loadConfig(path string) (*Config, error) {
	load, err := trustConfig(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	c.LLM.BaseURL = "http://127.0.0.1:11434/v1"
	c.LLM.Model = "qwen2.5:7b"
	c.LLM.MaxSteps = 10
	c.LLM.MaxTokens = 4096
	c.LLM.Timeout = "180s"
	c.Tools.LogPaths = []string{"/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/nginx/*.log", "/var/log/apache2/*.log"}
	c.Tools.WatchPaths = []string{"/etc", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/var/www", "/root/.ssh"}
	if runtime.GOOS == "darwin" { // macOS's own places (M0): /etc is /private/etc; Homebrew; launchd jobs
		// Not each user's ~/Library/LaunchAgents and ~/.ssh: add them to
		// watch_paths (S-183-2).
		// macOS's own text logs, in root's /private/var/log; sshd is in the
		// unified log, which log_search does not read. Not Homebrew's nginx
		// and Apache logs: their directories belong to the Homebrew user,
		// who could hard-link a root-only file there (macOS has no
		// protected_hardlinks) for log_search, run as root, to read. Add
		// them to log_paths knowingly.
		c.Tools.LogPaths = []string{"/var/log/system.log", "/var/log/install.log"}
		c.Tools.WatchPaths = []string{"/private/etc", "/usr/local/bin", "/usr/local/sbin", "/opt/homebrew/bin", "/Library/LaunchDaemons", "/Library/LaunchAgents", "/var/root/.ssh"}
	}
	if runtime.GOOS == "freebsd" { // F4: syslog's auth.log (sshd), the default nginx and Apache logs
		c.Tools.LogPaths = []string{"/var/log/auth.log", "/var/log/messages", "/var/log/nginx/*.log", "/var/log/httpd-*.log"}
	}
	if runtime.GOOS == "openbsd" { // O1: syslog's authlog (sshd); O3b: httpd's or nginx's default logs
		c.Tools.LogPaths = []string{"/var/log/authlog", "/var/log/messages", "/var/www/logs/*.log"}
	}
	c.Tools.WebUsers = []string{"www-data", "apache", "nginx", "http"}
	c.Tools.AppPaths = []string{"/var/www", "/srv", "/opt", "/home", "/root"}
	c.Tools.BlockMaxPerHour, c.Tools.BlockMaxPerDay = 30, 200
	c.Patrol.SSHThreshold = 10
	c.Patrol.Cooldown = "24h"
	c.Bot.Interaction, c.Bot.Answers, c.Bot.Confirm, c.Bot.Protection = 1, 2, 2, 2
	c.StateDir = "/var/lib/shentu"
	c.Language = "English"
	osDefaults(c)

	if load {
		if err := readConfigFiles(path, c); err != nil {
			return nil, err
		}
	}
	for _, d := range []string{c.LLM.Timeout, c.Patrol.Cooldown} {
		if _, err := time.ParseDuration(d); err != nil {
			return nil, fmt.Errorf("%s: invalid duration %q", path, d)
		}
	}
	if err := tools.SetBlockRate(c.Tools.BlockMaxPerHour, c.Tools.BlockMaxPerDay); err != nil {
		return nil, fmt.Errorf("%s: [tools] block_max_per_hour, block_max_per_day: %w", path, err)
	}
	if err := tools.SetAdminNetworks(c.Tools.AdminNetworks); err != nil {
		return nil, fmt.Errorf("%s: [tools] admin_networks: %w", path, err)
	}
	for _, w := range tools.AdminNetworkWarnings(c.Tools.AdminNetworks) {
		fmt.Fprintf(os.Stderr, "shentu: warning: %s: [tools] admin_networks: %s\n", path, w)
	}
	for _, v := range []*int{&c.Bot.Interaction, &c.Bot.Answers, &c.Bot.Confirm, &c.Bot.Protection} {
		*v = min(max(*v, 1), 4)
	}
	c.LLM.BaseURL = strings.TrimSuffix(c.LLM.BaseURL, "/")
	return c, nil
}

// readConfigFiles reads the env file, shentu.toml and the files `shentu
// setup` writes into c.
func readConfigFiles(path string, c *Config) error {
	loadEnvFile(filepath.Join(filepath.Dir(path), "env"))
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// ${VAR} in the file is taken from the environment, so tokens stay out of it.
	if _, err := toml.Decode(expandEnv(string(b)), c); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	// Files written by `shentu setup` override shentu.toml: llm.toml ([llm]) and
	// setup.toml (language, [notify], [bot]) and budget.toml ([budget]).
	for _, p := range setupFiles(filepath.Dir(path)) {
		if lb, err := os.ReadFile(p); err == nil {
			if _, err := toml.Decode(expandEnv(string(lb)), c); err != nil {
				return fmt.Errorf("%s: %w", filepath.Base(p), err)
			}
		}
	}
	return nil
}

// setupFiles are the files `shentu setup` writes in dir, in the order they
// are read, after shentu.toml.
func setupFiles(dir string) []string {
	return []string{filepath.Join(dir, "llm.toml"), filepath.Join(dir, "setup.toml"), filepath.Join(dir, "budget.toml")}
}

func (c *Config) apiKey() string {
	if c.LLM.APIKeyEnv == "" {
		return ""
	}
	return os.Getenv(c.LLM.APIKeyEnv)
}

func dur(s string) time.Duration {
	d, _ := time.ParseDuration(s)
	return d
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expandEnv replaces only ${VAR}, so a bare $ in regular expressions is left alone.
func expandEnv(s string) string {
	return envRef.ReplaceAllStringFunc(s, func(m string) string { return os.Getenv(m[2 : len(m)-1]) })
}

// loadEnvFile sets KEY=value lines from the env file (the one systemd also loads)
// for variables that are not already set, so `sudo shentu chat` finds the API key.
func loadEnvFile(p string) {
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	for _, l := range envLines(string(b)) {
		if os.Getenv(l[0]) == "" {
			os.Setenv(l[0], l[1])
		}
	}
}

// envLines are the env file's KEY=value lines, quotes around a value off.
func envLines(s string) (out [][2]string) {
	for _, l := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if ok && k != "" && !strings.HasPrefix(k, "#") {
			out = append(out, [2]string{k, strings.Trim(v, `"'`)})
		}
	}
	return out
}
