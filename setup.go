package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// setup chooses the LLM for this server: a local model that Shentu downloads
// itself through Ollama, or a hosted model with an API key.
// The result goes to llm.toml next to the main config (it overrides [llm]),
// and an API key goes to the env file, readable by root only.

type provider struct {
	name, baseURL, model, keyVar string
}

var providers = []provider{
	{"anthropic", "https://api.anthropic.com/v1", "claude-haiku-5-5", "ANTHROPIC_API_KEY"},
	{"openai", "https://api.openai.com/v1", "gpt-6-luna", "OPENAI_API_KEY"},
	{"openrouter", "https://openrouter.ai/api/v1", "anthropic/claude-haiku-5-5", "OPENROUTER_API_KEY"},
	{"appletoken", "https://appletoken.app/v1", "grok-4-1-fast-reasoning", "APPLETOKEN_API_KEY"},
}

const ollamaURL = "http://127.0.0.1:11434"

func setup(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	local := fs.Bool("local", false, "use a local model (installs Ollama if needed, downloads a model sized for this server)")
	model := fs.String("model", "", "model name (default: chosen from available memory, or the provider default)")
	prov := fs.String("provider", "", "hosted provider: anthropic, openai, openrouter or appletoken; the key is read from SHENTU_API_KEY or prompted")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	fs.Parse(args)
	if err := setupPrivilege(); err != nil {
		return err
	}
	if err := prepareConfigDir(); err != nil {
		return err
	}
	cleanSetupTemps(configDir())
	in := bufio.NewReader(os.Stdin)
	var err error
	if !*local && *prov == "" && *model == "" {
		// No flags: the guided setup, from the model to the first report.
		if st, err := os.Stdin.Stat(); err != nil || st.Mode()&os.ModeCharDevice == 0 {
			return errors.New("setup asks questions and needs a terminal; for scripts use flags: set SHENTU_API_KEY and run shentu setup --provider anthropic")
		}
		return wizard(ctx, in, *yes)
	}
	if *local {
		err = setupLocal(ctx, in, *model, *yes)
	} else {
		err = setupHosted(ctx, in, *prov, *model)
	}
	if err != nil {
		return err
	}
	return reloadPatrols(ctx)
}

func setupLocal(ctx context.Context, in *bufio.Reader, model string, yes bool) error {
	memGB := memTotalGB()
	if model == "" {
		model = modelForMemory(memGB)
	}
	if model == "" {
		return fmt.Errorf("this server has %.1f GB of memory; at least 3 GB is needed for a local model. Use an API key instead: shentu setup --provider anthropic", memGB)
	}
	fmt.Printf("Memory: %.1f GB → model %s\n", memGB, model)

	if !ollamaUp(ctx) {
		if err := startOllama(ctx, in, yes); err != nil {
			return err
		}
		if !ollamaUp(ctx) {
			return errors.New("Ollama is installed but not answering on " + ollamaURL)
		}
	}
	if err := ollamaPull(ctx, model); err != nil {
		return err
	}
	if err := writeLLM(ollamaURL+"/v1", model, ""); err != nil {
		return err
	}
	return testLLM(ctx)
}

func setupHosted(ctx context.Context, in *bufio.Reader, name, model string) error {
	var p provider
	for _, c := range providers {
		if c.name == name {
			p = c
		}
	}
	if p.name == "" {
		return errors.New("unknown provider: " + name)
	}
	if model == "" {
		model = p.model
	}
	key, err := askSecret(in, p.name+" API key (input hidden): ", p.name+" API key: ", "SHENTU_API_KEY",
		"the key would show on the screen as it is typed here, so it is not asked for; set SHENTU_API_KEY, or send the key on stdin (shentu setup --provider "+p.name+" < keyfile)")
	if err != nil {
		return err
	}
	if key == "" {
		return errors.New("no API key given")
	}
	if err := setEnv(p.keyVar, key); err != nil {
		return err
	}
	if err := writeLLM(p.baseURL, model, p.keyVar); err != nil {
		return err
	}
	return testLLM(ctx)
}

// chooseLLM asks which model to use and sets it up, including the test call.
func chooseLLM(ctx context.Context, in *bufio.Reader, w *wiz) error {
	fmt.Println(w.t("Which AI model should Shentu use?", "Shentu 要用哪個 AI 模型？"))
	fmt.Println(w.t("  1) Local model on this server (private, free; needs memory and disk)", "  1) 這台伺服器上的本機模型（資料不外流、免費；需要記憶體和磁碟）"))
	fmt.Println(w.t("  2) Anthropic Claude (API key)", "  2) Anthropic Claude（API 金鑰）"))
	fmt.Println(w.t("  3) OpenAI (API key)", "  3) OpenAI（API 金鑰）"))
	fmt.Println(w.t("  4) OpenRouter (API key)", "  4) OpenRouter（API 金鑰）"))
	fmt.Println(w.t("  5) AppleToken (API key)", "  5) AppleToken（API 金鑰）"))
	switch ask(in, w.t("Choose [1-5]: ", "請選擇 [1-5]：")) {
	case "1":
		return setupLocal(ctx, in, "", w.yes)
	case "2":
		return setupHosted(ctx, in, "anthropic", "")
	case "3":
		return setupHosted(ctx, in, "openai", "")
	case "4":
		return setupHosted(ctx, in, "openrouter", "")
	case "5":
		return setupHosted(ctx, in, "appletoken", "")
	}
	return errors.New("no choice made")
}

// modelForMemory picks the largest Qwen 2.5 model (good at tool calling) that fits.
func modelForMemory(gb float64) string {
	switch {
	case gb >= 24:
		return "qwen2.5:14b"
	case gb >= 10:
		return "qwen2.5:7b"
	case gb >= 3:
		return "qwen2.5:3b"
	}
	return ""
}

func ollamaUp(ctx context.Context) bool {
	req, _ := http.NewRequestWithContext(ctx, "GET", ollamaURL+"/api/version", nil)
	resp, err := (&http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DialContext: localDialer}}).Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == 200
}

func ollamaPull(ctx context.Context, model string) error {
	fmt.Println("Downloading", model, "…")
	b, _ := json.Marshal(map[string]any{"model": model, "stream": true})
	req, _ := http.NewRequestWithContext(ctx, "POST", ollamaURL+"/api/pull", bytes.NewReader(b))
	resp, err := (&http.Client{Transport: &http.Transport{DialContext: localDialer}}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	last := ""
	for sc.Scan() {
		var p struct {
			Status    string `json:"status"`
			Total     int64  `json:"total"`
			Completed int64  `json:"completed"`
			Error     string `json:"error"`
		}
		if json.Unmarshal(sc.Bytes(), &p) != nil {
			continue
		}
		if p.Error != "" {
			return errors.New("download failed: " + p.Error)
		}
		line := p.Status
		if p.Total > 0 {
			line = fmt.Sprintf("%s %d%%", p.Status, p.Completed*100/p.Total)
		}
		if line != last {
			fmt.Printf("\r  %-60s", line)
			last = line
		}
	}
	fmt.Println()
	return sc.Err()
}

func configDir() string { return filepath.Dir(configPath()) }

func writeLLM(baseURL, model, keyVar string) error {
	text := fmt.Sprintf("# Written by `shentu setup`; overrides [llm] in shentu.toml.\n[llm]\nbase_url = %q\nmodel = %q\napi_key_env = %q\n", baseURL, model, keyVar)
	p := filepath.Join(configDir(), "llm.toml")
	if err := writeConfigFile(p, []byte(text), 0o644, false); err != nil {
		return err
	}
	fmt.Println("Saved", p)
	return nil
}

// notLink refuses p if it is a link: setup writes only files of its own
// in the configuration folder, never through a link to somewhere else.
func notLink(p string) error {
	fi, err := os.Lstat(p)
	if err == nil && fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return fmt.Errorf("%s is a link; setup writes only a file of its own there: remove the link (as an administrator) and run setup again", p)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// setupTemp is the name writeConfigFile gives its new files (CreateTemp's
// random digits between the name and .tmp).
var setupTemp = regexp.MustCompile(`^(env|llm\.toml|setup\.toml)\.[0-9]+\.tmp$`)

// cleanSetupTemps removes from dir the new files an earlier setup left
// when it stopped before renaming them (one may hold an older key): only
// regular files with writeConfigFile's names that root (on Windows
// SYSTEM or Administrators) owns; links and anything else are left.
func cleanSetupTemps(dir string) {
	es, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range es {
		if !setupTemp.MatchString(e.Name()) {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() && ownedBySetup(p, fi) {
			os.Remove(p)
		}
	}
}

// writeConfigFile writes p anew: to a new file in p's folder, created
// exclusively under a random name (never through a link someone left
// there), then renamed over p. A link at p is refused. The new file is
// this process's (root's; on Windows it takes the folder's ACL), with
// perm, narrowed to an older p's mode where that is stricter unless exact.
func writeConfigFile(p string, b []byte, perm os.FileMode, exact bool) error {
	if err := notLink(p); err != nil {
		return err
	}
	if old, err := os.Stat(p); err == nil && !exact {
		perm &= old.Mode().Perm()
	}
	f, err := os.CreateTemp(filepath.Dir(p), filepath.Base(p)+".*.tmp") // O_CREATE|O_EXCL: a planted link fails it
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(b)
	merr := fileMode(f, perm)
	if err := errors.Join(werr, merr, f.Close()); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// dropEnv takes KEY out of the env file, and out of this process.
func dropEnv(key string) error {
	os.Unsetenv(key)
	p := filepath.Join(configDir(), "env")
	old, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = notLink(p)
	}
	if err != nil {
		return err
	}
	var kept []string
	for _, l := range strings.SplitAfter(string(old), "\n") {
		if !strings.HasPrefix(l, key+"=") {
			kept = append(kept, l)
		}
	}
	if s := strings.Join(kept, ""); s != string(old) {
		return writeConfigFile(p, []byte(s), 0o600, true)
	}
	return nil
}

// setEnv writes or replaces KEY=value in the env file that the systemd units
// load, and sets it in this process too: loadEnvFile leaves a variable that
// is set as it is, so the rest of setup, and what it runs, would go on with
// the value read from the file before.
func setEnv(key, value string) error {
	if strings.ContainsAny(value, "\r\n") {
		return errors.New("the value must be a single line")
	}
	p := filepath.Join(configDir(), "env")
	if err := notLink(p); err != nil {
		return err
	}
	old, _ := os.ReadFile(p)
	var lines []string
	for _, l := range strings.Split(string(old), "\n") {
		if l != "" && !strings.HasPrefix(l, key+"=") {
			lines = append(lines, l)
		}
	}
	lines = append(lines, key+"="+value)
	// A new root-only file renamed over the old, so the key is never in a file with looser permissions.
	if err := writeConfigFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600, true); err != nil {
		return err
	}
	os.Setenv(key, value)
	if a, err := filepath.Abs(p); err == nil {
		p = a
	}
	fmt.Println("Saved the key to", p, "("+secretReaders+")") // the file itself: setup refuses a link there
	return nil
}

func testLLM(ctx context.Context) error {
	cfg, err := loadConfig(configPath())
	if err != nil {
		return err
	}
	fmt.Print("Testing the model… ")
	reply, err := newLLM(cfg).chat(ctx, []message{{Role: "user", Content: "Reply with the single word: ready"}}, nil)
	if err != nil {
		return fmt.Errorf("the model did not answer: %w", err)
	}
	fmt.Printf("OK (%s)\n", truncate(strings.TrimSpace(reply.Content), 40))
	return nil
}

func ask(in *bufio.Reader, prompt string) string {
	return strings.TrimSpace(askLine(in, prompt))
}

// askLine prints prompt and returns the line read, as typed (for answeredYes).
func askLine(in *bufio.Reader, prompt string) string {
	fmt.Print(prompt)
	line, _ := in.ReadString('\n')
	return line
}

// Where askSecret reads from; tests replace them.
var (
	secretTerminal = stdinTerminal
	secretEcho     = echoOff
)

// askSecret reads a secret: from the environment variable env when it is
// set; else from stdin, asked with hidden when stdin is a terminal whose
// echo is turned off while it is typed, and with plain when stdin is a
// pipe or a file (nothing is shown). A terminal whose echo cannot be
// turned off is not asked: the secret would show on the screen, so the
// error is refused (how to give it otherwise).
func askSecret(in *bufio.Reader, hidden, plain, env, refused string) (string, error) {
	if v := strings.TrimSpace(os.Getenv(env)); v != "" {
		fmt.Println("Read from " + env + ".")
		return v, nil
	}
	if !secretTerminal() {
		fmt.Print(plain)
		line, _ := in.ReadString('\n')
		fmt.Println()
		return strings.TrimSpace(line), nil
	}
	on, err := secretEcho()
	if err != nil {
		return "", fmt.Errorf("%s (%v)", refused, err)
	}
	fmt.Print(hidden)
	line, _ := in.ReadString('\n')
	on()
	fmt.Println()
	return strings.TrimSpace(line), nil
}
