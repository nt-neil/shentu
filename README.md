# Shentu

<p align="center"><img src="docs/media/shentu-demo.webp" alt="Shentu release clip: cross-file checks, rule engine, open source under Apache-2.0" width="720"></p>

**A small, open-source security assistant for Linux servers, powered by an LLM.**

Shentu (神荼) is named after one of the two door gods who guard the gate in Chinese tradition.
It is one static binary. It gives a language model a set of security tools and playbooks, so you
can ask your server questions in plain language and get short, readable reports. It never changes
the system on its own: every action that changes something waits for a human to confirm it.
(Sending a notification does not need confirmation.)

```
$ sudo shentu chat
> Did anyone try to brute-force SSH last night?

203.0.113.7 made 1,284 failed SSH logins between 01:12 and 03:40 and never got in.
Password login is enabled, which makes this worth fixing.
Suggested: block 203.0.113.7 for 24h; switch SSH to key-only login.

> Block it.

⚠️  block_ip wants to run:
    nft add element inet shentu block4 { 203.0.113.7 timeout 86400s }; ss -K dst 203.0.113.7   # SSH brute force
Allow? [y/N] y
Blocked 203.0.113.7 until tomorrow 09:14. To undo: "unblock 203.0.113.7".
```

## What it does

- **`shentu chat`**: ask about your server's security in plain language. The model chooses
  which tools to run and explains what it found.
- **`shentu patrol`**: run by a systemd timer every 30 minutes. It runs fixed checks without the
  LLM. If something new shows up, the LLM explains it and the report goes to Telegram, Slack, Discord,
  ntfy or a webhook. If the LLM is down, you still get the raw findings.
- **Attack detection** (v0.4.0, Linux): each patrol also reads the nginx and Apache access logs
  and alerts on requests aimed at vulnerabilities this server really has, from level L1 (the route
  was reached) to L3 (it likely worked). It never blocks on its own. `shentu log-trust suggest`
  lists what would let more of the host's logs back a block. See
  [docs/attack-detection.md](docs/attack-detection.md).
- **`shentu survey`**: learns the server first, like a guard walking the premises. Patrol keeps the
  survey as a baseline and reports risky settings (a database open to the network, SSH password
  login) and changes (new accounts, cron files, SSH configuration). The model gets a summary, so its
  answers fit this server.
- **`shentu bot`** (optional): talk to Shentu from Telegram. You choose a level from 1 to 4 for each
  of four ranges, and the default is notifications only:
  - interaction: notifications, questions, simple actions, all;
  - answers: problem or not, summary, full and deleted after 24 hours, full and kept;
  - action confirmation: on the server, ✅ plus a one-time code, ✅ only, none;
  - protection: what happens when the token leaks.

  Levels can only be raised on the server, and every change is notified. `/lockdown` stops the bot
  at any level.
- **`shentu setup`**: picks the LLM. It can download a local model sized to the server's memory
  (through Ollama, so nothing leaves the machine), or take an API key for Anthropic, OpenAI,
  OpenRouter or AppleToken. Any other OpenAI-compatible endpoint can be set in the config.

## Tools

| Tool | What it looks at |
|---|---|
| `ssh_logins` | failed and successful SSH logins by source IP: journald first, else auth.log or secure. `source` names what was read, `verified` is false for text logs (anyone on the host can write to them), `complete` false with `error` when a log was cut short or unreadable, `note` when low-activity sources were not tracked |
| `listening_ports` | listening TCP and UDP ports and the process behind each one |
| `processes` | deleted executables, programs running from /tmp or /dev/shm, shells run by web users (`web_users`) |
| `accounts_audit` | extra UID 0 accounts, sudo rules, authorized_keys |
| `site_profile` | survey of the server: services and whether the network can reach them, web and app stacks, databases, firewall, effective SSH settings, containers, cron, login accounts, and the risks that follow (e.g. a database listening on all interfaces) |
| `package_vulns` | installed packages checked against [OSV](https://osv.dev) (Ubuntu, Debian, Alpine, RHEL 7 (with Extended Life Cycle Support), 8, 9 and 10, Rocky, Alma, SUSE), Amazon's ALAS advisories (Amazon Linux 2 and 2023) or Oracle's ELSA advisories on yum.oracle.com (Oracle Linux 7, 8, 9 and 10); vulnerabilities on CISA's actively exploited list come first, with the upgrade command. `partial` says what could not be checked, `ecosystems_not_queried` the ecosystems OSV does not carry, `ecosystems` every one queried (SUSE: one per module), `ecosystems_note` how they were chosen; `kev_unchecked` counts vulnerabilities whose CVEs could not be looked up in the CISA KEV list |
| `app_vulns` | application lock files (npm, Composer, pip/Pipenv/Poetry, Go, Bundler) checked against OSV and CISA KEV |
| `app_code_audit` | the applications' own files, offline: `.env`, `.git`, dumps and backups the web server would serve, debug mode left on (Django, Laravel, Flask, PHP), webshells and PHP in upload folders, keys and passwords written in code (file and line only, never the value), injection flaws in PHP, Python and JavaScript found by the rules in `rules/` (rule, CWE, file and line, never the code; `info`-tier rules are not pushed by the daily report) |
| `file_changes` | recently changed files in watched directories, plus webshell patterns (PHP, JSP, Node.js, Python) |
| `cert_expiry` | TLS certificate expiry |
| `log_search` | regex search, limited to configured log files |
| `attack_attempts` | attack detection's groups for the last 24 hours (up to 168): vulnerability, level, severity, count, addresses, masked samples, and whether the log can be believed. Samples are left out when asked from a chat channel |
| `block_ip` / `unblock_ip` | timed nftables blocks in a separate `inet shentu` table; where nftables is not installed, timed ipset entries (sets `shentu4`, `shentu6`, ended on time by the kernel) dropped by shentu's iptables chain `SHENTU`, refused where firewalld runs or ipset is not installed. Removing Shentu leaves that chain, the jump to it at the top of `INPUT` and the sets (empty once the blocks end): remove them with `iptables -D INPUT -j SHENTU`, `iptables -F SHENTU`, `iptables -X SHENTU`, `ipset destroy shentu4` (and the same with `ip6tables` and `shentu6`). Not tested yet: what happens to these blocks after a restart, and whether ipset is installed by default (Ubuntu 20.04, Debian 11). With legacy iptables, an IPv6 address is refused while the kernel's IPv6 filter module is not loaded. ufw with `MANAGE_BUILTINS=yes` empties `INPUT` when it starts, taking the jump with it: blocks then do nothing until the next `block_ip` puts it back. If you save the rules (netfilter-persistent, `service iptables save`), the saved file names `shentu4`, which does not exist yet when it is loaded at the next start, so the whole file may fail to load, your own rules with it. **Chat only, needs your confirmation.** |
| `notify` | send a message to your channel (Telegram, Slack, Discord, ntfy or a signed JSON webhook) |

## Skills

Skills are playbooks in the `SKILL.md` format that tell the model how to use the tools:
`triage`, `daily-patrol`, `ssh-bruteforce`, `vuln-patrol`, `suspicious-process` and `incident-report`.
To add your own, put it in `/etc/shentu/skills/<name>/SKILL.md`.

## Install

```sh
curl -fsSL https://github.com/nt-neil/shentu/releases/latest/download/install.sh | sudo sh
```

That one command installs Shentu and starts a guided setup with five questions:
1. language (English or 繁體中文);
2. the AI model (a local model, or an API key), tested once;
3. where alerts go (Telegram, Slack, Discord or ntfy). for Telegram you send the bot a one-time
   code from your phone and the chat ID is filled in for you; a test message is sent;
4. a survey of the server, with the risks it finds;
5. patrols on, plus an optional first report.

Then ask questions with `sudo shentu chat`. Run `sudo shentu setup` again to change anything.
For scripts, set `SHENTU_NO_SETUP=1` and use `shentu setup --provider … ` with `SHENTU_API_KEY`.

Step by step, with notify setup and troubleshooting: [Getting started](docs/getting-started.md)
([繁體中文](docs/getting-started.zh-TW.md)).

To read the script before running it, download it first:
`curl -fsSLO https://github.com/nt-neil/shentu/releases/latest/download/install.sh`, then
`sudo sh install.sh`. The script checks the archive against `checksums.txt`. Every release file
also carries a signed build provenance, which you can check with the GitHub CLI:
`gh attestation verify shentu_linux_amd64.tar.gz --repo nt-neil/shentu`.

`.deb` and `.rpm` packages are also attached to each release. Supported systems
(systemd is required for the patrol timers): Ubuntu 22.04 and 24.04, Debian 12, Rocky and Alma 9,
on amd64 and arm64. Tested end to end on Ubuntu 24.04, Debian 12 and Rocky 9 (arm64). `block_ip` needs
nftables, which many cloud images leave out: `apt install nftables` or `dnf install nftables`.

### Linux with OpenRC (Alpine)

Where OpenRC runs the services instead of systemd (Alpine; Gentoo and Artix are expected to work
the same but are not tested), `install.sh` installs Shentu and the guided setup turns its services
on, or `sudo shentu service install` (the patrol and the daily report, in root's crontab) and
`sudo shentu service install --bot` (`/etc/init.d/shentu-bot`, which supervise-daemon starts again
30 seconds after it ends). `sudo shentu service status [--bot]` says what is installed;
`sudo shentu service uninstall [--bot]` takes it out. Cron must run: service install adds and
starts `crond`. Other inits (SysV, runit) are refused; `SHENTU_NO_SERVICE=1` installs Shentu
without services there.

Without systemd to confine them, the services confine themselves (`shentu --confine`): started as
root, Shentu becomes the `shentu` account (made by service install, no login, it owns
`/var/lib/shentu`), keeping only `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` (and for the bot, at
interaction 3 or 4, `CAP_NET_ADMIN` and `CAP_NET_RAW`), with no_new_privs, and checks all of it
before it runs. It cannot write root's files. Commands typed as root (other than `setup`, `service`,
`budget` and `version`) run the same way, and so does what `setup` writes in `/var/lib/shentu`, so
the state stays the services'. Service install refuses a `shentu` account that was there before and
is not a locked system account, and a `state_dir` other than `/var/lib/shentu`; run again, it gives
Shentu's files there that root owns back to the account. Wider than on systemd: the
network families it may use are not limited, and `/tmp` is not private (`TMPDIR` is
`/var/lib/shentu/tmp`). From Alpine 3.25 the default kernel works only with iptables' nf_tables
build (Alpine's own `iptables` package). SSH logins come from the system log file, which local programs can write
to, so `block_ip` takes them as unverified. `sudo shentu service uninstall` also removes
`block_ip`'s ipset chain and sets: blocks still in place end then, and it says how many (nftables'
`inet shentu` table is left: `nft delete table inet shentu` removes it). Not tested yet: a real Alpine host, its boot order, and a restart.

### Windows Server

Windows Server 2022 and 2025 are supported from v0.3.0 (amd64; arm64 is built too), verified on GitHub-hosted windows-2022/2025 runners. Windows Server 2019 is best effort: expected to work (the
same Windows APIs, build 17763) but not verified on GitHub-hosted runners (they offer no 2019 image). Download `shentu_windows_amd64.zip`, then in an elevated prompt copy `shentu.exe` to
`%ProgramFiles%\Shentu` and run `shentu setup`: it asks for the model, notifications and the bot,
then installs and starts the `Shentu` service (and `ShentuBot` for Telegram). Both run as
LocalSystem, which reading the Security log needs; configuration and state live in
`%ProgramData%\Shentu`, open to SYSTEM and Administrators only.
Step by step, or by hand: [packaging/windows/INSTALL.md](packaging/windows/INSTALL.md).

Limits on Windows: `block_ip` and `unblock_ip` use Windows Firewall rules in the group `Shentu`;
attack detection reads IIS's W3C logs and proposes blocks as on Linux; `shentu setup`
does not install Ollama; there is no MSI, and the binary is not code-signed: SmartScreen may warn and Microsoft Defender or another antivirus may
flag it, because it reads the event log, autostart keys and WMI subscriptions as malware
scanners do. Check the zip against `checksums.txt` and with
`gh attestation verify shentu_windows_amd64.zip --repo nt-neil/shentu`.

### macOS

macOS 15 and later (Apple silicon and Intel), checked on GitHub-hosted macos-15 runners:
`curl -fsSL https://github.com/nt-neil/shentu/releases/latest/download/install.sh | sudo sh`, or
`sudo ./install.sh` in the unpacked `shentu_darwin_arm64.tar.gz` (or `_amd64`). It puts `shentu` in
`/usr/local/shentu/bin` and starts `sudo /usr/local/shentu/bin/shentu setup`, which turns on the
patrol, the daily report and the bot as LaunchDaemons. Run it with sudo by that full path:
`/usr/local/bin` may belong to a user (Homebrew), who could replace the link there. The read-only survey, patrol, daily report and bot work, and blocking IPs
with pf (setup asks to turn pf on; a block is lifted up to 30 minutes late);
web attack detection reads Homebrew's nginx and Apache logs, as unverified sources (reported, never enough
alone to block). The binary is not signed or notarized.
Step by step: [packaging/macos/INSTALL.md](packaging/macos/INSTALL.md).

### FreeBSD and OpenBSD

FreeBSD 14 and OpenBSD 7.8 and 7.9 (amd64 and arm64), checked in throwaway VMs on GitHub-hosted runners.
FreeBSD: `fetch -o - https://github.com/nt-neil/shentu/releases/latest/download/install.sh | sudo sh`; OpenBSD: `ftp -o - https://github.com/nt-neil/shentu/releases/latest/download/install.sh | doas sh`;
or `./install.sh` as root in the unpacked `shentu_freebsd_amd64.tar.gz` (or `shentu_openbsd_amd64.tar.gz`,
or `_arm64`). It puts `shentu` in `/usr/local/shentu/bin`. Then run, by that full path,
`shentu setup` and `shentu service install` (the patrol every 30 minutes and the daily report, from
cron), with `--bot` for the bot and `--pf` to block IPs with pf.
The bot runs as root: it reads the login logs, sees every SSH connection (so it never blocks your
own) and changes pf, which need root here. It changes pf only at `[bot] interaction` 3 or 4, once pf
is ready. Its token (`/etc/shentu/env`) and its state (`/var/lib/shentu`) are readable by root only.

**Which model should I use?** [Choosing a model](docs/models.md) compares 14 models on the same
planted intrusion, on speed, correctness, completion, prompt-injection resistance and cost
(round 2, 2026-11-08: glm-5.3-flash is the best value). Raw data is in
[docs/model-results](docs/model-results).

## Configuration

See [`packaging/shentu.toml`](packaging/shentu.toml). Secrets such as bot tokens and API keys go in
`/etc/shentu/env` and are referenced as `${VAR}`.

`shentu setup` writes the model choice to `/etc/shentu/llm.toml`, which overrides `[llm]` in
`shentu.toml`; run `setup` again (or edit `llm.toml`) to change the model. For a non-interactive
setup, pass the key in `SHENTU_API_KEY`: `sudo SHENTU_API_KEY=… shentu setup --provider anthropic`.
Default models: `claude-haiku-5-5` (Anthropic), `gpt-6-luna` (OpenAI), `anthropic/claude-haiku-5-5` (OpenRouter),
`grok-4-1-fast-reasoning` (AppleToken), and on a local server the
largest of `qwen2.5:3b`/`7b`/`14b` that fits in memory. `--model` picks another one.

## Security design

- **Tool output is untrusted.** Logs and file names can be written by an attacker. The model is
  told this, and it cannot do harm on its own anyway: patrol has no control tools, and in chat
  every control action shows the exact command and waits for `y`.
- **Secrets are masked** before anything reaches the model or the log: private keys, cloud and API
  tokens, JWTs and `password=` values.
- **Telegram pairing has several locks**: only root can create a code. The code is single use,
  lasts 10 minutes and dies after 5 wrong tries. A correct code still needs a `y` on the server.
  Pairing covers one user in a private chat. Strangers get no reply, and every pairing change is
  notified.
- **Self-lockout guards**: `block_ip` refuses loopback, the server's own addresses, its default
  gateway and DNS servers, and the IPs of active SSH sessions. Every block has a time limit.
- **Attack-detection gate on `block_ip`** (v0.4.0): an address the patrol's attack detection saw
  is blocked only for a verified L2 or L3 group of its own (a trusted log, the connection's
  address, not an overflow summary). One seen only from unverified sources, or only at L1 or
  Unknown, is refused unless you override on the server with `shentu chat`; Telegram never
  accepts the override. Private, CGNAT, link-local and loopback addresses need the same
  override (often a load balancer). When the attack state cannot be read, the gate refuses on
  it, but SSH logins that journald confirms sshd itself wrote can still justify a block: the
  SSH evidence stands on its own. From Telegram, only an address with verified evidence (a
  verified L2 or L3 group listing it, or SSH logins sshd itself logged) can be blocked; any
  other is for the server (v0.4.1).
- **No listening ports, no daemon, no database.** Every tool call and model call is
  recorded in `/var/lib/shentu/log.jsonl`.
- **Small attack surface**: two third-party dependencies (a TOML parser, and golang.org/x/sys for
  Windows), and everything else is the Go standard library.
- **Guarantees are tests**: `invariants_test.go` plays a hostile model and checks each rule above
  (no control tools in patrol, confirmation before every control action, lockout guards, log
  allowlist, masking, the patrol sandbox, the dependency allowlist). A change that breaks one fails CI.
  `injection_test.go` runs a real model against attacker-written log lines before each release,
  and `govulncheck` blocks a release with a known reachable vulnerability.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Build

```sh
CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" .
go test ./...
```

Go 1.26 or later. Issues and pull requests are welcome; please keep the dependencies to the two there are (BurntSushi/toml, and golang.org/x/sys for Windows).

## License

[Apache-2.0](LICENSE)
