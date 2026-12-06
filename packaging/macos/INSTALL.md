# Shentu on macOS

[English](#english) · [繁體中文](#繁體中文)

## English

Supported: macOS 15 (Sequoia) and later, Apple silicon (arm64) and Intel
(amd64), checked on GitHub-hosted macos-15 runners. The binary in this archive
is not signed or notarized.

What it does on macOS: the read-only survey and patrol (accounts, processes,
listening ports, launchd jobs and other persistence, SIP, Gatekeeper,
FileVault, XProtect, the application firewall), macOS updates from Apple's
catalog, SSH logins from the unified log, the daily report and the Telegram
bot. Blocking IPs and web attack detection are not available on macOS yet.

### Install

From the unpacked archive:

```
sudo ./install.sh
```

or `curl -fsSL https://github.com/nt-neil/shentu/releases/latest/download/install.sh | sudo sh`.

It puts `shentu` in `/usr/local/shentu/bin` (root's alone: launchd runs it as
root, and Homebrew may own `/usr/local/bin`), links `/usr/local/bin/shentu`
to it, makes `/etc/shentu` (settings; secrets in `/etc/shentu/env`, root only)
and `/var/db/shentu` (state, root only), then starts
`sudo /usr/local/shentu/bin/shentu setup`.

Run Shentu with sudo by its full path, `sudo /usr/local/shentu/bin/shentu`,
not `sudo shentu`: `/usr/local/bin` may belong to a user (Homebrew on Intel
Macs), who could put another program behind that link, and sudo would run
it as root. Shentu's own messages on macOS give the full path too.
Setup asks for the AI model (a local model needs the Ollama app installed and
running first), notifications and the Telegram bot, surveys the Mac, and
turns on the patrols.

### Services

Three LaunchDaemons in `/Library/LaunchDaemons`, all run as root:

| Daemon | Runs |
|---|---|
| `com.github.nt-neil.shentu.patrol` | `shentu patrol` every 30 minutes |
| `com.github.nt-neil.shentu.daily` | `shentu patrol --daily` at 09:00 |
| `com.github.nt-neil.shentu.bot` | `shentu bot`, restarted 30 seconds after it fails |

```
sudo /usr/local/shentu/bin/shentu service install|uninstall|start|stop|status          # patrol and daily
sudo /usr/local/shentu/bin/shentu service install|uninstall|start|stop|status --bot    # the bot
```

`service install` only accepts a `shentu` that is root's alone, with every
folder above it (no write for group or others). Their output goes to
`/var/log/shentu/` (root only), rotated by newsyslog
(`/etc/newsyslog.d/shentu.conf`). Run as root, Shentu refuses a configuration
folder that is a link, not root's, or writable by group or others.

### Uninstall

```
sudo /usr/local/shentu/bin/shentu service uninstall --bot
sudo /usr/local/shentu/bin/shentu service uninstall
sudo rm -r /usr/local/shentu /usr/local/bin/shentu
```

Settings (`/etc/shentu`), state (`/var/db/shentu`) and logs
(`/var/log/shentu`) are kept. To leave nothing, remove them too (this
deletes the keys in `/etc/shentu/env` and the baseline):

```
sudo rm -r /etc/shentu /var/db/shentu /var/log/shentu
```

## 繁體中文

支援 macOS 15（Sequoia）以上，Apple 晶片（arm64）和 Intel（amd64），在 GitHub 的 macos-15 runner 上檢查。這個壓縮檔裡的程式沒有簽章，也沒有經過 Apple 公證。

macOS 上能做的事：唯讀的盤點和巡邏（帳號、程序、對外開放的連接埠、launchd 工作和其他開機自動執行項目、SIP、Gatekeeper、FileVault、XProtect、應用程式防火牆）、比對 Apple 的系統更新、從 unified log 讀 SSH 登入、每日報告、Telegram bot。macOS 上還不能封鎖 IP，也還沒有網站攻擊偵測。

### 安裝

在解開的壓縮檔裡執行：

```
sudo ./install.sh
```

或 `curl -fsSL https://github.com/nt-neil/shentu/releases/latest/download/install.sh | sudo sh`。

它會把 `shentu` 放在 `/usr/local/shentu/bin`（只有 root 能改：launchd 用 root 執行它，而 `/usr/local/bin` 可能屬於 Homebrew 的使用者），在 `/usr/local/bin/shentu` 建一個連結，建立 `/etc/shentu`（設定；機密在 `/etc/shentu/env`，只有 root 能讀）和 `/var/db/shentu`（狀態，只有 root 能讀），再開始 `sudo /usr/local/shentu/bin/shentu setup`。

用 sudo 執行 Shentu 時請寫完整路徑 `sudo /usr/local/shentu/bin/shentu`，不要寫 `sudo shentu`：`/usr/local/bin` 可能屬於一般使用者（Intel Mac 上的 Homebrew），他可以把那個連結換成別的程式，sudo 就會用 root 執行它。Shentu 在 macOS 上的訊息也都寫完整路徑。setup 會問 AI 模型（本機模型要先安裝並開啟 Ollama App）、通知方式和 Telegram bot，盤點這台 Mac，最後開啟巡邏。

### 服務

`/Library/LaunchDaemons` 裡有三個 LaunchDaemon，都用 root 執行：

| Daemon | 執行 |
|---|---|
| `com.github.nt-neil.shentu.patrol` | 每 30 分鐘 `shentu patrol` |
| `com.github.nt-neil.shentu.daily` | 每天 09:00 `shentu patrol --daily` |
| `com.github.nt-neil.shentu.bot` | `shentu bot`，失敗後 30 秒重新啟動 |

```
sudo /usr/local/shentu/bin/shentu service install|uninstall|start|stop|status          # 巡邏和日報
sudo /usr/local/shentu/bin/shentu service install|uninstall|start|stop|status --bot    # bot
```

`service install` 只接受只有 root 能改的 `shentu`，它上面每一層資料夾也一樣（群組和其他人都不能寫）。輸出寫在 `/var/log/shentu/`（只有 root 能讀），由 newsyslog 輪替（`/etc/newsyslog.d/shentu.conf`）。用 root 執行時，設定資料夾如果是連結、不屬於 root，或群組、其他人可以寫，Shentu 會拒絕讀取。

### 解除安裝

```
sudo /usr/local/shentu/bin/shentu service uninstall --bot
sudo /usr/local/shentu/bin/shentu service uninstall
sudo rm -r /usr/local/shentu /usr/local/bin/shentu
```

設定（`/etc/shentu`）、狀態（`/var/db/shentu`）和紀錄（`/var/log/shentu`）會保留。要什麼都不留，就一併刪除（`/etc/shentu/env` 裡的金鑰和基準資料也會刪掉）：

```
sudo rm -r /etc/shentu /var/db/shentu /var/log/shentu
```
