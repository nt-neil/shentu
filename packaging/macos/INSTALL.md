# Shentu on macOS

[English](#english) · [繁體中文](#繁體中文)

## English

Supported: macOS 15 (Sequoia) and later, Apple silicon (arm64) and Intel
(amd64), checked on GitHub-hosted macos-15 runners. The binary in this archive
is not signed or notarized.

What it does on macOS: the read-only survey and patrol (accounts, processes,
listening ports, launchd jobs and other persistence, SIP, Gatekeeper,
FileVault, XProtect, the application firewall), macOS updates from Apple's
catalog, SSH logins from the unified log, the daily report, the Telegram
bot, blocking IPs with pf, and web attack detection from Homebrew's nginx
and Apache logs (see below).

### Web attack detection

The patrol reads Homebrew's nginx and Apache logs at their default paths
(`/opt/homebrew/var/log/nginx/access.log` and `error.log`,
`/opt/homebrew/var/log/httpd/access_log` and `error_log`, and the same under
`/usr/local` on Intel Macs). Homebrew's folders belong to the user who
installed it, so these logs are never verified: attempts are reported, but
they never start the automatic incident check, and a block cannot be
approved from Telegram on their word alone. Verified sources, such as failed
SSH logins in the unified log, work as usual. The patrol
reads them as root, so a log is read only when it is a regular file with one
link, owned by the user who owns its Homebrew folder; a link to another
file is not read, and neither is a log written as root (nginx or Apache
started with sudo). A log your configuration writes somewhere else is not read.

### Install

From the unpacked archive:

```
sudo ./install.sh
```

or `curl -fsSL https://github.com/twlucker/shentu/releases/latest/download/install.sh | sudo sh`.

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

### Blocking IPs

`block_ip` blocks with pf, macOS's packet filter, in an anchor of its own,
`com.apple/shentu` (macOS's `/etc/pf.conf` already loads `com.apple/*`, so
that file is not changed): the tables `shentu_block4` and `shentu_block6`,
all inbound traffic from them dropped, and the connections already made
with a blocked address cut. It refuses this Mac's gateways, the DNS servers
of every resolver (a VPN's and split DNS included, as `scutil --dns` lists
them), addresses with an SSH, Screen Sharing or Remote Management
connection to it, and `[tools] admin_networks`; when those connections
cannot be read, it refuses to block.
Telegram (its buttons and its chat) blocks at most `[tools] block_max_per_hour`
(30) addresses in an hour and `block_max_per_day` (200) in a day, then is
refused; at the cap the buttons still show, and pressing one is refused.
`block_ip` at the Mac is counted but never refused. This bounds Shentu's own blocks, not
any traffic; 0 is no cap.

pf is off on macOS unless something turned it on, and `block_ip` refuses
then. Setup asks whether to turn it on now and at every start (the
LaunchDaemon `com.github.nt-neil.shentu.pf` runs `pfctl -E` at boot, which
also loads `/etc/pf.conf` when pf was off; when pf is already on, its rules
are left as they are); the answer is no unless you type yes. To turn it on
until the next restart only: `sudo pfctl -E -f /etc/pf.conf`.

Blocking an address again never makes its block end sooner.

pf has no expiry per address: the patrol removes a block at its first round
after the block's end, so a block is lifted up to 30 minutes late. Blocks do
not survive a restart. See them with
`sudo pfctl -a com.apple/shentu -t shentu_block4 -T show` (and
`shentu_block6`).

### Uninstall

```
sudo /usr/local/shentu/bin/shentu service uninstall --bot
sudo /usr/local/shentu/bin/shentu service uninstall
sudo rm -r /usr/local/shentu /usr/local/bin/shentu
```

Uninstalling the patrol removes the blocks `block_ip` made and the pf
LaunchDaemon, and gives back the hold Shentu took on pf: pf goes off only if
nothing else, such as a VPN or Internet Sharing, still holds it on. A hold
taken before the last restart is not given back; uninstall then says so, and
you can turn pf off with `sudo pfctl -d` if nothing else needs it. Settings
(`/etc/shentu`), state (`/var/db/shentu`) and logs (`/var/log/shentu`) are
kept. To leave nothing, remove them too (this
deletes the keys in `/etc/shentu/env` and the baseline):

```
sudo rm -r /etc/shentu /var/db/shentu /var/log/shentu
```

## 繁體中文

支援 macOS 15（Sequoia）以上，Apple 晶片（arm64）和 Intel（amd64），在 GitHub 的 macos-15 runner 上檢查。這個壓縮檔裡的程式沒有簽章，也沒有經過 Apple 公證。

macOS 上能做的事：唯讀的盤點和巡邏（帳號、程序、對外開放的連接埠、launchd 工作和其他開機自動執行項目、SIP、Gatekeeper、FileVault、XProtect、應用程式防火牆）、比對 Apple 的系統更新、從 unified log 讀 SSH 登入、每日報告、Telegram bot，用 pf 封鎖 IP，以及從 Homebrew 的 nginx 和 Apache 記錄檔偵測網站攻擊。

### 網站攻擊偵測

巡邏會讀 Homebrew 的 nginx 和 Apache 記錄檔，位置是預設路徑：`/opt/homebrew/var/log/nginx/access.log` 和 `error.log`、`/opt/homebrew/var/log/httpd/access_log` 和 `error_log`；Intel Mac 則是 `/usr/local` 底下的同一組路徑。Homebrew 的資料夾屬於安裝它的使用者，所以這些記錄檔一律視為未驗證的來源：攻擊嘗試會回報，但不會觸發自動事件調查，也不能只憑它們從 Telegram 核准封鎖。unified log 的 SSH 登入失敗這類已驗證的來源照常。巡邏以 root 讀取這些檔案，所以只讀一般檔案、只有一個連結，而且擁有者是 Homebrew 資料夾的擁有者；指向其他檔案的連結不會讀取，用 root 寫的記錄檔（用 sudo 啟動的 nginx 或 Apache）也不會讀取。設定成寫到其他位置的記錄檔不會讀取。

### 安裝

在解開的壓縮檔裡執行：

```
sudo ./install.sh
```

或 `curl -fsSL https://github.com/twlucker/shentu/releases/latest/download/install.sh | sudo sh`。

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

### 封鎖 IP

`block_ip` 用 macOS 的封包過濾器 pf 封鎖，規則放在自己的 anchor `com.apple/shentu`（macOS 的 `/etc/pf.conf` 本來就會載入 `com.apple/*`，所以不會改動這個檔案）：兩張表 `shentu_block4` 和 `shentu_block6`，來自表內位址的連入流量全部丟棄，和這個位址已經建立的連線也會中斷。以下位址一律拒絕封鎖：這台 Mac 的閘道、所有 DNS 解析器的伺服器（`scutil --dns` 列出的，包括 VPN 和 split DNS）、正在用 SSH、螢幕共享或遠端管理連進來的位址，以及 `[tools] admin_networks`。讀不到這些連線時，也拒絕封鎖。

Telegram（按鈕和聊天）每小時最多封鎖 `[tools] block_max_per_hour`（30）個位址、每天最多 `block_max_per_day`（200）個，超過就拒絕，達到上限時按鈕仍會出現，按下才會被拒絕；在這台 Mac 上執行的 `block_ip` 會計數，但不會被拒絕。這個上限只限制 Shentu 自己封鎖的次數，不限制任何流量；設成 0 表示不設上限。

macOS 預設不開 pf，pf 沒開時 `block_ip` 會拒絕。setup 會問要不要現在開啟 pf，並在每次開機時開啟（LaunchDaemon `com.github.nt-neil.shentu.pf` 在開機時執行 `pfctl -E`；pf 原本是關的才載入 `/etc/pf.conf`，pf 已經開著時不動它的規則）；除非你回答 yes，否則不會開啟。只想開到下次重新開機：`sudo pfctl -E -f /etc/pf.conf`。

同一個位址再封鎖一次，也不會比原本更快解除。

pf 不能替每個位址設到期時間：封鎖到期後，由巡邏在下一輪移除，所以最多晚 30 分鐘解除。重新開機後封鎖會清空。查看目前的封鎖：`sudo pfctl -a com.apple/shentu -t shentu_block4 -T show`（IPv6 是 `shentu_block6`）。

### 解除安裝

```
sudo /usr/local/shentu/bin/shentu service uninstall --bot
sudo /usr/local/shentu/bin/shentu service uninstall
sudo rm -r /usr/local/shentu /usr/local/bin/shentu
```

解除安裝巡邏時，會移除 `block_ip` 做的封鎖和 pf 的 LaunchDaemon，並放掉 Shentu 對 pf 的參照：只有沒有其他程式（例如 VPN 或 Internet Sharing）還要用 pf 時，pf 才會關閉。上次重新開機以前取得的參照不會放掉，解除安裝會說明；沒有其他程式要用 pf 時，可以用 `sudo pfctl -d` 關閉。設定（`/etc/shentu`）、狀態（`/var/db/shentu`）和紀錄（`/var/log/shentu`）會保留。要什麼都不留，就一併刪除（`/etc/shentu/env` 裡的金鑰和基準資料也會刪掉）：

```
sudo rm -r /etc/shentu /var/db/shentu /var/log/shentu
```
