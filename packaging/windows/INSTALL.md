# Shentu on Windows Server

[English](#english) · [繁體中文](#繁體中文)

## English

Supported: Windows Server 2022 and 2025, verified on GitHub-hosted windows-2022/2025 runners. Windows Server 2019 is best effort: expected to work (the same Windows APIs, build 17763) but not verified on GitHub-hosted runners (they offer no 2019 image).
amd64 is the release target; arm64 is built too.

### Install

Run these in an elevated prompt (Run as administrator):

```
mkdir "%ProgramFiles%\Shentu"
copy shentu.exe "%ProgramFiles%\Shentu\"
cd /d "%ProgramFiles%\Shentu"
shentu.exe setup
```

`shentu setup` asks for the AI model, the notification channel and the
Telegram bot, writes them to `%ProgramData%\Shentu` (the keys to its `env`
file, readable by SYSTEM and Administrators only), surveys the server, then
installs and starts the `Shentu` service (and `ShentuBot`, if you let the bot
answer). A local model needs Ollama for Windows installed and running first.

Or by hand: `shentu.exe service install` (it creates `%ProgramData%\Shentu`
with its protected permissions), copy `shentu.toml` there and set `[llm]` (a
local Ollama, or an API with `api_key_env`) and `[notify] url`; secrets go in
`%ProgramData%\Shentu\env`, one `NAME=value` per line, referenced as
`${NAME}`; then `shentu.exe service start`.

The Telegram bot is a second service, optional:

```
shentu.exe service install --bot
shentu.exe service start --bot
```

`service install` only accepts `shentu.exe` in `%ProgramFiles%\Shentu`:
it sets that folder to administrators-only (a user who could replace the
binary would run code as SYSTEM). Elsewhere it refuses.

- Configuration and state: `%ProgramData%\Shentu` (`shentu.toml`, `env`,
  `state\`), readable and writable by SYSTEM and Administrators only.
  Shentu refuses a configuration folder anyone else owns or can write.
- Services: `Shentu` (patrol every 30 minutes, daily report at 09:00) and
  `ShentuBot`, both LocalSystem, started automatically, restarted on
  failure. `shentu service status [--bot]`, `stop`, `uninstall`.
- The bot token stays in the protected configuration; it is never in the
  service command line or the event log.

### Permissions

The services run as LocalSystem: reading the Security event log, the
scheduled-task store and other users' processes needs it. Run `shentu`
from an elevated prompt; unelevated, some checks report "unknown".

### Limits

- The one change Shentu makes: `block_ip` (confirmed by the operator) adds a
  Windows Firewall rule in the group `Shentu` and a one-time scheduled task in
  `\Shentu\` that removes it when the block ends; `unblock_ip` removes both, the
  patrol removes rules past their time, and `shentu service uninstall` removes
  every block Shentu made. Shentu removes only rules it made itself (recorded in
  its state); rules outside the group, or put in it by you, are never touched.
- Only Windows Firewall and group policy are checked; a firewall policy set by
  MDM (Intune) is not, and under one a block rule may have no effect.
- Attack detection reads IIS's W3C access logs only (no error log); see
  `docs/attack-detection-limits.md`. Its block proposals and automatic incident
  checks work as on Linux (`[bot] interaction` 3 or 4, `[agents] auto_incident`).
- `block_ip` never blocks an address with an SSH, RDP or WinRM connection to
  this server, its gateways and DNS servers, or one in `[tools] admin_networks`
  (add the networks you manage it from; IPv4 and IPv6 separately, as `::/0`
  does not cover IPv4). An address you once logged on from remotely has login
  evidence and could be blocked from a proposal's button, so list yours there.
- Telegram (its buttons and its chat) blocks at most `[tools] block_max_per_hour`
  (30) addresses in an hour and `block_max_per_day` (200) in a day; past either,
  a request is refused and says when the next is allowed. At the cap the buttons
  still show; pressing one is refused. `block_ip` at the server is counted but
  never refused. This bounds Shentu's own blocks, not any traffic; 0 is no cap.
- Windows Server 2019 is best effort: expected to work (build 17763, the
  same APIs) but not verified on GitHub-hosted runners (they offer no 2019 image).
- The binary is not code-signed. SmartScreen may warn when it is started,
  and Microsoft Defender or another antivirus may flag it (it reads the
  event log, the registry's autostart keys and WMI subscriptions, as
  malware scanners do). Check the download against `checksums.txt` and the
  release attestation. For v0.5.10 and earlier:
  `gh attestation verify shentu_windows_amd64.zip --owner nt-neil --signer-workflow nt-neil/shentu/.github/workflows/release.yml`.
  For later releases:
  `gh attestation verify shentu_windows_amd64.zip --repo twlucker/shentu`.
- No MSI installer yet. `shentu setup` does not install Ollama on Windows.

## 繁體中文

支援 Windows Server 2022 與 2025，已在 GitHub 提供的 Windows Server 2022/2025 測試機上驗證。
Windows Server 2019 為 best effort：預期可用（相同的 Windows API，build 17763），但沒有在 GitHub 提供的測試機上驗證。
正式發布以 amd64 為主，arm64 也一併建置。

### 安裝

在系統管理員權限的命令列（以系統管理員身分執行）中：

```
mkdir "%ProgramFiles%\Shentu"
copy shentu.exe "%ProgramFiles%\Shentu\"
cd /d "%ProgramFiles%\Shentu"
shentu.exe setup
```

`shentu setup` 會依序詢問 AI 模型、通知管道和 Telegram bot，把設定寫進
`%ProgramData%\Shentu`（金鑰寫在其中的 `env` 檔，只有 SYSTEM 和 Administrators
能讀），勘查這台伺服器，最後安裝並啟動 `Shentu` 服務（允許 bot 回覆時也會啟動
`ShentuBot`）。要用本機模型，請先安裝並啟動 Ollama for Windows。

也可以手動設定：執行 `shentu.exe service install`（會一併建立權限受保護的
`%ProgramData%\Shentu`），把 `shentu.toml` 複製過去並設定 `[llm]`（本機 Ollama，
或用 `api_key_env` 指定 API 金鑰的環境變數）與 `[notify] url`；金鑰寫在
`%ProgramData%\Shentu\env`，一行一個 `NAME=value`，設定檔中以 `${NAME}` 引用；
最後執行 `shentu.exe service start`。

Telegram bot 是另一個服務，可選：

```
shentu.exe service install --bot
shentu.exe service start --bot
```

`service install` 只接受放在 `%ProgramFiles%\Shentu` 的 `shentu.exe`，並把該
資料夾設為只有系統管理員能寫入（能替換執行檔的人，就能以 SYSTEM 身分執行
程式）。放在其他位置會拒絕安裝。

- 設定與狀態：`%ProgramData%\Shentu`（`shentu.toml`、`env`、`state\`），只有
  SYSTEM 和 Administrators 能讀寫。若設定資料夾的擁有者或寫入權限不是這兩者，
  Shentu 會拒絕載入。
- 服務：`Shentu`（每 30 分鐘巡檢、每天 09:00 日報）與 `ShentuBot`，都以
  LocalSystem 執行、開機自動啟動、失敗自動重啟。指令：
  `shentu service status [--bot]`、`stop`、`uninstall`。
- bot token 只存在受保護的設定檔中，不會出現在服務命令列或事件記錄。

### 權限需求

服務以 LocalSystem 執行：讀取 Security 事件記錄、排程工作與其他使用者的
程序都需要這個權限。手動執行 `shentu` 請用系統管理員權限的命令列；未提權時，
部分檢查會回報「無法判斷」。

### 目前的限制

- Shentu 只會做一種改動：`block_ip`（要管理者確認）在 Windows 防火牆的 `Shentu` 群組加一條規則，
  並在 `\Shentu\` 建一個一次性的排程工作，封鎖到期時移除規則；`unblock_ip` 兩者一起移除，
  patrol 會移除已到期的規則，`shentu service uninstall` 會移除 Shentu 建立的全部封鎖。
  Shentu 只移除自己建立的規則（記錄在它的狀態目錄）；群組以外的規則、你自己放進群組的規則都不動。
- 只檢查 Windows 防火牆與群組原則；MDM（Intune）設定的防火牆政策沒有檢查，在這種政策下封鎖規則可能沒有效果。
- 攻擊偵測只讀 IIS 的 W3C 存取紀錄（不讀錯誤紀錄），詳見
  `docs/attack-detection-limits.zh-TW.md`；由偵測提出的封鎖建議和自動事件調查和 Linux 相同（`[bot] interaction` 3 或 4、`[agents] auto_incident`）。
- `block_ip` 不會封鎖：與這台伺服器有 SSH、RDP、WinRM 連線的位址、預設閘道和 DNS 伺服器，以及 `[tools] admin_networks` 裡的位址（請加上你管理它所用的網段，IPv4 和 IPv6 分開寫，`::/0` 不包含 IPv4）。從某個位址遠端登入成功過，那個位址就有登入證據，可能被建議的按鈕封鎖，所以請把你的位址放進去。
- Telegram（按鈕和聊天）每小時最多封鎖 `[tools] block_max_per_hour`（30）個位址、每天最多 `block_max_per_day`（200）個；超過任一個就拒絕，並說明下一個什麼時候可以封鎖。達到上限時按鈕仍會出現，按下才會被拒絕。在伺服器上執行的 `block_ip` 會計數，但不會被拒絕。這個上限只限制 Shentu 自己封鎖的次數，不限制任何流量；設成 0 表示不設上限。
- Windows Server 2019 為 best effort：預期可用（build 17763，相同的 API），但沒有在 GitHub 提供的測試機上驗證。
- 執行檔沒有程式碼簽章。啟動時 SmartScreen 可能出現警告，Microsoft Defender
  或其他防毒也可能誤判（Shentu 會讀取事件記錄、登錄檔的自動啟動機碼與 WMI
  訂閱，行為與惡意程式掃描工具相似）。請用 `checksums.txt` 與發布證明核對下載檔。
  v0.5.10 和更早的版本：
  `gh attestation verify shentu_windows_amd64.zip --owner nt-neil --signer-workflow nt-neil/shentu/.github/workflows/release.yml`。
  之後的版本：
  `gh attestation verify shentu_windows_amd64.zip --repo twlucker/shentu`。
- 目前沒有 MSI 安裝檔。Windows 上的 `shentu setup` 不會安裝 Ollama。
