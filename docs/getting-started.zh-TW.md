# 安裝與使用說明

從一台新伺服器，到每天收到資安日報，大約 10 分鐘。[English](getting-started.md)

## 0. 確認環境

- Linux，amd64 或 arm64。實測過 Ubuntu 24.04、Debian 12、Rocky 9；也支援 Ubuntu 22.04、Alma 9。
- 要有 root 權限（sudo），以及 systemd（自動巡邏的排程要用）。
- 「封鎖 IP」功能需要 nftables，很多雲端映像檔沒有預先安裝：

  ```sh
  sudo apt install nftables     # Ubuntu、Debian
  sudo dnf install nftables     # Rocky、Alma
  ```

- AI 模型二選一：
  - 雲端 API 金鑰：Anthropic、OpenAI、OpenRouter 或 AppleToken。
  - 本機模型：最小的模型約需 4GB 記憶體，資料完全不會離開伺服器。

## 1. 一行安裝

```sh
curl -fsSL https://github.com/twlucker/shentu/releases/latest/download/install.sh | sudo sh
```

安裝程式會做這些事：

- 下載後用 `checksums.txt` 核對檔案；
- 把程式裝到 `/usr/local/bin/shentu`，並建立 `/usr/bin/shentu` 連結，讓紅帽系的 `sudo shentu` 也找得到；
- 建立設定檔 `/etc/shentu/shentu.toml`，以及只有 root 讀得到的金鑰檔 `/etc/shentu/env`；
- 裝好 systemd 排程，但先不啟用。

想先看過腳本內容的話，用 `curl -fsSLO …/install.sh` 下載下來，看完再執行 `sudo sh install.sh`。每個版本也都附有 `.deb` 和 `.rpm` 套件。裝完確認一下：

```sh
sudo shentu version
```

全新安裝時，腳本接著會自動啟動設定精靈（`sudo shentu setup`），用 5 個問題完成第 2 到第 7 步，每一步都有預設值。下面各節說明每個步驟在做什麼，以及怎麼手動設定。

## 2. 選擇 AI 模型

```sh
sudo shentu setup
```

| 選項 | 說明 |
|---|---|
| 1. 本機模型 | 用 Ollama 官方腳本安裝 Ollama，再依記憶體大小，從 `qwen2.5:3b`/`7b`/`14b` 挑最大放得下的 |
| 2. Anthropic | 貼上 API 金鑰，預設 `claude-haiku-5-5` |
| 3. OpenAI | 貼上 API 金鑰，預設 `gpt-6-luna` |
| 4. OpenRouter | 貼上 API 金鑰，預設 `anthropic/claude-haiku-5-5` |
| 5. AppleToken | 貼上 API 金鑰，預設 `grok-4-1-fast-reasoning` |

設定完成後，它會：

- 把設定寫進 `/etc/shentu/llm.toml`；
- 把金鑰存進 `/etc/shentu/env`（權限 600）；
- 實際呼叫一次模型。

看到 `OK` 就代表可以用了。不想用選單的話，可以這樣設定：

```sh
sudo SHENTU_API_KEY=<你的金鑰> shentu setup --provider appletoken
sudo shentu setup --local --model qwen2.5:3b
```

加上 `--model` 可以換成其他模型。不知道選哪個的話，可以看[模型評測](models.md)：14 個模型在準確度、抗提示注入、速度和成本上的比較。

## 3. 設定通知管道

Webhook 網址和 token 都是機密，放在 `/etc/shentu/env` 裡，設定檔只寫變數名稱：

```sh
# /etc/shentu/env
NOTIFY_URL=https://hooks.slack.com/services/XXX/YYY/ZZZ
```

```toml
# /etc/shentu/shentu.toml
[notify]
url = "${NOTIFY_URL}"
```

| 管道 | 網址格式 |
|---|---|
| Telegram | `telegram://<bot token>@telegram?chats=<chat ID>[,<chat ID>]` |
| Slack | `https://hooks.slack.com/services/…`（Incoming Webhook） |
| Discord | `https://discord.com/api/webhooks/…` |
| ntfy | `ntfy://ntfy.sh/<自訂主題>[?token=<token>]`，手機裝 ntfy App 訂閱這個主題就能收到 |
| 自架 Webhook | `https://…`，送出 JSON；有設 `SHENTU_WEBHOOK_SECRET` 的話會附上簽章 |

**Telegram 設定步驟**

1. 在 Telegram 打開 **@BotFather**，傳 `/newbot`，照提示幫 bot 取名。完成後它會給你 bot token，長得像 `123456789:AA…`。
2. 打開跟新 bot 的對話，按「開始」（Start），或隨便傳一句話。bot 不能主動找人說話，所以這一步一定要做。
3. 查出你的 chat ID。在伺服器上執行：

   ```sh
   curl -s "https://api.telegram.org/bot<bot token>/getUpdates" | grep -o '"chat":{"id":-\?[0-9]*'
   ```

   `"id":` 後面那串數字就是 chat ID。要發到群組的話，先把 bot 拉進群組，在群組裡傳一句話再查；群組的 ID 開頭是 `-`。
4. 把兩個值寫進 `/etc/shentu/env`：

   ```sh
   NOTIFY_URL=telegram://<bot token>@telegram?chats=<chat ID>
   ```

5. 用 `sudo shentu patrol --daily` 發一份報告測試。

報告太長時，會自動分成好幾則送出。`shentu.toml` 裡另外幾個常用設定：

- `language = "繁體中文"`：回答和報告改用中文；
- `[tools] log_paths`、`watch_paths`：要讀的 log 檔，以及要監控的目錄；
- `cert_targets = ["localhost:443"]`：要檢查到期日的憑證。

## 4. 勘查這台伺服器

```sh
sudo shentu survey
```

這會列出這台伺服器的現況：
- 有哪些服務、外部網路連不連得到
- 網站和應用程式用什麼技術、有哪些資料庫
- 防火牆和實際生效的 SSH 設定
- 容器、排程檔和可登入的帳號

接著列出這些設定帶來的風險。巡邏會把這份結果當作基準，之後有變動就通知你。如果你的網站程式不在 `/var/www`、`/srv`、`/opt` 或家目錄底下，請設定 `[tools] app_paths`。如果程式是用自己的帳號執行（例如 `node`），請把那個帳號加進 `[tools] web_users`。

## 5. 試跑一次

```sh
sudo shentu patrol --daily --dry-run     # 只印在畫面上，不發送
sudo shentu patrol --daily               # 實際發送，確認手機有收到
```

## 6. 開始對話

```sh
sudo shentu chat
> 昨晚有沒有人在暴力破解 SSH？
> 這台機器的套件有沒有已知漏洞？
> 列出監聽中的連接埠和背後的程序
> 有沒有可疑的程序？
> /var/www 最近有哪些檔案被改過？
```

只想問一句就結束：`sudo shentu chat "憑證什麼時候到期？"`

要封鎖 IP，就直接說「封鎖 203.0.113.7 24 小時」。Shentu 會先列出要執行的 `nft` 指令，等你按 `y` 才執行。每次封鎖都有期限，時間到會自動解除；要提早解除，就說「解除封鎖 203.0.113.7」。

## 7. 開啟自動巡邏

```sh
sudo systemctl enable --now shentu-patrol.timer shentu-daily.timer
systemctl list-timers 'shentu*'
```

- `shentu-patrol`：每 30 分鐘巡一次，有新狀況才通知。同一個告警 24 小時內不會重複發。
- `shentu-daily`：每天早上發一份日報。
- AI 掛掉的時候，照樣會把原始告警送出。

## 8. 從 Telegram 跟神荼對話（選用）

`shentu bot` 讓你在 Telegram 問問題，用法跟 `shentu chat` 一樣。它用的是 `telegram://` 通知網址裡的 bot，也可以另外在 `[bot] telegram_token` 指定。它是由伺服器主動連到 Telegram，所以不用開任何連接埠。

```sh
sudo systemctl enable --now shentu-bot
sudo shentu bot pair
```

`bot pair` 會印出一組配對碼。在跟 bot 的私訊裡傳 `/pair <配對碼>`，伺服器終端機就會問你是否允許這位 Telegram 使用者，按 `y` 才算配對完成。配對完成之前，bot 不會回應任何人。

- 只回應已配對的那個人，而且只在那個私訊聊天室。群組、轉傳的訊息、其他 bot 一律不理，陌生人完全得不到回應。
- 配對碼只能用一次，10 分鐘內有效，輸錯 5 次就作廢。
- 配對成功和解除配對都會發到你的通知管道。`sudo shentu bot unpair` 可以隨時撤銷，`sudo shentu bot status` 可以查看目前跟誰配對。
- bot 能做哪些事，由 `[bot]` 底下的四個範圍決定，每個範圍有 1（最安全）到 4 四個等級，★ 是預設值。在設定精靈裡選 Telegram 時，會依序問這四題。

  | 範圍 | 1 | 2 | 3 | 4 |
  |---|---|---|---|---|
  | `interaction` 互動能力 | 只收通知 ★ | 問答 | 加上解除封鎖 IP、封鎖有查證證據的 IP | 所有權限 |
  | `answers` 回答內容 | 只說有沒有事 | 摘要 ★ | 完整，24 小時後刪除 | 完整並保留 |
  | `confirm` 操作確認 | 到伺服器核准（`shentu bot approve`） | ✅ 加動態密碼 ★（`shentu bot totp`） | 按 ✅ 就好 | 不用確認 |
  | `protection` 帳號保護 | 嚴格：token 外洩就暫停、只在 08–20 點、每天 50 次 | 標準：外洩就暫停 ★ | 寬鬆：外洩只告警 | 關閉 |

  等級寫在伺服器的設定檔裡，只有能登入伺服器的人才能調高。每次變更都會記錄並通知。只有互動能力選 3 或 4 時，服務才會拿到改防火牆的權限。不論哪個等級，已配對的人傳 `/lockdown` 都能立刻停止 bot，要恢復請在伺服器執行 `sudo shentu bot resume`。
- 傳 `/new` 可以開始新的對話。
- 從舊版升級時，原本的 `shentu.toml` 會保留，不會被覆蓋，所以要自己補上 `[bot]` 區塊（範例見 `packaging/shentu.toml`）；或者直接沿用 `telegram://` 通知網址裡的 bot。

## 第一次看到攻擊告警（v0.4.0 起；Windows 從 v0.6.0 起）

開啟自動巡邏之後，Shentu 也會讀 nginx 或 Apache 的存取紀錄（Windows 上是 IIS），針對打向這台伺服器真的有的漏洞的請求發出告警。不需要另外設定：紀錄的路徑取自網站伺服器自己的設定檔。

1. **先建立漏洞面。** 告警是拿每日巡檢找到的東西來判斷的（程式碼稽核、應用程式與 OS 套件的安全公告、WordPress 外掛）。不想等到早上 09:00，就先跑一次：

   ```sh
   sudo shentu patrol --daily
   ```

2. **先看，不送出。** `sudo shentu detect` 會讀紀錄、判斷，並列出各組。它不送出也不存檔，也可以加 `--since 24h` 或 `--json`。
3. **收到告警時**，先看三行：
   - `等級`：L2 是攻擊內容打到了漏洞，L3 是攻擊很可能已經成功。L1（只打到路由）不推播，只寫進每日報告。
   - `漏洞`：CVE 與套件，或程式碼發現的檔案與行號。把它修掉（升級、改程式）才是真正結束這次攻擊的方法。
   - `來源可信度`：已驗證，或未驗證並附原因。
4. **要封鎖這個位址**，就在 `sudo shentu chat`（或互動能力 3 以上的 bot）裡說「封鎖 203.0.113.10 24 小時」。這個位址自己的已驗證 L2 或 L3 群組，或 sshd 自己寫下的 SSH 登入紀錄，可以當封鎖依據。
   - 在 Telegram：其他位址一律拒絕。
   - 在伺服器上：攻擊偵測看過、但沒有這種群組的位址也會被拒絕，並說明原因；你自己看過紀錄後，可以用 `override_unverified` 覆寫。沒有任何群組列出、也沒有 SSH 登入事件的位址會放行，由你自己判斷。

在 Debian、Ubuntu 上，nginx 的存取紀錄預設屬於 `www-data`，所以它的攻擊會標成未驗證：告警照樣會送，但不能從 Telegram 當封鎖依據。請在伺服器上自己看過紀錄，確定是真的攻擊，再用 `sudo shentu chat` 封鎖，並要求使用 `override_unverified`。`sudo shentu log-trust suggest`（v0.4.1）會列出在這台主機上怎樣能讓紀錄放行，例如把紀錄也送到 journald；它不會改動任何東西。

每個欄位、各等級和紀錄信任的規則，說明在[攻擊偵測怎麼運作](attack-detection.zh-TW.md)；看不到的部分寫在[攻擊偵測的已知限制](attack-detection-limits.zh-TW.md)。

## 日常使用

- 每一次工具呼叫和模型呼叫都記錄在 `/var/lib/shentu/log.jsonl`。
- 要換模型，就再跑一次 `sudo shentu setup`，或直接改 `/etc/shentu/llm.toml`。
- 要加自己的處理流程（skill），放在 `/etc/shentu/skills/<名稱>/SKILL.md`。

## Windows Server（v0.3.0 起）

支援 Windows Server 2022 與 2025（amd64；arm64 也有建置），已在 GitHub 提供的 Windows Server 2022/2025 測試機上驗證。Windows Server 2019 為 best effort：預期可用（相同的 Windows API，build 17763），但沒有在 GitHub 提供的測試機上驗證。

1. 下載 `shentu_windows_amd64.zip`，用 `checksums.txt` 或 GitHub CLI 核對。
   v0.5.10 和更早的版本：
   `gh attestation verify shentu_windows_amd64.zip --owner nt-neil --signer-workflow nt-neil/shentu/.github/workflows/release.yml`。
   之後的版本：
   `gh attestation verify shentu_windows_amd64.zip --repo twlucker/shentu`。
2. 以系統管理員身分開啟命令列，把 `shentu.exe` 複製到 `%ProgramFiles%\Shentu`，在那裡執行
   `shentu setup`。它和 Linux 一樣依序詢問模型、通知管道和 bot，把設定寫進
   `%ProgramData%\Shentu`，只有 SYSTEM 與 Administrators 能存取（金鑰寫在其中的 `env`）。
3. 接著安裝並啟動 `Shentu` 服務（每 30 分鐘巡邏、每天日報）；允許 bot 回覆時也會啟動
   `ShentuBot`。兩個服務都以 LocalSystem 執行（讀取 Security 事件記錄需要），各自啟停、
   失敗自動重啟（`shentu service status|stop|start [--bot]`）。`service install` 只接受放在
   `%ProgramFiles%\Shentu` 的執行檔，並把該資料夾鎖成只有系統管理員能寫入。
4. 也可以手動設定：執行 `shentu service install`，把 zip 裡的 `shentu.toml` 複製到
   `%ProgramData%\Shentu` 後編輯，金鑰寫在同一資料夾的 `env`（`NAME=value`，設定檔中以
   `${NAME}` 引用），再執行 `shentu service start`。

`block_ip`、`unblock_ip` 在 Windows 上用 Windows 防火牆規則（群組 `Shentu`），每筆封鎖由
`\Shentu\` 裡一次性的排程工作在到期時移除；`shentu service uninstall` 會移除 Shentu 建立的全部封鎖
（你自己放進群組的規則不動）。Shentu 在
Windows 上只會改動這些規則和排程工作。

目前的限制：Windows 上的 `shentu setup`
不會安裝 Ollama（要用本機模型請先裝好 Ollama for Windows）；沒有 MSI；執行檔沒有程式碼簽章，SmartScreen 可能警告，
Microsoft Defender 或其他防毒也可能誤判（Shentu 會讀取事件記錄、自動啟動機碼與 WMI 訂閱，
行為和惡意程式掃描工具相似）。完整步驟見 `packaging/windows/INSTALL.md`。

## 常見問題

| 狀況 | 處理方式 |
|---|---|
| 出現 `sudo: shentu: command not found` | 用最新的 `install.sh` 重裝一次，或改打 `sudo /usr/local/bin/shentu` |
| 封鎖失敗，說找不到 nft | 照步驟 0 安裝 nftables |
| 報告裡出現 `LLM unavailable` | 檢查金鑰和網路；用本機模型的話，檢查 `systemctl status ollama` |
| 巡邏出現 `notify failed` | 檢查 `/etc/shentu/env` 裡的網址；這次的告警會保留，下次巡邏再送 |
| `shentu setup` 出現 `refusing /etc/shentu` | 這個資料夾必須是 root 的、不是連結、群組和其他人不能寫入：`sudo chown root /etc/shentu && sudo chmod go-w /etc/shentu`；是連結的話，改成實際的資料夾。用 `SHENTU_CONFIG=/path/shentu.toml` 指定位置時，`/path` 也要符合同樣的條件 |
| `shentu setup` 出現 `… is a link` | 設定資料夾裡的 `env`、`llm.toml`、`setup.toml` 必須是一般檔案：移除連結（需要的話先保留它指向的內容），再重跑 setup |

## Shentu 會做和不會做的事

- 沒有你按 `y`，它不會更動系統。它也不會封鎖本機位址、伺服器自己的 IP、閘道、DNS，以及正在連線的 SSH 來源。
- 資料送給模型之前，密碼、金鑰、token 會先遮掉。但 log 內容本身還是會送到你選的模型；完全不想讓資料離開伺服器，就用本機模型。
- log 裡可能有攻擊者故意寫進去的文字。小型本機模型比較容易被騙，所以危險動作在程式層另有防護，而且一定要人工確認。
