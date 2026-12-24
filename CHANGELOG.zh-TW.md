# 更新紀錄

CHANGELOG.md 的繁體中文版，網站的繁中頁讀這份。兩份的版本與日期必須一致，
每個版本都要有內容（`go test ./cmd/sitegen` 會檢查）。

## v0.6.0 (unreleased)

- package-lock.json 裡的 npm 別名（"old-minimist": "npm:minimist@1.2.5"）現在會用真正的套件名和版本去查。之前是拿別名去問 OSV，所以有漏洞也可能不會回報。結果也會列出別名，這樣就能在 lock 檔裡找到它；同一個版本也用本名安裝時，兩個都會寫明。範圍是 package-lock.json 和 npm-shrinkwrap.json（lockfileVersion 1 到 3），yarn.lock 和 pnpm-lock.yaml 還不支援。
- lock 檔裡沒有檢查的部分現在會寫明。requirements.txt 和 Pipfile.lock 裡沒有固定版本的項目（requirements.txt 裡沒有用 `==` 的行，還有 git、網址、本機路徑和 editable 的安裝）會計數；整份都沒有固定版本的檔案會列為沒有檢查，以前會當成沒有漏洞。requirements.txt 用 `-r` 或 `-c` 引用的檔案，除非檔名也是 requirements.txt，否則還是不會讀。找 lock 檔時讀不到的路徑會列出來；最多只看 6 層資料夾，超過 6 層沒有檢查的路徑也會寫明。
- npm-shrinkwrap.json 現在和 package-lock.json 一樣會檢查；兩個在同一個資料夾時都會檢查，兩個檔裡版本相同的套件只回報一次，列在 package-lock.json。Pipfile.lock 除了 `default` 和 `develop`，自訂的分類現在也會檢查。
- 用 OSV 檢查漏洞時，一筆格式不對的資料不會再影響其他套件。名稱或版本不符合該套件系統格式的（空的名稱、git 網址、dev-master 這類分支），會跳過、計數，並寫明沒有檢查。之前空的或過長的名稱會讓整組查詢失敗，分支或網址則會對到不相關的公告。OSV 拒絕整組查詢時，會找出是哪些套件並列出名稱，其他套件照樣檢查；回覆的結果有缺時會當成錯誤，不會當成沒有漏洞。應用程式套件的公告超過一頁時，現在也會讀完。帶平台的 gem（nokogiri 1.15.0-x86_64-linux）會用版本去查，沒有路徑的 Go 模組（go4.org）也不會再漏掉。lock 檔是空的、壞掉、超過 20 MiB 或讀不到時，會列出是哪個檔案沒有檢查，之前看起來會以為沒有任何套件。目前還不支援的 yarn.lock、pnpm-lock.yaml、bun.lock、bun.lockb、uv.lock、pdm.lock、Cargo.lock 也會這樣列出，之前完全沒有提。lock 檔最多檢查 100 個，到上限時會寫明哪些路徑還有沒看的。
- PHP：`printf` 或 `sprintf` 只用數字格式（`%d`、`%u`、`%f`、`%x`、`%e` 等，前面可以加補位等任何寫法）寫出的值，在整個格式字串都寫在程式裡時，不再算成輸入。格式也可以用 `__()`、`_x()`、`esc_html__()`、`esc_attr__()`、`_n()`、`_nx()` 包住，條件是各個字串的格式相同，而且其他參數都是寫死的值（`_n()` 和 `_nx()` 的數量不限）；也可以是函式裡的變數，條件是沒有用引用（`&`）、`global` 或 `extract()` 改寫。`printf('%d items', $_POST['n'])` 和 `mysqli_query($c, sprintf('... WHERE p > %05.2f', $_GET['p']))` 不再回報。同一個值也用 `%s` 或 `%c` 寫出、格式字串含有輸入或有沒寫在程式裡的部分、包住格式的函式另外帶了值（Laravel 的 `__('%d :name', ['name' => $x])`）、`...$a`，或 PHP 不接受的格式，仍然照原本的方式算。
- `python-ldapi-filter`：Flask 的 `request.authorization`（用戶端送來的 Basic auth 帳號和密碼）現在算成輸入，LDAP 查詢條件裡的 `'(uid=' + request.authorization.username + ')'` 會回報。另外，python-ldap 的 `search`、`search_s`、`search_st`、`search_ext`、`search_ext_s` 用 `filterstr=` 指定查詢條件，以及 `search(base, ldap.SCOPE_..., 條件)`，現在也會回報。`escape_rdn()` 不再算成查詢條件的轉義：它是給 DN 用的，不處理 `*`、`(`、`)`。
- 新規則 `php-sqli-adodb-pg-insert-id`（CVE-2025-46337）：請求的輸入被當成表名或欄位名傳給 ADOdb 的 `pg_insert_id()` 時回報。ADOdb 5.22.9 以前會把這兩個名稱不經轉義直接放進 SQL。規則不判斷安裝的 ADOdb 版本，已升級到 5.22.9 以後的專案仍會看到這條（資訊等級）。修法是升級，或用固定清單檢查名稱。
- Webmin：現在會檢查 CVE-2026-156569（2.680 以前都受影響，包含 2.680，目前還沒有修補版），讀的是 Webmin 自己在 `/etc/webmin` 的檔案。版本在範圍內、開了 PAM 對話式登入（`pam_conv`），而且接受只有 PAM 認得的使用者（`pamany`）時回報為警告，因為這時任何連得到它的人都能不用密碼登入。建議是關掉 `pamany` 或 `pam_conv`，或只讓信任的位址連到 Webmin，不是升級。其他情況列為資訊，寫明設定缺了什麼。2.680 以前的版本只要開了 `pam_conv` 就另外回報一條警告：一個登入請求就可能取得 root（webmin.com/security），這一條的建議是先升級到 2.680。版本或 `miniserv.conf` 讀不到時，會寫明沒有檢查。`miniserv.users` 裡有加密過的密碼，不會去讀。
- 沒有認證就提供服務的 AI 和 MCP 工具，在 127.0.0.1 以外的位址接受連線時現在會回報，判斷依據是程序的指令列和執行時的變數（environment）。目前檢查 mcp-python-interpreter（它沒有認證功能；CVE-2026-155815）和 gpt4free：它的 API（`api`、`dev`、`tray`，或沒有指定模式）在指令列和 environment 裡沒看到 G4F_API_KEY 或 --g4f-api-key 時回報，沒有金鑰可以設定的 `gui` 和 `mcp --http` 也會回報（CVE-2026-156570 原作者還沒有確認，所以只寫成有人回報，不當成事實）。gpt4free 的 cookies 資料夾裡的 `.env` 也能設定金鑰，這個檔案沒有檢查，內容會寫明。開在所有位址或公開位址時回報為警告，只在內網位址時列為資訊，並寫明沒有判斷防火牆有沒有擋。只看金鑰有沒有設定，不會讀出金鑰或其他變數的值。讀不到程式的埠（例如不是用 root 執行），以及 Docker 開放的埠後面的容器裡執行什麼，都沒有檢查，會各用一行資訊寫明。macOS 上讀不到程序的 environment，所以那裡有沒有設定 G4F_API_KEY 會寫成無法確認，也看不到 Docker Desktop 的容器。Windows、FreeBSD 和 OpenBSD 沒有檢查。
- VNC：VNC 伺服器（Xvnc、Xtigervnc、x11vnc、wayvnc、KasmVNC、krfb、gnome-remote-desktop 的 VNC、加了 `-vnc` 的 QEMU 等），或 Docker 對外開放的容器 VNC 埠（5900 到 5999），在 127.0.0.1 以外的位址接受連線時，現在會回報。開在所有位址（0.0.0.0、::）或公開位址時回報為警告，只在內網位址（10.x、172.16-31.x、192.168.x）或 Tailscale 這類內網的位址（100.64.0.0/10）時列為資訊。不會判斷防火牆有沒有擋住這個埠，所以內容會照實寫明這一點，不會說一定連得到；Docker 的情況還會註明 ufw 的規則擋不到 Docker 開放出去的埠。這些埠上的程式讀不到時（例如不是用 root 執行），會寫明沒有檢查。Docker 設定 `userland-proxy: false` 時，查不到容器開放的埠；macOS 內建的 Screen Sharing 和 Docker Desktop 的容器也查不到。Windows、FreeBSD 和 OpenBSD 沒有檢查。建議改成只開在 127.0.0.1，再透過 SSH 通道連線；內容也會提到 Khoj 2.0.0 以前的 computer 容器（CVE-2026-156964），它開放的 VNC 用的是固定密碼。
- LXD（snap）：現在會用 `/snap/lxd/current/meta/snap.yaml` 裡的版本，檢查 2026-12-01 和 2026-12-18 公告的 Critical 和 High 漏洞（27 個 CVE，CVSS 最高 9.9）。2026-11-26 公告的 Critical 和 High，以及 2026-12-03 的 CVE-2026-141355 沒有列出；升級到建議的版本時會一併修補。每個 CVE 在每條分支（4.0、5.0、5.21、6.10）各有自己的修補版本，例如 5.21.10 只會列出修在 5.21.12 的那些。在支援分支之間的版本（5.1 到 5.20、6.0 到 6.9）會列為受影響，並寫明它自己的分支沒有修補；3.x 的分支已經沒有修補，會寫明無法判斷。這些漏洞大多需要 LXD 有受限的使用者，所以只有可能有這種使用者時才回報為警告：LXD 在 API 的預設埠（8443）開放 127.0.0.1 以外的連線，或 lxd-user 的 socket 的群組裡，有人不在主 socket 的群組（lxd-user 會給這些人一個受限專案；能開主 socket 的人本來就有完整權限）。其他情況列為資訊。建議會寫明修在哪一版：先執行 snap refresh lxd，如果版本還是比它低，表示這個 channel 還沒收到修補，可以等它收到。CVE-2026-140085（6.10.2 以前的 6.10）在 Ubuntu 上只要有本機帳號就可能利用，所以在 Ubuntu 上直接回報為警告。proxy 裝置開的埠、DNS（53）和 BGP（179）不會當成 LXD 的 API；LXD 開的其他埠可能是 API、metrics 或 storage buckets，會寫明無法判斷。讀不到是哪個程式開的埠（例如不是用 root 執行）、socket 或帳號檔時，會寫明無法判斷。deb 套件（Ubuntu 18.04 的 3.0）這裡不檢查。
- `app_vulns`：用 `npm install -g` 安裝的 npm 套件現在會比對 OSV，和 site-packages 裡的 Python 套件一樣。這些套件沒有 lock 檔，所以原本完全沒有檢查。讀的資料夾是系統的（`/usr/lib/node_modules`、`/usr/local/lib/node_modules`、Homebrew 的；如果是 symlink，例如 Fedora，目標是只有 root 能寫入的資料夾才會跟過去），以及 app 路徑裡 nvm 的和 `~/.npm-global`。版本取自每個套件的 `package.json`，套件自己 `node_modules` 裡帶進來的套件也會檢查，這一種的建議是更新帶它進來的套件，例如 npm 本身。正在被利用（CISA KEV）的會由巡檢推送。用 `npm link` 連進來的套件、名稱或版本不符合 npm 格式的套件、讀不到的資料夾和 `package.json`，以及超過上限的資料夾，會列在 `partial`。沒有檢查的有 Linuxbrew、fnm、volta、asdf、pnpm、yarn 的 global 資料夾，以及 Windows 的 `%APPDATA%\npm`。
- Linux 上開放的埠：`/proc/net` 的表整個讀不到，或只讀到一部分（例如 IPv4 讀得到、IPv6 讀不到）時，主機盤點和日報現在會用一行寫明對外開放的服務沒有檢查，或只檢查了一部分，巡檢也不會更動已知的埠清單。之前看起來會以為沒有任何服務。讀得到的部分照樣檢查。不是用 root 執行、看不到是哪個程式開的埠時也會寫明，`listening_ports` 會列出缺了哪些表。在 FreeBSD 和 OpenBSD 上，主機盤點、日報和 `listening_ports` 現在會寫明這一版還沒有支援檢查開放的埠，之前看起來會以為沒有任何服務。
- PHP：`->where()`、`->find()` 這類方法的 SQL 或 NoSQL 問題，如果專案自己有宣告同名的方法，而且整個專案都沒有用到該規則針對的函式庫（Yii、Joomla、CodeIgniter、Drupal、Doctrine、MongoDB），就不再回報。以前只有跨檔案追蹤時這樣判斷，現在單獨檢查每個檔案時也一樣。沒有列出的數量在 `injection_findings_own_method`。限制：只檢查專案的一部分，而函式庫由範圍以外的程式提供時，可能不會回報。上層資料夾有 `composer.json`、`composer.lock` 或 `vendor/` 時，單獨檢查每個檔案的結果照常回報，跨檔案追蹤的判斷方式和以前一樣；都沒有的話，建議檢查整個專案的最上層資料夾。
- nginx：CVE-2026-137663 和 CVE-2026-141135（都修在 1.31.11 和 1.30.9）現在會看設定判斷。設定裡用到子請求（ssi、add_before_body 或 add_after_body、auth_request、mirror、slice，或 proxy_cache_background_update 這類在快取過期時更新的設定），或在 HTTP/3 上用了 OCSP（listen ... quic 加上 ssl_stapling，或對用戶端憑證用 ssl_ocsp）時回報為警告；其他情況和原本一樣只列為資訊。
- 現在也會在 Alpine（php83-apache2 的 `/usr/lib/apache2/mod_php83.so`）和 Windows（Apache 的 `LoadModule php_module` 指定的 `php8apache2_4.dll`）上找到 PHP 的 Apache 模組，模組裡的兩個 CVE 在這兩種系統上也會回報。
- PHP 8.2：php.net 對 8.2 的安全修補到 2026-12-31 為止。從 2027-01-01 起，不是從發行版安裝的 PHP 8.2 會和 8.1 以前的版本一樣，回報為 php.net 已經不再修補的版本。比 8.2.37 舊的仍會有 CVE 警告，建議改成升到仍有修補的版本，不再建議升到 8.2.37。發行版的 8.2 仍以發行版的安全公告為準。
- PHP 和 nginx 的版本檢查：現在也檢查 PHP 2026-12-17 的修補（15 個 CVE，修在 8.2.37、8.3.38、8.4.29、8.5.14 和 8.6.1），以及 nginx 2026-11-23 的修補（CVE-2026-132779，修在 1.31.10 和 1.30.8）和 2026-12-09 的修補（6 個 CVE，修在 1.31.11 和 1.30.9）。現在也會找 PHP 的 Apache 模組（libphp）：模組裡的兩個 CVE 只對有這個模組的 PHP 回報，只有 php-fpm 或 php-cgi 時不會回報。原本 PHP 8.6.0 和 2026-11-19 修補過的版本（8.2.36、8.3.37、8.4.28、8.5.13）都會被當成沒有受影響，nginx 1.30.7、1.30.8、1.31.9 和 1.31.10 也是。每一次修補都用自己的修補版本判斷，例如 8.2.36 不會再報 2026-11-19 修補的 CVE。建議升級的版本也改成 PHP 8.6.1 和 nginx 1.31.11、1.30.9；PHP 8.1 以下仍然會提示 php.net 已經不再修補。
- PHP：檔案裡有很多函式呼叫其他函式時，掃描變快了。在一個 30 個函式都呼叫其他函式的測試檔案上，從 v0.5.9 起要花的時間約是原本的 300%，現在約是 150%。
- 沒有安裝 nftables 的 Linux（Ubuntu 20.04 預設就沒有）：`block_ip` 現在改用 ipset 封鎖。每個封鎖是 Shentu 自己的 set（`shentu4`、`shentu6`）裡帶時限的一筆，時間到就自動移除，會準時解除；Shentu 自己的 iptables chain `SHENTU` 擋掉 set 裡的來源，`INPUT` 的第一條規則跳到這個 chain。iptables 是 legacy 或 nf_tables 版都可以，和 ufw 一起用也可以：在 Ubuntu 20.04（legacy）和 Debian 11（nf_tables）實測，ufw reload、停用再啟用之後封鎖都還在。firewalld 在執行時（它 reload 會清掉這些規則）、沒有安裝 ipset 或 iptables，或看不出是哪一種 iptables 時，會拒絕封鎖並寫明要安裝什麼；任何一步失敗，已經做的會拿掉，不會只做一半。回覆的 `backend` 會寫 `ipset`（或 `nftables`），`ends` 寫明會準時解除。尚未驗證的有：重新開機之後這些封鎖會怎樣，以及 Ubuntu 20.04、Debian 11 預設有沒有安裝 ipset。legacy iptables 的主機在系統的 IPv6 模組沒有載入時，會拒絕封鎖 IPv6 位址。封鎖時間超過 ipset 的上限（大約 596 小時）時會拒絕，不會自動改成比較少的時間。啟用 bot 的主機：`shentu setup`（interaction 3 或 4）現在也會給 bot 服務 `CAP_NET_RAW`，因為 legacy iptables 和 iptables 比對 set 時需要它；要再執行一次 `sudo shentu setup` 才會加上。已經安裝 iptables 和 ipset 的主機，安裝程式不會再說 `block_ip` 無法使用。已安裝 nftables 的主機沒有變化。
- 使用 OpenRC 的 Linux（Alpine）：現在可以安裝 Shentu 的服務。用引導設定，或 `sudo shentu service install`（bot 加上 `--bot`），會把巡邏和日報放進 root 的 crontab，bot 放在 `/etc/init.d/shentu-bot`，結束後 30 秒會再啟動。`sudo shentu service uninstall` 會把這些服務拿掉，同時拿掉 `block_ip` 的 ipset chain 和 set（還在生效的封鎖會在這時解除，並說明有幾個）。服務以新的 `shentu` 帳號執行，只有 systemd 服務的那些權限，執行前會先確認；以 root 輸入的指令也會用這個帳號執行。如果原本就有可以登入的 `shentu` 帳號，或 `state_dir` 設成別的目錄，安裝服務會停下來並說明。和 systemd 相比少了兩項限制：沒有限制網路類型，`/tmp` 也不是獨立的。這裡的 SSH 登入紀錄來自系統的 log 檔，`block_ip` 會當作未經驗證。Alpine 3.25 起，預設的 kernel 只支援 nf_tables 版的 iptables（Alpine 自己的 `iptables` 套件）；legacy 版只在容器實測過。已在用 OpenRC 開機的 Alpine 3.20 容器實測；真的 Alpine 主機和重新開機尚未驗證。其他 init（SysV、runit）仍然拒絕。
- 沒有執行 systemd 的 Linux：通知管道已經不是 Telegram，巡邏解除 bot 的配對之後，日報會寫出用 OpenRC 停用 bot 的指令；沒有用服務執行 bot 時，會請你停止自己執行的 bot。
- Telegram bot：連不上 Telegram 時停止 bot，會立刻結束。
- Shentu 的操作紀錄（`log.jsonl`，也用來計算 AI 用量）無法寫入時，巡邏報告和 `shentu usage` 現在會說明。原本不會有任何提示，每月的 AI 預算也不會算進這些用量。讀不到這個檔案時，`shentu budget` 現在會說明原因；原本只顯示已經讀到的用量，並寫成 100%。
- 使用 OpenRC 的 Linux，如果你自己排程用 root 執行 `shentu patrol`：`/var/lib/shentu` 是連結，或不是 root 擁有時，巡邏現在會停下來，在輸出和系統 log 說明原因和做法（`shentu patrol did not run`）。原本會照常執行並寫入。`state_dir` 設在其他目錄的不受影響。
- 沒有執行 systemd 也沒有執行 OpenRC 的 Linux（使用 runit 或 SysV init 的系統、容器）：安裝程式現在會在安裝任何檔案之前就停下來，並說明原因。原本會先裝上程式和設定，到安裝服務時才失敗，留下裝到一半的狀態（在 Alpine 3.20 和 Debian 12 實測）。現在可以用 `SHENTU_NO_SERVICE=1` 只安裝 Shentu、不裝服務，再自己排程執行 `shentu patrol` 和 `shentu patrol --daily`。設成 `yes` 或 `true` 和 `1` 一樣；設成其他的值（例如 `on`），安裝程式會在安裝任何檔案之前就停下來。之前已經裝過 Shentu 服務的主機，服務會保持原樣，安裝程式也會說明：正在執行的 bot 要重新啟動，才會改用新的程式。
- 模型的回應傳到一半連線就斷掉時，錯誤原因現在寫的是連線失敗（`LLM answer cut off`），不再寫成模型回了看不懂的內容。本機模型的錯誤也不再附上已經收到的那一段回應。
- FreeBSD 和 OpenBSD：`route` 輸出「沒有預設路由」那一行，但結束碼和實測不同，或同時還輸出路由時，`block_ip` 現在會拒絕封鎖。實測的結束碼是 FreeBSD 14.5 的 255，以及 OpenBSD 7.8 和 7.9 的 1；其他 FreeBSD 版本還沒有實測，結束碼不同時也會拒絕。原本只看那一行，不看結束碼。
- Amazon Linux：套件庫的資料沒有附上安全公告的檢查碼時，`package_vulns` 不再讀取未經檢查的公告：主要套件庫會直接回報檢查失敗，amazon-linux-extras 的主題則列為沒有檢查。實測 AL2023 與 AL2（含 extras 主題）提供公告的套件庫都附有檢查碼。
- FreeBSD 和 OpenBSD：`route` 輸出的「沒有預設路由」不是在這個系統上實際錄過的那一行時（例如前後多了文字），`block_ip` 現在會拒絕封鎖。FreeBSD 不再接受「not in table」，FreeBSD 從來沒有輸出過這個內容。
- macOS、FreeBSD 和 OpenBSD：`route` 說 IPv4 或 IPv6 沒有預設路由，同時還輸出其他內容時，`block_ip` 現在會拒絕封鎖，說明會寫出第一行多出來的內容。原本不看那些內容，直接當作沒有需要保護的預設閘道。
- FreeBSD 和 OpenBSD：預設路由從點對點的 tun 連線出去、沒有 gateway 時，`block_ip` 現在會照常封鎖，只保護連線另一端的位址，以及經由其他網路閘道、通往單一位址的每一條路由（VPN 用戶端通往伺服器的路由，包括 OpenVPN 加的 /32 寫法）。原本會一律拒絕封鎖。WireGuard、讀不到連線另一端的位址、路由表讀不到或看不懂，或這類路由超過 64 條時，照舊拒絕。
- macOS：`block_ip` 在預設路由沒有 gateway 位址時（例如 VPN 的 utun interface），現在會拒絕封鎖，和 FreeBSD、OpenBSD 一樣，說明會寫出是哪個 interface。原本 macOS 會當作沒有預設閘道，照樣封鎖，可能封到連線另一端的位址，把自己的連線切斷。
- Oracle Linux 7、8、9 和 10：`package_vulns` 現在會檢查已安裝的套件，比對 Oracle 在 yum.oracle.com 公開的公告（ELSA）：讀這台啟用的、在 yum.oracle.com（或 Oracle 在各地的 yum 站）上的每個庫，例如 BaseOS、AppStream 和 UEK。原本 Oracle Linux 只會說「無法判斷」，什麼都沒有檢查。從 module stream 安裝的套件（例如 nodejs:20）只比對同一個 stream 的修正。主要的庫讀不到，就算這次沒有檢查，並且寫明；其他的庫讀不到，其餘照樣檢查，結果寫明哪個庫沒有讀到。這台沒有啟用任何 yum.oracle.com 上的庫（例如只用 ULN 或自己架的庫）、主要的庫沒有啟用，或庫的位址有讀不到值的變數時，結果是「無法判斷」並寫明原因，不會說沒有漏洞。Oracle Linux 7 的公開公告從 2024-12 起就沒有新的了，所以每日報告會寫明這台的公開修正已經停止，之後的修正要另外訂 Oracle 的支援才拿得到。
- Red Hat Enterprise Linux 10：`package_vulns` 會檢查已安裝的套件，比對 OSV 上 Red Hat 給 RHEL 10 每個小版本的公告，所以修正在比這台更新的小版本才推出時，也會回報。限制：用 Extended Update Support（EUS）留在較舊小版本的主機，檢查方式相同，已經由 EUS 修正的套件仍可能被回報；回答和每日報告會說明。
- Red Hat Enterprise Linux 7：`package_vulns` 現在會檢查已安裝的套件，比對 Red Hat 給這台這一版（依 os-release 判斷是 Server、Workstation、Client 或 Compute Node）的公告，以及 Red Hat Extended Life Cycle Support（ELS，要另外訂的支援）的公告。原本 RHEL 7 只會說「無法判斷」，什麼都沒有檢查。RHEL 7 的一般支援在 2024-06-30 結束，之後的公告都在 ELS，所以只在 ELS 查到的公告會列在 `fix_only_extended_support`（修正要訂 ELS 才拿得到；這台有沒有訂，不會去讀）。每日報告會寫明這台的一般支援已經結束，以及有幾個漏洞的修正只在 ELS 提供。兩個查詢任何一個失敗，就算這次沒有檢查，並且寫明。CentOS Linux 7 仍然不檢查，它的「無法判斷」現在也會寫明支援已在 2024-06-30 結束。
- `php-xss-echo-script` 的誤報更少：`sanitize_key()` 現在是它的 sanitizer，和 `php-xss-echo-html`、`php-xss-echo-attribute` 一樣。它只留下小寫英文、數字、`_` 和 `-`，在 script 裡不會留下引號、反斜線、`<` 或括號，結束不了字串，也呼叫不了任何函式。
- Telegram bot、`shentu setup` 和通知：訊息送不出去時，錯誤只寫原因（例如連線時間到了還沒有回應、proxy 沒有回應、連線被拒絕），不再帶出 proxy 或對方的位址。`shentu setup` 會用你選的語言顯示。
- Windows 每日報告：讀不到 CISA KEV 清單時，報告會說缺少的更新（包括 .NET Framework 的）沒有比對 KEV 清單，和 Linux 一樣。原本 Windows 不會出現這一行，正在被利用的漏洞只會寫成「攻擊程式已經公開」。
- rpm 系統（AlmaLinux、RHEL、Rocky Linux、Amazon Linux）的 `package_vulns`：同一個原始碼 rpm 建出的多個套件（例如 `glibc-common` 和 `glibc-devel`）查到同一個公告時，`total_vulns` 和 `fix_available` 只算一次，每個套件那一筆仍然會列出這個公告。原本每個套件各算一次，所以升級後這兩個數字可能變小，這是計算方式改了，不是主機有變化。同一個套件裝了兩個版本（例如兩個 kernel）時，仍然分開計算；同一個 kernel 的多個子套件（`kernel-core`、`kernel-modules`）只算一次。
- Debian：同一個簽章套件裝了多個架構（multiarch），dpkg 每個架構各給一行 `Built-Using`，內容不同時，這個套件會列在 `partial` 並寫明原因。原本會直接用最後一行。
- `package_vulns`：同一個套件裝了兩個版本時（例如兩個 kernel），會分成兩筆，每筆只列出它自己的版本查到的公告。原本會合成一筆，版本寫的是第一個，兩個版本都查到的公告只算一次。每筆的 `actively_exploited` 只計算它自己的版本查到的公告；原本同名的每一筆都顯示同樣的數字。`affected_packages` 改成受影響的套件名稱數：同一個套件的多個版本，或用其他套件的建置版本查詢的原始碼套件，都只算一個。
- Debian：`package_vulns` 會檢查開機用的簽章套件了。`grub-efi-amd64-signed`、`shim-signed`、`shim-helpers-amd64-signed`、`fwupd-amd64-signed` 會改用 `Built-Using` 寫的原始碼套件和版本查詢（例如 `grub2` 2.06-13+deb12u2、`shim` 16.1-2~deb12u1、`fwupd-efi` 1:1.4-1），這就是實際被簽章的版本；簽章套件自己的版本（1+2.06+13+deb12u2）不是原始碼的版本。原本每台有 EFI 的 Debian 主機都會把這些套件列在 `partial`。簽章用的原始碼版本和主機上安裝的未簽章套件不同時，兩個都會查，簽章套件查到的那一筆會在 `via` 註明。`Built-Using` 是空的套件（例如只有腳本的 `shim-signed-common`）用它自己的原始碼查詢。`Built-Using` 讀不到或寫了多個原始碼的套件，仍然列在 `partial`。
- Node.js：每次巡檢會找出 Linux、macOS、FreeBSD 上安裝的 node（/usr/local 或 /opt 下 nodejs.org 提供的安裝檔、Homebrew、發行版或 NodeSource 的套件、每個使用者的 nvm、正在執行的 node），版本已經停止支援，或同一版本線已經推出安全更新而這台還比較舊時，會發出警告。版本從安裝內的 `node_version.h`、套件或 nvm 的路徑讀取，不會執行 node；這些來源的版本不同時，不判斷那個 node，兩個版本都列為未檢查。發行版自己的套件交給套件檢查處理。版本資料每天從 nodejs.org（`https://nodejs.org/dist/index.json`）和 Node.js 的發行時程（`https://raw.githubusercontent.com/nodejs/Release/main/schedule.json`）讀一次並保存；兩者都讀不到時，改用保存的資料和內建資料中日期較新的那份，報告會寫明。Windows 上會列出 node.exe，標為未檢查。
- Windows：MSRC 發布之後再修改的更新（例如 CVE-2026-105519，一個已被利用的 IIS 漏洞，它的修補在兩天後才加進 12 月的更新），只要 MSRC 的清單顯示有修改，就會重新讀取，每天檢查一次。原本已經讀過那份更新的主機會沿用舊的內容，最長要 7 天後才會知道有這個修補。這只適用於最新的兩個月；較舊的月份 MSRC 常會一次修改很多個，仍然每月重新讀取一次。重新讀取失敗時，會沿用已經讀過的內容，並在報告裡註明。
- PHP 規則：一個 `global` 變數，如果每一次寫入都是給它 WordPress 的 `$wpdb`（`global $wpdb, $db; $db = $wpdb;`、`$db = &$wpdb`、`$GLOBALS['db'] = $wpdb`），不論寫在專案的哪個檔案，函式用 `global` 宣告它並透過它查詢時，現在就當成 `$wpdb`，所以把 request 輸入接進這種查詢會回報；透過函式裡的變數給屬性的（`$this->db = $db = $wpdb`）也一樣。以前這種變數不算 sink。只要有其他寫入就照舊：給了別的值、用算出來的名稱寫 `$GLOBALS[$k]`、在宣告它的函式裡呼叫 `extract()` 或把它傳給別的函式（可能以參照改掉它）、閉包用 `use (&$db)` 以參照拿到它、當 `foreach` 的目標。同名但沒有宣告成 `global` 的變數，或 class 的同名屬性，都不算。
- Red Hat Enterprise Linux 8 和 9：`package_vulns` 會用 OSV 上 Red Hat 的公告檢查已安裝的套件（BaseOS、AppStream 和 CodeReady Builder，每個套件三個都查）。從 module stream 安裝的套件（例如 nodejs:18）只會列出同一個 stream 的公告，不是從 module 安裝的套件只會列出不屬於 module 的公告，因為 OSV 會把一個 stream 的公告列給這個套件所有較舊的版本，不分 stream。看不出屬於哪個 stream 的公告會保留，並標成 partial 說明。原本 RHEL 的套件不會檢查（結果是無法判斷）。CentOS 仍然不會檢查。
- Windows：CISA 從 2026-12-09 起把 CVE-2026-142748（IIS 上的 .NET Framework ASP.NET）列為正在被利用的漏洞。缺少這個修補的主機，巡檢結果現在會寫明「CISA 已列為正在被利用的漏洞」（原本只寫攻擊程式已公開），`msrc_vulns` 的 `role_cves` 也會帶 `actively_exploited`（和 `known_ransomware`）。原本 KEV 只比對 Windows 本身缺少的修補，裡面不會有 .NET Framework 的修補。
- Debian：`package_vulns` 會檢查 kernel 了。kernel 套件（`linux-image-amd64`）的原始碼套件是 `linux-signed-amd64`，但 Debian 在 OSV 的公告寫的是 `linux`，所以原本 kernel 一筆都對不到，也沒有任何提示。現在會用 `linux` 和 kernel 套件本身的版本查詢（例如 6.1.194-1，和 `linux` 的版本相同；簽章套件自己的版本是 6.1.194+1），對應規則是用 Debian 12 和 13 實際裝了 kernel 錄到的資料確認的。KEV 比對的 300 筆上限，現在只計算需要另外查 CVE 的公告；kernel 那些大量的 `DEBIAN-CVE-…` 本身就寫了 CVE，會全部比對。
- Rocky Linux、openSUSE 和 SUSE：`package_vulns` 也會用每個套件的原始碼套件名稱（rpm 的 `SOURCERPM`）查詢，因為這些發行版在 OSV 的公告只寫原始碼套件名稱。原本如果主機只裝了子套件、沒有裝和原始碼同名的套件（例如裝了 `glibc-common` 或 `openssl-libs`，但沒有 `glibc` 或 `openssl`），那些子套件的漏洞會查不到。rpm 讀不出原始碼名稱時，結果會標成 partial 並說明。AlmaLinux 的公告會寫出每個套件，所以查法和原本相同。
- 發行檔改用 Go 1.27.5 建置，修掉標準函式庫的 4 個漏洞：GO-2026-7052、GO-2026-7051、GO-2026-7049（net/http）和 GO-2026-7038（encoding/json）。
- FreeBSD 和 OpenBSD：新增發行檔（`shentu_freebsd_amd64.tar.gz`、`shentu_freebsd_arm64.tar.gz`、`shentu_openbsd_amd64.tar.gz`、`shentu_openbsd_arm64.tar.gz`，和其他發行檔一起列在 `checksums.txt`），`install.sh` 也能在這兩個系統上安裝：`shentu` 放在只有 root 能改的 `/usr/local/shentu/bin`（`shentu service` 只從這裡執行），並在 `/usr/local/bin` 建一個連結；設定放在 `/etc/shentu`（升級時保留），狀態放在 `/var/lib/shentu`。從發行頁面用管線執行時，`install.sh` 用系統內建的 `fetch`（FreeBSD）或 `ftp`（OpenBSD）下載，並用 `sha256` 檢查檔案。巡邏和 bot 由 `shentu service install`（以及 `--bot`、`--pf`）安裝，FreeBSD 用 sudo、OpenBSD 用 doas 執行。Linux 和 macOS 上的 `install.sh` 和原本相同。
- 登入紀錄裡帶 `%zone` 的 IPv6 位址，不論大寫還是小寫（`FE80::1%12` 和 `fe80::1%12`）都算同一個來源；原本在登入次數的統計裡會被算成兩個。
- 每日巡邏「24 小時內同一來源多次登入失敗」的告警送出後，在不重複送出的期間內，如果出現這段期間內還沒送過的來源，會再送一次；已經送過的來源，不論失敗次數增加，或部分來源已經不在名單上，都不會重複送出。原本送出一次之後，新的來源就算超過設定的次數，也要等這段期間過了才會送出。
- 每日報告連不上弱點資料來源（MSRC、OSV、CISA KEV 清單、Amazon Linux 的 ALAS）時，只會寫出固定的原因：超時、DNS 查詢失敗、連不上 proxy、連線被拒、TLS 失敗或連線失敗。原本會把錯誤原樣寫出，裡面有 proxy 或這台主機的位址和 port，並跟著報告送到 Telegram。DNS 查詢失敗時，也不再寫出主機名稱。
- Windows：CVE-2026-145705（MSRC：HTTP.sys Information Disclosure Vulnerability，12 月公布，MSRC 評為 Important；MSRC 標示尚未遭利用、未公開）。裝有 IIS（W3SVC 服務，不論是否在執行）但沒有裝當月累積更新的主機，每日巡檢會發出警告：Windows Server 2019 是 KB5134640、2022 是 KB5133464、2025 是 KB5134635（或 hotpatch KB5134633）。內容寫出 MSRC 的標題、評等和 KB。原本缺這個更新只會和其他修補一起計數。除了服務之外不讀其他設定，因為 MSRC 沒有列出任何條件。Windows Server 2016 不在 MSRC 的清單裡。
- Windows：在 Windows PowerShell 5.1 用管線送 `'y'` 回答確認（`'y' | shentu chat ...`）時，原本會被當成拒絕，因為 PowerShell 會在管線送出的內容最前面加上一個 BOM 字元。現在 `shentu chat` 的確認、`shentu bot pair` 和 `shentu bot approve` 會先拿掉最前面的一個 BOM；其他回答的判斷都和原本相同。
- Windows：用腳本回答 `shentu bot totp` 時，如果腳本先讀出它顯示的金鑰，再把驗證碼寫進它的輸入，而且前面加了 UTF-8 的 BOM 字元（Windows PowerShell 5.1 送內容給程式時就會加上），原本會被當成驗證碼錯誤。現在會先拿掉最前面的一個 BOM，驗證碼的檢查和原本相同。
- 新增 `[tools] block_max_per_hour`（預設 30）和 `block_max_per_day`（預設 200）：所有平台上，遠端要求（Telegram 的按鈕和聊天）每小時、每天最多能讓 Shentu 封鎖多少個位址。超過任一個，要求就會被拒絕（`block_rate_limit`），什麼都不改，並說明下一個什麼時候可以封鎖；達到上限時按鈕仍會出現，按下才會被拒絕。在伺服器上執行的 `block_ip` 會計數，但不會被拒絕。封鎖成功才計數（失敗的不算），同一個位址一天內再封鎖只算一次。計數檔讀不到時，Telegram 的要求一律拒絕，並說明怎麼處理；在伺服器上照常封鎖，並說明計數檔有問題。計數檔寫不進去時，Telegram 的要求也會拒絕，直到可以寫入為止；bot 自己計數失敗的那幾筆會在寫入時補記，在伺服器上執行的封鎖和 bot 重啟前的不會補記。Windows 上計數檔一時被防毒或索引程式佔用時，會再試幾次。因為上限或計數檔而被拒絕時，按鈕之後還可以再按。這個上限只限制 Shentu 自己封鎖的次數，不限制任何流量；設成 0 表示不設上限。
- Linux：`block_ip` 現在會一併切斷和該位址已建立的 TCP 連線（`ss -K`）。之前 nft 只擋掉之後的封包，已建立的連線只是暫停，封鎖結束後會接著繼續（包括沒有在用的 SSH 連線）；刪掉 conntrack 的紀錄也無法讓連線結束。只有事後用 `ss` 讀回、確認一條都不剩時，回覆才會寫「已切斷」；否則會寫明沒有切斷和原因（沒有 `ss`、事後無法用 `ss` 確認，或系統不支援關閉連線），Telegram 的回覆也一樣。IPv6 位址會加上方括號再交給 `ss`。容器自己網路空間裡的連線不會被切斷。
- `log_search` 拒讀「屬於 root、但放在其他帳號擁有的資料夾裡」的 log 時（例如有些舊 Debian 主機把 nginx 的 log 資料夾設成 `www-data` 的），現在會說明檔案和資料夾各屬於誰，以及怎麼讓它可以讀：把資料夾改成 root 的（`chown root`）。擁有資料夾的帳號可以把自己目錄裡其他 root 的檔案搬進這個資料夾，所以這種檔案仍然不讀；擁有者和資料夾相同的 log 照常讀取。
- FreeBSD 第一步：讀取 FreeBSD 14 的主機資料，包括平台、記憶體和負載、pkg 安裝的套件、帳號、程序、`sockstat` 列出的 listener、sshd 設定和 authorized keys。修補、服務、pf 和登入事件標成還沒收集。sshd 設定檔沒寫的項目，套用 FreeBSD 自己的預設值（不能用 root 登入，`PasswordAuthentication` 關閉）。不是用 root 執行時，程序和 listener 會標成 partial（可能看不到其他使用者的）。pkg、sockstat、freebsd-version 或 ps 的回答是空的或看不懂時，會標成 unknown 或 partial，不會當成沒有。
- FreeBSD：`package_vulns` 用 `pkg audit` 對照主機上的 FreeBSD 漏洞資料庫（VuXML），檢查已安裝的套件，並標出列在 CISA KEV 清單上的漏洞。沒有 pkg、資料庫不存在或超過 7 天沒更新（`pkg audit -F` 會下載，FreeBSD 每天的安全檢查也會）、不是一般檔案、小於 1 MB 或日期在主機時間之後，或是看不懂 pkg 的回答時，結果會寫無法判斷，不會說沒有漏洞。基本系統的修補還沒檢查。
- FreeBSD：新增 `shentu service install|uninstall|start|stop|status [--bot]`，用 root 執行。巡邏每 30 分鐘、日報每天 09:00 由 cron 執行（`/usr/local/etc/cron.d/shentu`）；bot 由 rc.d 用 daemon(8) 執行（`/usr/local/etc/rc.d/shentu_bot`），結束後 30 秒重新啟動。紀錄寫在只有 root 能讀的 `/var/log/shentu`，由 newsyslog 輪替。唯一改動的系統設定是 `/etc/rc.conf` 的 `shentu_bot_enable`，用 sysrc 寫入和刪除；uninstall 會移除其他檔案，保留紀錄。程式本身和它上面每一層資料夾都必須只有 root 能改（`/usr/local/shentu/bin/shentu`），否則 install 會拒絕。
- FreeBSD：`ssh_logins` 讀 `/var/log/auth.log` 裡 sshd 的紀錄（未驗證：和 Linux 的文字 log 一樣，任何人都能用 logger 寫進去）。攻擊偵測會讀 nginx 和 Apache 的預設 log（`/var/log/nginx/access.log`、`/var/log/httpd-access.log` 和各自的 error log），只在檔案和上面每一層資料夾都只有 root 能改時才讀，一律不算驗證過。`block_ip` 和 `unblock_ip` 用 pf 封鎖，規則放在 `shentu` 這個 anchor：`sudo /usr/local/shentu/bin/shentu service install --pf` 先在 pf 的規則檔（`pf_rules`，沒設定時是 `/etc/pf.conf`）加一行 `anchor "shentu"`，用 `pfctl -n` 檢查過，再開啟 pf（現在和每次開機，用 sysrc 設定），載入時和 rc.d 一樣帶上 `pf_flags`。規則檔不存在時，pf 沒開就建立只有這一行的檔案，pf 已經開著就拒絕。pf 原本沒開時，install 會說明檔案裡原有幾條規則會一起生效。`uninstall --pf` 和 `uninstall` 會把 pf、`pf_enable` 和規則檔還原；某一步失敗，或那一行已經被手動刪掉，都可以再執行一次。pf 沒開，或規則裡沒有這個 anchor 時，block_ip 會拒絕；預設閘道、`/etc/resolv.conf` 裡的 DNS 伺服器、有 SSH 連線的位址（sockstat）和 `admin_networks` 裡的位址一律不封鎖，其中任何一項讀不到時就拒絕。封鎖時會切斷這個位址已經建立的連線，到期後由巡邏解除，可能比到期時間多 30 分鐘。
- OpenBSD 第一步：讀取 OpenBSD 7.9 和 7.8 的主機資料，包括平台、記憶體和負載、pkg_info 列出的套件、帳號、程序、`fstat` 列出的 listener（TCP 有沒有在等連線由 `netstat` 判斷）、sshd 設定和 authorized keys，以及 `/var/log/authlog` 裡 sshd 的登入失敗（未驗證）。sshd 設定檔沒寫的項目，套用 OpenBSD 上 `sshd -T` 給的 OpenSSH 預設值（root 只能用金鑰登入，可以用密碼登入）。修補、服務和 pf 標成還沒收集。fstat、netstat、pkg_info 或 sysctl 的回答是空的或看不懂時，標成未知或部分，不會當成沒有。`ssh_logins` 讀 `/var/log/authlog`（未驗證）。
- OpenBSD：sshd 的登入失敗（主機資料和 `ssh_logins`）也會從 `/var/log/authlog.0.gz` 讀取。這是 newsyslog 上一次輪替留下的 authlog，只在它最後寫入的時間在 24 小時內時才讀，和 Linux 讀 `auth.log.1` 的方式一樣。如果手動輪替或依大小輪替之後，更舊的 `authlog.1.gz` 也在這段時間內，就不讀它，結果標成部分。輪替留下的檔案讀不到（例如連結指向自己）時，會標成讀不到。已知問題：如果在 newsyslog.conf 拿掉 `Z` 這個設定，輪替留下的是純文字的 `authlog.0`，目前不讀（OpenBSD 預設有 `Z`）。
- gzip 格式的 log 解開後最多讀 256 MB；超過時，已讀到的內容照樣計算，結果標成部分。在 256 MB 處被切斷的那一行不會讀進來：只剩半行時，可能讀成另一個位址，或把只剩半行的 sshd 紀錄也算進去。`log_search` 這時會給出前 256 MB 裡找到的結果，並註明檔案後面的部分沒有讀到。錄製 fixture 時讀到的 gzip 檔，現在存的是解開並遮罩過的文字；之前存的是 gzip 原始資料，遮罩處理不到。
- OpenBSD：`package_vulns` 列出這個版本已發布但還沒安裝的 errata（`syspatch -c`），以及已安裝、但有新版可更新的套件（`pkg_add -u -n`），只列版本。OpenBSD 的 errata 沒有 CVE 編號，套件也沒有公開的漏洞清單，所以兩者都不比對 CISA KEV 清單。兩項都要連到 `/etc/installurl` 指定的下載站，也都要 root。回答失敗或看不懂時標成「無法判斷」，不會當成已是最新；`pkg_add` 在某個套件目錄讀取失敗後仍以 exit 0 結束、少列了那個目錄的更新，也算在內。上次開機之後 kernel erratum 有變動（用 syspatch 裝上，或用 `syspatch -r` 移除），會標成要重新開機才生效（`kernel_reboot_needed`：比對 kernel relink 目錄裡 `vers.o` 的狀態變更時間、`/var/syspatch` 的修改時間和 init 的啟動時間）。安裝或升級後第一次開機會把這些檔案重新解開，不算在內。已知限制：只問 `/etc/installurl` 指定的下載站，不看 `PKG_PATH` 指定的其他來源。
- OpenBSD：新增 `shentu service install|uninstall|start|stop|status [--bot]`，用 root 執行。巡邏每 30 分鐘、日報每天 09:00 由 root 的 crontab 執行。OpenBSD 沒有 cron.d，所以這幾行放在 shentu 自己的標記行之間，uninstall 只拿掉這一段，crontab 其他內容一字不改。bot 由 rc.d 執行（`/etc/rc.d/shentu_bot`，用 rcctl 啟用和啟動）。rc.d 不會重新啟動已經結束的程序，所以 crontab 裡另有一行每 5 分鐘檢查一次，bot 沒在執行就重新啟動。要停 bot 請用 `service stop --bot`，它會先拿掉這一行；直接用 `rcctl stop` 停，5 分鐘內會被重新啟動。輸出都送到 syslog（`/var/log/daemon`），由系統的 newsyslog 輪替。還沒設定 Telegram token 時，`install --bot` 不啟動 bot，也不加這一行，並說明設定 token 之後執行 `service start --bot`。標記必須自成一行，不能有其他字：標記行不成對或重複，或標記的字出現在其他地方（註解裡、前面有空白），install 和 uninstall 都會拒絕，不改 crontab。程式本身和它上面每一層資料夾都必須只有 root 能改（`/usr/local/shentu/bin/shentu`），否則 install 會拒絕。
- OpenBSD：攻擊偵測會讀 `/var/www/logs` 裡的 web log（`access.log`、`error.log`）：有 `/etc/httpd.conf` 時當成 httpd 的，只裝了 nginx 套件時當成 nginx 的。httpd 的 `common` 和 `combined` 兩種 log 格式都能讀（每行最前面是 server 名稱），格式依 httpd.conf 裡每個 server 區塊的 `log style` 判斷（沒有設定的 server 寫的是 `common`）。httpd.conf 讀不懂的地方一律不推測：設成其他格式（`connection`、`forwarded`）、不同 server 的格式不一樣、同一個 server 設了兩次、在 `location` 區塊裡設定、用了 `include`（最上層 `types` 區塊裡讀 `/usr/share/misc/mime.types` 的除外）、log 設定裡用了 macro、用到沒定義的 macro、macro 的值裡有 `log`、`style`、`access`、`include` 或大括號（httpd 會把值照原樣放進去）、引號沒有關閉、大括號不成對、httpd.conf 讀不到，或 httpd 和 nginx 都裝了（兩者寫同一個檔案）時，access log 都標成格式看不懂。log 和它上面每一層資料夾都必須只有 root 能改才讀，而且一律不算驗證過：看到的會回報，但不會只憑它就封鎖。已知限制：寫到其他位置的 log（httpd.conf 的 `log access`、nginx 的 `access_log`）不讀；httpd 會先把路徑裡的 `..` 解開再寫進 log，所以 `/../../etc/passwd` 會讀成 `/etc/passwd`，在 OpenBSD httpd 的 log 裡看不出路徑穿越（`../`）的攻擊。
- OpenBSD：`block_ip` 和 `unblock_ip` 改用 pf 封鎖，和 FreeBSD 一樣放在 anchor `shentu` 裡；封鎖到期後 30 分鐘內由巡檢移除。`doas /usr/local/shentu/bin/shentu service install --pf` 會先列出要加在 `/etc/pf.conf` 結尾的兩行，輸入 `yes` 才加，接著用 `pfctl -n` 檢查並載入；`service uninstall --pf`（以及 `service uninstall`）會移除封鎖和這兩行，再重新載入，檔案回到原來的樣子。新安裝的 OpenBSD，pf 本來就是開著的；pf 被關掉時拒絕封鎖並說明怎麼打開，Shentu 不會自己打開。`/etc/pf.conf` 是符號連結，或 pf 開著但沒有這個檔案時，也會拒絕。block_ip 不會封鎖預設閘道、DNS 伺服器和 SSH 連線的來源位址（用 fstat 只讀 root 的程序，sshd 有權限的那個程序也在其中：fstat 會寫出完整的 IPv6 位址，其他使用者寫的內容不會被當成連線；OpenBSD 沒有 sockstat）。bot 服務由 rc.d 以 root 執行，pf 可以用了以後也能封鎖。已知限制：anchor 在 `/etc/pf.conf` 的最後，前面若有 `pass quick` 規則，被封鎖的位址仍會通過。
- FreeBSD：bot 服務一直無法封鎖：它去 `/proc/self/status` 找 Linux 的 CAP_NET_ADMIN，FreeBSD 沒有這個檔，所以啟動時就說無法改防火牆，還提示 Linux 的做法（`sudo shentu setup`）。現在和 OpenBSD 一樣，pf 可以用了（`service install --pf`）就能封鎖；還不能用時會說明原因和怎麼設定。
- OpenBSD：子 agent 可以讀到巡檢偵測到的攻擊（`attack_attempts`），攻擊和事件角色要有它才知道該建議封鎖哪些位址。
- FreeBSD 和 OpenBSD：預設路由沒有寫出閘道位址時，block_ip 也會拒絕封鎖；OpenBSD 上 fstat 在 socket 的欄位後面多寫了欄位時也一樣（原本會跳過這一行）。`service install --pf` 檢查失敗後若無法把設定檔改回原樣，會照實說明，不再說檔案沒有改動。
- FreeBSD 和 OpenBSD：`shentu setup` 不再執行 systemctl，也不寫任何 systemd 檔案。原本 `[bot] interaction` 選 3 或 4 時，會在 `/etc/systemd` 下寫一個這兩個系統用不到的 drop-in；開啟巡邏、啟動 bot 和 `setup --local` 會執行系統上沒有的 systemctl，失敗時訊息是空的。現在 setup 會用設定時選的語言說明：巡邏由 `service install` 設定的 cron 執行；pf 可以用了（`service install --pf`）bot 才能封鎖；以及怎麼安裝、重啟或移除 bot 的 rc.d 服務。`setup --local` 不會執行 Linux 的 Ollama 安裝程式（已經安裝的 Ollama 照樣使用），`shentu bot resume` 和配對時的提示改成 `service start --bot`。預設路由沒有寫出閘道位址而拒絕封鎖時，訊息會說明原因（路由直接從網路 interface 出去，例如 VPN 通道或 PPP）和該怎麼做。
- macOS 主機資料：`ps` 一個程序都沒列出，或看不懂 `sysctl` 的記憶體大小和負載時，改標成 unknown（原本當成沒有程序或 0 bytes）。macOS 和 FreeBSD 的 `resources` 標成 partial：沒有讀取可用記憶體，那裡的 0 表示不知道。
- 透過 PAM 的 SSH 密碼登入：`PasswordAuthentication` 是 yes，或 `KbdInteractiveAuthentication`（舊名 `ChallengeResponseAuthentication`）是 yes 且 `UsePAM` 是 yes 時，都算 sshd 接受密碼，因為 PAM 會詢問密碼。原本只看 `PasswordAuthentication`，所以關掉它、但 keyboard-interactive 用 OpenSSH 預設的 yes、而且開著 PAM 的主機（FreeBSD 原本的 sshd，或只設第一項的設定檔）不會被報出。每個 Match 區塊也用同一條規則判斷，讓部分使用者能用密碼登入的區塊會被報出；無法判斷的區塊（區塊裡有 Include，或 Include 路徑帶 `%` 符號）會標成無法判斷，並寫明是哪一個。設定檔沒寫的項目套用 OpenSSH 的預設值（keyboard-interactive 是 yes，`UsePAM` 是 no），FreeBSD 兩項都是 yes；Windows 的 sshd 沒有 PAM。Debian 和 Ubuntu 的設定檔會關掉 keyboard-interactive。所有錄製過的主機，檢查結果和盤點風險都沒有改變；發行版不明、設定檔兩項都沒寫時，cloud-init 的 sudo 判斷從 no 改成 unknown（仍是 info）。
- macOS：新增發行檔（`shentu_darwin_arm64.tar.gz`、`shentu_darwin_amd64.tar.gz`，沒有簽章，也沒有經過 Apple 公證），`install.sh` 也能在 macOS 上安裝：`shentu` 放在只有 root 能改的 `/usr/local/shentu/bin`，並在 `/usr/local/bin` 建一個連結；設定放在 `/etc/shentu`，狀態放在 `/var/db/shentu`。每 30 分鐘的巡邏、每天 09:00 的日報和 bot 都是用 root 執行的 LaunchDaemon（`com.github.nt-neil.shentu.patrol`、`.daily`、`.bot`），由 `shentu setup` 或 `sudo /usr/local/shentu/bin/shentu service install|uninstall|start|stop|status [--bot]` 安裝（macOS 上用 sudo 執行的指令都寫完整路徑，因為 `/usr/local/bin` 可能屬於一般使用者；install.sh 也不會改動它的權限）；bot 失敗後 30 秒會重新啟動。launchd 用 root 執行這個程式，所以程式本身或它上面任何一層資料夾，只要不是只有 root 能改（群組或其他人能寫，或是連結），`service install` 就會拒絕。輸出寫在 `/var/log/shentu`（只有 root 能讀），由 newsyslog 輪替。在 macOS 上用 root 執行時，設定資料夾如果是連結、不屬於 root，或群組、其他人能寫，shentu 會拒絕讀取。macOS 上的 setup 用 sysctl 讀記憶體大小，不會自動安裝 Ollama，而是請使用者開啟 Ollama App；最後一行改成說明 macOS 上還不能封鎖 IP；`block_ip` 的拒絕訊息、工具說明和盤點的 `firewall:none` 風險在 macOS 上也改了說法（原本寫 nftables）。說明見 `packaging/macos/INSTALL.md`。
- macOS 主機資料：`auth_events` 從 unified log 計算 24 小時內每個來源的 SSH 登入失敗次數（只算 root 執行的 sshd，和 `ssh_logins` 讀法相同；原本寫沒有收集）。查詢的起始時間用 UTC 並寫明時區，所以錄下的資料在其他時區的 Mac 上 replay，結果也相同。用 root 執行時（launchd 的服務就是），lsof 列出的是所有程序的 listener，所以這項資料是完整的，不再標成 `partial`。新增兩項目前只有 macOS 有的資料：`connections`，已建立的 TCP 連線數，依遠端位址（列出連線最多的 50 個）計算，連入的連線再依 listener 的連接埠計算，其餘算成往外的連線，不記程序、命令列或使用者；`remote_access.screen_sharing`，從 listener 和程序判斷 Screen Sharing（tcp 5900）和遠端管理（ARDAgent、3283）有沒有開（任何程式在 5900 listen 都算）。用 root 執行的 lsof 回報錯誤，或有看不懂的位址行時，listener 和連線都標成 `partial`。Linux 和 Windows 的資料不變。
- macOS：網站攻擊偵測會讀 Homebrew 的 nginx 和 Apache 記錄檔（預設路徑，兩個安裝位置都讀），一律當成未驗證的來源：Homebrew 的資料夾屬於一般使用者，所以攻擊嘗試會回報，但不能只憑這些記錄從 Telegram 核准封鎖。AI 的每個角色都能在 macOS 上執行（包括巡邏、攻擊分析和事件調查），`attack_attempts` 也能用。Homebrew 的記錄檔是未驗證的來源，不會啟動自動事件調查；unified log 的 SSH 登入失敗這類已驗證的來源，和 Linux、Windows 一樣照常。巡邏以 root 讀取，所以只讀一般檔案、只有一個連結，而且擁有者是 Homebrew 資料夾的擁有者（檢查的是開啟後的檔案），指向其他檔案的連結不會讀取，用 root 寫的記錄檔（用 sudo 啟動的伺服器）也不會讀取。設定成寫到其他位置的記錄檔不會讀取。
- macOS：`block_ip` 和 `unblock_ip` 可以用了，透過 pf 封鎖，規則放在自己的 anchor（`com.apple/shentu`，兩個表 `shentu_block4` 和 `shentu_block6`；不會改動 `/etc/pf.conf`）。pf 不能替每個位址設到期時間，所以封鎖到期後由巡邏在下一輪移除，解除時間最多慢 30 分鐘，bot 的回覆和通知都會寫明；同一個位址再封鎖一次，也不會比原本更快解除。封鎖後，和這個位址已經建立的連線也會中斷，兩個方向都會。一律不封鎖：這台 Mac 的閘道、所有 DNS 解析器的伺服器（`scutil --dns` 列出的，包括 VPN 和 split DNS）、正在用 SSH、Screen Sharing 或 Remote Management 連進來的位址、`[tools] admin_networks`；讀不到這些連線時，什麼都不封鎖。pf 沒開時 `block_ip` 會拒絕，並說明怎麼開啟；setup 會問要不要現在開啟 pf，並在每次開機時開啟（LaunchDaemon `com.github.nt-neil.shentu.pf`；只有輸入 yes 才會開，`--yes` 不會）；pf 原本是關的才載入 `/etc/pf.conf`。解除安裝巡邏時會移除封鎖和這個 daemon，並用 `pfctl -X` 放掉 shentu 對 pf 的參照：只有沒有其他程式（例如 VPN 或 Internet Sharing）還要用 pf 時，pf 才會關閉。上次重新開機以前取得的參照一律不放掉（那時的編號可能已經屬於別的程式）；沒有放掉，或找不到這份紀錄時，解除安裝會說明怎麼手動關閉 pf。pf 開著時，bot 在 `interaction` 3 以上可以封鎖；攻擊分析在 macOS 上也可以提議封鎖。封鎖前的 SSH 登入檢查讀 unified log，只計算 root 的 sshd 自己寫的事件。
- Windows：`block_ip`、`unblock_ip` 可以用了。每筆封鎖是一條 Windows 防火牆規則，放在規則群組 `Shentu`，名稱是 `Shentu-Block-<位址>`，擋輸入方向、所有設定檔都有效；另外建一個只跑一次的排程工作 `\Shentu\Shentu-Block-<位址>`，以 SYSTEM 身分在封鎖結束時移除規則（主機當時沒開機，就在下次開機後執行），所以 shentu 停止或被移除，封鎖照樣會結束。patrol 也會移除已到期的規則，`shentu service uninstall` 會移除 shentu 建立的全部封鎖，連同排程工作和 `\Shentu\` 資料夾。shentu 只移除自己建立的規則（名稱是 `Shentu-Block-`，而且在狀態目錄裡 shentu 自己的紀錄中）：別的群組裡有同名規則時拒絕封鎖，使用者自己放進群組的規則也不動；shentu 建立後被移到別的群組的規則，`shentu service uninstall` 會跳過並寫出警告。巡檢服務和 ShentuBot 輪流修改這份紀錄，修改時鎖住，另一個程序要等，最多等 30 秒，超過就拒絕；patrol 要移除到期的封鎖時，會在鎖住之後再讀一次紀錄，這段時間內被續封的封鎖不會被移除；移除兩條規則之間會先放開鎖，讓等著的 `block_ip` 先做；紀錄壞掉時，封鎖和移除都會停下，錯誤訊息會寫出檔案位置和怎麼修。每筆封鎖都會從防火牆與排程工作讀回比對，包括排程工作的開始時間；讀回來和寫入的不一樣，或 PowerShell 失敗、執行到一半被中斷，就移除並回報失敗；移除也失敗時，錯誤訊息會寫出留下的規則名稱。Windows 上每筆封鎖不能少於 1 分鐘。目前生效的設定檔把 Windows 防火牆關掉，或群組原則不讀本機規則（`AllowLocalPolicyMerge` 為 0）時，拒絕封鎖。和 Linux 一樣，不封 loopback、本機位址、預設閘道、DNS 伺服器，以及目前 SSH、RDP 連線的來源位址，也經過同一道閘門：登入證據是 Security 紀錄（4624、4625）；從 Telegram 只能封有驗證證據的位址，也不能跳過閘門。
- Windows `block_ip` 的清理：封鎖已結束、規則和排程工作都已不在時，patrol 直接移除紀錄，不啟動 PowerShell；uninstall 只移除 `\Shentu\` 裡名稱完全符合 shentu 格式的排程工作（`Shentu-Block-` 加位址，大小寫要相同）。
- Windows：攻擊偵測會讀 IIS 的存取紀錄（W3C 格式，IIS 的預設），patrol 和 `shentu detect` 都會讀。每個站台的紀錄資料夾從 applicationHost.config 找（站台自己的 `<logFile>`，沒有就用站台預設，再加上 `W3SVC<id>`），每個站台讀最新的兩個檔案，所以 IIS 換到下一個檔案之後，上一個檔案的結尾也會讀到。欄位照上方 `#Fields` 那一行列出的先後讀，IIS 在檔案中間寫了新的一行也一樣。只有 SYSTEM、Administrators、TrustedInstaller 能改動檔案，以及它上方到紀錄資料夾為止的每一層資料夾，而且再往上到磁碟根目錄為止，沒有其他人能把資料夾換掉時（磁碟根目錄讓 Users 建資料夾不算），這份紀錄才算驗證過；其他紀錄的內容都當成沒有驗證。IIS 沒裝 HTTP Logging 角色服務時不會寫存取紀錄，這一輪的通知會寫明；紀錄資料夾換成實際路徑後不是完整路徑、站台只寫到 ETW、站台設定放在別的檔案（`configSource`）時也一樣。
- Windows：可以在系統管理員權限的命令列執行 `shentu setup`，問題和 Linux 相同。它會把 `%ProgramData%\Shentu` 設成只有 SYSTEM 和 Administrators 能讀寫（別人先建立的資料夾會拒絕），每個檔案都重新寫一份，不沿用舊檔案的權限（金鑰寫在其中的 `env` 檔），輸入金鑰時不顯示，最後安裝並啟動 `Shentu` 服務；設定 bot 要回答問題時，也會安裝並重新啟動 `ShentuBot`，讓它讀到新的設定。Shentu 服務正在執行時再跑一次 setup，會重新啟動它，讓新的設定生效（失敗時會提示執行 `shentu service stop` 和 `shentu service start`）。服務正在啟動或停止時會先等它完成；啟動類型被改成「手動」或「停用」時會改回隨 Windows 啟動；服務執行的是別的執行檔時會拒絕。只收通知時會停掉 `ShentuBot` 並設成停用。要用本機模型，請先安裝並啟動 Ollama for Windows。
- Windows：攻擊偵測的封鎖建議和自動事件調查開始和 Linux 一樣運作，閘門相同：attack 和 incident 這兩種派遣在 Windows 上也讀 `attack_attempts`，可以提出封鎖建議；建議的按鈕只會封鎖出現在驗證過的 L2 或 L3 群組裡的位址，或在 Security 紀錄裡有自己登入事件的位址（登入失敗 4625，或遠端登入成功 4624，類型 3、8、10），和 Linux 上 sshd 的登入事件一樣算數。只有 L1、沒有驗證、overflow 群組時不會封鎖，從 Telegram 也無法跳過這些檢查。從某個位址遠端登入成功過，那個位址就有證據、可以被封鎖，所以管理用的位址要放進 `[tools] admin_networks`。`[agents] auto_incident` 預設關閉，`[bot] interaction` 要 3 以上才有按鈕，`[bot] confirm` 預設 2（✅ 加動態密碼）。bot 只在以提升權限執行（ShentuBot 是 LocalSystem）、Windows 防火牆和工作排程器服務都在執行，而且封鎖規則會生效（目前的設定檔有開防火牆、群組原則會讀本機規則）時才能動手；不能動手時，紀錄會寫出原因。Windows 上的 `block_ip` 也不會封鎖有 WinRM 連線的位址（5985、5986 和 WinRM listener 設定的埠）；讀不到 listener 設定時，每一次封鎖都會拒絕並說明原因。bot 訊息裡的指令改成 Windows 上的寫法（在系統管理員命令列執行 `shentu …`，不是 `sudo shentu …`）。
- `[tools] admin_networks`（Linux 和 Windows）：管理這台伺服器所用的網段或位址。`block_ip` 不會封鎖其中的位址，不論是從聊天按鈕還是在伺服器上，兩個平台的訊息相同。預設是空的，行為不變；有一項無法解析時，設定檔載入失敗，並指出是哪一項；`::ffff:` 寫法的 IPv4 網段長度小於 /96 時也一樣。IPv4 和 IPv6 要分開寫：`::/0` 不包含 IPv4。寫了 `0.0.0.0/0` 或 `::/0` 時照樣載入，但會提出警告，因為那一類位址全部都不能封鎖。
- `admin_networks`：IPv4 對應寫法（`::ffff:`）的網段，照它讀成的 IPv4 網段判斷要不要警告，所以 `::ffff:0:0/96`（所有 IPv4 位址）和 `0.0.0.0/0` 一樣會提出警告。
- Linux：`block_ip` 一律執行 `/usr/sbin/nft`，不用 `PATH` 上先找到的 nft。沒有安裝時（Ubuntu 20.04 預設沒有 nftables），`block_ip` 和 `unblock_ip` 在任何檢查之前就拒絕，並寫出安裝指令；setup 和 `install.sh` 的提示也一樣。
- RHEL 本身、CentOS、Oracle Linux 上的 `package_vulns`：回報無法判斷、套件沒有檢查（這些發行版還沒有漏洞資料來源；Rocky Linux 和 AlmaLinux 有檢查），不會說成沒有找到漏洞。
- 已經停止支援的版本（Debian 11 在 2026-08-31 停止，這是 LTS 的結束日，LTS 期間仍有修補資料；Ubuntu 20.04 LTS 在 2025-05-31 停止），`package_vulns` 和每日報告照樣查 OSV，查到的漏洞照報；查不到時不再當成沒有漏洞，而是寫出這個版本已經停止支援、哪一天停止，並附上發行者的公告，因為之後的漏洞可能沒有修補資料；有查到漏洞時，改說可能還有查不到的。日期以 UTC 計算。Amazon Linux 1 在這裡沒有漏洞資料來源，現在也會寫出它停止支援的日期（2023-12-31）和 AWS 的頁面。
- 每個 pull request 都會在容器裡檢查 Debian 11、Ubuntu 20.04、Rocky Linux 8、AlmaLinux 8：發行的套件裝得起來，unit 檔通過 `systemd-analyze verify`，`block_ip` 的 nft 指令在這幾個發行版的 nft 上可以用，套件漏洞的資料來源正確。這幾個發行版的 systemd 和 journald 還沒有檢查。
- `shentu setup`（所有系統）：重新執行並更換通知管道時，設定最後發送的第一份報告會送到舊的管道；之後巡邏的報告和告警都是送到新的。現在第一份報告也會送到新的管道。v0.2.0 之後的每一版都有這個問題：如果你換過管道，而且當時選了發送第一份報告，請檢查舊管道收到了什麼（報告會列出這台伺服器的檢查結果）。
- `shentu setup` 開始時，會移除之前執行到一半、還沒改名就停下所留下的新檔（`env.<數字>.tmp` 可能含有舊的金鑰）：只移除名稱符合、而且是 root（Windows 上是 SYSTEM 或 Administrators）擁有的一般檔案。
- `shentu setup`（所有系統）：金鑰、Webhook 網址和 bot token 只在輸入時能不顯示的地方詢問。命令列無法關閉回顯時不會詢問，請設定 `SHENTU_API_KEY`、`SHENTU_NOTIFY_URL` 或 `SHENTU_BOT_TOKEN`；用 `--provider` 時也可以從管線或檔案把金鑰送進 stdin。setup 寫的每個檔案都會先寫成同一資料夾裡隨機名稱的新檔，再改名換掉舊檔；擁有者是 root，`env` 是 0600，`llm.toml` 和 `setup.toml` 的舊檔權限比較嚴格時沿用。`env`、`llm.toml`、`setup.toml` 是連結時一律拒絕（請移除連結後重跑），所有系統都一樣。`/etc/shentu` 會在詢問之前建立，而且必須是 root 的、不是連結、群組和其他人不能寫入，否則 setup 會停止（不會自動修改）；這個資料夾不存在時，`setup --provider` 不再失敗；不在命令列執行時的錯誤訊息改成寫明 `SHENTU_API_KEY`。
- IIS 紀錄：沒有 `#Fields` 的檔案只往回找一次，不會每一輪都找；用正斜線寫的紀錄資料夾（`D:/logs`）會當成 `D:\logs` 讀。
- 設計變更：app_code_audit 不再把「跨檔追蹤確定有檢查」的發現列在 findings 裡。確定的條件是：這次稽核每個檔案的跨檔追蹤都完整跑完、中間沒有截斷（沒有碰到上限、沒有被截斷或不確定的呼叫、沒有超時）；沒有任何一個檔案的追蹤報這一行；而且追這個檔案的呼叫時，每個輸入到達這個 sink 之前都停在某個 sanitizer 或檢查（`checked_by`）。這種發現會移到 JSON 的 `checked`，帶 `"suppressed": true`、`suppressed_reason` 和它的 `checked_by`；`injection_findings_checked` 是這類發現的數量，注入類的計數不算這些發現。`shentu patrol` 會寫出數量，`shentu patrol --dry-run --show-checked` 會把這些發現和其他發現一起列出來，每一行標上 `[checked_by 檔案:行]`（不加 `--dry-run` 時，`--show-checked` 會照舊推送這些發現）。攻擊偵測的漏洞面仍然包含這些發現的 sink。三個條件缺任何一個，發現就照舊列出和推送，標上 `checked_by`。cvebench 用同樣的方式移出，在「Moved to checked」逐行列出被移出的行和對應的檢查，也會列出只有算上這些發現才抓得到的案例；`-show-checked` 會保留這些發現。
- JavaScript：函式回傳物件字面值（`return { full, target }`）時，每個 key 分開讀。呼叫端只讀其中一個 key（`r.full`、`const { full } = f(x)`、`f(x).full`）時，只拿那個 key 的值：函式檢查過的路徑，不會因為另一個 key 帶著輸入，在同一個檔案裡被報；helper 在專案的另一個檔案時，finding 標示 `checked_by`。讀整個回傳值、讀字面值裡沒有的 key、回傳值交給函式、被別名或被 `Object.assign` 改寫之後再讀 key（`fill(r)`、`q = r`、`Object.assign(r, ...)`）、變數或它的 key 在宣告以外的地方被改寫（包括在別的函式裡，例如 `req.on("data", () => { r = ... })`），或函式有帶輸入的 return 不是這種字面值（`...`、`[k]:`、`? :`）、有 key 的值是函式時，照舊讀整個值。
- PHP（WordPress）：`apply_filters('hook', ...)` 和 `do_action('hook', ...)` 現在會呼叫 `add_filter('hook', ...)`、`add_action('hook', ...)` 用同一個字面值 hook 名稱註冊的 callback，同一個檔案或專案裡其他檔案都算：函式名稱（`'cb'`）、`'C::m'`、`[C::class, 'm']`、`['C', 'm']`，以及類別 `C` 裡的 `[$this, 'm']`、`[self::class, 'm']`、`[static::class, 'm']`、`array(__CLASS__, 'm')`。每個 callback 收到 hook 名稱後面的參數，數量照註冊時的 `accepted_args`（沒寫就是 1 個，寫 0 就一個都不傳），所以傳進 hook 的輸入會在 callback 的 sink 照報。`apply_filters_ref_array` 和 `do_action_ref_array` 用同樣的方式傳入字面值清單（`array($a, $b)`、`[$a, &$b]`）裡的每一項。
- PHP：變數沒有寫型別，但程式碼看得出物件屬於哪個類別時，呼叫它的方法現在會接到那個類別的方法，同一個檔案或專案裡其他檔案都算：`get_c` 的每個 `return` 都是 `new C(...)` 時的 `$c = get_c()` 和 `get_c()->m()`；方法的每個 `return` 都是 `new self`、`new C(...)` 或 `self::$instance`，而且 `$instance` 是 `private static` 屬性、類別裡每次寫入它都是 `new self` 或 `new C(...)` 時的 `$c = C::instance()` 和 `C::instance()->m()`；`make`（宣告在 `K` 或 `K` 繼承的類別）的每個 `return` 都是 `new static` 時的 `K::make()->m()`，類別是 `K`；以及在宣告屬性 `c` 的類別方法裡寫 `$this->c->m()`，條件是 `c` 宣告了類別型別（`private C $c`，或寫在 `__construct(private C $c)` 的參數裡），或是沒寫型別的 private，而且檔案裡每一處 `->c` 都是 `$this->c = new C(...)`（同一個類別）或 `$this->c->...`。
- PHP：用別名引入的類別（`use Lib\K as KK;` 之後寫 `new KK()`、`KK::m()`）現在找得到：索引原本把別名記成類別本身的名稱（`K`），所以這種呼叫不會追進去。群組 use（`use Lib\{K as KK};`）和 `use A, B as C;` 的每一項都會建索引，`use function`、`use const` 不算類別。use 寫出完整名稱、但專案裡沒有的類別（例如在 vendor/ 裡）不追進去，原本會接到專案裡同名的類別。完整寫出的名稱（`new \KK()`、`new \K()`）不套用 use；一個檔案有多個 namespace 時，只追完整寫出的名稱，因為 use 和 namespace 只在檔案的一部分有效。singleton 的 `self::$i instanceof C` 和 `$this->c instanceof C` 都算成讀取。
- TypeScript（.tsx）：JSX tag 帶型別參數時（`<List<Item> value={v} />`、`<List<Item>>{...}</List>`、`<ui.List<A<B>> />`），型別參數在對應的 `>` 結束，tag 會讀到真正的結尾。之前型別參數的 `>` 被當成 tag 結尾，後面的屬性被當成文字；自閉合的 tag 一直沒有關上，檔案其餘部分沒有分析，之後的程式碼（包括 sink）也不會報告。
- 程式碼稽核：sink 在其他檔案的發現，現在會在 `via`（JSON 是 `"via": [{"path", "line"}]`）列出被掃描的檔案裡到達它的那幾次呼叫，也就是輸入進來、通常要加修補的地方；幾個檔案到達同一個 sink 時，每個檔案的呼叫都會列進來，不論先讀哪個檔案；最多 8 筆，依路徑和行號排序。patrol 的文字會在這種發現後面加上 `; via path:line, ...`，並附一行說明。sink 就在被掃描的檔案裡的發現沒有 `via`，JSON 和之前相同。cvebench 新增兩欄：「caught with caller lines」和「fixed FP with caller lines」，`via` 在修補處附近的發現也算；主判定和其他欄不變。
- PHP、JavaScript、Python：函式或方法只透過 callable 呼叫時，如果 callable 寫成字面值、交給會呼叫它的 PHP 內建函式（`call_user_func('f', $x)`、`call_user_func(array($this, 'm'), $x)`、`[$this, 'm']`、`array('C', 'm')`、`'C::m'`，`call_user_func_array`、`array_map` 等也一樣）；或只透過檔案在函式外用自己的類別建立的物件呼叫時（`$c = new C(); $c->m($_GET['x'])`；`r = R()` 之後 `r.m(...)`；`const r = new R()` 之後在 route callback 裡 `r.m(...)`），現在單獨掃描檔案和完整掃描都會追進去。之前看起來檔案裡沒有地方呼叫它，所以不追蹤檔案的呼叫，裡面的 sink 不會報告。
- 規則：`[[args]]` 新增 `when_at = "top"`，讓 `when` 只比對呼叫最上層的引數：引數本身（`verify=False`），或字面值引數最上層的 key（`{ rejectUnauthorized: false }`），不看裡面包的內容（`json=dict(verify=False)`、`headers=g(a, verify=False)`、`{ tls: { rejectUnauthorized: false } }`）。沒有 source 的規則，sink 可以是不是呼叫的程式片段：指派（`.verify = False`、`process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'`），或物件字面值裡的選項（`rejectUnauthorized: false`）；規則的 README 已補上說明。
- PHP：沒有人呼叫的方法，透過屬性呼叫同一個檔案宣告的類別（`private C $c;`、建構子的 `private C $c` 參數，或建構子用 `new C()` 設定、沒寫型別的 private 屬性）時，現在會追進那個類別的方法：這種方法裡的 `$this->c->m($_GET['x'])`，單獨掃描和專案掃描都會報 `C::m` 裡的 sink。之前只有方法有人呼叫，或 `C` 宣告在別的檔案時才會報。
- MCP server：工具的參數由呼叫工具的模型決定，現在對指令、SQL、程式碼這三類規則算是輸入（路徑、抓取網址等其他規則不算：讀檔或抓網址的工具本來就會讀模型給的路徑或網址）。JavaScript 和 TypeScript：`McpServer` 的 `tool()`、`registerTool()` 的 handler（第一個參數，解構的寫法也算），以及 `setRequestHandler(CallToolRequestSchema, ...)` handler 裡的 `request.params.arguments`，從參數讀或在參數直接解構都算（`({ params: { arguments } })`；`request.params.name` 和其他請求的 handler 不算）。Python：FastMCP `@mcp.tool()` 函式的每個參數，但註記成 `int`、`float`、`bool`、`Literal[...]`、`Context` 或檔案裡宣告的 enum 的參數不算；以及 `@server.call_tool()` 函式的 `arguments`。這類發現的路由沒有 HTTP 方法和網址。用 `tool()`、`registerTool()` 或 `setRequestHandler` 註冊的 JavaScript 工具 handler，參數不論叫什麼名稱，裝的都是工具參數：叫 `request` 或 `req` 時也不是 HTTP 請求，規則的請求 source（`request.params`、`req.body`）不比對它。
- JavaScript，所有規則：從一個路徑解構出名稱時（`const { cmd } = cfg`、`const { arguments: args } = request.params`，巢狀和有預設值的也算），如果那個欄位帶著輸入、整個物件沒有，解出的名稱會拿到那個欄位的值；之前什麼都沒拿到。請求物件本身的解構（`const { headers } = req`）照舊處理。
- Python，FastAPI 和 FastMCP：參數註記成檔案裡宣告的 enum（`class Color(str, Enum)`、`level: Color`）時不算輸入：FastAPI 和 FastMCP 在 handler 執行前會檢查值是不是 enum 裡的一個。Flask 和 Django 不檢查，所以不變。
- MCP server（JavaScript、TypeScript）把工具放在表或類別裡的寫法：物件字面值同時有 `name`、`schema` 或 `inputSchema`、`handler`／`run`／`execute`（函式或方法）；或類別設定了 `inputSchema`（欄位，或建構子裡的 `this.inputSchema`），它的 `run`、`execute` 或 `handler` 方法。第一個參數就是工具的參數，對指令、SQL、程式碼規則算輸入。放工具的檔案本身不用提到 SDK，只要專案裡另一個檔案出現 `McpServer` 或 `CallToolRequestSchema`；單獨掃一個檔案時，這個檔案要出現其中一個。類別的 `static` 欄位和寫成 arrow 欄位的 `run`（`run = async (p) => {}`）也算；TypeScript 帶型別和 `readonly` 的欄位也算。
- JavaScript，所有規則：用方法呼叫的 schema 檢查（zod 的 `Args.parse(x)`、`Args.safeParse(x).data`、`await Args.parseAsync(x)`）只檢查型別，字串原樣傳回，所以結果傳給專案裡的函式時仍然算輸入，同一個檔案或別的檔案都一樣（`const { branch } = Args.parse(args); runGit(branch)`，`runGit` 執行 `execSync`）。之前只有直接接 sink 時才會報。小寫的接收者、連續呼叫（`z.object({...}).parse(x)`）和 `this.schema.parse(x)` 也算。常見的解析器照舊，依接收者判斷：`JSON`、`Date`、`Number`、`BigInt`、`Math`、`path`、`url`、`querystring`、`qs`、`URLSearchParams`、`ipaddr`、`semver`、`uuid`、`bytes`、`acorn`、`esprima`、`espree`、`parse5`、`chrono`。
- 規則：`verify-off` 類別也收 CWE-295，也就是程式碼把 TLS 憑證檢查關掉（原本只收 CWE-347，token 的簽章沒有檢查）；類別名稱改為「跳過簽章或憑證驗證」。新增一條規則，tier 是 `info`：
  - `python-verify-off-tls`：`ssl._create_unverified_context()`；requests 或 httpx 的呼叫或 client 帶 `verify=False`；aiohttp 的 session 呼叫或 `TCPConnector` 帶 `ssl=False` 或 `verify_ssl=False`；urllib3 的 `PoolManager(cert_reqs='CERT_NONE')`；python-ldap 的 `set_option(..., OPT_X_TLS_NEVER)` 或 `OPT_X_TLS_ALLOW`。只報寫在呼叫裡的開關：從設定讀出的值、CA 憑證檔、預設的 context 都不回報。`verify=False` 不論接收者都算；`ssl=False` 只算 aiohttp 建立的物件，或名稱是 session 這類的接收者，因為在其他 client（redis、key-value store）上它可能只是不用 TLS。
  - 新增三個 bench 案例：apache-airflow-providers-databricks（CVE-2026-32794）和 lemur（CVE-2026-44305）都抓到；DIRAC（CVE-2026-61668）還抓不到，因為呼叫寫在字串樣板裡。cves 最多可以放 150 個案例。
- Python：透過模組呼叫的 `abort(...)`，和直接寫 `abort(...)` 一樣會結束這次請求：`bottle.abort(400)`、`flask.abort(403)`、`werkzeug.exceptions.abort(404)`，以及 `from werkzeug import exceptions` 之後的 `exceptions.abort(404)`，所以用它擋下的檢查會保護後面的程式。前面的名稱必須是檔案 import 進來的那個模組：其他物件的 `abort`、被重新指定過的名稱，或專案自己的模組都不算。`from flask import Flask` 不再被當成重新指定 `flask` 這個名稱，這對透過模組呼叫的清理輸入的函式也一樣。所有結束請求的呼叫（`abort(...)`、`die()`、`wp_die(...)`、`bottle.abort(...)`、`sys.exit(...)`、`process.exit(...)`、Koa 的 `ctx.throw(...)`）都必須是整個敘述才算（後面接 `;` 或註解也算），或是整個敘述就是條件運算式時的其中一個分支（見下面）：`process.exit(1) || f()`、`ctx.throw(400) ? a : b` 不再算。
- Python：交給 thread 或 greenlet 之後才執行的函式，會當成它實際做的那次呼叫來追：`gevent.spawn(f, a)`、`threading.Thread(target=f, args=(a,), kwargs={'k': b})`（或依位置）、`asyncio.to_thread(f, a)`、`executor.submit(f, a)`、`loop.run_in_executor(None, f, a)` 都算成 `f(a)`，同一個檔案或跨檔都算。前三種依所屬模組辨認，import 時用什麼名稱都可以；`submit` 和 `run_in_executor` 只在傳入的函式是這個檔案的 `def`、它 import 的名稱、`self.m`／`cls.m`，或 import 進來的模組的函式時才算。
- 規則：`python-verify-off-tls` 也讀用指派關掉的檢查：requests 建立的 session，或名稱是 session 這類的接收者設 `.verify = False`；任何 context 設 `.verify_mode = ssl.CERT_NONE`；以及 `ssl._create_default_https_context = ssl._create_unverified_context`。`verify=False` 只算呼叫本身的關鍵字引數，`requests.post(u, json=dict(verify=False))` 不再回報。httpx 的 transport 和 client 一樣讀：`httpx.Client(transport=httpx.HTTPTransport(verify=False))` 會報在 transport 上（`AsyncHTTPTransport` 也是）。
- Python 的 receiver 條件（`receiver`、`receiver_from`）：`with` 敘述綁定的名稱（`with jinja2.Environment() as env`，`async with` 也一樣）會記成敘述寫的那個值；tuple 指定時每個名稱拿到同位置的那一項（`env, n = Engine(), 0`，`(env, n) = (...)`、`env, n = [...]` 也一樣），之前最後一個名稱會拿到等號後面整串；`mylib.Engine()` 和 `Engine()` 一樣算是其他類別的物件（`import jinja2 as j2` 之後的 `j2.Environment()` 仍然算是 `jinja2`）。所以 `with Engine() as env: env.from_string(s)`，以及 `with open(p) as fh` 之後的 `fh.find(x)` 不再回報；`with jinja2.Environment() as e: e.from_string(s)` 現在會回報。
- 規則：`php-verify-off-tls`（`verify-off`，CWE-295，tier 是 `info`），PHP 版：`curl_setopt` 和 `curl_setopt_array` 把 `CURLOPT_SSL_VERIFYPEER` 或 `CURLOPT_SSL_VERIFYHOST` 設成 `false` 或 `0`，以及 `stream_context_create` 或 `stream_context_set_option` 帶 `'verify_peer' => false`、`'verify_peer_name' => false` 或 `'allow_self_signed' => true`，寫成 array 或 `stream_context_set_option($ctx, 'ssl', 'verify_peer', false)` 都算；`false`、`true` 的常見寫法（`FALSE`、`False`）也都算。從設定讀出的值不回報。新增一個 bench 案例：nukeviet（CVE-2026-61832），已抓到。
- cvebench：github 案例也可以是 PHP，給 Packagist 上沒有對應版本的專案使用。
- Python：用別名 import 的模組，透過它呼叫清理輸入的函式時，就當成那個模組：`import markupsafe as m`、`import sqlalchemy as sa` 之後，`m.escape(...)`、`sa.text(...)` 和 `markupsafe.escape(...)`、`sqlalchemy.text(...)` 一樣（以前別名會被當成重新指定過的名稱，所以這個呼叫不算清理，經過它的輸入會被回報）。透過別名呼叫 `abort(...)` 也和透過模組呼叫一樣會結束請求：`import flask as fl` 之後的 `fl.abort(403)` 和 `flask.abort(403)` 一樣。`import markupsafe as html`、寫在函式裡的 `import ... as`、同一行 import 的後面幾項（`import a as n, markupsafe as m`），以及括號列出的項目（`from os import (sep, path as p)`）也算。別名被重新指定、是參數、在檔案另一個 import 裡指向別的模組、是專案自己的模組、是 `with ... as` 的名稱，或模組透過字串被重新綁定（`sys.modules['markupsafe'] = x`）時不算。
- Python 的 receiver 條件：最後多寫一個 `,` 的 tuple 指定（`env, n, = Other(), 0`）、巢狀的 tuple（`(env, n), m = (Other(), 0), 1`），以及只有一項的 tuple 或 list（`env, = Other(),`、`[env] = [Other()]`），現在每個名稱都拿到同位置的那一項；名稱加了括號（`(env) = Other()`）和沒加括號一樣算是指定。以前這些名稱只依名稱判斷。`env, = make()` 仍然依名稱判斷，因為它拆開的是 `make()` 回傳的值。
- Python 的 `literal` 和 `not_literal` 條件：中間沒有 `+`、直接寫在一起的幾個字串（`'abc' 'def'`，在括號裡分行寫也算），Python 會接成一個字串，現在也算是寫在程式裡的字串。所以 `jwt.encode(p, 'abc' 'defghijk')`，以及這樣寫的密碼或常數，`python-hardcoded-secret-credentials` 會回報；`os.system('ls ' '-la')` 則不再被 `python-cmdi-shell-built` 回報，`jinja2.Template('Hello ' '{{ name }}')` 也不再被 `python-code-eval-jinja-unsandboxed` 回報。字串後面接著有值的 f-string（`'ls ' f'{a}'`）不算。
- 規則：`js-verify-off-tls`（`verify-off`，CWE-295，tier 是 `info`），JavaScript 和 TypeScript 版：物件字面值裡寫死的 `rejectUnauthorized: false`，不論字面值寫在哪裡（`new https.Agent`、WebSocket、`tls.connect` 的選項，或資料庫驅動的 `ssl`）；之後才在選項物件上設定的同一個選項（`tlsOptions.rejectUnauthorized = false`）；以及把 `process.env.NODE_TLS_REJECT_UNAUTHORIZED` 設成 `'0'` 或 `0`，這會關掉整個程序的檢查。從設定或呼叫端讀出的值不回報。新增一個 bench 案例：@graphql-tools/executor-legacy-ws（CVE-2026-103921），已抓到。
- 規則：`python-xxe-lxml-default-parser`（`xxe`，CWE-611，tier 是 `reference`）：lxml 的 `parse`、`fromstring`、`XML` 用預設的 XML parser，以及 `XMLParser`，而程式碼沒有寫明實體要怎麼處理（沒有 `resolve_entities=`）。HTML parser 不會載入外部實體，所以 `lxml.html`（`lxml.html.fromstring`、`lxml.html.parse`），以及給了 `parser=` 或 `etree.HTMLParser()` 的呼叫，都不回報。lxml 5.0 以前，這樣的 parser 會解析外部實體；lxml 5.0 把預設改成只解析內部實體，規則看不出專案用的是哪一版 lxml，所以放在 reference 層。接收者不是 lxml 的（標準函式庫的 ElementTree、defusedxml 的包裝）不回報；`XML`、`fromstring` 呼叫裡直接寫出的文件字串（`etree.XML('<path id="W"/>')`）也不回報，這種字串不可能帶入外部實體；`parse('feed.xml')` 照樣回報，因為檔案裡可能有外部實體。兩個 bench 案例改列為這條規則的依據：petl（CVE-2020-29128）和 svglib（CVE-2020-10799），在「with reference」欄都抓到，修正版都不報。
- 讀取請求值的 Python 規則：Bottle 的表單值（`request.forms`），以及查詢字串和表單值合併的 `request.params`，加進所有讀表單值的規則；`request.query`（Bottle、aiohttp）加進原本還沒讀它的 9 條。CVE-2026-77309（NASA AIT-GUI：送來的腳本名稱接在腳本資料夾後面，在 `gevent.spawn` 執行的函式裡開檔）現在會在開檔的那一行報出來。
- Python、JavaScript：只寫名稱的 sink（`text(`、`exec(`），呼叫的是檔案自己定義的同名函式時（寫在最上層或另一個函式裡都算），只要檔案沒有 import 這個名稱、沒有寫 `from m import *`，也沒有在呼叫讀得到的地方用其他方式綁定這個名稱（`text = sqlalchemy.text`、`text, y = ...`、`text: object = ...`、`(text := ...)`、`const exec = util.promisify(cp.exec)`、參數、`for`、`with` 綁定的名稱、`for k, text in`、`for (const [k, exec] of ...)`），就不再比對。讀得到的地方是指最上層、呼叫所在的函式或包住它的函式；`global text`、class 屬性，以及 JavaScript 沒有宣告就指定的 `exec = ...`，則整個檔案都算。只在別的函式裡綁定的名稱不算（`text = resp.text`、`for text in rows`、`let exec = 1`、參數 `text` 或 `exec = 1`），只是讀取名稱也不算：`cache[text] = 1`、`def g(text): x = 1`，以及 `console.log(exec)` 沒寫分號、下一行接 `const y = 2`。例如工具自己用來組回覆的 `def text(message)`，之後的 `text(f"job {job}")` 不再被 `python-sqli-sqlalchemy-text` 回報；檔案自己的 `function exec(c)` 被呼叫時，`js-cmdi-exec` 也不再回報。這種呼叫會追進那個函式，裡面的 sink 會在那裡回報（`def text(m): return sqlalchemy.text(m)`）。同名的方法不算，PHP 和之前一樣。
- JavaScript、TypeScript：方法的 `{` 寫在 `)` 的下一行（Allman 寫法）時，只要方法在類別本體或物件字面值的最上層，也照上一條判斷。例如 `class A {`、`run(exec: string)`、`{ return exec }`、`}` 這樣分行寫，`exec` 只是 `run` 的參數，handler 裡呼叫檔案自己的 `function exec(c)` 時，`js-cmdi-exec` 不再回報。`init()` 下一行接 `{ var exec = cp.exec }` 仍是呼叫加上區塊，寫在 `lbl:` 或 `case 1:` 後面也一樣，這時綁定算整個檔案，呼叫照報。
- Python、JavaScript、PHP：整個敘述就是條件運算式時（`X if C else Y`、`C ? X : Y;`），會當成 `if C: X else: Y` 處理，所以其中一個分支裡結束請求的呼叫，只在那個分支的路徑上結束請求：`abort(403) if not p.startswith(BASE) else None` 會在路徑不在 `BASE` 裡時結束請求，後面的程式就和寫成 `if` 一樣受到保護；`ok ? null : process.exit(1);`、`!ok ? die('no') : null;`，以及寫在巢狀 `else` 分支裡的結束呼叫也一樣。運算式是一個值時不算：被指定（`x = ... if ... else ...`）、被 return、被 echo、是一串值裡的一項，或寫在 class 裡（TypeScript 的 `m?(): T;`）。
- `python-path-traversal-upload-filename`：用上傳檔名建立的 `anyio.Path(...)` 路徑物件也算 sink，和原本的 `pathlib.Path(...)` 一樣。用 `from anyio import Path` 之後寫 `Path(...)`，原本就會報（和其他只寫 `Path(` 的呼叫一樣）；換了名稱（`import anyio as aio` 再寫 `aio.Path(...)`，或 `from anyio import Path as P`）則不報。CVE-2026-115875（everos：上傳文件的原始檔名接在資料夾後面，再用 `anyio.Path(target).write_bytes` 寫入）現在會在那一行報出來。另外新增兩個 bench 案例，都是已知抓不到的：express-restify-mongoose（CVE-2026-85281，JSON 查詢直接交給 Mongoose 的 `where`）和 kimai（CVE-2026-63008）。
- Python 規則的請求來源統一：16 條原本讀其他請求值但不讀 cookie 的規則，現在把 `request.cookies`（和 Django 的 `request.COOKIES`）當來源；四條 SQL 注入規則、兩條 SSRF 規則和 `python-open-redirect-redirect` 加上 `request.headers`；`python-open-redirect-redirect`、`python-path-traversal-send-file` 和 `python-xss-response` 加上 JSON 內容（`request.json`、`request.get_json(`、`request.json(`）。這幾種請求值一路傳到規則的 sink，現在也會報，和其他請求值原本就會報一樣。
- `php-open-redirect-redirect` 少了誤報：`redirect(` 和 `->redirect(` 只把第一個參數當成網址，後面的參數是狀態或訊息（`$this->redirect($url, 'success', $message)`）。用具名方式傳參數的呼叫（`redirect(status: 302, to: $url)`）照舊每個參數都看。CakePHP 路由的 `_host` 來自請求時，照樣會報。
- `php-open-redirect-redirect` 支援 Laminas MVC（Zend Framework）的轉址：`$this->redirect()->toUrl($url)` 是 sink，controller 的 Params plugin 讀到的值是輸入（`$this->params()->fromQuery()`、`fromPost()`、`fromRoute()`，以及等同 fromRoute 的 `$this->params('name')`；路由參數裡的 `controller`、`action` 由路由決定，不算輸入）。`toRoute()` 不當成 sink；已知問題：使用 Hostname 路由、主機參數來自請求時不會報。
- `php-sqli-string-concat` 少了誤報：PEAR 的 `Net_DNS2_Resolver` 或 `Net_DNS_Resolver` 呼叫 `->query(` 不算 SQL sink，它的參數是要查 DNS 的主機名稱。cvebench 的 library 模式下，Serendipity 附帶的 `Net/DNSBL.php` 那三個查詢不再報。
- `python-open-redirect-redirect`：轉址目標用具名參數傳入時也會報，和放在第一個參數時一樣：Django 的 `redirect(to=...)`、`HttpResponseRedirect(redirect_to=...)`（`HttpResponsePermanentRedirect` 也是）、Flask 的 `redirect(location=...)`、Starlette 的 `RedirectResponse(url=...)` 和 Tornado 的 `self.redirect(url=...)`。輸入只出現在其他具名參數（`permanent=`、`code=`）時不是轉址目標，不會報；輸入接在固定路徑後面（`to='/a?' + q`）也不報，和放在第一個參數時一樣。
- 會看輸入有沒有接在固定路徑後面的規則，現在對具名參數看的是值，不是參數名稱：`php-open-redirect-redirect` 裡的 `redirect(status: 302, to: '/a?' . $q)` 不再報，和 `redirect('/a?' . $q)` 原本就不報一樣。
- `python-ssrf-http-request`：網址用具名參數傳入時也會報，和放在第一個參數時一樣：`requests.get(url=...)`（`post`、`put`、`patch`、`delete`、`head` 也是）、`requests.request(method, url=...)`、`httpx.get(url=...)`、`httpx.post(url=...)`、`httpx.request(..., url=...)`、`aiohttp.request(..., url=...)` 和 `urlopen(url=...)`。輸入只出現在其他具名參數（`params=`、`json=`），或接在固定的 scheme 和主機後面（`url='https://api.example.com/' + x`）時不報。
- `js-open-redirect-framework` 把 Referer header 當成輸入：透過 Koa 的 `ctx.get('Referer')`、`ctx.request.get('Referrer')`（兩種寫法都算）、`ctx.request.header.referer`，或 Koa 的別名 `ctx.header`、`ctx.headers`、`ctx.request.headers`（`.referer`，或用 `['referer']` 取值，大小寫都算，寫成反引號字串也算；名稱放在變數裡的不算）讀到的值。CVE-2025-62595（koa 的 `ctx.back()` 會轉到第一個字是 `/` 的 Referer，`//other.example` 也是）現在會在那一行報出。已知問題：修正後的版本照樣會報，因為把解析後網址的 host 和請求的 host 比對，不會被當成檢查。
- 6 條 PHP 規則的誤報更少：`sanitize_key()` 現在是 `php-path-traversal-file-include`、`-file-read`、`-file-write`、`-wp-filesystem`、`php-deserialization-phar-wrapper` 和 `php-deserialization-wp-maybe-unserialize` 的 sanitizer。它只留下小寫英文、數字、`_` 和 `-`，不會留下 `/`、`.`、`:` 或序列化資料。SSRF 規則不加：`localhost` 這種名稱經過它不會改變。
- `php-open-redirect-redirect` 和 `php-open-redirect-redirect-response` 少了誤報：傳給 `redirect(` 或 `$this->redirect(` 的 array 形式路由（CakePHP、Yii）只看 `_host`、`_port`、`_base`、`_full`、`_scheme` 的值，以及 Yii 的路由（`$route[0]`：第一個沒有 key 的值，或 key 為 `0` 的值），所以 `$this->redirect(['action' => 'edit', 5, $id])` 這種站內網址不再報。array 裡有 spread、key 不是寫死的字串，或 key 看起來是 0 以外的數字時，照舊整個看。
- 28 條 PHP 規則把 CakePHP 4 和 5 的請求值當成輸入：在 `$this->request` 或 `$this->getRequest()` 上呼叫的 `getQuery()`、`getData()`、`getParsedBody()`、`getCookie()`、`getHeaderLine()`、`getUploadedFile()`、`getParam()`、`getBody()` 等 `ServerRequest` 讀取方法。`php-weak-crypto-password-hash` 只看密碼欄位（`getData('password')`），和 `$_POST` 一樣。`h()` 現在是 `php-xss-echo-html` 和 `php-xss-echo-attribute` 的 sanitizer。兩條 open-redirect 規則暫時不加這些來源。CVE-2026-62955（baserCMS 的 theme 檔案寫入，原本列為抓不到）現在由 `php-path-traversal-file-write` 報出。
- 攻擊偵測新增 CVE-2026-142748 的特徵（MSRC：.NET Framework 遠端執行程式碼，CVSS 9.8，不需要帳號；MSRC 標示尚未遭利用、未公開）。攻擊是一個 GET，內容全在網址裡；IIS 的 W3C log 會留下三個點的路徑段（`/.../`）、U+2028，以及帶 cookieless 標記時留在路徑裡的 `?\`。路徑有一段三個點以上的路徑段加上 U+2028 或 U+2029，或有兩段這種路徑段加上查詢字串裡的 `\..\` 或路徑裡的 `?\`，就會比中。只有 surface 裡有 CVE-2026-142748 的主機才會告警，等級 L2。測試用的 log 行，是 GitHub 的 Windows Server 2022 和 2025 runner 上，對 127.0.0.1 送出同形網址後 IIS 實際寫下的。HTTP.sys 沒有交給 IIS 的請求（最長的那種就是）只記在 HTTP.sys 的錯誤 log，detect 不讀那個 log。
- PHP：參數的型別是 interface 時（`FilesServiceInterface $service`，由框架的容器填入），對它呼叫的方法會追進專案裡唯一實作這個 interface 的類別，和型別直接寫成那個類別時一樣：`$service->copy($_POST['p'])` 會在 `class FileService implements FilesServiceInterface` 裡的 `copy(...)` sink 回報。那個類別自己沒有這個方法時，追進它 `extends` 的類別的方法。
- 攻擊偵測：四條特徵不再對寫法和攻擊相近的一般文字告警。以前標題「JavaScript: The Good Parts」、
  提到 169.254.169.254 的留言、查詢 `time.sleep(1)`，以及「(see note) and size = large」這類文字，
  都會各命中一條。每一條仍然抓得到攻擊的寫法；UNION SELECT 的特徵也改成抓得到 `union` 前面直接接數字
  （`1union select`），以前抓不到。
  各自放掉的寫法，以及特地不改、仍會命中的寫法，寫在[限制文件](docs/attack-detection-limits.zh-TW.md)。
- 「沒有全部檢查到」登入那一行的原因，改用報告的語言寫：Windows 的 Security 紀錄被清除過（時間改用主機時間並寫出時區，例如 `2026-12-09 16:00:00 UTC+08:00`）、
  符合的事件超過讀取上限，或是 journald 只給不是 root、也不在 systemd-journal 或 adm 群組的使用者看一部分紀錄。
  以前中文報告會照樣顯示英文。其他原因仍保留系統給的原文，中文報告會在前面加上中文說明。
- Windows：CVE-2026-142748（IIS 上以 .NET Framework 執行的 ASP.NET，12 月公布，攻擊程式已經公開）
  會在每日巡檢告警，一律是 critical，條件是伺服器有 IIS 和它的 ASP.NET 角色服務（.NET Framework 4.x 或 3.5 的都算）：裝了 .NET Framework
  4.8.1、還沒裝 KB5137284 的 Windows Server 2022，會收到告警，寫明攻擊程式已經公開，以及要安裝的 KB5137284。
  以前不會有任何告警：MSRC 把它列為 .NET Framework 的修補，和 MSRC 比對時沒有讀這些資料。要安裝的
  KB 依裝的 .NET Framework 版本而定（4.6.2～4.7.2、4.8 或 4.8.1），MSRC 把 3.5 也列在同一個 KB；
  沒有列的（Windows Server 2016 的 4.8），有 ASP.NET 3.5 的伺服器列為未檢查。裝了這個 KB，或同一版本之後的
  .NET Framework 安全性更新，就算已修補。讀不到 .NET Framework 版本、已安裝的更新或 IIS 元件時，列為
  未檢查；有這個角色的 Windows Server 2012 和 2012 R2 也列為未檢查，因為 Microsoft 已不再提供這兩版的
  修補資料。已知問題：之後非安全性的 .NET Framework 更新也包含這個修補，但不在 MSRC 的清單裡，只裝了
  這種更新的伺服器仍會收到告警。
- Windows：只影響特定角色的 Windows 修補，裝了那個角色的伺服器會在每日巡檢收到告警。第一個是
  CVE-2026-122851（Windows DNS Server，12 月公布）：有 DNS Server 角色、版本 20348.5773、還沒裝
  KB5133464 的 Windows Server 2022，會收到告警並寫明要安裝的 KB；以前這個修補只算進缺少的更新數，
  因為只有列在 CISA KEV 的才會告警。伺服器設有 DNSSEC 的 trust anchor 時是 critical，其他情況是 warning，
  並寫明無法確認是否啟用 DNSSEC 驗證。沒有這個角色的伺服器不會收到；讀不到服務清單的，列為未檢查。
  Windows Server 2025 的 hotpatch（KB5134633）也算已修補。已列在 CISA KEV 的修補，只會以正在被利用的
  漏洞告警一次。
- Windows：每次巡邏都會檢查登入失敗，和 Linux 檢查 SSH 登入一樣。讀 Security 紀錄裡最近一小時的登入失敗，同一個來源位址達到 `[patrol] ssh_threshold`（預設 10）次就告警一次，每個位址分開計算，別的位址告警過也不影響；告警會寫出是怎麼登入的（RDP、檔案共用這類網路登入），以及這個位址有幾次登入成功。沒有遠端位址的登入失敗（在主機上登入，或位址是 loopback）不算攻擊來源，報告會寫出次數。Security 紀錄讀不到時，報告寫「沒檢查到」；一小時內被清除過時寫「沒有全部檢查到」，都不會當成沒有登入失敗。每天的 24 小時統計（`auth.bruteforce`）照舊；同一輪已經依位址告警的位址會從裡面拿掉，其他超過 24 小時次數的位址照樣推送（例如一個位址每小時都在試、另一個慢慢試）。這個統計現在用和每小時檢查相同的方式讀位址，`::ffff:203.0.113.9` 和 `203.0.113.9` 算同一個位址，不再分成兩個。
- 重新執行 `shentu setup` 更換通知管道時，現在會完全停用舊的管道；之前沒有完全停用。Telegram bot 改選「只收通知」時也一樣；之後要再用 bot 問問題，請重新執行設定並重新配對。做不到時，會寫明原因和要執行的指令，不會顯示完成；FreeBSD 和 OpenBSD 會提供移除 bot 服務的指令。新的管道設定失敗而且不重試時，會保留原本的管道。換成另一個 Telegram bot 後，新的 bot 現在會回答；之前可能沒有回應。
- Telegram bot：解除配對（由你、`/lockdown`、設定或巡邏解除都一樣）和換成另一個帳號配對時，驗證器設定會一併重設。配對後請用管理員權限執行 `shentu bot totp`，配對前已經執行過也一樣；在那之前，用動態密碼確認的動作一律拒絕，其他確認方式不受影響。`shentu bot pair` 完成時會提示。

### 升級說明

- 如果你以前把通知管道從 Telegram 換成其他管道、改成不設定，或把 Telegram bot 改成只收通知：這一版之前，舊的設定沒有完全停用。如果不再用 Telegram bot 問問題，更新後請執行下面兩個指令（只重新啟動 bot 不夠）：
  - Linux：`sudo shentu bot unpair`，再執行 `sudo systemctl disable --now shentu-bot`
  - Windows（以系統管理員執行）：`shentu bot unpair`，再執行 `shentu service uninstall --bot`

  有開啟巡邏的主機，設定裡確定沒有 Telegram 管道和 bot token 時，下一次巡邏也會自動解除配對，並寫在日報裡；bot 服務要由你停用。改成「只收通知」的主機，巡邏不會自動處理，請執行上面兩個指令。

  通知也可能還會送到舊的 Telegram。執行 `shentu setup` 時如果仍顯示已經設定 telegram，請移除 `shentu.toml` 裡的 Telegram 網址。
- 設定資料夾（`/etc/shentu`，或 `SHENTU_CONFIG` 所在的資料夾）是連結、不是 root 的、或群組和其他人可以寫入時，`shentu setup` 現在會停止，不做任何修改；其中的 `env`、`llm.toml`、`setup.toml` 是連結時也一樣。修法：`sudo chown root /etc/shentu && sudo chmod go-w /etc/shentu`；連結改成實際的資料夾或檔案。Windows 上的 `%ProgramData%\Shentu` 必須只有 SYSTEM 和 Administrators 能存取，和服務原本的要求相同。巡邏和 bot 讀設定的方式不變。

### 已知問題

- PHP：參數的型別是 interface 時，如果專案裡有兩個以上的類別實作它（`new class` 這種沒有名稱的類別也算）、沒有類別實作它、類別只實作 `extends` 它的另一個 interface，或 interface 寫在有多個 namespace 的檔案裡，對它呼叫的方法都不會追進去，方法裡的 sink 也不會因為這個呼叫而回報。`abstract` 類別、放在 `tests/` 的類別、多個 namespace 檔案裡的類別，會算進「兩個以上」，但不會是被追進去的那一個；唯一那個類別的方法大到追不完時，也不追。`vendor/` 不在掃描範圍，裡面實作這個 interface 的類別看不到：專案裡只有一個類別實作它時，就會追進那一個。
- Python 的請求值換了名稱就讀不到：`from bottle import request as req` 之後的 `req.forms`，或 `rq = bottle.request` 之後的 `rq.query`，都不算 source。source 是照寫法比對，Flask（`from flask import request as r`）和其他框架也一樣。
- Python 的 receiver 條件：檔案裡同一個名稱的每一次指定都算，不分函式、不分先後。一個函式裡的 `env = jinja2.Environment()` 會讓另一個函式的 `env` 也算成 Jinja 的 `Environment`，之後再寫 `env = Engine()` 也不算數。函式回傳的名稱，包括檔案自己定義的函式（`db = get_db()`、`with get_db() as db`、`db, n = get_db(), 0`）不算是 MongoDB 的 collection，所以 `python-nosqli-mongo-query` 不會報那裡的 `db.users.find_one(q)`。`mod.Class()` 一律算是其他類別的物件，包著規則認得的類別時也一樣：`session = aiohttp_retry.RetryClient()` 之後的 `session.get(u, ssl=False)` 不會依名稱回報。
- `python-verify-off-tls` 讀不到經過 from-import 或 import 別名的呼叫（`from requests import get`、`import ssl as s`），也讀不到放在變數裡的選項（`requests.get(u, **opts)`）。aiohttp session 的 `ssl=False` 仍然在所有引數裡找（`session.post(u, json=dict(ssl=False))` 會報）。另外也讀不到：從參數、函式回傳拿到、名稱不同（`s`、`get_session()`）的 session 帶 `ssl=False`；urllib3 的 `HTTPSConnectionPool(..., cert_reqs='CERT_NONE')`。接收者是誰建立的（aiohttp 的 `ssl=False`、requests session 的 `.verify = False`）是從檔案裡的指派判斷，所以有些寫法會漏報或誤報：用索引取得的接收者（`sessions[k].verify = False`）、指派過不只一次的名稱（任何一次指派都算，不是看最後一次）、有型別註記的指派（`s: Session = requests.Session()`），以及指派運算式（`(s := requests.Session())`）。
- `php-verify-off-tls` 對變數，只讀同一個函式裡直接寫出的值：整組 array（`$opts = array(CURLOPT_SSL_VERIFYPEER => false); curl_setopt_array($ch, $opts)`），或單一個值（`$verify = false; curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, $verify)`）。用索引一項一項設定的（`$opts[CURLOPT_SSL_VERIFYPEER] = false`）、從其他函式傳進來的（`function open($url, $opts)`）、放在類別屬性裡的（`stream_context_create($this->opts)`）都讀不到，WordPress 的 `'sslverify' => false` 和 Guzzle 的 `'verify' => false` 也讀不到。這樣寫出的 array 之後再用 `$opts[CURLOPT_SSL_VERIFYPEER] = true` 改回檢查，仍然會報。`'verify_peer' => false` 不論放在哪一層都會報，放在 `'http'` 裡也報，但那裡其實沒有關掉檢查（`stream_context_create(['http' => ['verify_peer' => false]])`）。
- `js-verify-off-tls` 讀不到經過變數的值（`const insecure = false;` 再寫 `{ rejectUnauthorized: insecure }`）或用 `...` 帶進來的選項（`{ ...tlsOptions }`）、key 加了引號的選項（`{ 'rejectUnauthorized': false }`）、request 套件的 `strictSSL: false`、任何主機都接受的 `checkServerIdentity`、minify 過的程式裡的 `rejectUnauthorized:!1`；也讀不到在程式外設定的 `NODE_TLS_REJECT_UNAUTHORIZED`（命令列、`.env` 檔），或不是直接設在 `process.env` 上、而是寫在另一個物件裡的（給子程序的 `{ ...process.env, NODE_TLS_REJECT_UNAUTHORIZED: '0' }`、`Object.assign(process.env, { NODE_TLS_REJECT_UNAUTHORIZED: '0' })`）。
- Python 之後才執行的呼叫，以下情況不追：用其他方式傳入的函式（lambda、變數、參數、`(f)`）；`args` 或 `kwargs` 不是直接寫出來的一整組括號（`args=a`、`kwargs=d`、`args=(a,) if x else ()`）；呼叫結果的方法（`ThreadPoolExecutor().submit(f, a)`）；寫在另一個這類呼叫的參數裡的（`gevent.spawn(f, gevent.spawn(f, a))`）；`gevent.spawn_later` 和 `functools.partial`；`threading.Thread` 不是單獨一行，也不是單獨一行的指定（`threads.append(Thread(target=f, args=(a,)))`）、指定的行尾有分號（`t = Thread(target=f, args=(a,));`），或和 `if`、`with` 寫在同一行、接在 `:` 後面（`if x: Thread(target=f, args=(a,)).start()`）。檔案自己定義的 `submit`、`run_in_executor`，或 import 之後檔案再定義一次的同名函式（`def spawn`），都當成檔案自己的。
- Python：只掃單一檔案時，看不出專案自己有和框架同名的模組（專案裡的 `flask.py`），所以那裡的 `flask.abort(...)` 會當成 Flask 的，和透過這種模組呼叫清理輸入的函式時一樣，用別名時也是（`import flask as fl` 之後的 `fl.abort(...)`、`import markupsafe as m` 之後的 `m.escape(...)`）；掃整個專案時分得出來。
- FreeBSD 的 `package_vulns` 目前只認得 pkg 2.x 在 FreeBSD 14.5 上的輸出格式，其他格式會回報無法判斷。
- 錄製主機資料供測試使用時，所有 UUID 形狀的字串都會遮掉，公開的檔名也可能被遮掉。
- FreeBSD 和 OpenBSD：bot 以 root 執行（daemon(8)、rc.d），和 macOS（launchd）、Linux 相同。Linux 上 systemd 也是用 root 執行它，但只給讀取需要的權限（`CAP_DAC_READ_SEARCH`、`CAP_SYS_PTRACE`；`[bot] interaction` 為 3 或 4 時再加 `CAP_NET_ADMIN`），並套用 `ProtectSystem=strict`；BSD 上沒有這層限制。
- FreeBSD：不讀 web 伺服器的設定檔，寫到其他位置的 log 不會讀，讀到的也一律不算驗證過。newsyslog 輪替出來的 `auth.log.0.bz2` 不讀。`anchor "shentu"` 加在原有 `/etc/pf.conf` 的最後面，前面如果有 `pass quick` 規則，那個位址仍然會放行。
- FreeBSD：pf 規則檔本身或所在的任何一層資料夾是 symlink 時不支援：`service install --pf` 會拒絕，什麼都不改；`uninstall --pf` 也不會動這樣的檔案。
- FreeBSD：`block_ip` 只保護 `route -n get default` 列出的預設閘道；其他 FIB 的閘道，或多路徑路由的其他路徑，不受保護（封鎖只擋來源是閘道本身的封包）。
- SSH 密碼登入：每個 Match 區塊各自和區塊外的設定一起判斷。`Match all` 區塊關掉密碼、區塊外的設定是 yes 時，仍會報出接受密碼（只會多報，不會漏報）。
- Windows 和 FreeBSD 上的 `block_ip` 和 Linux 一樣：`SSH_CLIENT` 裡的位址照原樣比對（沒有正規化）；SSH 連線只認 22 埠（sshd 改用其他埠時不受保護）；讀完連線表到寫入規則之間新建的連線不受保護。這幾個平台之後一起修。
- `python-xxe-lxml-default-parser` 對 `XMLParser(resolve_entities=x)` 一律不報，不論 `x` 是什麼：名稱或參數在執行時是 `True`（`def load(p, resolve=True)`）也不報，而 `python-xxe-parser-entities` 只報呼叫裡寫死的 `True`。
- `python-xxe-lxml-default-parser` 會報用別的名稱 import 的 `lxml.html`（`from lxml import html as lhtml` 再寫 `lhtml.fromstring(s)`），以及按位置傳入、帶了選項的 HTML parser（`etree.fromstring(s, etree.HTMLParser(encoding='utf-8'))`）。不報 `etree.iterparse(f)`、`from lxml.etree import fromstring` 之後直接呼叫的 `fromstring(s)`，以及 `parse(src, parser=None)`（等於預設 parser）。由直接寫出的字串轉成的文件（`'<a/>'.encode()`）照報；`XMLParser(load_dtd=True)` 在 `python-xxe-parser-entities` 回報的那一行會再多報一筆。
- `python-xxe-lxml-default-parser` 幾種少見的寫法：先存進變數再按位置傳入的 `lxml.html` HTML parser（`p = lxml.html.HTMLParser()` 再寫 `etree.parse(f, p)`）和 `html5parser.fromstring(s)` 仍然會報；`lxml.html.etree.parse(f)` 不報，但它用的其實是 XML parser。
- Windows 上的 `block_ip` 會檢查 Windows 防火牆有開、群組原則沒有不讀本機規則；MDM（Intune）設定的防火牆政策沒有檢查，在這種政策下封鎖規則可能沒有效果。
- Windows 上的攻擊偵測不讀錯誤紀錄，所以那裡的嘗試都沒有錯誤紀錄可以證明；IIS 的集中紀錄（所有站台寫在同一個檔案）和 IIS、NCSA、自訂格式都還不讀（用這些格式的站台會列為沒有讀）。IIS 記下的路徑（`cs-uri-stem`）是解析過的：`/a/../b` 和路徑裡編碼過的斜線、點，都記成解析後的路徑，所以 IIS 上看不到路徑裡的穿越和編碼手法（查詢字串照原樣記錄，讀法和 Linux 相同）。一行在 16 KiB 處被截斷、而且截在用戶端位址之前（查詢字串很長）時，整行算沒有解析，不會讀。IIS 上能到 L3 的嘗試比 Linux 少（沒有錯誤紀錄可以證明），所以那裡的自動事件調查也會比較少；需要的證據相同。IIS 紀錄上方的資料夾如果是指到其他磁碟的 junction，只檢查它本身，不檢查它目標的上層資料夾。
- Windows 上的 `block_ip` 不讀 WinRM 的相容 listener（設了 `EnableCompatibilityHttpListener` 或 `EnableCompatibilityHttpsListener` 時的 80、443）：經由它的連線不受保護。WinRM listener 設在 443 時，所有連到這台伺服器 HTTPS 的用戶端都受保護，所以那裡的攻擊位址封不到。
- 同時執行兩個 `shentu setup` 時，一個可能刪掉另一個還沒改名的新檔，那一個就會停下並回報錯誤（不會寫入其他內容）。
- stdin 是管線時，`shentu setup` 會照常讀取金鑰：經由 `ssh -T`（伺服器上不配 pty）執行時，你這端的程式可能會在輸入時顯示金鑰。請改用 `ssh -t` 或 `SHENTU_API_KEY`。
- Windows 上，setup 會立刻重新啟動執行中的 `Shentu` 服務，巡邏進行到一半也一樣：這一輪的進度不會存下來，下一輪可能再送一次同樣的告警。
- Windows 上的 `shentu setup` 不會安裝 Ollama。
- Windows 上的 `block_ip`：到期工作的開始時間寫明 UTC 時差；如果到期工作沒有準時執行（例如封鎖期間改了主機的時間或時區），patrol 會在封鎖到期後的下一輪移除規則。

- 一個檔案的跨檔追蹤報到另一個檔案的發現，如果超過「每條規則每個檔案 20 筆」的上限而沒有列出，另一個檔案的那一行仍可能標上 `checked_by`（不會移到 `checked`）：上限沒列出的筆數只記在追蹤的那個檔案，沒有記到發現所在的檔案。
- PHP 有多個 namespace 的檔案：檔案裡的 use 別名一律不推斷；同一個檔案裡宣告兩次的類別名稱不追；沒有 namespace 的類別寫在這種檔案的 `namespace { }` 區塊裡時（`namespace A {} namespace { class K {} }`），用 `\K` 找不到。
- 以下寫法不追蹤：hook 名稱不是字面值（`apply_filters($name, ...)`）；註冊時直接寫 closure（`add_filter('hook', function ($v) { ... })`）；callback 放在變數裡或用 new 建立（`[$obj, 'm']`、`[new C(), 'm']`）；有 namespace 的函式名稱（`'NS\\cb'`）；`_ref_array` 的清單不是字面值或帶有 key。
- callback 寫成 `[$this, 'm']` 或 `[static::class, 'm']` 時，一律接到寫註冊的那個類別的 `m`，子類別覆寫的 `m` 不追；`[parent::class, 'm']` 則完全不追。`accepted_args` 寫成字串（`'0'`）或 `-1` 時，當成不是字面值，所有參數都傳。
- 來自 `global $c` 或沒寫型別的參數的物件，不推斷類別；沒寫型別的 public、protected 屬性，以及可能回傳其他值（`return null`）或有 `yield` 的函式也一樣。類別不確定時不追：透過 `self::make()`、`static::make()` 或函式拿到的 `new static`；`public`、`protected` 的 static 屬性，或寫入 `new static` 的 static 屬性；沒寫型別的 private 屬性有其他寫法（`return $this->c`、當參數、在 `list()`／`foreach`／`[...] =` 裡、前面有 `&`、`unset`、寫在別的物件上如 `$o->c`），或檔案裡有 `->{...}`、`->$name`，或類別有 trait、`__get`／`__set`、`foreach ($this as ...)`；singleton 用 `??` 讀取（`return self::$i ?? (self::$i = new self())`）。完整寫出命名空間的呼叫（`\App\get_c()`）不推斷類別。透過 Reflection（`ReflectionProperty::setValue`）或 `unserialize` 寫入的屬性，仍然當成檔案裡寫入的那個類別。有型別的屬性接到宣告型別的方法，子類別覆寫的方法不追。檔案裡沒有其他地方呼叫這個方法時，單獨掃這個檔案不會追進去（`C` 宣告在別的檔案時，`$c = new C(); $c->m($_GET['x'])` 也是）；完整掃描時，專案那一輪會從其他檔案追進去。
- 函式或方法只透過放在變數裡的 callable（`$cb = [$this, 'm']; call_user_func($cb, $x)`）、用 new 建立的 callable（`call_user_func([new C(), 'm'], $x)`）、從參數傳進來的 callable（`function run($cb, $x) { call_user_func($cb, $x); }`），或在函式外被指派兩種類別物件的名稱（`$c = new A(); $c = new B(); $c->m($x)`；其中一個是檔案裡某個函式自己的同名變數時也一樣）呼叫，而檔案裡沒有其他地方呼叫它時，仍然不追。
- 寫成選項的 sink（`rejectUnauthorized: false`）在寫法相同的三元運算式（`a ? rejectUnauthorized : false`）也會報。
- `when_at = "top"` 不認用 `**` 傳進呼叫的字面值（`**{'verify': False}`），也不認 PHP 的 `array(...)`（`[...]` 會認）；用 `|` 串起來的 flag 只認第一個（`LIBXML_DTDLOAD | LIBXML_NOENT`）。
- 片段 sink 照寫法比對：加引號的 key（`'rejectUnauthorized': false`）和中括號寫法（`process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = '0'`）不會報。
- `receiver_from`（method sink 和片段 sink 都一樣）不追用中括號寫的接收者（`a[b] = requests.Session()`）、有型別註記的指派（`s: requests.Session = ...`）和 `:=`。名稱只要指派過那個類別的物件，之後改指派成別的值仍然算。
- PHP 透過屬性呼叫（`$this->c->m()`）時，這幾種情況不追：屬性宣告在上層類別或 trait 裡、型別是 union 或 intersection（`A|B`、`A&B`）、類別只寫在註解裡（`/** @var C */`）或用 `use` 的別名（`use X\C as K; private K $c;`）、類別本身沒有 `m`（只有上層類別有），以及掃描的檔案呼叫到另一個檔案的方法，而呼叫寫在那個方法裡。類別裡用 `new class` 寫的類別，用 `$this->c` 提到的屬性也不追（那個 `$this` 是 `new class` 的物件）；一個檔案有多個 namespace 時，沒有完整寫出（`\X\C`），或去掉 namespace 後的名稱在檔案裡宣告兩次的類別也不追。之前這幾種情況可能接到錯的類別的方法。
- MCP：放在表或類別裡的工具，不論有沒有請求會呼叫到，都會當成工具讀（server 沒有列出的工具也算），而且只限 JavaScript 和 TypeScript：Python 只支援 FastMCP 的 decorator 和 `@server.call_tool()`；TypeScript 工具的參數用 zod 宣告成數字、`boolean` 或 `enum`（`z.number()`、`z.enum([...])`）時仍然算輸入；Python 參數註記成 `Optional[Color]`、`Color | None` 或別的檔案的 enum 時仍然算輸入，enum 的名稱在檔案裡也被另一個類別使用或從別處 import 時也一樣；檔案裡要出現 `McpServer`、`CallToolRequestSchema`、`FastMCP` 或 `mcp`（`from mcp ...`），它的工具才會被讀到。
- JavaScript 的 schema 檢查：排除的解析器只看接收者的名稱，所以用別的寫法呼叫（`globalThis.JSON.parse(x)`、換了名稱 import 的解析器）時，結果傳進函式仍算輸入，`contentType.parse(req).type` 也算輸入；`JSON.parse` 和 `querystring.parse` 的結果傳進函式時照舊不追。
- MCP 工具宣告還讀不到的寫法：handler 是從別的檔案 import 的函式（`handler: runLog`，`runLog` 是 import 進來的），或寫成成員、bind 過的函式（`impl.fn`、`fn.bind(this)`）；`inputSchema` 或 `run` 寫在被繼承的類別、class expression，以及在建構子參數裡宣告的 `inputSchema`。用了 SDK 的專案裡，有 `name`、schema 和 `handler` 但不是 MCP 工具的物件（CLI 指令表、job 表）也會當成工具；只有測試檔、`.d.ts` 或屬性名稱提到 `McpServer`，也會讓整個專案算成用了 SDK。
- JavaScript 從路徑解構、欄位帶輸入的情況，以下寫法還不會追：`...rest`、computed key 或字串 key（`{ ["arguments"]: a }`、`{ "arguments": a }`）、不帶宣告的指派（`({ arguments: a } = request.params)`）、`request.params ?? {}`，以及先取出上一層物件再讀欄位（`const { params } = request`、`const p = request.params`，之後讀 `.arguments`）：這些名稱什麼都拿不到。路由 handler 和註冊它的呼叫不在同一個檔案時不會讀（Express 也一樣）。
- Flask 和 Django：參數註記成 `int` 時被當成框架檢查過而排除，但這兩個框架傳進來的是原始字串。
- Python：SQLAlchemy 的 `text(` 只寫名稱時，沒有 import SQLAlchemy 的檔案也會比對；檔案自己定義了 `text` 函式，同時 import 這個名稱、寫了 `from m import *`，或在呼叫讀得到的地方用其他方式綁定這個名稱時也會比對，定義寫在後面也一樣（不看寫的先後）。class 屬性 `text` 整個檔案都算；寫在區塊裡的（`if`、JavaScript 的 `{ let exec }`）則整個所在函式都算。
- JavaScript：直接寫在 `}` 後面的正規表示式（`/{/.test(s)`）會被當成除號，裡面沒有成對的大括號可能讓函式的範圍一路算到後面的最上層程式碼；寫在那裡的綁定（`var exec = cp.exec`）會被當成那個函式自己的，前面只寫名稱的 sink 呼叫就不會回報。
- JavaScript：用 regex 的 replace 只留下安全字元（`s.replace(/[^a-z0-9-]/gi, '')`）不算清理，之後到達的路徑等 sink 仍然會報。
- 工具本來就是要讀寫模型指定的檔案和網址的 MCP server（例如檔案管理、抓取網址的工具），這些讀寫也會被報出來；這些報告屬於設計如此，不是 server 的漏洞。
- 放在表或類別裡宣告的 JavaScript MCP 工具，handler 參數叫 `request` 或 `req` 時，仍然也被當成 HTTP 請求：工具參數對所有規則都算輸入，包括路徑和抓取網址的規則。HTTP 路由也能用同樣的寫法宣告（Fastify 的 `route({ name, url, schema, handler })`），它的請求必須照樣算輸入。
- Windows：經由同一台主機上的 RDP 閘道或轉送程式連進來的 RDP，登入失敗可能記成 loopback 位址。這些會算進報告的次數，但不會依來源告警，因為事件裡沒有真正的位址。
- PHP（WordPress）：從請求存進 option、transient 或 user、post、term、comment meta 的值
  （`update_option('k', $_POST['k'])`），在專案任何檔案用同一個字面 key 讀回時（`get_option('k')`）再次算作輸入；
  這類 finding 會列出值是從哪裡寫入的。寫入時如果值已經過該規則的 sanitizer、轉型或數字函式，或經過字元白名單
  （`preg_replace('/[^#0-9A-F]/', '', ...)`）而且白名單排除了該規則 sink 需要的字元，就不算存入輸入。讀取的檔案
  如果能把留下的字元解碼成其他字元（`hex2bin`、`html_entity_decode` 等），白名單就不算數。執行時才決定的 key、
  自訂資料表或 SQL 欄位不配對。

## v0.5.9 — 2026-11-30

- PHP：在 `crlf` 規則裡，把兩種換行字元都拿掉的呼叫，結果在這類規則的 sink 不再算輸入，前提是之後只經過指派、串接、放進 `"..."` 字串，而且是函式裡一般的變數（不是物件的屬性），不會被 reference（`&`）、`extract()` 或 `global` 改寫（經過任何函式，包含 `implode()` 和 `urldecode` 這類解碼函式，就再次算輸入）：`str_replace` 或 `str_ireplace` 的 search 清單是字面值，裡面有 `"\r"` 和 `"\n"`（位置不限，也可以和其他字串放在一起），而且每個 replacement 都是不含這兩個字元的字面值；`strtr` 的 key 和 value 都是字面值，或者 `from`、`to` 都是字面值，條件相同；`preg_replace` 用單一的字面值 pattern 拿掉每個 `\r` 和 `\n`，沒有 `e` modifier，replacement 是字面值，也沒有 limit。只認這幾種寫明的寫法，而且只對這一類規則有效；只拿掉其中一種、單引號的 `'\r'`、heredoc，或任何不是字面值的寫法，輸入仍然照報；檔案有 namespace 宣告時沒有加 `\` 的 `str_replace(`，或有 `use function` 指到這個名稱時，也照報。
- PHP：在 `crlf` 規則裡，拿掉換行字元的值放進 `"..."` 字串（`"KEY={$v}"`、`"KEY=$v"`），或用 `.=` 接上去，仍然算沒有換行字元，和串接一樣；但字串裡每一段帶輸入的部分都要拿掉換行字元才算，所以 `"{$clean}\r\n{$_GET['x']}"` 和 `$h = $clean; $h .= $_GET['x'];` 照報。放進字串的是物件的屬性（`{$this->v}`）時，和以前一樣照報。
- PHP：key 全是字面值的 array（`['db.host' => $_POST['h']]`）傳給函式，或傳給子類別無法覆寫的方法時（private 或 final 方法、final 類別裡的 `$this->m($u)`，以及沒有繼承任何類別時的 `self::m($u)`；寫在 closure 或 arrow function 裡的呼叫不算，因為 closure 的 `$this` 和 scope 可以被換掉），key 仍然算字面值：在被呼叫的函式裡對參數跑 `foreach`，取到的 key 不算輸入，和呼叫端一樣；值仍然算輸入。只有在呼叫端看得到這個 array 的每一次寫入時才成立（沒有 `extract()`、沒有在這之前以 reference（`&`）傳進別的函式、沒有 `global`）。另外，函式自己的參數不再被當成 global scope 的變數。
- 呼叫的值現在是呼叫的回傳值。從 v0.2.5 起，引擎在呼叫之後讀的是被呼叫函式名稱裡存的值，所以指定給名稱的 arrow 或函式運算式，或是解構 `require` 取得的函式，回傳的輸入會被漏掉（`const get = (r) => r.query.x; res.send(get(req))`）。現在所有語言的這類 finding 都會照報。
- 從整個 import 進來的模組取出的函式，現在和透過 import 的呼叫一樣，會跨進那個模組追蹤：例如先寫 `const utils = require('./utils')`，再寫 `const headerOf = utils.headerOf`、`const { headerOf } = utils`（包括改名），或 `const headerOf = require('./utils').headerOf`。只在檔案不可能把這個名稱改成指向別的函式或值時才這樣做：名稱是模組最上層的 `const`、檔案只呼叫它，而且檔案只提到這個模組一次、只讀取它。其他情況照舊，不追蹤這個呼叫。
- 程式碼把 sanitizer 的名稱改成指向別的函式或物件時，輸入不會再被當成已經處理過：例如本地的 `def secure_filename(x): return x`、`const path = { basename: (x) => x }`、PHP namespace 自己的 `function basename($x)`、`from os.path import normpath as secure_filename`、同名的參數，或 `use function` 指到別的函式。同一個檔案裡這樣寫會照報，在專案裡任何檔案這樣寫也會照報。專案自己同名的函式，如果是透過模組呼叫真正的 sanitizer（`def secure_filename(x): return werkzeug.utils.secure_filename(x)`），輸入仍然算已經處理過；透過這個 sanitizer 已知的來源模組（`werkzeug.utils`、`html`、`markupsafe`、`os.path`）直接呼叫也一樣，以前這種寫法會報；透過其他模組（`re.escape`、`urllib.parse.quote`）呼叫，輸入仍然照報。
- app_code_audit 新增跨檔檢查標註（cross-file check annotation）：逐檔讀到的 finding，如果跨檔追蹤呼叫後，流到這一行的輸入是在另一個檔案的 sanitizer 或檢查停下的（例如拒絕 `..` 和絕對路徑的路徑 helper、Tornado base class 的 `self.sanitize_next_url()`），就加上 `checked_by`。這筆 finding 照樣列出、照樣送出通知，嚴重度不變；`checked_by` 寫出那個 sanitizer 或檢查的檔案、行號和種類，說明文字是「跨檔看到檢查，請確認」；同一個檔案裡，這種 finding 排在同嚴重度的其他 finding 之後。不會因此拿掉任何 finding。v0.5.8 的已知問題「檢查寫在另一個檔案時仍然會回報」仍然存在：現在會標註，但仍然列出。sanitizer 的名稱或它所屬的物件，在那個檔案裡只要出現在呼叫和單純的 import 以外的地方，或者專案裡有檔案把它當成成員改寫（例如 `String.prototype.startsWith = ...`），就不會標註；有其他檔案的 flow 沒經過檢查就到達的那一行也不標註；只要有檔案的跨檔呼叫沒有追完，這次稽核就完全不標註。cvebench 的 `-scanpath product` 也用同樣的方式標註，並另外統計「fix 位置的 finding 全部帶 `checked_by` 的 fixed FP」；fixed FP 本身的數字照算。
- PHP：`extract()` 帶 `EXTR_SKIP` 時，已經定義的變數會保留原值。函式的參數，以及 closure 裡用 `use (...)` 帶進來的變數（外層沒設過時是 null），都算已經定義，所以 `extract($atts, EXTR_SKIP)` 不會再把這些變數當成輸入。Code Snippets 3.9.2 對 CVE-2025-13035 的修正（closure 裡 extract shortcode 的屬性，再 include 它帶進來的路徑）不再被報，3.9.1 仍然會報。`EXTR_IF_EXISTS` 會照 PHP 的行為覆寫帶進來的變數，所以照報。
- cvebench：`github` 案例（原始碼取自 git tag）除了 TypeScript，現在也可以是 JavaScript 或 Python，用 `lang` 寫明是哪一種（`ts`、`js` 或 `python`，要和修正檔案的語言相同；`.jsx` 檔案算 `js`，和 `.tsx` 算 `ts` 一樣）。沒寫 `lang` 的 `github` 案例當成 `ts`，和以前一樣，所以原來的案例讀取和計分都不變。
- 規則：新增 `verify-off` 類別（CWE-347），對應沒有檢查簽章的 token，共兩條規則：
  - `python-verify-off-jwt-unverified`：PyJWT 的 `jwt.decode` 帶 `"verify_signature": False` 或 `verify=False`，以及 python-jose 的 `jwt.get_unverified_claims`。用金鑰解碼、只讀未驗證的 header，或只關掉其他檢查，都不回報；經過 import 別名（`import jwt as pyjwt`）的解碼目前也還讀不到。
  - `js-verify-off-alg-from-token`：jsonwebtoken 的 `jwt.verify` 的 `algorithms`，取自它正在檢查的那個 token 的 header（用 `jwt.decode` 讀出），token 因此可以自己指定 `none`。`algorithms` 寫死的不回報。
  - 兩條都是 `info` 等級。新增 4 個 bench 案例：OpenLearnX（CVE-2026-44720）、tugtainer（CVE-2026-87004）、SQLBot（CVE-2025-15598，目前還抓不到：修正的位置離解碼那一行超過 10 行，超出 bench 比對的範圍），以及 parse-server（CVE-2026-27804，不再列為 known gap）。
- 規則：新增 `crlf` 類別（CWE-93、CWE-77），對應寫進以行為單位的格式裡的換行字元，共兩條 PHP 規則，在量測之前都是 `info` 等級：
  - `php-crlf-mail-header`：請求的輸入（包含 `Host` header）放進 `mail()` 或 `wp_mail()` 的額外 header（第 4 個參數）。
  - `php-crlf-env-write`：請求的輸入出現在 `file_put_contents` 寫進 `.env` 檔案的內容裡。
  - 先拿掉換行字元的值不回報，條件見上面換行字元那一項。新增 3 個 bench 案例：Serendipity（CVE-2026-39971）和 ci4ms（CVE-2026-39394），以及 Element Pack Addons for Elementor（CVE-2026-0673），都抓得到。第三個是規則完成之後，用原本的案例量測時找到的，規則沒有為它調整。
- PHP：輸入在被呼叫的函式裡經過 array 函式（`array_merge`、`array_values`、`array_slice`、`array_keys`、`array_flip`、`array_combine`、`array_unique`、`array_reverse`、`array_chunk`、`array_column`、`array_replace`、`array_fill_keys`，以及 `array_diff`、`array_intersect` 的第一個參數）時，現在會繼續追蹤，和在讀取輸入的函式本身裡一樣：`g($_POST)` 呼叫 `function g($u) { foreach (array_flip($u) as $k => $v)`，再把 `$k` 放進信件 header，會照報。函式自己讀取輸入、再經過這些函式回傳時也一樣，但只限輸入在值或 key 裡；輸入只在位移、長度、flag、比對的值或欄位名稱時，和以前一樣不報。`parse_str($q, $out)` 現在會把 `$q` 的輸入放進 `$out`，欄位和 key 都算，`%0d%0a` 解碼出的換行也算；只有一個參數的寫法和以前一樣不追蹤。
- PHP：寫出來就立刻呼叫的 closure，現在在 PHP 語法可以接運算式的每一個關鍵字後面都會追蹤（依據 php-src 的 `zend_language_parser.y`）：`clone`、`yield from`，加上原有的 `return`、`echo`、`print`、`throw`、`yield`、`include`/`require` 和 `and`/`or`/`xor`，不分大小寫。以關鍵字命名的 method 或 static（`$o->return(...)(...)`、`$o->do(...)`、`Foo::clone(...)`）是呼叫它本身，不再被當成這種 closure 照報；同名的函式也一樣不算。
- app_code_audit 的跨檔檢查標註（`checked_by`），不再透過「專案裡其他檔案可能改寫其成員」的 member alias（`const f = b.f`）給出：例如用模組的任何一種 specifier 寫 `require('./b').f = ...`、透過指向它的 handle 寫入、用任何指派運算子、當成解構的目標或用計算出來的 key 寫入、寫在可能就是它的物件上，或模組物件被用在讀取或呼叫成員以外的地方（傳給 `Object.assign`、`Object.defineProperty` 或任何函式）。finding 和以前一樣照報。寫在別的模組上，或寫在檔案自己的 `exports` 上，仍保留標註。
- PHP：`unset($p)` 之後 `$p` 就不存在了，所以之後的 `extract(..., EXTR_SKIP)` 會用 array 的值設定它，`EXTR_PREFIX_SAME` 也一樣（這時沒有同名的變數），這樣帶進來的輸入照報：參數、method 或 closure 的 `use` 變數、函式自己的變數都一樣，只在某個分支 unset 也算。`$p = null` 仍算已定義，`unset()` 之後重新指派也算；`extract()` 的其他 flag 和以前一樣。
- PHP：XSS 輸出規則（`php-xss-echo-html`、`php-xss-echo-attribute`、`php-xss-echo-url`）裡，escape 函式的名稱可能指向別的函式時，輸入不會再被當成已經處理過，和其他規則一樣：在宣告了 namespace 的檔案裡，專案在某個 namespace 定義了同名函式，或用 `use function` 引入了別的函式時，前面沒有 `\` 的 `esc_html(`、`esc_attr(`、`esc_url(` 這類 escape 函式照報。`\esc_html(` 指的就是 WordPress 的函式；沒有 namespace 的檔案裡，同名的函式就是 WordPress 自己的，都和以前一樣。
- Python：檔案裡有空字串（`''`、`b''`）時，透過模組呼叫的 sanitizer（`import werkzeug.utils` 之後的 `werkzeug.utils.secure_filename(x)`）不會再失效。原因是檢查模組名稱有沒有被改綁定時，任何空字串都被當成那個名稱。模組名稱真的被改綁定時（`werkzeug = fake`、`import evil as werkzeug`），仍然不算 sanitizer。
- Python：規則寫成帶模組名稱的 sanitizer（`html.escape(`、`markupsafe.escape(`、`os.path.basename(`、`tornado.escape.xhtml_escape(`），以及輸出類規則這樣判斷的 escape 函式，現在只有在呼叫的確實是檔案從專案外 import 的那個模組時才算：例如 `import html`、`import os` 或 `from os import path` 之後的 `path.basename(x)`、`from urllib import parse` 之後的 `parse.quote(x)`。專案自己的 `html.py`、`import re as html`、`import html.parser as html`、`html = re`、名為 `html` 的參數、函式被改寫（`markupsafe.escape = ...`、`setattr`）、同一個名稱從兩個不同的模組 import，或完全沒有 import，輸入都照報；物件的方法（`self.escape(x)`）也照報。用別的名稱 import 的模組（`import markupsafe as m`）和以前一樣照報。

### 已知問題

- 存在變數裡的 sanitizer（`const clean = escapeHtml; res.send(clean(req.query.x))`）不再算已經處理過；名稱先存了輸入、之後再指定成不含輸入的函式（`let f = <source>; f = () => ...`），兩者會被當成同一個：輸入照報。
- 從另一個檔案 import 的函式（解構的 `require` 也一樣），呼叫結果會帶著參數的 taint，不讀函式本體，所以 helper 就算檢查或改寫了輸入，也會多報。解構的 `require` 現在和 `h.pick(x)` 用同一套處理。受影響的修正版會從不報變成仍報，而且因為看不到跨檔的檢查，不會帶 `checked_by`。
- JavaScript 和 Python 的 `checked_by` 標註，有可能指向某個函式在被重新綁定之前的 sanitizer 或檢查（例如在另一個檔案重新綁定，或是跨多行的 decorator），因為這類寫法稽核讀不出來。這筆 finding 仍然會列出，標註也會請你確認。
- 掃描框架本身的原始碼時，從專案內模組 import 的 sanitizer 或檢查會被當成名稱已經改成指向別的函式（engine-sanitizer-shadowing），例如 `url_has_allowed_host_and_scheme` 這類 `if` 檢查不再停住輸入，finding 會多報；`safe_join` 也在部分呼叫路徑上多報。一般應用程式從安裝的套件 import 時不受影響。
- 專案裡有和 sanitizer 的 import 來源套件同名的檔案時（例如專案有 `util/flask.py`，程式寫的是 `from flask import url_for`），這個 sanitizer 會被當成名稱已經改成指向別的函式（engine-sanitizer-shadowing），它原本會停住的輸入照報。透過模組呼叫的 sanitizer 也一樣（專案有 `util/html.py`，程式寫 `import html` 再呼叫 `html.escape(x)`）。
- Python 的同一個檔案裡，只要有和 sanitizer 同名的成員（例如 `n = cfg.secure_filename`），不論是讀取還是寫入，這個 sanitizer 都會被當成名稱已經改成指向別的函式（engine-sanitizer-shadowing），它原本會停住的輸入照報。
- CVE-2026-39971 的修正版 Serendipity 2.6.0 仍然會被回報（`php-crlf-mail-header`）：它的 header 先拿掉了換行字元，但之後以 reference（`&`）傳進外掛的 hook，再用 `implode()` 接起來，這兩者都會讓值再次算輸入。
- CVE-2026-39394 的修正版 ci4ms 0.31.4.0 仍然會被回報（`php-crlf-env-write`）：值先拿掉了換行字元，但之後經過 `preg_replace` 才寫進檔案，經過任何函式都會讓值再次算輸入。
- CVE-2026-0673 的修正版 Element Pack Addons for Elementor 8.3.16 仍然會被回報（`php-crlf-mail-header`），原因有三個，每一個單獨存在都會讓它被回報：檔案有 namespace 宣告，所以沒有加 `\` 的 `str_replace(` 不會被當成拿掉換行字元，見上面換行字元那一項；header 先組在變數裡、再傳給 `wp_mail` 時，標記沒有保留，因為引擎不知道 `wp_mail` 不會改寫參數（傳給 `mail`，或直接放在參數裡，就會保留）；header 裡的 email 只在條件裡用 `is_email` 檢查（這裡是設定一個表示錯誤的變數）：任何形式的條件都不算檢查（`if (!is_email($m)) { return; }` 也一樣），只有把 `is_email` 的回傳值當成新的值來用，才算。
- PHP：`parse_str($q, $out)` 取出的欄位，之後在專案自己的 helper 裡被處理過時，仍然照報：例如 helper 組 query string 時對每個值做 `urlencode`、query builder 的 method 裡用 `esc_sql`，或表名先對照實際存在的資料表。引擎讀不出這類 helper 內部的處理。
- JavaScript 和 PHP 的 XSS 輸出規則：綁定到 escape 函式的名稱不算 escape 函式（`const esc = require("escape-html")`、`const enc = require("he").encode`、`const esc = escapeHtml.bind(null)`、PHP 的 `$esc = 'htmlspecialchars';`），輸入照報。
- PHP：`case` 後面的運算式不會被讀取（parser 會直接跳過），所以在那裡立刻呼叫的 closure，或其中的 sink，都不會照報。
- PHP：在宣告了 namespace 的檔案裡，如果這個檔案有同名的 class method，或專案裡別的檔案在別的 namespace（或沒有 namespace）定義了同名函式，`esc_html(` 這類 escape 函式就不算數，輸入照報。
- Python：檔案在 `from markupsafe import Markup` 之後呼叫了 `Markup(...)` 時，`Markup.escape(x)` 在這個檔案裡不算 escape 函式（這個呼叫被當成名稱已經改成指向別的函式），輸入照報。
- `python-verify-off-jwt-unverified`：token 先不檢查簽章就 decode，之後程式再用提供者的金鑰驗證，仍然照報；`verify_signature` 關閉的 decode，只要設定沒有打開驗證就會執行，也照報。規則只讀 decode 本身，不讀之後的程式，也不讀它外面的條件。v0.5.9 的發版量測有 2 行是這樣。
- PHP：AJAX handler 把輸入原樣寫回回應時，即使 handler 一開始就透過 helper method 檢查了使用者的權限和請求的 nonce（`$this->verify()` 裡呼叫 `current_user_can()` 和 `check_ajax_referer()`），只剩使用者自己送出的請求，這個輸入仍然照報。v0.5.9 的發版量測有 1 行是這樣。
- `php-crlf-mail-header` 對一些 `wp_mail()` 呼叫仍然照報：header 本身不帶輸入，但和收件人這類輸入放在同一個 array 裡（`''` 也一樣，不論有沒有經過 `apply_filters()`），規則把整個 array 當成輸入。v0.5.9 的發版量測有 4 行是這樣，在一個外掛和 WordPress 本身；另外 2 行來自 v0.5.6 的已知問題：從資料庫讀回的值，查詢帶了輸入就算輸入。

## v0.5.8 — 2026-11-29

- 新增 `reference` 等級，給只看呼叫寫法、不看輸入的規則用（只有 `sources = []` 的規則可以用）。app_code_audit 和聊天會把這類發現排在其他發現之後，另外標示出來；每日報告只用一行寫出筆數。這類發現不會主動送出通知，也不交給攻擊偵測。`info` 和 `alert` 兩個等級不變。
- 用 `apt-mark hold` 鎖住的 Debian 或 Ubuntu 套件（dpkg 狀態 `hi`），以及標成要移除、但還裝著的套件（`ri`、`pi`），現在和已安裝的套件一樣會被檢查。以前套件清單只收 dpkg 的 `ii`，所以鎖住的套件不會被檢查，也不會被列出來（v0.5.7 的已知問題）。已經放到磁碟上、但沒有完整安裝的套件，會讓套件清單標成部分（partial），並在那裡寫出名稱和狀態（最多 20 個，其餘只寫數量）。檔案都已解開的套件（unpacked、half-configured、triggers awaited、triggers pending）會照 dpkg 記錄的版本檢查。half-installed 或狀態讀不懂的套件不檢查，會連同狀態列在 `packages_not_checked`，排在只剩設定檔的套件（config-files，只會被列出來）前面。最多列 20 個，其餘的數量寫在 `packages_not_checked_more`。工具說明也寫了這兩個欄位。
- block_ip 讀伺服器的 DNS 伺服器和預設閘道（`/etc/resolv.conf`、systemd-resolved 的那一份、`/proc/net/route`、`/proc/net/ipv6_route`）時，和它檢查的 SSH 連線一樣改經主機來源讀取：replay 或其他主機的盤點，不會拿跑檢查的這台機器來回答。這幾個檔案有在、但讀不到時，現在會拒絕封鎖（`state_error`）；以前讀不到也照樣往下做，把清單當成空的，所以閘道或 DNS 伺服器可能被封鎖。檔案不存在（沒有 systemd-resolved、沒有 IPv6）仍然只是沒有這一項。
- app_code_audit、app_vulns（lock 檔和 site-packages）以及 WordPress 外掛清單，現在讀的是主機來源裡的檔案，和一開始用到的 web root 一樣：replay 或其他主機的盤點，不會拿跑檢查的這台機器來回答。symlink 仍然不跟隨，檔案只在還是掃描時看到的那一個時才讀，上限也都相同。web root 或 app 路徑有在、但讀不到時（沒有權限，或 replay 裡沒有它），現在會列在稽核的 `not_checked`；以前會當成空的資料夾稽核過去。用這一版之前錄的 fixture 做 replay 時，這些路徑都會說讀不到，不會說成不存在。
- package_vulns 會讀完 OSV 回答的每一頁：OSV 一次查詢最多給 1000 筆公告，並寫明下一頁；以前只讀第一頁，所以 kernel 的清單停在 1000 筆（在 Ubuntu 24.04 上，比另一套掃描工具少了 383 個 CVE）。一個套件超過 10 頁時，其餘的會寫在 `partial`，不會默默截斷。
- Ubuntu 上的 package_vulns：一則 USN 會包括它修正的每一個版本，它的 alias 會列出只有其他版本才有的 CVE（USN-7980-1 列了 CVE-2025-11187，OSV 只把它列在 25.10 和 26.04，不在 24.04）。現在一則 USN 只算 OSV 對這個套件、在主機這個版本上也列出的 CVE，所以其他版本的 CVE 不會再在這台主機上標成正在被利用（KEV），也不會算進弱點面；第三方 PHP 或 nginx 和 php.net、nginx.org 的公告比對時，也不會被當成 OSV 已經列出的 CVE。一則 USN 所屬的套件如果沒有任何以 CVE 命名的公告可以判斷版本，這則 USN 會算進 `kev_unchecked` 並寫出名稱，不會沒有說明就不算。
- Windows：Shentu 自己不跟隨 link 開啟的檔案（派遣紀錄、AI 預算預留檔、自動事件和稽核的鎖），現在都用同一個 handle 檢查和使用，這個 handle 開啟時不跟隨 symlink 或 junction。以前是先看檔案，再用名稱開啟，然後用一種在 Windows 上分不出來的方式比對兩者：中間被換成 link 的檔案，會經由那個 link 被開啟。去重的檔案（Windows Server 的 Data Deduplication）照常開啟；其他種類的 reparse point 會寫出原因，不會開啟。
- Windows：site_profile、程序、開著的連接埠、帳號、SSH 這幾個工具，log_search，以及 Python 的 site-packages 檢查，現在和 macOS 的一樣，依主機來源讀到的是不是 Windows 來判斷，不看跑檢查的這台機器。replay Windows 主機的讀取，或從另一台機器檢查 Windows 主機，不會再得到 Linux 的答案；site-packages 也會比對 Windows venv 的 `RECORD` 路徑（和 Windows 一樣不分大小寫，舊版 pip 寫的 `\` 也認得），套件 `RECORD` 裡列出的 `.pth` 不會再被當成來路不明。Windows 主機上看得到 Apache 時（有 `httpd.exe` 的程序或服務、`C:\Apache24\conf\httpd.conf` 或 `C:\xampp\apache`），site_profile 的 `risks` 裡會多一筆 unchecked：`unchecked:notyet:apache:windows`，表示那裡的 Apache 還沒有檢查，所以不會判斷 CVE-2026-119618（HTTP/2）。每日報告把它列在「這一版還沒有檢查的元件」這一段，不放在缺少權限那一段。
- `app_vulns` 和每日巡檢會檢查 Docker image 裡的 Python 套件，用 PyPI 比對 OSV，並標出 CISA KEV。套件是從磁碟上 Docker 的 overlay2 image 庫讀出來的，不會啟動容器，也不會問 Docker daemon。每個有 tag 的 image，照 overlayfs 的方式把各層依序合在一起：同一個檔案以上層的為準；刪除的標記只刪掉同一個資料夾裡的同名檔案；不透明的資料夾會讓下層在它裡面的檔案都看不到。之前 image 裡的套件完全不會被檢查。image 庫存在但讀不到時（不是 root、有檔案讀不到、超過 50 個 image、200 層或 200,000 個檔案的上限），會在報告裡寫成沒有檢查，日報裡這些說明各自一行；這台沒有 Docker image 庫時會另外說明。image 庫的資料夾是 symlink 時不會跟過去；巡檢中止時，還沒讀的 image 會寫明沒有檢查。放在 containerd 存放區的 image（新版 Docker 預設放在這裡：`/var/lib/containerd`，或 `daemon.json` 開了 `containerd-snapshotter`），這版不會讀，`partial` 會寫明沒有檢查，不會說成沒有 image；日報會把它列在「這一版還沒有檢查的元件」。只有讀的是這台機器本身時才讀 image 庫：replay 會寫明 image 沒有檢查。image 裡的 `.pth` 一律不會被當成工具自己的。
- package_vulns 不指定套件時，結果會分開列出：確定已經有修補的有幾筆（`fix_available`，每個套件也有），沒有確認的有幾筆（`fix_unconfirmed`）。算成有修補的情況：公告是發行版的更新公告（DSA、DLA、USN、RLSA、ALSA、SUSE-SU）或 ALAS。php.net、nginx.org 的項目也算進 `fix_available`：PHP 或 nginx 本身已經發出修正版，但你用的套件庫（例如 sury）不一定已經打包。其他的（例如 Debian 或 Ubuntu 追蹤頁上的 CVE 項目）都算未確認：這時不會逐筆去抓公告來判斷，`fix_note` 也寫明「未確認」不等於「沒有修補」。之前這兩種算在同一個數字裡；指定 `package` 時，仍然會列出每一筆的 `fixed_version`，但不列這兩個數字。
- 巡檢判斷 `sudo:nopasswd` 要不要重推時（同一個風險在重推間隔內不再推），現在也會比對規則本身，而且是每一條規則，不只是文字裡寫出的那三條：這個風險已經報過，之後不用密碼的規則多了或少了時，在重推間隔內也會再推一次；規則不變時照舊不推。升級後的第一次巡檢，已經報過的 `sudo:nopasswd` 會再推一次（重推間隔改用新的 key 記錄）。
- site_profile 在 Linux 和 macOS 上多了兩種風險。`sudo:nopasswd`（警告）：sudoers 讓人不用密碼就能執行所有指令。包括 NOPASSWD 之後的指令裡任何一個是 `ALL`（NOPASSWD 一直有效到 PASSWD 為止）、指令的 alias 是 ALL 或看不出內容、指令路徑是資料夾或路徑裡有萬用字元（`/usr/bin/`、`/usr/bin/*`，裡面包括 sh；萬用字元只在參數裡的不算）、被當成密碼遮掉的指令，或是對所有人、某個使用者或某個 runas 帳號的 `Defaults !authenticate`；不論寫在哪個 sudoers 檔，或對象是群組、ALL。唯一的例外是 cloud image 的預設使用者：寫在 `/etc/sudoers.d/90-cloud-init-users`（只認這個路徑）、對象只有 cloud-init 的 `default_user`（從 `/etc/cloud/cloud.cfg` 和 `cloud.cfg.d/*.cfg` 讀，不讀 user-data；用讀不出來的寫法設定的，例如 `{name: x}`、key 加了引號或 JSON，就當成沒有）的這種規則，是 `sudo:nopasswd:cloud-init`（資訊，只列在報告裡），文字寫明只有這個使用者限定用金鑰登入時才安全。只對部分指令設 NOPASSWD，或只對部分指令的 `Defaults!cmd !authenticate`，是 `sudo:nopasswd:some`（資訊）。每條規則都會寫出它執行什麼、以哪個帳號執行。規則會照 sudo 的方式讀過每一個 `#include`、`@include` 和 `includedir`（檔名有點或以 `~` 結尾的會跳過）。有檔案讀不到，或 sudoers 來自 sss、ldap 時，會寫成 `unchecked:sudoers`，不會當成沒有這種規則。錄製時只在 sudoers 檔裡保留 sudo 的 tag（`/etc/sudoers`、`/etc/sudoers.d/*`，以及這兩者 include 進來的檔），而且只在規則行裡、tag 後面接的是指令時才保留（`ALL=NOPASSWD: /path`、`(root) NOPASSWD: DEPLOY`、`sudoedit`、option），所以 replay 也會照原樣讀到這些規則；其他地方的密碼遮罩和之前一樣，另外 `(x) PASSWD: !<密碼>` 和 `FOO: PASSWD: ALL-<密碼>` 這兩種寫法裡的值，現在也會遮掉。`reboot:pending`（警告）：更新之後還在等重新開機，舊的 kernel 或函式庫仍在執行。Debian 和 Ubuntu 看 `/run/reboot-required`（附上它列出的套件）；其他發行版看 `/boot` 裡有沒有比執行中更新、而且是同一種的 kernel（`+debug`、UEK 和發行版自己的 kernel 分開比）。執行中的 kernel 不在 `/boot` 裡時（例如容器）不會比較。
- file_changes 和 log_search 的 hard link 檢查，現在也和其他檢查一樣，透過 host 來源讀主機：replay 或另一台主機的 survey，讀的是那台主機的檔案，不是執行檢查的這台機器；在 Windows 機器上讀 Linux 或 macOS 主機的記錄也一樣（路徑保留原本的「/」：讀資料夾、log 的 allowlist、找 site-packages、找 WordPress 外掛、app_vulns 和 app_code_audit 的 path 參數，以及稽核從上次停下的地方繼續的時候，都照那台主機的寫法處理）。host 來源的檔案資訊多了 ctime（file_changes 照舊會算進去：mtime 被改回舊時間的檔案一樣會列出）和 hard link 的數量；這些檢查只在 Unix 上做（Windows 上的檔案資訊會寫明不適用，不會是 0）。
- app_code_audit、app_vulns 找 lock file 的時候，或是找 WordPress 外掛的時候，本來要讀的檔案如果不是一般檔案（FIFO、裝置檔，或是 cloud 和 HSM 的 placeholder，例如還沒下載到磁碟上的 OneDrive 檔），現在會寫出來，不再默默跳過：稽核的 `not_checked` 和 app_vulns 的 `partial` 會算出數量，並列出前三個；外掛裡這種 `.php` 檔，在找不到外掛資訊時會列進沒有讀到的項目。link 照舊不會跟過去，也不算在內。
- 連到這台主機以外的模型時，如果連線被拒絕，Windows 上現在也會寫「connection refused」。以前在 Windows 上會寫成「connection failed」，因為 Windows 回的是 WSAECONNREFUSED。
- sudo 的 risk 文字現在用檔案、對象、執行什麼和以哪個帳號執行來寫每一條規則（例如 `/etc/sudoers.d/90-admins: %admin (every command, as root)`），不再直接引用規則那一行，所以送出的文字不會再被遮成 `[REDACTED]`。指令參數或 runas 清單裡的密碼，只要是用 `key=value` 或下面那幾種寫法，在組文字時就先遮掉，所以 survey 自己的輸出（onboard 和存下來的 profile）也不會留著。
- `hostfacts -record` 除了 facts，也會錄下 site_profile 讀到的主機內容：cloud-init 的設定（用來分辨預設使用者的 sudo 規則）、web server 的套件查詢、`/run/reboot-required`、Docker 和 Podman 的 socket。用這份錄製 replay 時，不會再少掉 `sudo:nopasswd:cloud-init`。
- 密碼的遮罩（fixture、log、交給模型的內容，以及 Windows checks 的 command line）現在也會遮掉直接寫在指令參數裡的密碼：mysql 系列程式（`mysql`、`mysqldump`、`mysqlcheck`、`mysqladmin`、`mysqlbinlog` 等，以及 `mariadb` 和它的工具，不分大小寫，也包含 `.exe`）後面的 `-p<密碼>`、用空白隔開寫在 `--password` 或 `--passwd` 後面的密碼，以及 curl、wget 的 `-u user:<密碼>` 和 `--user user:<密碼>`；寫在同一行 JSON argv 裡的也會遮（`["mysqladmin","ping","-p<密碼>"]`、`"--password", "<密碼>"`、`"-u", "user:<密碼>"`，docker inspect 和 healthcheck 就是這樣寫）。`key=value` 的寫法以前就會遮。行程的 command line（`/proc`、`ps`、Windows 的）是一個參數一個參數分開遮，所以密碼裡的 `;`、`|` 或 `&` 會跟著一起遮掉；其他文字（log、shell 的指令紀錄）裡，一個指令只算到沒有引號的 `;`、`|` 或 `&` 為止，所以後面接的 git refspec（`git push -u main:main`）或 `tar -pcf` 不會遮。`-P 3306`、`docker run -p 8080:80`、`mysqld` 和 `mariadbd` 這類 daemon 的 `-port=`、`--password-file=/path`，以及單獨一個、後面沒有值的 `-p`，都不會遮。
- 主機盤點改成直接解析指令輸出的原文，不再先遮（套件和 rpm vendor、防火牆規則、macOS 的平台、帳號、行程、listener、pf 和保護機制）：某個行程的路徑或 iptables 規則的 comment 裡有沒有結尾的私鑰標記時，後面的行程或規則不會再被一起遮掉。解析時用原文，存下來的欄位都有遮，訊息裡引用的指令錯誤文字也會先遮；nginx 和 PHP 的套件查詢照樣讀遮過的文字（那是套件管理程式的輸出）。
- 挖礦程式的檢查（Linux、macOS、Windows）改成比對行程原本的 command line：改了名字的挖礦程式，就算參數寫在一個會被整段遮掉的密碼後面（`mysql -p' -o stratum+tcp://… '`），也找得到。它的證據和交給模型的內容照樣是遮過的。
- 攻擊偵測讀 PHP 的 error log 和 journald 的訊息時，改成直接讀原文，不再先遮：請求裡被回寫到 PHP 位置前面的文字（例如沒有結尾的私鑰標記），不會再把位置一起遮掉，sink 的 error log 證據就留得住。解析出來的事件只留時間和位置，裡面的內容都不會輸出。這個證據只用 web 帳號寫不到的來源：unit 裡 root 的程序送到 journald 的訊息，而且應用程式不可能以 root 執行。error log 檔案（nginx、Apache、PHP-FPM 的）和 PHP 自己寫的訊息（由 FPM 的 worker 寫到檔案、syslog 或 stdout）一律不用，所以在 PHP-FPM 主機上，請求不會因為這些記錄升到 L3。
- 為了找套件有沒有 backport 某個 CVE 的修正（nginx、PHP、內含的函式庫），rpm 的 changelog 改成直接讀原文：某一筆裡有沒有結尾的私鑰標記時，不會再把後面的記錄一起遮掉，已經 backport 的修正也就不會再被報成還沒修。
- Windows 的 log_search 改成先遮欄位的值，再把名稱和值一起遮一次：值的第一個字是程式名稱時（`CommandLine=mysql -u root -p<密碼>`）也會遮；只把「名稱=值」一起遮的話，前面的 `=` 會讓程式名稱認不出來。遮過的值接在欄位名稱後面時，標記會保持完整（`Password=[REDACTED PRIVATE KEY]`，不會變成 `[REDACTED] PRIVATE KEY]`）。
- cloud-init 預設使用者的 sudo 規則（所有指令都不用密碼），在 sshd 讓每個使用者都能用密碼登入時，從 info 升成 warning。條件是 PasswordAuthentication 為 yes（或在已知的發行版上沒有設定、用的是 sshd 的預設值），而且所有 sshd 設定檔裡都沒有 Match 區塊（每個檔都要讀到；Include 裡有 %-token 或 ~ 時，當成可能有 Match）。沒有 sshd_config 主檔時（沒裝 sshd，或是 openSUSE 這類只有 /usr/etc/ssh 的主機），不會升級。那個使用者如果有設密碼（cloud-init 預設是鎖住的），只要試出密碼就直接是 root。survey 的 sshd facts 也會寫出是否可能有 Match 區塊會改掉設定（`match`），以及哪些設定是設定檔自己寫的（`set`）。
- Windows 的檢查改成直接讀服務的 command line、登錄檔字串和排程工作 XML 的原文，不再先遮：服務路徑、使用者的 home 路徑或排程工作說明裡有沒有結尾的私鑰標記時，不會再藏住沒加引號的服務路徑、啟動資料夾或那個排程工作。輸出的內容照樣是遮過的。
- 網站首頁：捲動時才出現的區塊（統計、開放原始碼、最新版本和河道），從中段進入頁面時（例如從連到頁內位置的連結、回到上一頁，或直接跳到中段）不再一直空白。區塊只要有任何一部分看得到就會出現；頁面一打開就看得到的區塊，以及從頁內位置打開的頁面上的每個區塊，都會立刻出現。
- PHP 規則會追蹤參數不是寫在程式裡的 array 的 `extract()`。`extract($args)`、`extract($_POST)`，或 `extract(wp_parse_args($atts, [...]))`（`$atts` 的每個 key 都會保留）之後，函式裡的每個變數都可能是那份輸入，直到再被指派為止：包括之前定義過的（樣板載入函式的 `$template_name` 會被 `extract($args)` 改寫），以及從沒指派過的（`extract($opts)` 之後的 `$team_id`）。以前一個變數都不會設定，所以 shortcode 的屬性經過這種寫法進到 `include` 或 `call_user_func()` 時不會回報（CVE-2023-6996）。`extract(shortcode_atts($defaults, $atts))` 只會設定 `$defaults` 的 key，也不會改寫 `$defaults` 本身；`EXTR_SKIP` 和 `EXTR_PREFIX_*` 不會改寫任何變數；`extract()` 設定的值，讀它的屬性（`global $wpdb` 之後的 `$wpdb->prefix`）不算輸入，讀它的索引仍然算。flag 照 PHP 的讀法：`EXTR_SKIP` 和 `EXTR_PREFIX_SAME` 不會改寫任何變數，`EXTR_IF_EXISTS` 會改寫但不建立變數，`EXTR_PREFIX_ALL` 和 `EXTR_PREFIX_IF_EXISTS` 只設定名稱以 `prefix_` 起始的變數（prefix 不是寫在程式裡時，任何這種名稱都算）。`extract()` 在 closure 外面新建的變數，closure 只透過它的 `use (...)` 看得到，它的參數是呼叫端給的值。
- PHP 規則：`preg_match($p, $s, $m)`、`preg_match_all()`、`parse_str($q, $out)` 或 `exec($c, $output)` 之後，傳進去被寫入的變數是這個呼叫設定的值，之前 `extract()` 設在那裡的值就不算了；它是否帶有 subject 的輸入，仍然不追蹤；但被寫入的變數就是 subject 本身時（`preg_match($p, $m, $m)`、`parse_str($q, $q)`），它保留原本的值。`catch (E $e)` 的變數是例外物件，不是這個名稱之前的值。
- PHP 規則：WordPress 的 `$wpdb` 存在屬性裡（`$this->wpdb = $wpdb`、`$this->db = &$wpdb`、`self::$mysqli =& $wpdb`），同一個檔案透過它查詢時（`$this->wpdb->get_results(...)`），現在就當成 `$wpdb`，所以把 request 輸入接進這種查詢會回報；以前只有 `$wpdb` 本身算 sink。這個 class（或它 use 的、同一個檔案裡的 trait）要看得到這個指派：只是屬性叫 `wpdb` 或 `db`、在別的檔案（例如上層類別的建構式）設定的，或是同一個檔案裡另一個 class 的同名屬性，都不算 `$wpdb`。
- PHP 規則：request 輸入透過 `$wpdb->prepare()` 傳給寫在反引號裡的 `%s`（這時值是欄位或資料表名稱，有編號的 `%2$s` 也一樣）時，現在會回報（`php-sqli-prepare-identifier`）：`prepare()` 把值當字串加上引號，擋不住欄位或資料表名稱。以前 `prepare()` 一律當成每個值都已處理。放在引號裡、單獨出現、在 `ORDER BY` 後面或 `LIMIT` 裡的 `%s`，以及 `%d` 和 `%i`，都不會回報。
- PHP 規則：放進 `array(...)` 再傳給別的函式的輸入，現在和 `[...]` 一樣保留下來（`edit_status(array($_REQUEST['id']))`）；以前 `array(...)` 被當成引擎不認得的呼叫，輸入不會跟進那個函式的 sink。
- Python 規則：Tornado 的 request 參數（`self.get_argument()`、`self.get_query_argument()`、`self.get_body_argument()`）傳給 `self.redirect()` 時會回報；以前轉址規則不讀這些參數，也不讀 `self.redirect()`。
- PHP 規則：PSR-7 的 request 輸入（`$request->getQueryParams()`、`->getParsedBody()`）傳給轉址回應（`new RedirectResponse($url)`）時會回報。
- PHP 規則：Symfony request 的 body（`$request->getContent()`、`$request->toArray()`）在同一個函式裡寫進 SQL 時會回報，當成 ORDER BY 欄位也會。
- PHP 規則：用 `fgetcsv()` 讀出的欄位（例如使用者上傳的 CSV 檔）沒加 `['allowed_classes' => false]` 就傳給 `unserialize()` 時會回報。
- 新的 JavaScript 規則 `js-file-upload-client-name-write`：上傳的檔案用 `fs.createWriteStream()`、`fs.writeFile()`、`fs.writeFileSync()` 或 `fs.promises.writeFile()`，以用戶端送來的名稱（multer 的 `file.originalname`）寫入時會回報。express-fileupload 的 `.name` 不在範圍內。
- route 模型可以指定註冊呼叫的 hook 名稱（`hooks`）：第一個參數必須是其中一個名稱、而且直接寫成一個字串，這個呼叫才算數；寫成變數、常數或串接字串的都不算。`path` 和 `hooks` 不能同時使用。
- PHP 規則：Elementor 傳給 `elementor/editor/after_save` callback 的第二個參數（存檔時頁面上每個區塊和 widget 的設定，contributor 以上的角色就能寫入）現在當成 request 輸入。以前從這裡的 widget 設定讀出網址再去抓取（`getimagesize()`）時，不會回報。
- cvebench 預設改用和 app_code_audit 相同的掃描方式（`-scanpath product`）：先逐檔掃描，再追蹤跨檔呼叫，兩者的結果合併。以前它直接用跨檔呼叫來判斷每條流向（`Project.Scan`，現在是 `-scanpath project`），所以檢查寫在另一個檔案時，結果會被拿掉，但 app_code_audit 仍然會顯示。規則沒有改變；bench 的修正版誤報通常會變多，數字更接近使用者實際看到的（用 v0.5.8 的案例量測，結果是少報 0）。報告最前面會寫明掃描方式和專案的上限。
- bench：比較用的基準改用和 app_code_audit 相同的掃描方式（`-scanpath product`）重新量測（cves 是 `baseline.md`，另外新增 `baseline-holdout.md`、`baseline-cves-ts.md`）；先前的基準是第一次量測，只有 59 案，逐檔掃描。
- `php-nosqli-mongo-query`，以及 CodeIgniter、Doctrine、Drupal、Joomla、Yii 的 SQL 規則：從別的檔案接過去的 method sink（`$Db->find(...)`、`->where(...)`），如果專案自己的類別有宣告同名的方法，而且 app_code_audit 讀到的內容都沒有提到那個函式庫（PHP 程式、字串、composer.json、composer.lock，以及 vendor/ 裡的套件名稱；vendor/ 的檔案本身不讀），就不再回報：那是專案自己的方法（例如 WordPress plugin 自己寫的 SQL 類別）。以前任何物件上的同名方法都算。只要有一處提到那個函式庫、專案沒有宣告這個方法，或 app_code_audit 有跳過檔案（跳過的資料夾例如 node_modules/、.git/，超過 8 層的資料夾，大於 1 MiB 或讀不到的 PHP 檔案（其他語言的檔案，例如 script，不算），超過 20,000 個檔案、掃描沒有跑完，或 composer.json、composer.lock、vendor/ 讀不到），仍然會回報；在同一個檔案裡找到的呼叫也照樣回報。
- `php-deserialization-wp-maybe-unserialize`：每條路徑上都是 array 的參數不再回報（`maybe_unserialize(array('fields' => $_POST['f']))`、用 key 寫入的 array、`explode()` 的結果），由程式自己的函式把參數原樣傳過去時也一樣：`maybe_unserialize()` 只會 unserialize 字串，array 會原樣傳回。以前 array 裡的輸入照樣算數。取出 array 裡的一個值、由它組成的字串，以及有一條路徑給的是字串，仍然會回報。程式可能用引擎看不到的方式改寫的 array 也照樣回報：最上層（不在任何函式裡）或宣告成 `global` 的變數、檔案裡有 `$$name`、`${...}` 或 `$GLOBALS`，或整個傳給 method、算出來的函式、會用 `&` 接收參數的 PHP 函式、專案沒有宣告的函式（WordPress 本身的函式只有少數已知不用 `&` 接收參數的除外），或專案裡用 `&` 接收參數的函式。物件的屬性和呼叫的回傳值一律不算 array（`$this->x`、`$o->p`、`self::$x`），用 `new` 指派了物件的變數，它的 index 也不算（ArrayAccess）；只有函式自己的變數和它的 index 才算。
- 規則的 pattern：sanitizer、source 或 sink 寫成「外層呼叫裡還有一個沒關閉的內層呼叫」（`str_replace(array("\r", "\n"`）時，現在比對的範圍是整個外層呼叫，和 `[...]` 的寫法一樣。以前只比對到內層的 `array(...)`，所以這種 sanitizer 什麼都沒清掉。目前發布的規則都沒有這種 sanitizer；`php-nosqli-mongo-query` 的 `json_decode(file_get_contents('php://input'` 這個 source 現在比對到整個 `json_decode(...)`，結果和以前一樣會回報。

- 規則：函式 sink 的 `[[args]]` 可以指定哪個參數是 handle（`handle`，要和 `receiver` 一起用）。這樣 `fwrite($fp, ...)` 只有在 `$fp` 是 `receiver` 列的函式（例如 `fsockopen()`）產生的時候才算數：直接寫在呼叫裡、同一個函式裡這次呼叫之前最近的一次指派，或者 `$this->fp` 在同一個 class 檔案裡其他地方的指派。看不出來源的 handle 不算：參數、`STDOUT`、方法的回傳值、在別的方法設定的 static 屬性、`$s[0]` 這種寫法，或 `foreach` 的變數。一個檔案的屬性指派超過 4096 筆時，這個檔案就不追（掃描會記下截斷原因 `handle-table`）。沒有規則用到時不會多做任何事；目前還沒有規則用到它。
- PHP：`foreach ($a as $k => $v)` 讀的 array，如果每個 key 都是程式碼裡寫死的（`['db.host' => $_POST['h']]`、`array('a' => ...)`、沒有寫 key 的清單，之後也只用字面值 key 寫入），`$k` 就不算輸入，只有值是輸入。以前用這種 `$k` 組出來的 header（`"X-Key: {$k}"`）或查詢片段會被報出來。下面這幾種情況，key 仍然算輸入：array 之後用計算出來的 key 寫入、整個被指派成輸入（`$a = $_POST`）、被 `extract()` 重新定義、用 reference 傳給可能改寫它的函式、有一條路徑不是字面值，或 array 字面值裡有計算出來的 key 或 spread（`...$a`）。
- PHP：寫出來就直接呼叫的 closure（`(function ($atts) use ($path) { ... })($atts)`，也包括 `static function` 和外面多包幾層括號的寫法），現在和一般的 helper 函式一樣，每個引數都會進到同一個位置的參數：從這裡傳進去的輸入到了 sink，或是在 closure 裡被 `extract()`，都會報。以前參數沒有和引數連起來，所以傳進去的值都不算輸入。由另一個 closure 回傳、再拿來呼叫的 closure（`(function () { return function ($a) { ... }; })()($x)`），目前還不會追。
- PHP：沒有帶結果 array 的 `parse_str($q)` 和 `mb_parse_str($q)`（PHP 8 之前會把每個 key 寫成目前範圍的變數），現在照沒有帶 flag 的 `extract()` 處理：之前定義過的變數，之後就算輸入。帶結果 array、同名的 method，或沒有輸入的字串，都不會寫入變數。這兩個函式和 `extract()` 的名稱不分大小寫，前面有 `@`、`\` 或 `$r =` 也一樣處理。

### 已知問題

- 錄製（`hostfacts -record`）只收進 facts 和 site_profile 經由主機來源讀到的內容；檢查直接讀這台機器的部分不在裡面：certbot 的憑證（cert_expiry）、Docker 和 containerd 的 image 存放區。tools 和 checks 裡這類讀取由一條測試逐行列出清單，多一處就會失敗；hostenv（主機來源本身）和攻擊偵測不在掃描範圍內。目前只有 Linux 的 fixture 這樣檢查，錄製 survey 時也沒有帶應用程式路徑（`APP_PATHS` 裡的 lock 檔不會錄到）。
- Python 套件的 `RECORD` 裡，如果有一行開了引號但沒有收尾，從那裡到檔案結尾都會被當成同一個欄位：那一行之後的內容都用不到，原本用這些內容能證明是工具（setuptools、virtualenv、editable install）寫的 `.pth`，會列成無法證明（多報，不會漏報）。
- 直接寫在指令參數裡的密碼，下面幾種情況不會遮：密碼全是 JSON 標點（`, : { } [ ]` 和空白）；密碼裡空白之後的部分（command line 是用空白把 argv 接起來的；在 shell 指令行裡加了引號的會整段遮掉）；log 或 shell 的指令紀錄裡，沒有引號的 `;`、`|`、`&` 之後的部分；分成多行寫出的 JSON argv，或前面的字串裡有 `]` 的 JSON argv；以及其他程式的密碼參數（`sshpass -p`、`redis-cli -a`、`ldapsearch -w`、`smbclient -U user%<密碼>`、`mongosh -p`、`htpasswd -b`、curl 的 `--pass` 和 `-E cert:<密碼>`）。
- cloud-init sudo 的 warning 只看 PasswordAuthentication：設了 `AuthenticationMethods publickey`、實際上只能用金鑰登入時，仍然會升級（多報）；PasswordAuthentication 是 no，但 `KbdInteractiveAuthentication yes` 加上 `UsePAM yes` 仍然可以用密碼登入時，不會升級（少報）。
- 沒用 Composer 安裝的 Drupal（沒有 `composer.lock`），這一版對 Drupal core 的 installer 漏洞（SA-CORE-2026-017、SA-CORE-2026-019）還沒有主機面的檢查；用 Composer 安裝的，app_vulns 會透過 OSV 報出來，並在 CISA 的 KEV 收錄時標成已被利用。
- 有些檢查讀進來的文字仍然是先遮過的：Windows 的 event data（每一欄各自遮；log_search 裡的事件文字也是一欄一欄分開遮）。
- 事件裡密碼的名稱和值如果分在兩個欄位（名稱在一欄、值在下一欄），在 log_search 的文字裡不會被遮；Windows 內建的事件沒有這種寫法（CommandLine、ImagePath、ScriptBlockText 都是單一欄位）。
- 一般文字裡（log、shell 的指令紀錄、cron），如果 `mysql` 是傳給參數的使用者名稱（`--user mysql -p5432`、`psql -U mysql -p5432`），會被當成程式名稱，後面的 `-p` 也會被遮掉；行程的 command line 是一個參數一個參數判斷的，不會這樣。檔名結尾是 `.mysql` 時（`psql -f backup.mysql -p5432`），一般文字和行程的 command line 都會這樣多遮。
- log_search 比對的是遮過的文字，被遮罩遮住的內容找不到。如果改成比對原文，從每一次有沒有比對到，就能一點一點試出被遮掉的密碼。
- 錄下來的 fixture 只存遮過的文字，所以用 fixture 重放時，檢查的判斷可能和在主機上直接跑不一樣：例如參數被遮罩遮住的挖礦程式，以及攻擊偵測拿到的 error log 證據可能比較少（error log 或 journald 訊息裡的位置被遮罩遮住時）。
- 轉址目標的檢查寫在另一個檔案時（例如 Tornado base class 的 `self.sanitize_next_url()`），仍然會回報：app_code_audit 先逐檔讀，跨檔追蹤看到檢查之後，那筆結果也不會拿掉。
- `js-file-upload-client-name-write` 不會把 allowlist 當成檢查：檔名結尾或 MIME 類型已經對照清單檢查過，再用用戶端的名稱寫入時，仍然會回報（express-cart 1.1.7）。
- 值交給路由產生器、產生站內路徑時（例如 PSR-7 的 `urlFor()`、Flarum 的 `$url->to(...)->route()`、Tornado 的 `reverse_url()`），轉址仍然會回報。
- `fgetcsv()`：在 `while` 條件裡指派的列（`while (($row = fgetcsv($h)) !== false)`）不會被追進 `while` 的內容裡，所以這種最常見的 CSV 讀法會漏掉。應用程式自己附的 CSV 檔也會回報。
- 用資料庫函式庫的 `->escape()` 處理過、放在引號裡的值，仍然會回報（`php-sqli-string-concat`）：有些函式庫的 escape 不會加引號，數字的位置也擋不住，所以規則不把 `->escape(` 當成檢查。現在 Symfony 的 body 也會流到這裡。
- 用 `json_decode()` 解開的 Symfony body 傳給別的函式時，輸入會在那裡斷掉，所以在 controller 解開、在另一個類別寫進 SQL 的欄位會漏掉。
- 對輸入 `extract()` 之後，它設定的變數讀屬性（`$cfg->path`）不算輸入，因為 request 資料只會設定字串和 array。`extract((array) json_decode($in))` 和 `extract(get_object_vars(json_decode($in)))` 可能設定物件，它的屬性是輸入，這兩種會漏報。
- `reference` 規則有幾種寫法判斷不準：指令其實整行寫在程式裡，但拆成幾個中間沒有 `+` 的字串（`os.system('ls ' '-l')`，Python 會自動接成一個），或用 `' '.join()` 接起全是字面值的串列，仍然會報；屬性形式的物件（`h.env.from_string(s)`）只看名稱判斷，就算檔案裡寫了 `h.env = Engine()` 也一樣；`import os as o` 之後的 `o.system(cmd)`，以及換了名稱 import 的函式（`from hashlib import md5 as m` 之後的 `m(x)`），不會報。
- 在非 Windows 的機器上 replay Windows 主機的記錄時，code audit 的 ASP 檢查、web root 的 ACL 檢查，以及不分大小寫的路徑比對，都還沒有打開，app_vulns 和 app_code_audit 的 path 參數，除非和某個 app path 完全相同，否則會被拒絕（v0.5.9 處理）。
- route 模型只在註冊它的那個檔案裡找 handler：`elementor/editor/after_save` 的 callback 如果寫在另一個檔案（hook 寫在外掛主檔、函式寫在 include 裡），就不會被當成 handler，那裡的抓取也不會回報。其他 route 模型也有同樣的限制。
- 掃描程式碼用的 CPU 比 v0.5.7 多。在 E7 語料上（6 個框架，每個檔案先單獨掃，再追跨檔的呼叫，兩個版本的掃法相同）大約多 10%（bench VM，使用者時間從 180–183 秒變成 199 秒），記憶體差不多（最多 1.24–1.30 GB）。增加的部分主要有兩項：較新的檢查為每個變數多保留的狀態（配置和清空記憶體，約 7%），以及記錄字面值怎麼組成的 `rawInput`（約 1%）。兩者都分散在很多呼叫裡，沒有一處小改就能解決，都排在 v0.5.9。CVE bench 的 cves 組比 v0.5.7 多用 24% 的 CPU（使用者時間從 1280 秒變成 1583 秒），但這不全是變慢：v0.5.8 的 bench 照 app_code_audit 的方式掃，每個檔案先單獨掃，再追跨檔的呼叫，比 v0.5.7 的 bench 多做了一輪。

## v0.5.7 — 2026-11-26

- PHP 規則會讀 `filter_input()`。用 `filter_input(INPUT_GET, ...)`、`INPUT_POST` 或 `INPUT_COOKIE` 取得的值，以及應用程式自己同名的方法（`->filterInput(`、`->filter_input(`）在第一個參數是這幾個常數時取得的值，在每一條會讀 `$_GET`、`$_POST` 或 `$_COOKIE` 的 PHP 規則裡都算請求輸入。第一個參數是變數或其他常數（例如 `INPUT_SERVER`）時不算。數字或 bool 的 filter（`FILTER_VALIDATE_INT`、`FILTER_VALIDATE_BOOL`、`FILTER_SANITIZE_NUMBER_INT` 等，寫成具名參數 `filter:` 也一樣）取得的值不帶輸入，但用 `|` 加上 flag 時不算（`FILTER_VALIDATE_INT | FILTER_NULL_ON_FAILURE` 是另一個 filter ID，PHP 7 會當成 `FILTER_DEFAULT`）；`FILTER_SANITIZE_SPECIAL_CHARS` 在把 `htmlspecialchars()` 當清理函式的規則裡算清理過；URL 的 filter 不算清理。
- macOS：netstat 給的 pid 是 0 的 listening socket，看不出是哪個程序，所以 listening port 的清單會標成部分（partial），並寫明有幾個，不再當成每個 owner 都知道的完整清單。
- PHP 規則認得應用程式自己寫的 guard 函式。一個函式如果只有在檢查過路徑參數之後才回傳 true（白名單，例如 Welcart 的 `usces_is_reserved_file()`，或是 `realpath($p)` 加上 `strpos($real, $base) === 0`），在它回傳 true 的地方（`if (guard($f)) { ... }`，或 `if (!guard($f)) { die(); }` 之後），傳進去的值就算清理過；寫成別的 class 的方法也一樣。guard 裡改寫了參數、在檢查前就回傳 true，或只檢查檔案存在的，都不算。路徑規則把 `strpos(`、`stripos(` 和 `=== 0` 或 `!== 0` 的比較，當成檢查路徑起始的比對，而且只檢查第一個參數（`strpos('/var/logs/', $real)` 在 `/` 和 `/var` 時也成立）。`realpath($p)` 找到檔案的地方，對伺服器端請求和 phar 規則來說，`$p` 不再是 URL 或 `phar://` wrapper；路徑規則照樣回報。用 `in_array()` 查 `basename($p)` 或 `intval($id)`，不再算驗證了 `$p` 或 `$id`：`../../x/log.txt` 和 `1 OR 1` 都會通過這種查表。
- `shentu patrol --dry-run` 顯示的所有標題（每一組攻擊紀錄、超過單輪上限的合併通知、攻擊偵測的通知）都改用設定的語言，和實際送出的通知一樣；之前一律是英文。
- 修正 v0.5.6 的已知問題：`new $var(...)` 不再被當成呼叫參數 `$var`。它是用 `$var` 指的類別建立物件，並沒有呼叫 callable；大寫的 `NEW $var(...)` 也一樣。在這個位置傳入變數的呼叫端，不再被標成「呼叫沒有全部追完」，參數帶的輸入也不再被當成流到函式的回傳值，因此不會再出現這類誤報（`echo get_entity($_GET['a'], $c)` 原本會回報 `php-xss-echo-html`）。附帶 Freemius SDK（`fs_get_entity($entity, $class)`）的外掛，這種檔案最多。
- block_ip 的登入索引讀大量登入紀錄時，改用做的事較少的讀法，結果和完整讀取相同。索引滿的時候，720 小時內沒有事件的位址最多每一小時（以事件時間計）清掉一次，不再每碰到一個沒有位置的位址的事件就清一次。只有字串欄位的 journal 行改用平面的讀法，讀出的欄位和完整讀法相同；其他的行照舊交給完整讀法。巡檢讀到時間用完時，會先存下讀到的部分再接著讀，直到讀到結尾或用掉 15 分鐘，所以兩次巡檢之間的檢查只要讀新進來的部分。可能在索引的 65,536 個位址之外的位址，仍然一律拒絕，不會放行。
- 巡檢改成在其他檢查、通知和攻擊偵測的通知都送出之後，才追登入索引。有大量登入紀錄時，追索引最多要 15 分鐘，這一輪的通知不必再等它。
- block_ip 的登入索引改用 journal 裡的序號（cursor 的 `s=` 和 `i=`）分辨時間相同的紀錄。之前 vacuum 刪掉一筆和留下的第一筆時間相同的紀錄時，索引會把刪掉的那筆當成還在：位址被刪掉的事件會被當成 sshd 自己寫的，但整段讀取看不到任何紀錄；被刪掉的偽造事件也仍然會拒絕封鎖。不知道序號時（舊版存的索引、格式不對的 cursor、重建的 journal），改用時間判斷，並一律取比較嚴格的判斷：會拒絕封鎖的紀錄，時間和第一筆相同也算還在；會放行的事件，時間相同就不算。
- 網站的發版河道：每個版本的說明框在任何頁面大小下都留在河道裡（原本在 844px 時頁面會多捲動 3px）；燈下的文字（版本、日期、規則數）只在放得下時顯示，最新版和 x.y.0 優先，沒有顯示的在指標移到燈上或用鍵盤選到燈時會出現（原本在 844px 和 1440px 燈下的文字都會擋到下一盞燈的文字）；每盞燈的連結會讀出版本、日期、規則數和 bench 結果。
- 程式碼稽核改成依做了多少工作停下，不再依時間：每個檔案的第一輪和整個專案的呼叫追蹤各有工作量上限（60M 和 1.5G），時鐘只留作安全上限。追到哪裡、回報什麼，不再取決於機器快慢或負載高低；慢的機器會花更多時間跑完，不會提前停下。在 WordPress 7.1.4（2,148 個 PHP 檔）上，沒跑完的檔案從每次都不一樣的約 800 到 1,100 個，變成每次都是 16 個，記憶體沒有上升。
- `app_vulns` 和每日巡檢會檢查 site-packages 裡已安裝的 Python 套件（app 路徑下的 venv、`/usr/local/lib/python3*`，以及 `/usr/lib/python3*` 裡由 pip 安裝的套件），和 lock 檔一樣用 PyPI 比對 OSV，並標出 CISA KEV。之前只讀 lock 檔，用 pip 安裝、但沒有寫在任何 lock 檔裡的套件不會被檢查。掃描有上限（往下 8 層、100 個 site-packages 資料夾、每個資料夾 5,000 個套件、每個 METADATA 只讀前 64 KiB，不跟隨 symlink），超過上限或讀不到的部分會在報告裡寫成沒有檢查。
- 也會列出那些資料夾裡，含有每次啟動 Python 都會執行的行的 `.pth` 檔：只寫檔案和這種行有幾行，不寫內容。要能證明是工具（setuptools、virtualenv、editable install）自己寫的，才會標成是那個工具的：每一行都完全符合，工具自己的紀錄也在（列出這個檔案本身和它的模組、記有 sha256 的 RECORD、`pyvenv.cfg` 裡 virtualenv 的 key，或系統套件管理的資料夾），而且資料夾、上面每一層資料夾和這些檔案都只有 root 能寫。在一般使用者也能寫的資料夾裡，寫得了 .pth 的人也寫得了那些紀錄，所以 setuptools、virtualenv 和 editable install 的檔案會在每日報告裡列為無法證明；其他的由巡檢以 warning 送出通知。
- PHP 在 `<script>` 內容裡的 XSS：放在 JS 引號字串裡、用 `esc_attr()`、`esc_url()`、`esc_html()` 或 `htmlspecialchars(..., ENT_QUOTES)` 處理過的值（`var tab = '<?php echo esc_attr($_GET['tab']); ?>';`），如果 PHP 區塊後面的文字在同一行把這個字串關起來，就不再回報：`<script>` 內容不會解碼 entity，兩種引號和 `<` 都編碼過，值就留在字串裡。以下情況照樣回報：`on*` 屬性（會先解碼 entity）、template literal、前面的區塊寫出引號或反斜線、行尾用 `\` 接到下一行、`htmlspecialchars()` 沒有 `ENT_QUOTES`，以及 `sanitize_text_field()`。
- PHP 的伺服器端請求規則把「本機路徑起始」當成固定的起始：目錄常數接著帶有路徑段的字串（`WP_CONTENT_DIR . '/uploads/' . $name`，或例如 Welcart 先存進變數），或是磁碟機（`'C:\\data\\' . $name`）。這時輸入選不了 scheme 或 host，所以讀這種路徑的 `file_get_contents()` 不再被回報為伺服器端請求；路徑規則照樣回報。常數包括 `__DIR__`、`DIRECTORY_SEPARATOR`，以及 WordPress、Drupal、Joomla 的目錄常數（`ABSPATH`、`WP_CONTENT_DIR`、`DRUPAL_ROOT`、`JPATH_ROOT` 等）。以下照樣回報：外掛自己的常數、用輸入定義的常數（就算是上面這些名稱也一樣，例如 `define('ABSPATH', $_GET['b'])`）、常數後面只接 `/` 或 `/a`、只有磁碟機的 `C:`、以 `\\` 起始，以及字串裡有 `\x3a` 這類 escape。
- SQL injection 和 XSS 規則把計算的結果當成數字，數字不會帶引號或標記：放進 `LIMIT` 的分頁 offset `(max($_GET['paged'], 1) - 1) * 20`（例如 Welcart）、PHP 的 `$_GET['n'] + 1`、JavaScript 的 `req.query.n - 1`，以及 Python 的 `request.args['n'] - 1`，在這些規則裡都不再回報。計算指 `-`、`/`、`*`、`%` 和 `**`，PHP 再加上前後有數字的 `+`；Python 是 `//`、`**`，以及前後有數字的 `-` 或 `/`。以下仍算輸入：PHP 兩個 array 的 `+`（把兩個 array 合起來）、兩個字串的 `|`、和 `-` 一起用的 `.`、JavaScript 的二元 `+`、Python 的 `*`（會重複字串）、Python 兩個 set 或兩個 `Counter` 的 `-`（兩者的差集，例如 `set(request.args.getlist('id')) - {'0'}`），以及路徑規則裡的數字。
- 套件弱點檢查（`vulns`）會把第三方的 PHP 和 nginx 套件（來自 deb.sury.org、ondrej PPA、Remi 的套件庫或 nginx.org）和 php.net、nginx.org 2026-11-19 的版本比對，用的是 PHP 和 nginx 檢查的同一份表格。OSV 只收發行版自己的公告，所以這些套件在 OSV 裡什麼都對不到，以前只會列在 `third_party_unchecked`。現在套件版本範圍內的每個 CVE 都會列進弱點面（ecosystem 是 `upstream:php` 或 `upstream:nginx`，附上修正版本，CISA KEV 有列出的會標示 KEV），也列在 `third_party_upstream`，並計入 `total_vulns` 和 `affected_packages`，同一個來源套件的同一個 CVE 只算一次，和 OSV 的結果一起算；CISA KEV 有列出的也會放進 `actively_exploited`（一筆，列出受影響的二進位套件），所以每日巡檢會和發行版的套件一樣送出 critical 的 KEV 告警。套件的 changelog 已經列出的 CVE（backport 的修正）列為 backported，不回報。php-fpm 另外加上 FPM 和狀態頁的 CVE，php-cgi 加上 CGI 的 CVE；mod_php 和 CLI 只比對引擎本身的 CVE。每個比對過的套件都會寫出表格的日期（`as_of`）。讀不到版本、php.net 已經不再修正的分支，或比表格裡最新的版本還新（例如 PHP 8.3.38、9.0，或 nginx 1.32），套件仍然列在 `third_party_unchecked`，原因寫在 `why`。這些套件的 OSV 結果照樣保留，因為套件也可能比發行版的修正還舊。

### 已知問題

- 從資料庫讀回來的值，如果讀它的查詢用了輸入，即使已經用 escape 函式處理過，也會被當成輸入（例如 `$row = $db->LoadSingle("... '" . mysqli_real_escape_string($c, $_POST['id']) . "'")` 之後，把 `$row['tag']` 放進另一個查詢）：引擎把不認得的函式的回傳值，當成帶有參數的輸入。YesWiki 的 despam.php 就是這樣被回報的。
- 應用程式自己產生同站網址的函式（YesWiki 的 `$this->wiki->Href('', $name)`、`href()`）不會被認出來，所以導向到這種網址也會被回報為 open redirect（YesWiki 的 LoginAction.php、DuplicateHandler.php）。
- macOS 27 上，由 ad-hoc 簽章的程式（release binary 就是）啟動的程序，netstat 看不到 Internet socket：`netstat -anv` 什麼都不輸出（exit 0）。這時 shentu 改用 lsof 列出 listening port，但 lsof 只看得到同一個使用者的程序，所以清單會標成部分。在 Terminal 裡直接跑 netstat 就看得到。macOS 15 沒有這個問題。
- 用 `apt-mark hold` 鎖住的 Debian 或 Ubuntu 套件（dpkg 狀態是 `hi`）不會被檢查：套件清單只收狀態是 `ii` 的套件，所以 `vulns`、每日巡檢和弱點面都看不到它，也不會列為未檢查。下一版會修正。

## v0.5.6 — 2026-11-24

- 沒跑完的檔案會說明是被什麼截斷的（#172）。程式碼稽核列出的未完成檔案多了 `cause`：token 上限、單一檔案的時間上限、巢狀層數超過上限、規則追呼叫的工作量上限、專案的上限（時間、記憶體或 token）、可能呼叫到別的檔案但沒有唯一對象可追的呼叫，或被呼叫函式的 summary 被截斷（並寫出原因：它自己的工作量上限、summary 一層接一層超過上限、參數超過上限，或它裡面另有截斷）。CVE bench 開始計入「呼叫沒有全部追完」的檔案（以前沒算），並依原因列出截斷數。

- PHP 的 sink 和清理函式，函式名稱與方法名稱改成不分大小寫比對，和 PHP 實際呼叫時一樣（#189）。`System($_GET['x'])`、`SYSTEM(...)`、`\SYSTEM(...)`、命名空間裡的 `System(...)`，以及被呼叫函式裡的 `Shell_Exec($c)`，現在都和小寫寫法一樣會回報；寫成 `EscapeShellArg($x)` 的清理函式也會生效。名稱也叫 `system` 的方法（`$o->System(...)`、`Task::SYSTEM(...)`）仍然不算 sink。JavaScript 和 Python 的名稱照舊分大小寫。字串裡用兩個反斜線寫的內建函式名稱（`array_map('\\system', $x)`、`"\\system"`），PHP 讀到的是 `\system`，現在也照內建函式處理。指向 PHP 內建函式的 pattern，不會再對上用 `new` 建立的類別（`new File($p)`、`new System(...)`），也不會對上命名空間裡的函式（`Storage\file($p)`，以及有宣告 namespace 的檔案裡的 `namespace\file($p)`）；以前小寫的 `new file(` 和 `A\file(` 會被對上。`\file($p)` 仍然是內建函式。成員 pattern 的方法名稱和類別名稱也改成不分大小寫比對（#198）：`$wpdb->Query(...)`、`$wpdb->GET_RESULTS(...)` 是 `php-sqli-wpdb-unprepared` 的 sink，`$wpdb->Prepare(...)` 會清理，`DB::RAW(...)` 也是 sink；變數名稱照舊分大小寫（`$WPDB` 不是 `$wpdb`）。

- 透過 callable 的呼叫會追下去（#182、#184、#188）。PHP 函式呼叫自己的參數時（`$cb($v)`，例如 `tap()`、`Arr::first()`），會在每個呼叫它的地方，用呼叫端傳進來的值追下去：closure、函式名稱（`'run_cmd'`、`'Cmd::run'`）、array 寫法的 callable（`[Cmd::class, 'run']`、`[$this, 'run']`），或 first-class callable（`run_cmd(...)`）。交給 PHP 內建函式呼叫的 closure（`array_map`、`array_filter`、`array_walk`、`usort`、`array_reduce`、`preg_replace_callback`、`call_user_func` 等），會用內建函式傳給它的輸入去分析；callable 寫成內建函式的名稱時，就是那個內建函式：`array_map('system', $_GET['x'])` 和 `array_map(function ($v) { system($v); }, $_GET['a'])` 現在都會回報。呼叫沒有追完的檔案也變少了（#174、#178、#179、#182）：Python 的標準函式庫 import（套件裡另有自己的 `json.py` 時的 `import json`），和離不開所在函式的 closure，不再被當成專案裡其他檔案的呼叫對象。在 E7 的語料上，laravel-framework 沒跑完的檔案從 280 個變成 115 個，Django 從 135 個變成 24 個。

- 檢查和固定的值造成的誤報變少了（#185、#187）。`unset($x)`、`unset($a['k'])`、`unset($this->p)` 之後，值不再帶有輸入；`is_numeric`、`is_int`、`is_float`、`ctype_digit` 這類數字檢查在每條規則裡都算檢查（`if (is_numeric($p)) { ... "WHERE id = " . $p }` 不再回報）。`wp_create_nonce()` 和 `wp_hash()` 的回傳值不帶輸入。呼叫端先做過 `check_admin_referer()` 這類 nonce 檢查，再呼叫的函式裡的 sink，和直接寫在呼叫端的 sink 一樣處理；需要輸入出現在最前面的 sink（`header("Location: $u")`），參數最前面是固定文字時（`go(admin_url('x') . '?a=' . $v)`），經過函式也不算到達。

- 主機盤點加上 PHP 版本檢查，對照 php.net 2026-11-19 的版本（8.2.36、8.3.37、8.4.28、8.5.13；8.6.0 以後都已修正）。版本是每個 PHP 執行檔自己寫在檔案裡的版本（`php`、`php-fpm`、`php-cgi` 和帶版本號的名稱，在各發行版的位置、Docker 的 PHP image 用的 `/usr/local`、Remi 的 `/opt/remi`、cPanel 的 `/opt/cpanel/ea-php*`，以及 CloudLinux 的 `/opt/alt/php*`），直接讀檔案，不執行它；Windows 上是 IIS 用 FastCGI 執行的 `php-cgi.exe`。套件掃描看不到的 PHP 這樣也查得到：deb.sury.org、ondrej PPA、Remi 的套件庫、vendor 不是發行版的 rpm（IUS、cPanel）、Docker image、從原始碼 build 的，以及 IIS。執行檔寫了不只一個版本、程式裡找不到版本，或 FastCGI 的路徑不是本機的絕對路徑時，會列為無法檢查。和 nginx 的檢查一樣，套件的 changelog 已列出某個 CVE 時，不會為它警告。CVE-2026-129291 和 CVE-2026-129289 只有 php-fpm 在執行時才警告；CVE-2026-129292（狀態頁）只有 pool 的 `pm.status_path` 從外面連得到時才警告，也就是它的 socket 接受其他主機的連線，或 nginx（server 不是只 listen 127.0.0.1）、Apache 把這個路徑轉給 FPM，而且沒有用 `deny all` 或 `Require local` 限制。每個分支只讀自己的 pool；設定檔的 include 會跟著讀，註解不算。CVE-2026-129538 只有 php-cgi 在執行，或 IIS 會執行它時才警告。其餘 14 個依版本合成一行。php.net 已經不再修正的分支（8.2 以前）只有不是發行版套件時才列出；讀不到的資料（行程清單、設定檔、IIS 的設定）會列在一行說明裡，指出哪幾項無法檢查。

- Windows 上，主機盤點和每日的弱點面會找出 Apache 以 CGI 執行的 php-cgi.exe（讀 httpd.conf 和它 Include 的檔案，包括 XAMPP 的 `httpd-xampp.conf`：`ScriptAlias` 指到 php-cgi.exe 或它所在的資料夾、`Action` 透過這種 alias 指到它，或那個資料夾設了 `AddHandler cgi-script .exe`），檢查 CVE-2024-4577（8.1.29、8.2.20、8.3.8 修正）和它的 bypass CVE-2024-8926（8.1.30、8.2.24、8.3.12 修正）。是否受影響由系統字碼頁（ACP）決定：CVE-2024-4577 是 932、936 或 950，CVE-2024-8926 是 ANSI 字碼頁被設成 OEM 字碼頁；讀不到字碼頁時用 warning 回報，並註明「字碼頁未確認」。8.1 以前的分支公告沒有列出、也不會修正，用 warning 回報。弱點面只有在 CISA KEV 目錄列出時才標示 KEV。IIS 上的 php-cgi.exe 不為這兩個 CVE 回報，因為公告只寫到 Apache，版本那一行會寫明。Apache 只認服務執行的那一個，以及 XAMPP、Apache Lounge 的固定位置（只有在 httpd.conf 只有系統管理員能寫入時才讀）；設定檔裡的網路路徑或裝置路徑（`\\host\share`）一律不讀，被 Include 的檔案如果是指到這種路徑的 link，也不讀。讀到的設定裡沒有用 `LoadModule` 載入 cgi_module 或 cgid_module 時，Apache 不會執行 CGI，所以用 warning 回報，不是 critical；寫在 `<IfModule>` 裡的也當作已載入。如果有設定檔沒讀到，仍然用 critical 回報，並寫明有設定未讀。路徑上的 link 無法檢查，或是路徑在 `C:` 之後還有 `:` 或 `?`（例如 ADS）時，也不讀。

- 攻擊偵測新增 CVE-2024-4577 的簽章（#199）：在 `.php` 檔（後面有沒有 PATH_INFO 都算）、網站首頁（`/`）或 `/php-cgi/php-cgi.exe` 的查詢字串裡送出 php-cgi 的命令列參數（軟連字號 `%AD` 或 `%C2%AD` 後面接一個英文字的參數，或連字號後面接單獨一個英文字的參數）。這條簽章依 CVE 對應到主機，所以只在 surface 裡有 CVE-2024-4577 的主機上發出告警，並帶上該項目的 KEV 標示；其他主機上的命中只算雜訊。

- 巡檢自己的檢查找到的項目，在 `language` 設定是中文時也改用中文：新開的連接埠、不正常的程序、UID 0 的帳號、authorized_keys 的變動、
  連結和共用的金鑰、ld.so.preload、PAM 模組、webshell、憑證、SSH 登入失敗、CISA KEV 漏洞，以及 authorized_keys 裡讀不懂的行。
  英文文字和之前逐字相同，交給 AI 模型的仍是英文清單。來自工具的項目（伺服器設定的風險、和上次相比的設定變動、程式碼稽核）目前仍是英文。

- 套件弱點檢查（`vulns`）會列出不是從發行版套件庫安裝的套件，放在 `third_party_unchecked`，並寫明來自哪個套件庫、用什麼方式認出來的。OSV 只收發行版自己的套件，所以這些套件原本是被當成發行版的套件去比對，結果什麼都對不到；這種「沒有結果」不等於「沒有弱點」。認出的方式有三種：版本號（deb.sury.org 的 `+deb.sury.org`、nginx.org 的 `-N~codename`）、第三方 apt 套件庫的索引，以及不是發行版的 rpm vendor。第三方套件庫（apt，以及 Alpine 的 main、community、testing 以外的套件庫）會列在 `third_party_repositories`；設定了第三方套件庫，但分不出哪些套件來自它時，會加一行說明。只有 `Packages`、沒有 `Release` 的套件庫（flat repo）算第三方。rpm vendor 只有在它自己的發行版上才算發行版的套件（Rocky 上的 Oracle MySQL 套件算第三方）。讀不到的索引，以及被截斷的 rpm vendor 輸出，會列在 `origin_unread`。Origin、vendor 和套件庫路徑都是發布套件庫的人自己寫的，第三方套件庫如果用發行版的名稱，就會被當成發行版：這個檢查只能把套件多列出來，不能證明套件是發行版的。

- block_ip 檢查一個位址的 SSH 登入時，不再每次都讀一個月的 journal。sshd 那幾個 unit（ssh、sshd，以及 socket 啟動的 ssh@、sshd@）的登入紀錄，會按位址記在 state 目錄的 `loginindex.json`（權限 0600，整份寫完再換上）；每次檢查和每小時的巡檢，都從上次讀到的 journal cursor 接著讀。
  判斷規則不變：一個位址在時間範圍內（最近一天有紀錄就看最近一天，否則看 720 小時）的每一筆紀錄，都要是 sshd 自己寫的（`_COMM` 是 sshd 或 sshd-session，`_UID` 是 0），才算數；journald 裡沒有紀錄的位址，照舊去讀文字 log。
  在 VM 上一份 1,200,000 筆的 journal，原本一次檢查要讀大約 37 秒。

- 整段讀取不放行的封鎖，索引也不會放行；整段讀取看不到的紀錄，也不會讓索引多擋。沒有索引時（第一次執行，或檔案是舊的格式），從 720 小時前開始讀；索引沒有讀到的時間範圍，照舊整段讀取。
  每次讀取也會查 sshd 的 unit 現在從 journal 的哪一筆開始：在那之前的紀錄（被清理，或被攻擊者大量寫入而輪替掉）不再算數。cursor 那一筆已經不在時，journalctl 不會報錯，而是從最近的一筆開始讀：索引從 cursor 那一筆讀起，發現它不在了，就從還在的第一筆（含這一筆）接著讀，並記下一筆紀錄。
  每一筆紀錄最多讀到 1 MiB，和整段讀取相同，所以 user 名稱有 70 KB 的紀錄，照樣算在它的位址上；只有超過這個長度、整段讀取也讀不了的紀錄，才會讓包含它的時間範圍一律算成無法驗證。
  讀到一半時間用完，已經讀到的部分會保留，下一次接著讀，所以被大量寫入的 journal 會在幾次檢查之間讀完，每一次都不超過時限。
  位址超過 65,536 個時，其他位址的紀錄合在一起計算；可能在其中的位址一律不放行封鎖。存下的 cursor 格式不對，或是位址的內容是 null，讀索引時會直接不用。

- 按下 ✅ 後檢查來不及做完時，改成以「來不及檢查」（`timeout`）拒絕，不再說成「紀錄讀不到」（`state_error`）。

### 已知問題

- Windows 上只有 Apache 以 CGI 執行的 php-cgi.exe 會把 CVE-2024-4577 寫進 surface（#200）。IIS 用 FastCGI 執行的 php-cgi.exe 不寫，因為公告只寫到 Apache；Shentu 不讀的 Apache 設定也不寫，也就是不是服務執行的、不在 XAMPP 或 Apache Lounge 的固定位置，或是有一般使用者能寫入的。這些主機上，這條簽章的命中仍然只算雜訊。

- 在 surface 有 CVE-2024-4577 的主機上，沒有 `=`、只有一個字的查詢，如果最前面是不是 UTF-8 的位元組再接一個英文字（沒有用 UTF-8 送出的 Latin-1、Big5 或 Shift-JIS 字），會和 `%AD` 一樣比中 CVE-2024-4577 的特徵：請求是解碼後才比對，這類位元組都會讀成 U+FFFD（`docs/attack-detection-limits.zh-TW.md`）。

- `new $var(...)` 會被當成呼叫參數 `$var`（#182）。附帶 Freemius SDK 的外掛會有大量「呼叫沒有全部追完」的檔案，也可能因此出現誤報；在 E7 和 CVE bench 的量測中沒有少報。將在 v0.5.7 修正。

## v0.5.5 — 2026-11-23

- 預算接近上限時，進行中派遣已經用掉的部分不再重複計算：預留會記下它屬於哪一次派遣、何時開始，其他派遣只算它剩下的部分，
  而且和本月用量在同一次讀取 log 時算出。對不起來的預留照舊整筆計算。

- survey（site_profile）現在和它的其他讀取一樣，經由主機來源檢查 Docker 和 Podman 的 socket：
  replay 或 fixture 不會再讀到執行 survey 的那台機器。

- nginx 和 Apache 的版本檢查（以及 nginx 的 changelog）現在和其他檢查一樣，經由主機來源讀取受檢主機：
  replay 或 fixture 不會再讀到執行檢查的那台機器。套件查詢都是 allowlist 裡的完整指令。

- macOS：`listening_ports`、`processes`（以及巡檢的程序檢查）現在讀取 Mac 本身（netstat 或 lsof，以及 ps；不需要 root），
  不再讀 Linux 的 /proc。以前在 Mac 上什麼都讀不到，結果和一台什麼都沒在執行的主機一樣。讀不到時會回報錯誤，只讀到一部分也會寫明。

- macOS：`accounts_audit` 現在讀取 Mac 的帳號（dscl；不需要 root）、可登入帳號和 root 的 authorized_keys，
  sudoers 讀得到時也會讀。讀不到的部分寫在 note；Linux 才有的檢查（ld.so.preload、不是套件安裝的 PAM 模組）會列為不適用。

- macOS：`file_changes` 現在依檔案的狀態變更時間（ctime）找出異動，改過修改時間也藏不住，並附上擁有者名稱；
  預設檢查 macOS 自己的位置（/private/etc、Homebrew、launchd 的 job），讀不到的目錄會列出來。`cert_expiry` 也會讀 Homebrew 的 certbot。

- macOS：`ssh_logins`（以及巡檢的 SSH 檢查）現在從 unified log 讀取 sshd 的登入紀錄（`/usr/bin/log show --info --style ndjson`），計數方式和 Linux 相同，並標為 verified（已驗證）：只算 sshd-session 或 sshd 本身程式路徑、而且由 root 記下（userID 0）的紀錄。
  這兩點已在 macOS 15 的 VM 上確認：有人把程式複製到 /tmp 並取同樣的名字，記下的是它自己的路徑；使用者用自己的設定執行系統的 sshd，記下的是那個使用者的 ID，不是 0。
  沒有算進來的紀錄，會在結果的 source 寫明筆數和原因（`not_logged_by_root`、`not_sshd_image`、`no_user_id`、`unreadable_event`）。
  紀錄沒有 userID 或讀不懂，或是輸出缺少 log show 最後的結束行時，結果會標成不完整（算到的次數只是下限），不會當成完整但次數較少的結果。
  這份 log 只有 root 和 admin 群組讀得到；其他帳號會得到寫明原因的權限錯誤，不會回空結果。

- macOS：`log_search` 預設讀取 macOS 的文字 log（system.log、install.log）。Homebrew 的 nginx 和 Apache log 不在預設裡，因為這些目錄屬於一般使用者，可以在裡面建連結指到 root 的檔案；要讀的話請自己加進設定。
  放在 /var 的 log 現在可以用 log_paths 寫的路徑讀取（macOS 的 /var 是連到 /private/var 的連結，以前這種路徑會被拒絕）。有一個以上 hard link 的 log 檔會被拒讀，因為連到 log 目錄的 root 專用檔案看起來也是這樣。
  sshd 的紀錄在 unified log 裡，log_search 不讀那裡，工具說明會寫明：在這些檔案裡找不到，不等於沒有 SSH 登入。

- 主機盤點的 nginx 檢查補上 nginx 2026-11-18 公告的其餘項目（#190）。CVE-2026-118899 是透過 TLS 1.3 讀取 request body 時會一直重複、不會停下的問題：nginx 1.13.0～1.31.8 有 TLS 的 server（`listen ... ssl`，或 `ssl on`）會用 TLS 1.3 時就警告，也就是對它生效的 `ssl_protocols`（它自己的，否則是 http 區塊的）列了 `TLSv1.3`，或是沒有設定 `ssl_protocols` 而 nginx 是 1.23.4 以後的版本，預設就包含 TLS 1.3。關掉 HTTP/2 也沒有用。CVE-2026-113425 是 mail proxy 的 use-after-free，只有 `mail` 區塊裡有 server 時才警告。其餘 6 個中低風險項目（resolver、HTTP/3、用用戶端憑證或 `ssl_preread` 的 stream、`try_files` 加上 `alias`、PROXY protocol v2）依版本合成一行建議，因為這項檢查不看這些功能的設定。全部都在 1.31.9 和 1.30.7 修正。和 HTTP/2 的檢查一樣，套件的 changelog 已列出某個 CVE 時，不會為它警告；讀不到的設定檔會列在一行說明裡，指出哪幾項無法檢查。

- 每日報告和新發現報告現在依照 `language` 設定：設定是中文時，標題、各段標題和固定的說明文字（沒檢查到的項目、漏洞檢查沒做完、攻擊偵測、
  子 Agent 派遣、自動事件調查、SSH 登入）都改用中文；v0.5.4 以前不管 `language` 怎麼設，這些都是英文。檢查找到的內容、錯誤訊息和
  AI 模型寫的回答不會改寫，照原樣附上。

- macOS 和 Windows（#206）：`block_ip` 在任何檢查之前就以 `unsupported` 拒絕。之前在 macOS 上從 Telegram 呼叫時，會先讀最多一個月的 unified log（大約兩分鐘）才拒絕，而 nftables 在這兩個平台上本來就不能封鎖。

- 提案按鈕（Linux，#206）：送出按鈕前的檢查，全部加起來在 90 秒內結束；到時還沒查完的提案列為 `timeout`，不給按鈕，其他提案的按鈕照常送出。派遣存檔的檢查因時限到了而中斷時，也記成 `timeout`，不再是 `state_error`。同一個位址的 SSH 登入，存檔、送按鈕和 Telegram 的事前檢查只讀一次（結果在兩分鐘內沿用）；`block_ip` 真正執行時仍會重新讀。

- 升級須知（#206）：裝回 v0.5.4 時，舊版會把 gate 是 `timeout` 或 `unsupported` 的派遣紀錄當成壞行，自動事件調查最多會停 72 小時。

## v0.5.4 — 2026-11-23

- 共用 AI 預算（#161）：bot、`shentu chat` 與自動事件調查的每次派遣，執行期間會在 `state_dir/reservations.json`
  預留它整份 token 上限，每一道預算檢查都會把其他派遣的預留算進去，所以合計超出 `[budget] monthly_tokens`
  約一個派遣的上限（12 萬 tokens），再加上進行中的那一個回答。升級須知：派遣進行中時，別處的提問可能會被告知「其他派遣的預留讓本月剩餘預算不夠」
  （預留最多約 17 分鐘就會釋放）；預留檔不可信時，所有 AI 回答與派遣都會停下，直到把檔案移開（bot 會指出要移開哪個檔案）；`auto_incident` 開啟而
  `monthly_tokens` 不超過 150000 時，現在會發出警告，因為那樣自動調查永遠不會啟動。

- 模型價格（#162）：`[agents] price_per_mtok_in` 與 `price_per_mtok_out`（每一 M tokens 的價格，以 USD 計）會用來替每次派遣的預留估價：
  token 上限依兩者中較高的價格計算，所以每月金額上限也和 token 上限一樣由各派遣共用。只有金額上限被其他派遣的預留填滿時，
  回覆會寫出預留的金額。

- `shentu usage` 與 bot 的 /usage 現在會計入子 Agent 的模型呼叫（以及其他來源的呼叫）（#164）：
  以前這些呼叫沒有算進總數；派遣的呼叫現在另列一行。

- `auto_incident` 開啟但沒有設 `[notify] url` 時，現在會發出警告（#165），時機是 bot 啟動、每日巡檢與它的報告：
  自動調查只會從巡檢推送出去的 L3 告警開始，而巡檢只經由 notify url 推送，所以一次也不會啟動。

- 建議按鈕按下後，如果 bot 在檢查過程中或等待確認時被停止，log 會記成 bot 已停止（#166），不再記成被拒絕或操作者沒有確認。

- `shentu dispatch stats --json` 現在有固定版本的格式，供每 7 天的彙整使用：除了天數、計數、角色和建議之外，多了 `v`（1）、`shentu`（版本）、
  `until`（UTC 日期），角色和建議一律是清單。內容只有數字和固定字詞，不含主機名稱、位址、路徑、派遣 id 或 trigger。

- 同一個呼叫被兩條規則回報時，就算檔案裡的某個呼叫只有其中一條規則會追，也照樣只留下被讓的那條（`yields_to`）（#160）。以前 `DB::select(DB::raw("..." . $_GET['a'] . "..." . col()))` 這種寫法，如果本地的 `col()` 回傳 `get_query_var('o')`（只有 php-sqli-orderby-identifier 讀這個輸入），會同時被 php-sqli-laravel-raw 和 php-sqli-orderby-identifier 回報；讓給 php-sqli-yii-query 的那幾條規則也有同樣的問題。

- JavaScript 的 request 別名（#160）：`if`/`else` 之後，一個名稱的值取自「會繼續執行下去的分支」結尾時的值。所以每個分支都重新指定過的名稱（`let q = req; if (a) { q = {...} } else { q = {...} }`）不再當成 request。return 或 throw 的分支不算；以 `break` 或 `continue` 結尾的分支照樣算。

- URL 檢查保留的唯讀呼叫（#160）：`typeof window`（`typeof` 後面接 `window`、`globalThis` 這類物件）不會再讓整個檔案的唯讀呼叫失效。條件運算式裡 `:` 後面的 `String`（`const S = c ? y : String;`）現在會讓它失效，和把 `String` 當成值來用一樣；以前它被當成 TypeScript 的型別。

- PHP：如果檔案的 `use` 讓 `Request` 指向別的函式庫的類別（`use Httpful\Request`、`use Unirest\Request`、`use Httpful\Http as Request`），`Request::get(` 不再當成 Laravel 的 request facade（#160）。

- 派遣紀錄可以讀有不認得欄位的行（#197）：從 v0.5.4 起，之後的版本加了新欄位寫下的紀錄或回饋，這一版照樣會讀，認得的欄位照舊逐一檢查，不再整行當成讀不到（以前這會讓自動事件調查停到執行 repair 為止）。這種行會在 `shentu dispatch stats`（JSON 是 `unknown_field_lines`）和每日報告裡另外計數；`repair` 不會移動這些行；不認得的欄位內容不會出現在任何輸出。

- 升級須知：裝回 v0.5.4 以前的版本後，v0.5.4 寫下、帶有沒查到項目（`unchecked_why`）的派遣紀錄，舊版讀不到。這些紀錄的建議按鈕會回答派遣紀錄裡沒有這次派遣；`shentu dispatch stats` 會把這些紀錄當成讀不到的行跳過；自動事件調查會因為派遣紀錄有讀不到的行而停止，直到執行 `sudo shentu dispatch repair`，把這些行移到 `*.jsonl.bad`（保留，不會刪除），之後從下一輪巡邏起重新計數。

- 通知改用 `language` 設定的語言（v0.5.3 真 bot 驗收的 F-1、F-4）：自動事件調查、「Approved from Telegram」、配對與解除配對，以及攻擊偵測通知的標題，以前不管設定都是英文；現在 `language` 是中文時改用中文，和 bot 自己的訊息一樣。自動事件調查的通知用一般的說法寫出找到幾項，沒有建議時直接寫「這次沒有建議任何動作」。沒查到的項目只用固定字詞說明，子 Agent 寫的內容照舊不放進通知：子 Agent 現在要寫出是哪個工具，並從 `tool_failed`、`permission_denied`、`not_applicable`、`time_limit` 裡選原因（其他值一律算「其他」），程式另外會加上 `not_available` 和 `findings_cut`，派遣紀錄也會保存（`unchecked_why`）；子 Agent 選的原因在通知裡會標明是子 Agent 回報、未經確認；沒有固定字詞的項目只列數量，請當成「不知道」。確認後的通知先說會發生什麼事（「開始封鎖 192.0.2.30，24 小時後自動解除；是否成功以 bot 的回覆為準」），nft 指令改放在後面。每日報告和新發現報告裡的固定文字還是英文。

- 子 Agent 的建議會留下紀錄（F-3）：可以提出建議的子 Agent 每次回報都會在 log 記一筆 `proposals`（寫了幾項、留下幾項），每一項被拿掉的建議都用固定字詞記下原因：`ip_is_a_network`、`ip_not_one_address`、`action_not_propose_block_ip`、`duplicate_ip`、`too_many_proposals`、`role_cannot_propose`（只列前 20 項，也只記形狀：網段記成標準寫法，其他只留位址會用到的字元；另外記總數；派遣紀錄本身的上限記在 `proposals_cut`）。以前建議被拿掉和根本沒有建議，看起來是一樣的。現在會要求可以提出建議的子 Agent：只對證據明確的位址提出建議（已驗證攻擊群組裡的位址，或已驗證的 SSH 紀錄裡失敗很多次的位址），不要從 header 這類紀錄文字取位址；一個建議只放一個位址，不能放網段。自動事件調查也會向子 Agent 說明，這次的起因是一則已驗證的 L3 警報，而且這則警報的位址會排在最前面；重複的位址不再佔名額。建議仍然只是一顆按鈕：閘門和按下後的檢查都沒有改。

## v0.5.3 — 2026-11-22

- 建議按鈕按下後一定會有回覆（#163）：會先立刻回覆「正在重新檢查這個位址」，檢查之前先在 log 記下這次按下
  （`proposal_press`），重新檢查最多一分鐘，超過時間就用閘門的固定字詞拒絕；過程中出錯也會回覆並記錄。
  和以前一樣，按鈕按下後就算用掉了：因為檢查超過時間、出錯或被重啟中斷而被拒的按鈕不能再按，請改用下一次調查的按鈕。
- Telegram 的封鎖只詢問閘門會放行的位址（#155、#158）：從聊天管道執行 block_ip 時，會在要求按 ✅ 之前先跑一次 #108 閘門的檢查。閘門會拒絕的位址立刻被拒，不會出現 ✅；agent 只會收到閘門的固定字詞（和位址），閘門的原始訊息只留在伺服器的紀錄裡；確認之後封鎖本身失敗時，錯誤內容也只留在紀錄裡。確認過的封鎖在執行時照舊會再檢查一次。
- bot 等待時（#156、#158）：等待期間傳來的訊息，回覆會說明正在等什麼（上面的 ✅、驗證器的密碼，或伺服器以 `sudo shentu bot approve` 核准），不再回「上一個問題還在處理中」；等待期間傳來的問題不會交給 agent（驗證碼，以及 /lockdown、/new、/usage、/attacks 這些指令照常有效）。等待期間按下的建議動作按鈕或回覆建議按鈕會保留，之後可以再按；回覆建議不會再被用掉。
- `shentu dispatch`（#158）：參數錯誤時先顯示用法，在讀設定之前，不論是誰執行；參數正確時，`stats` 和 `repair` 才要求 root（Windows 是系統管理員）。`sudo shentu dispatch repair` 在 `*.jsonl.bad` 裡每一行壞紀錄只保存一次，每日報告會寫出搬出的行裡有幾行是新加入的。
- Next 15：在 import `next/headers` 的檔案裡，`const h = await headers(); h.get(name)` 和同步的 `const h = headers()` 會當成 `headers().get(name)` 來讀。所以這樣讀到的 Host header 傳進 redirect 時，由 js-open-redirect-next 回報（讀 `headers()` 的 SSRF 和命令注入規則也一樣）（#157）。
- Koa：Koa application 或 router 用 `use` 註冊的 middleware，只要函式把第一個參數當成 context 用，它的 context 經過解構和別名也追得到，和路由 handler 一樣（`app.use(async (ctx) => { const { host } = ctx.request.headers; ... })`）。用 `use` 註冊的 HTTP client interceptor 或函式庫的 plugin，不會被當成 middleware（#157）。
- Laravel：`$request->sort` 這種 magic property，以及 `->when($request->input('sort'), fn ($q, $s) => $q->orderBy($s))`（還有 `->unless`）的閉包，由 php-sqli-orderby-identifier 回報。前提是 `$request` 可能是 Laravel 的 request：檔案用到 Illuminate 的類別、宣告成 `Request` 型別、有類別 extends Controller，或在用到 Illuminate 的專案裡，它是函式沒有型別的參數（#157）。
- SSRF：檔案裡有更多種可能在別處替換 `console.log(u)`、`JSON.stringify(u)`、`String(u)` 的寫法時，URL 的 host 檢查不再保留：`Function` 當成值、`Function.prototype.bind`、`getPrototypeOf`、`Reflect.construct`、vm 的執行函式、`GLOBAL`、`top`、`this` 除了讀具名成員以外的用法、require 或 import `console` 模組，以及 `require(` 或 `import(` 的參數不是單純字串，或用到 `createRequire`（#157）。

### 升級說明

- 有上面這些寫法的檔案，在 `console.log(u)` 之後的 `fetch(u)` 會再次回報 SSRF，和 v0.4.3 之前一樣。因為新的 Next、Koa、Laravel 讀法，攻擊偵測判斷為可到達的路由也可能改變。

### 已知問題

- 型別名稱以 `Request` 結尾的資料物件（`SearchRequest $request`）會被當成 Laravel 的 request，和 FormRequest 一樣。
- Next 的 `headers()` 只在檔案自己 import `next/headers` 時才追。
- 來源是 request 的呼叫時，`in_array($request->query('s'), [...], true) ? $request->query('s') : null` 不會被當成值的檢查（magic property 的同樣寫法會）。
- `shentu usage` 沒有算進自動調查子 agent（`sub:incident`）的模型呼叫：測試機上 log 有 13 次，usage 只列 9 次；`shentu budget` 有算進去。修正（#164）排在 v0.5.4。
- 自動調查的通知和「Approved from Telegram」通知不論 `language` 設什麼都是英文。

## v0.5.2 — 2026-11-20

- 子 agent 專用模型（#135）：`[agents] base_url`、`model`、`api_key_env` 可以讓子 agent 用自己的模型；沒設定時沿用 `[llm]`。這台主機以外的模型（127.0.0.0/8、::1、localhost 以外都算）必須設 `[budget] monthly_tokens`，否則一個子 agent 都不跑，也不送出任何請求；用過外部模型的派遣，會在給 agent 的訊息、存檔和每日報告裡寫明。送出去的內容照舊遮罩。外部模型回錯誤時只留狀態碼，因為錯誤內容可能引用金鑰；不跟隨轉址；連線失敗時只保留失敗的種類，不帶網址。`[llm]` 的錯誤會先把金鑰（原樣和常見的編碼形式）換掉再截斷。
- 子 agent 同時執行（#136）：用這台主機以外的模型時，若本月 token 上限還容得下一整次派遣，而且有設 `monthly_cost` 時花費還不到一半，子 agent 會同時執行，各分得相同的 token 份額；模型在這台主機上（任何位址寫法）時，仍然依序執行。
- `sudo shentu dispatch repair`（#134）：把存檔裡讀不懂的行搬到 `<date>.jsonl.bad`，並刪掉空行，自動事件調查就不必再等最多 72 小時。檔案以一次 rename 換掉，存檔鎖改為 `dispatch/.lock`。在 Windows 上，它和 `dispatch stats` 要以系統管理員身分執行；其他使用者執行時，兩個指令都會在讀設定之前先這樣提示。
- 操作者回饋（#137）：派遣的回報下面，bot 會給已配對的人「👍 有用」「👎 誤報」兩個按鈕，只能按一次，7 天內有效。`sudo shentu dispatch stats [--days 7] [--json]` 依角色加總數字，並在固定範圍內提出調整建議（步數 4～10、token 20,000～60,000、檢討提示詞）。工具只可能被建議移除、絕不新增；目前不會產生工具建議。Shentu 不會自己套用。
- 平台（#138）：角色只拿得到這個平台能用的工具，其餘列為沒有檢查；只有 Linux 會提出封鎖建議；macOS 目前只跑 `surface`；自動事件調查只在 Linux 執行，其他平台不占每日次數。

### 升級說明

- `[agents]` 的模型若寫成區網位址或主機名稱（包括網路上另一台機器的 Ollama），都算這台主機以外；127.1、0.0.0.0、[::]、這台主機自己的區網 IP 也一樣。必須設 `[budget] monthly_tokens`。

### 已知問題

- 用單價高的模型時，一次派遣的花費可能一次就超過 `monthly_cost` 的一半；上限擋得住之後的呼叫，擋不住那一次。
- bot 和巡檢各自為自己的派遣預留額度，看不到對方的預留。
- 自動事件調查目前在 Windows 和 macOS 上都不執行，包括 incident 角色（在 Windows 上，這個角色可用的工具較少，也不提出建議）。

## v0.5.1 — 2026-11-20

- 派遣存檔（#112）：每一次子 agent 派遣，在回報交回 agent 之前，都會存進 `state_dir/dispatch/<date>.jsonl`（檔案 0600、目錄 0700，保留 30 天）。存的是角色、狀態與原因（固定字詞）、各項計數，以及建議封鎖的位址（canonical 形式）和 Telegram 閘門對每一個的判定。子 agent 或紀錄寫的文字一律不存。寫入和讀取時都會逐欄檢查；其他使用者寫得進去的存檔，或是連結，都不會讀。每日報告新增一段，列出最近一天的派遣，位址遮罩成 /24（IPv6 是 /64）。
- 建議動作按鈕（#116、#122）：Telegram 的回答派遣過子 agent 之後，bot 會列出建議封鎖的位址。當下通過 `block_ip` 從 Telegram 執行時的檢查（含 #108 的閘門）、而且以 canonical 形式寫的，各附一顆按鈕，最多五顆；其餘只寫出固定字詞的原因。按鈕只帶派遣 id 和一個序號。按下後會再檢查一次，接著要按 ✅（`[bot] confirm = 4` 也一樣），然後才封鎖。換了配對、超過 24 小時、按第二次（重啟後也一樣），或存檔裡的位址不同，都會拒絕。
- 自動事件調查（#117），預設關閉（`[agents] auto_incident`）：巡檢推送的 L3 群組，會自動派出唯讀的 `incident` 子 agent。每輪最多一次、每天最多 3 次、同一個群組一天一次；未查證或溢出的群組不派，沒設 `[budget] monthly_tokens` 或已用超過 80% 也不派，存檔或 `log.jsonl` 讀不到結尾時也不派。通知只有固定字詞和數字；它的建議動作也用同樣的按鈕，只在 bot 服務執行中、而且能改防火牆時才送出。
- bot 和 `shentu chat` 的每月 AI 預算上限：`log.jsonl` 讀不到結尾時，當成預算已用完。

### 已知問題

- 子 agent 仍然依序一個接一個執行，而且只在 Linux 上開發與測試。
- 存檔裡有寫到一半的行時（例如磁碟滿了），自動事件調查會停最多 72 小時（通常約兩天），直到那個檔案離開讀取的範圍；每日報告會寫明。
- 用 7B 的本機模型時，子 agent 常常用完 6 步，被標成未完成。

## v0.5.0 — 2026-11-20

- 子 agent（Linux、單機）：在 Telegram bot 和 `shentu chat` 裡，agent 可以用 `dispatch` 工具把唯讀的檢查交給最多 3 個子 agent，每個子 agent 一個角色：`patrol`、`surface`、`attack` 或 `incident`（#101）。每個角色有固定的唯讀工具清單；子 agent 不能封鎖或解除封鎖位址、不能發通知、不能用 skill，也不能再派遣。子 agent 依序一個接一個執行。巡檢輪次和 eval bot 不會派遣。
- 上限：每個子 agent 最多 6 次模型呼叫、每步 3 個工具呼叫、每次 2048 個輸出 token、合計 40,000 個 token、5 分鐘；一次派遣最多 120,000 個 token、12 分鐘，月預算照樣適用。每次呼叫前先估 token、呼叫後再計入，reasoning token 也算。被上限擋下、或沒有照規定格式回報的子 agent，會標成未完成並寫出原因，不會當成已完成。被時間上限切斷的模型呼叫不再重試。
- 回報：每個子 agent 用固定的 JSON 格式回答（發現、建議、沒查到的項目），逐欄檢查並遮罩，agent 讀到時標成 untrusted。封鎖建議只是建議：派遣之後，同一段對話裡每一次 `block_ip` 或 `unblock_ip` 都要按 ✅ 按鈕，`[bot] confirm = 4` 也一樣，直到 `/new` 為止；稽核紀錄會寫出是哪一次派遣。bot 的進度訊息會顯示子 agent 的步驟（最後 12 步），不認得的工具名稱顯示成「未知工具」。

## v0.4.3 — 2026-11-20

- SSRF：URL 的 host 檢查過之後，`console.log(u)`、`JSON.stringify(u)`、`String(u)` 不再讓檢查失效，條件是檔案只用 `console`、`JSON`、`String` 來呼叫（沒有同名的參數或宣告，沒有 `console.log = f`），也沒有可能在別處替換這些呼叫的寫法（`globalThis` 這類 global 物件除了讀具名成員以外的用法、`eval`、`Function(`、`with` 敘述、改寫內建物件的 prototype）（#119）。
- JavaScript 的路由 handler：字串 key 的解構 `const { 'x-forwarded-host': xfh } = req.headers` 追得到，這個值改由 js-ssrf-host-header 回報，不再是 js-ssrf-http-request。Koa 的路由 handler 參數解構時取了 `request`（`({ request }) => request.header.host`），在這個檔案或專案裡的其他檔案有 import `koa`、`@koa/router` 或 `koa-router` 的情況下，就當成 Koa 的 context（#119）。
- 新的來源：Next 15 的 `(await headers()).get(...)`，這樣讀到的 Host header 傳進 redirect 時由 js-open-redirect-next 回報；php-sqli-orderby-identifier 讀 Laravel 的 `Request::query(`、`Request::get(`（`DB::raw`、`->orderBy(`）（#118）。
- NestJS：整個 `@Headers()` 物件的欄位寫進回應（`res.send(` 裡的 `h['x-note']`）時，由 js-xss-response 回報（#125）。
- 去除重複回報。同一個呼叫只由一條 SQL injection 規則回報：兩條規則在同一行的同一個呼叫都會報時，其中一條讓另一條回報（`yields_to`）。`->where(` 用 Symfony 的 `$request->query->get(` 時只歸 php-sqli-doctrine-query-text，不再同時由 php-sqli-drupal-db-query 回報；`DB::raw(...)` 放在 php-sqli-laravel-raw 的呼叫裡，在 laravel-raw 也回報時歸 laravel-raw。同一行的其他呼叫照樣回報（#125）。另外在 SSRF 規則裡，`h` 是整個 NestJS `@Headers()` 物件或 Express 的 `r.headers` 時，`const x = h` 之後的 `x.host`（`x['Host']`、`x['x-forwarded-host']` 也一樣）只由 js-ssrf-host-header 回報，不再同時由 js-ssrf-http-request 回報；名稱也可能是 request 的其他值時（在某個分支裡是 `r.query`），兩條規則照樣回報（#132）。

### 升級說明

- 有些回報換了規則：用 request 輸入組成的 `sa.text(...)` 改由 python-sqli-sqlalchemy-text 回報，不再是 python-sqli-dbapi-format（#118）；用字串 key 解構出來的 Host header 改由 js-ssrf-host-header 回報，不再是 js-ssrf-http-request（#119）；兩條 SQL injection 規則都會報的呼叫只報一次（#125）。php-sqli-laravel-raw 的修正建議加了說明：ORDER BY 的欄位和排序方向要對照白名單。因為這些變動，攻擊偵測判斷為可到達的路由也可能改變。

### 已知問題

- 用 `app.use` 註冊的 Koa middleware 不是路由 handler：它的 context 只認直接的寫法（`ctx.request.headers['x-forwarded-host']`），不追解構（`const { host } = ctx.request.headers`），也不追別名（`const h = ctx.request.headers`）。
- 每個分支都重新指定過的名稱，在分支之後仍然會被追蹤，所以會多報。
- Next 15 的 `const h = await headers(); h.get(name)` 和同步的 `h = headers()` 還不算來源。
- JavaScript 的只讀呼叫判斷還看不到 `Object.getPrototypeOf`、`Function` 的別名、`Reflect.construct`、`vm.compileFunction`，也看不到經由 `this`、`GLOBAL`、`top` 取得的 global 物件；`typeof window` 會讓整個檔案回到「`console.log(u)` 就讓檢查失效」。

## v0.4.2 — 2026-11-20

- JavaScript 規則不管路由 handler 的 request 叫什麼名字都追得到：不叫 `req` 的參數（`(r, s) =>`）、不叫 `ctx` 的 Koa context、別名（`const q = r`、`const h = r.headers`），以及解構（`({ headers }, res) =>`、`const { headers, hostname: hn } = r`、`const { host } = req.headers`）。所以 `r.hostname`、`r.get('host')`、`c.host` 和解構出來的 `headers` 現在都會回報；這樣讀到的 Host header 歸 js-ssrf-host-header，其他 header 歸 js-ssrf-http-request。request header 的索引照 Node 的存法以小寫讀（`r.headers['Host']`）。在 SSRF 規則裡，Koa 的 `ctx.header` 和 `ctx.request.get(` 也算來源，Host header 另外加上 `ctx.request.header.host` 和 `ctx.request.headers.host`（#106）。
- NestJS：在讀 `@Req()` 的 13 條 JavaScript 規則裡（SSRF、SQL 與 NoSQL injection、命令注入、程式碼執行、路徑穿越、LDAP injection、反序列化），`@Request()` 和 `@Req()` 一樣算 handler 的 request。兩者都只有在這個檔案或專案裡的其他檔案 import 了 `@nestjs/common` 或 `@nestjs/core` 時，才算 NestJS 的；其他情況就是普通的物件（#103、#106）。
- Python：用反斜線接到下一行的 `global`、`nonlocal`，會讀到整個敘述結束，下一行的名稱也算宣告（#103）。
- SSRF：URL 的 host 檢查過之後，`a = u.valueOf()` 再改 `a`，或用計算出來的名稱呼叫 `u` 的方法（`u['valueOf']()`、`u[k](...)`），都會讓檢查失效，和 `a = u` 一樣（#103）。

### 修正

- systemd 的 userdb 目錄（`/etc/userdb`、`/run/userdb`、`/run/host/userdb`、`/usr/local/lib/userdb`、`/usr/lib/userdb`）有任何項目、或讀不到時，伺服器自己的帳號擁有的網站紀錄不再能當封鎖依據：userdb 可以加上 `/etc/passwd`、`/etc/group` 看不到的帳號和群組成員（#113）。
- 防禦性檢查：封鎖檢查也認得 `inet_aton` 寫法（`3405803788`、`0xcb.0.113.12` 等），封鎖檢查和 campaign 都把 `::ffff:a.b.c.d` 當成 `a.b.c.d`；存取紀錄本來就不會產生這些寫法（v0.4.0 起只收一般位址，`::ffff:` 也會讀成 IPv4），實際行為不變（#113、#124）。

### 升級說明

- 有些 JavaScript 的發現會換一條規則回報：以 `r.headers['X-Forwarded-Host']` 或 `const { host } = req.headers` 讀的 Host header，改由 js-ssrf-host-header 回報，不再是 js-ssrf-http-request；專案沒有 import NestJS 時，`@Req()` 由 js-ssrf-http-request 回報；`const { host } = req.headers` 寫進回應，js-xss-response 不再回報，因為從 v0.4.1 起 Host 不算 XSS 的輸入。攻擊偵測認定可到達的路由也可能跟著變。
- 主機的 systemd userdb 目錄有任何項目時，升級後伺服器自己的帳號就不再算獨立：v0.4.1 能當封鎖依據的紀錄（例如 Rocky 9 的 nginx），會重新判成 `web_user_writable`。條件見 `docs/attack-detection-limits.zh-TW.md` 的「哪些網站紀錄可以支撐封鎖」。Ubuntu 24.04、Rocky 9 的預設安裝五個目錄都不存在，不受影響（4fcfc52 在兩台實機驗收時實測）。
- 更正 v0.4.1 的說明：「用其他寫法記下的位址（方括號、port、zone、多寫的 0）也會被拒」在實際的存取紀錄流程裡碰不到，因為紀錄只收一般位址；只有紀錄裡出現 IPv4-compatible（`::a.b.c.d`）或 NAT64（`64:ff9b::a.b.c.d`）位址時才會生效。已發版的 v0.4.1 條目原文不改。

### 已知問題

- Koa handler 的 context 是看 handler 怎麼用它來認（`c.request`、`c.response`、`c.state`、`c.throw`、`c.assert`，或設定 `c.body`、`c.status`、`c.type`）；其他參數都當成 Express 的 request。解構的參數也當成 Express 的 request，所以 Koa 的 `({ request }) =>` 不會追。巢狀解構（`{ headers: { host } }`）和字串 key（`{ 'x-forwarded-host': xfh }`）也不追；後者仍會回報，只是歸 js-ssrf-http-request。
- request 的別名以函式為單位記錄；別名只要在某一個分支被重新指定，就所有路徑都不再追。
- 檔案沒有 import NestJS、專案裡也沒有時，`@Req() req` 不算 NestJS 的：它的 `req.headers.host` 會同時被 js-ssrf-host-header 和 js-ssrf-http-request 回報。
- URL 檢查偏向保守：檔案裡任何地方有 `global u` 或 `nonlocal u`（含反斜線接行），整個檔案的 `u` 都不算檢查過；檢查後的 `fetch(u.valueOf())`，以及無害的 `u['toString']()`，也會回報。

## v0.4.1 — 2026-11-20

- 主機盤點會對開了 HTTP/2 的 nginx 1.9.5～1.31.8 提出警告（`listen ... http2`，或對 server 生效的 `http2 on`）：CVE-2026-123007 和 CVE-2026-123633 是 HTTP/2 的記憶體錯誤，用戶端可以讓 worker 當掉。請更新到 1.31.9 或 1.30.7，或 distro 修補後的套件；更新前先改回只用 HTTP/1.1 就沒有這個問題。這只是建議，不會改設定。套件的 changelog 已列出這兩個 CVE（distro 已 backport 修補）時不警告；distro 的公告進了 OSV 之後，套件掃描就會報，這項檢查補的是 nginx.org 的套件和自行建置的 nginx，套件掃描看不到這兩類。
- 伺服器自己的帳號（例如 Rocky Linux 的 `nginx`）擁有的網站紀錄，在沒有其他程式用這個帳號執行時，可以和 root 擁有的紀錄一樣當封鎖依據：沒有 PHP-FPM pool、systemd unit、crontab、supervisord 程式、sudo 或 doas 規則、登入 shell，巡檢時也沒有伺服器本身以外的程序；帳號資料只來自檔案，要查的也都讀到了。有任何一項讀不到，紀錄就仍是 `web_user_writable`。共用的預設帳號（`www-data`、`apache`、`nobody`）一律不算。其他條件見限制文件 `docs/attack-detection-limits.zh-TW.md` 裡，說明哪些網站紀錄可以當封鎖依據的那一段。
- nginx 送到 journald 的存取紀錄（`access_log syslog:server=unix:/dev/log,...`）會被讀取，並逐行查證：只有經 syslog、由 nginx 本身的程式、以 worker 的帳號在 `nginx.service` 裡送出的那一行才算查證。其他程式送出的行會讀，但不算查證。
- 新增 `shentu log-trust suggest`，列出讓這台主機的網站紀錄能當封鎖依據的改法：nginx 送 journald 的那一行設定、調高 journald 對 nginx 筆數上限的 drop-in、`kernel.yama.ptrace_scope = 1`，以及 PHP-FPM 改用各自帳號的 pool。它只列出建議，不會改任何設定。
- Apache 的模組改用名單判斷：只做設定、限制存取、快取或 proxy 的模組沒有影響；會用子程序帳號執行程式的模組，以及 `RewriteMap` 的 `prg:`，要 `ptrace_scope` 1 以上；`mod_php`、`mod_cgi` 和不認得的模組都算應用程式碼。
- 在路由 placeholder 那一段、帶有 `;` 參數的攻擊命中（例如 `/user/:id` 的 `/user/42;x`），現在會到 L2；先前只到 L1。
- L3 用的回應大小基準，現在只排除被升到 L2 的請求；沒有對應到路由的命中和雜訊命中，都會算進基準。
- 規則更準確：同一行被兩條規則重複回報的情況，現在只由一條規則回報（Host header 和 SSRF、SQL injection、`ORDER BY` 識別字）；解析後的 URL 已用固定的白名單比對過 host，SSRF 就算已檢查。有些 finding 會多出來，有些會不見，攻擊偵測認定能進入的路由也會跟著變。

### 修正

- 從 Telegram 呼叫 `block_ip`，現在只封鎖 Shentu 已查證證據的位址：已查證的 L2 或 L3 攻擊群組有列出它，或有 sshd 自己寫下的 SSH 登入紀錄。其他位址在 Telegram 一律拒絕，要到伺服器上用 `shentu chat` 查看並封鎖，和 v0.4.0 對未查證嘗試的說法相同。先前攻擊群組沒有列出的位址（超出群組列出的 10 個、群組已從紀錄中清掉，或紀錄裡的寫法不同），只看 SSH 登入紀錄，所以沒有 SSH 紀錄的位址，可以憑未查證的嘗試從 Telegram 封鎖。一個群組最多列出 10 個位址，所以即使是已查證的 L2 或 L3 群組，第 11 個以後的位址從 Telegram 也會被拒絕，這是設計如此，要到伺服器上封鎖。
- 在伺服器上，超出群組列出位址數的位址，會和列出的位址一樣被拒絕，同網段的其他位址也是；群組被併進溢出彙總之後也一樣。紀錄裡寫法不同的位址也會被拒絕，包括方括號、port、zone、多寫的 0（例如 `203.0.113.012`，兩個讀法都比對），以及寫在 IPv6 裡的 IPv4。已查證的群組只放行它列出的那個位址。溢出彙總或依 sink 彙總的群組，來源超過它保留的 hash 數（64 個）之後，會拒絕所有沒列出的位址；營運者可以在伺服器上覆寫。

### 升級說明

- v0.4.0 已知問題寫的「預設安裝的 nginx 紀錄不能當封鎖依據，v0.4.1 會處理」，現在的狀況如下（完整說明見 `docs/attack-detection-limits.zh-TW.md`）：Debian 12、Ubuntu 24.04 的 nginx 仍是 `web_user_writable`（`www-data` 也是 PHP 的帳號），要把存取紀錄送到 journald，並設 `ptrace_scope` 1；Debian 12、Ubuntu 24.04 的 Apache 在 `ptrace_scope` 1 時就算查證；Rocky 9 的 nginx 仍是 `web_user_writable`，因為預設的 `nsswitch.conf` 也會問 sss，確定沒在用 SSSD 時把 sss 去掉，PHP-FPM 用 `apache` 帳號，就算查證；Rocky 9 的 httpd 要設 `ptrace_scope` 1，如果 `mod_lua` 還載入著，各處也都要 `AllowOverride None`。
- 紀錄改判為查證之後，新的嘗試會進查證過的群組；舊的未查證群組最多保留 7 天才到期，這段期間同一個目標可能出現兩組。新的 journald 來源第一次只從最新的位置開始讀，不讀以前的紀錄。

## v0.4.0 — 2026-11-18

- 攻擊偵測（Linux）：每一輪巡檢都會讀網站伺服器的紀錄，挑出打向這台主機真實存在的漏洞的請求。它只告警，不會自己封鎖。看不到什麼、可能漏掉什麼，列在 `docs/attack-detection-limits.zh-TW.md`。
- 漏洞面：每日巡檢把這台主機已知的漏洞存到 `state_dir/surface.json`，其他輪次讀這份：程式碼稽核的結果，同一個檔案看得出來時，附上註冊該 handler 的路由（#84）；應用程式相依套件與已安裝 OS 套件的漏洞公告，版本照 dpkg 與 rpm 的規則比較；已安裝的 WordPress 外掛與版本（#91）。漏洞面不存在、讀不到或超過 26 小時，會在該輪的通知和報告裡寫明，不會默默沿用。
- 紀錄來源：nginx 與 Apache 設定裡寫的 access log（含自訂格式）、PHP-FPM 的紀錄，以及應用程式 unit 的 journald；每輪從上次讀到的位置接著讀，紀錄輪替也接得上（#85）。只有確定只有 root 寫得進去的紀錄才算已查證；其他紀錄裡的嘗試標成未查證，告警會寫出原因。
- 27 條攻擊特徵，由 Shentu 自己撰寫，或從審過的 nuclei-templates（MIT，見 `detect/sig/NOTICE`）起草；請求最多解碼兩輪後比對（#87）。只打到有漏洞 handler 的路由是 L1；同時帶有該漏洞類別的 payload 是 L2；L3 要有生效的跡象：回應大小和這條路由平常差很多，或錯誤紀錄在有漏洞的檔案與行號出現例外（#90）。請求在可能藏 payload 的地方被截斷時是 Unknown。主機沒有的漏洞算雜訊。
- 告警是偵測器自己寫的純文字，經由通知管道送出，不經過模型。嘗試依網段（/24 或 /64）、目標與等級分組，同一組一天只送一次。L1 只在每日報告裡計數，不推送；Unknown 要同一個目標 24 小時內累積 20 筆才推送。樣本裡的敏感參數會遮罩，每日檔案 `state_dir/reports/attacks-<date>.txt`（保留 30 天）的位址也會遮罩（#90、#91）。`shentu detect [--since] [--json]` 讀一輪並判定，但不送出也不存檔；`attack_attempts` 工具和 bot 的 `/attacks` 列出最近一天的群組。
- `block_ip` 與攻擊偵測：偵測器看過的 IP，要有它自己的、已查證的 L2 或 L3 群組，經營運者確認後才會封鎖。來自未查證紀錄、只有 L1 或 Unknown 的嘗試，以及內部位址，一律拒絕，除非營運者在伺服器上（`shentu chat`）用 `override_unverified` 覆寫；Telegram 永遠不行。只列在多個來源合併的溢出彙總組裡的 IP，有沒有覆寫都拒絕（#91）。在 Ubuntu VM 上驗收：已查證紀錄裡的攻擊判成 L3，可以封鎖；未查證紀錄裡的最多到 L2，從 Telegram 封鎖會被拒絕。
- `block_ip` 的 SSH 證據，只有 journald 裡 sshd 自己的事件確認過的登入才算（#91）：在 sshd 自己的 unit（cgroup）裡由其他程式寫進 journald 的 sshd 紀錄（例如用 `logger`），不能再當封鎖依據；v0.3.1 會封。偽造進文字紀錄的本來就會拒絕。
- 引擎：跳過不會改變結果的 summary 計算，分析時也少做複製。以 Mac 本機的 user CPU 時間量，WordPress 掃描比 v0.3.1 快約 34%，TypeScript 專案快約 22%，結果完全相同（#92）。以 Ubuntu 24.04 VM（arm64、4 CPU、4 GB）上的實際經過時間量，同一台機器依序跑三版，WordPress 掃描 97.2 秒（v0.3.1 120.0 秒、v0.3.0 72.1 秒），比 v0.3.1 少 19%；三版都是 2279 個檔、43 筆結果，記憶體高峰都在 848～858 MB；每日巡檢（root）126 秒（v0.3.1 146 秒、v0.3.0 99 秒）。benchmark 不變：已公開漏洞 97 個抓到 16 個、已修版本誤報 1 個；holdout 30 個抓到 3 個；TypeScript 18 個抓到 1 個、已修版本誤報 1 個。
- `tools/detecteval`（CI 會跑）用合成的請求衡量攻擊偵測（#94）：從 nuclei-templates v10.5.2 轉出的請求：同類別的特徵比中 40.5%（有分類的 3822 個模板中 1548 個）。這是請求行的比中，不是告警；8 個應用程式、152 條路由的一般請求：誤報 0 筆，95% 上限約 0.8%（其中只有 363 筆在追蹤參數以外有差異，所以只能說誤報率低於約 0.8%）；針對測試主機真實存在的漏洞的模板：10 個中 3 個告警，其中 2 個只到 L1（payload 在請求本文裡）。

### 修正

- 同一個請求在同一行程式碼命中多條規則時，只發一則告警，並列出所有規則，不再每條規則各發一則（#97）。
- 套件 CVE 的告警不再附上路由的說明；那段說明只放在你自己程式碼的告警裡（#97）。
- 紀錄檔或上層目錄透過 ACL 讓其他帳號可以寫入時，原因裡會寫出是哪個帳號，例如 `ACL grants write to www-data (uid 33)`（#97）。
- 用非 root、也不在 `systemd-journal` 或 `adm` 群組的帳號跑巡檢時，SSH 的結果會標成「只讀到一部分」（#97）。

### 升級說明

- 修正之前的 v0.4.0 版本存下的攻擊紀錄（每條規則一組），載入時會合併成新格式（每行程式碼一組）（#97、#98）。升級前的次數是下限：同一行上不同類別的規則被不同請求打到時，次數可能偏低。這只影響顯示的次數，不影響告警或封鎖。v0.3.x 沒有攻擊紀錄，從 v0.3.x 升級不需要合併。

### 已知問題

- 攻擊偵測只支援 Linux。
- access log 不記錄請求本文（POST 表單、JSON、上傳檔）：payload 放在那裡就看不到，這類請求最多是 L1。
- 特徵比對的是攻擊的原始寫法。改寫過的寫法（其他編碼、加料的路徑、SQL 裡的註解或其他空白字元、用引號拆開的指令）可能漏掉。
- Debian、Ubuntu、Rocky Linux 預設安裝的 nginx，v0.4.0 都會把 access log 判成 `web_user_writable`（網站帳號可寫），所以只能告警、不能當封鎖依據。Debian、Ubuntu 上 nginx 和 PHP 都用 `www-data`，風險是真的（Ubuntu 的紀錄屬於 `www-data:adm`，logrotate 也用 `create 0640 www-data adm` 建檔）；Rocky 上 nginx 用 `nginx` 帳號、PHP-FPM 用 `apache` 帳號，寫不到 nginx 的紀錄，是 v0.4.0 判得比較保守。手動改擁有者，下次輪替時會被改回去。v0.4.1 會處理。Rocky Linux 的預設 httpd 設定會載入白名單以外的模組，所以 Apache 的紀錄一律判成 `web_user_writable`；這些模組的評估排在 v0.4.1。
- 目前還沒有針對個別 WordPress 外掛漏洞的特徵。
- 掃描仍比 v0.3.0 慢：WordPress 約 35%（上面 Ubuntu VM 的實際經過時間），TypeScript 專案約 20%（Mac 本機的 user CPU 時間，#92）。
- v0.3.1 仍未解決的：CVE-2021-23664 的已修版本仍會被報；WordPress 上傳暫存路徑的 `filesize()`；`markup` 不會追進先組在變數裡的標記。

## v0.3.1 — 2026-11-16

- 程式碼稽核規則從 70 條增加到 127 條（PHP 25 → 51、Python 22 → 43、JavaScript 與 TypeScript
  23 → 33）。PHP：WordPress、Laravel、Symfony、Joomla、Drupal、CodeIgniter、Yii 與 Smarty 的危險呼叫，
  socket 與 HTTP client、XML DTD、template 字串、加密金鑰與 shortcode（#76）。Python：keyword 參數（`args=`、`search_filter=`、`where=`）、ldap3 filter 與經過 helper 的流向（#36）。JavaScript 與
  TypeScript：Koa 和 Express 串接式回應、BSON 與 launder 的 sanitizer、Host header 的 open redirect 與 SSRF；
  `.execute(` 只在可能是資料庫 client 的物件上才算（#70）。
- v0.2.5 列出的已知誤報，已經在引擎修正：有 import `typeorm` 的檔案，TypeORM repository 的呼叫不算 MongoDB 查詢；檔案也用了 MongoDB repository、driver 或 Mongoose 時照樣算（`unless_imports`，#59）；`shell: true` 的 `spawn()` 和 `execFile()`，只有指令或參數帶有輸入才報，只有選項帶輸入不報（一個危險呼叫可以有多個 `[[args]]`，#62）；每條路徑都設了 `Content-Type: text/event-stream` 的 Server-Sent Events handler 不算 XSS （`unless_content_type`，#58；`unless_at`，#57）；`->get_settings()` 只在繼承 `\Elementor\Widget_Base` 的類別裡才算 Elementor widget 的輸入（#60）；用 `array_map` 加上回傳常數的 callback 組出的 placeholder 清單不算輸入（#61）；`zipfile.ZipFile(request.files[...])` 開的是上傳檔的串流，不是路徑（`unless_subscript`，#67）。
- `js-ssrf-http-request`（漏報）：Koa、hapi 與 Fetch API 寫法的 Referer／Origin 之前沒被當成輸入，
  `fetch(ctx.request.header.referer)`、`fetch(request.headers.referer)`、`fetch(request.headers.get('x-callback-url'))`
  會漏報；現在都算輸入（Host 除外，那是 Host header 規則的輸入），規則格式的 `source_args` 也新增 `"!name"` 排除值。
  `php-sqli-string-concat` 與 `php-sqli-prepare-query-text`（重複回報）：輸入寫進 `prepare()` 的查詢文字時，兩條規則之前在同一行都會報一次，現在只由 `php-sqli-prepare-query-text` 回報。benchmark 的數字不變。
- 引擎：`new URL(a, base)` 的 `a` 以 `/` 或 scheme 起始時，路徑和 query 只取自 `a`（#63）；同一個檔案裡已知類別的物件，呼叫它的方法會追進方法裡（#64）；用 regex 從起始處比對、固定值起始的檢查（`re.match(re.escape(base) + r'/[a-z]', url)`）對 redirect 和 URL 規則算是檢查（#65）；會追進回傳字串常數的
  helper（#66）；`markup`：輸出類的危險呼叫，只有在輸入前面接著 HTML 標記時才報（#71）；recursive 的呼叫 cycle
  會一直追到結果不再改變，成本只算一次，WordPress 呼叫沒有跟完的檔案從 48 個少到 4 個（#72）；Host header 規則用
  `route_input = false`，Express 模型也認得 Koa 的 `ctx`（#50）。
- 主機盤點會對 Apache 2.4.55～2.4.70、載入 `mod_http2` 並在 `Protocols` 開了 `h2` 或 `h2c` 的情況提出警告（CVE-2026-119618；請更新到 2.4.71，更新前先把 `Protocols` 設成只有 `http/1.1`）（#54）。可能載入 `mod_http2` 或開啟 h2 的檔案讀不到時（沒有權限、不能用的連結），
  這項會列為沒有檢查，不再當成沒事；警告也註明發行版已經 backport 修補時可以不理會。
- 程式碼稽核：接續的掃描在跑到上次位置前就沒有時間時，保留原本的位置，位置也改用根目錄的路徑記錄；vendor、
  node_modules 和 WordPress 的程式碼資料夾只在網站根目錄之下才算；`wp-content/blogs.dir/*/files`，以及沒有網站首頁檔的 `/var/www/<uploads|files>`，都算上傳資料夾；`authorized_key_unparsed` 只列出前 20 個行號（#73）。
- 登入紀錄沒有完整讀到時（root 以外的帳號看不到 journald 的系統紀錄、讀不到 `auth.log` 或 `secure`、
  紀錄只讀到一部分），hourly 和每日報告都會把 SSH 登入列為沒有檢查。之前這個情況只會寫「nothing new」（#80）。
  寫出的原因是紀錄不能用的真正理由（例如沒有任何登入的主機：journald 沒有 sshd 紀錄，也沒有文字紀錄），只有缺少權限時才建議用 root 執行；macOS 的 sshd 紀錄不在 Shentu 讀的地方，報告會明說 macOS 上沒有 sshd 紀錄來源。
- Linux 版本查 DNS 時不再帶 EDNS(0) 記錄，和 glibc 一樣：有些 DNS 伺服器（例如 VMware NAT 的
  DNS）回應這樣的查詢時會少了位址，所以每次查詢（OSV、GitHub）都失敗，回報「no such host」。
  如果查詢還是失敗，每日報告的 Not checked 會提示檢查這台主機的 DNS（#80）。
- `block_ip` 不再執行在這兩個情況：IP 的 SSH 登入紀錄只來自主機上任何人都能寫入的文字紀錄（`verified` 為 false），
  或是登入紀錄讀不到。管理員自己確認過紀錄後，可以在 `shentu chat` 用 `override_unverified` 照樣執行；
  從 Telegram bot 不能用，每個確認等級都一樣。
  這個檢查只看 SSH 登入紀錄：用 `log_search` 讀 syslog、nginx 或應用程式的紀錄而提出的 `block_ip`，
  不在檢查範圍內，要由管理員自己確認。
  journald 裡完全沒有 sshd 紀錄的主機（只有文字紀錄），只要 IP 有 SSH 登入紀錄，`block_ip` 都不會執行，
  不管紀錄上寫的是什麼時間；這時不能從 Telegram 執行，只能在伺服器上用 `shentu chat` 加 `override_unverified`。
  `ssh_logins` 最多回查 720 hours，和這個檢查一樣（#80）。因為登入紀錄可能是偽造而不執行時，訊息會列出這些紀錄所在的文字紀錄檔。
- macOS：binary plist 的 array 和 dictionary 項目也計入讀取上限，UTF-16 字串每個字元算 9 bytes；最後一個字元是 space 的程式路徑照原樣保留；同一個 PID 出現在兩行 `ps` 輸出時標為 `parse_error`；`periodic_conf_files`
  多於 16 個時，沒有讀到的會列出來（#80）。CI 在 macOS 15 上跑 `go vet` 和 `go test`（#81）；還沒有提供 macOS
  執行檔。
- 測試裡看起來和憑證一樣的測試值，改成執行時才組出來，repo 裡不再有金鑰格式的字串（#77）。
- 和 v0.3.0 比較的 benchmark：已公開漏洞 97 個抓到 16 個（原本 15 個），修補版誤報 1 個（原本 0 個，見下方）；
  保留測試案例（held-out）30 個抓到 3 個（原本 2 個），沒有修補版誤報；TypeScript 案例 18 個抓到 1 個、
  修補版誤報 1 個（n8n），都沒有變。

### 已知問題

- CVE-2021-23664（`@isomorphic-git/cors-proxy`）：`js-ssrf-http-request` 在修補版仍會報出。這個 proxy 在通過
  allowlist 檢查後才送出 `req.url`，引擎還不會把這個檢查當成 sanitizer；之後會使引擎辨別送出請求前的這類檢查。
- 規則變多，掃描時間變長，因為每個檔案要跑的規則更多：WordPress 多了 40～60%，依機器而定（在 Ubuntu VM 上，
  程式碼稽核從 73.8 s 變成 120.0 s，每日巡檢從 100 s 變成 144 s，結果數與 RSS 最高值都沒有變），TypeScript
  專案多了 43%。根本的修正排在 v0.3.1 之後。
- `block_ip` 的檢查只包含 SSH 登入紀錄（見上方）：根據別的紀錄要求的 `block_ip`，要由管理員自己決定。
- `php-deserialization-phar-wrapper` 仍會把 WordPress REST attachments controller 裡對上傳暫存路徑做的
  `filesize()` 報出來：引擎還分不出上傳檔的 `tmp_name` 和客戶端填的 `name`。
- `markup` 不會追蹤先在變數裡組成的 HTML 標記（`const h = '<p>' + x; ctx.body = h`）。

## v0.3.0 — 2026-11-13

- 支援 Windows Server 2022 與 2025，已在 GitHub 提供的 Windows Server 2022/2025 測試機上驗證（amd64，
  另建置 arm64）：Windows 收集器只透過 Windows API
  讀取主機（登錄檔、服務、程序、通訊埠、帳號、排程工作、事件記錄、WMI 與防火牆），不用
  PowerShell，也不執行外部指令。
- Windows 檢查：自動啟動項目（Run 機碼、服務、排程工作、啟動資料夾、WMI 事件訂閱）、未啟用
  NLA 的 RDP、SMB 簽章與 SMBv1、不安全的 WinRM、防火牆設定檔、Defender 狀態與排除清單、
  登入失敗與記錄被清除。
- 依 Microsoft 每月安全性更新（MSRC）比對缺少的 Windows 更新，並以 CISA KEV 清單標出已被
  利用的漏洞、優先列出。
- IIS：從 `applicationHost.config` 取得網站根目錄；程式碼稽核會讀取 ASP 與 ASP.NET 頁面，
  找出 webshell 與上傳目錄裡的腳本，UTF-16 頁面也包含在內。
- 兩個 Windows 服務：`Shentu`（巡邏）與 `ShentuBot`（Telegram），從 `%ProgramFiles%\Shentu`
  以 `shentu service install [--bot]` 安裝；設定與狀態放在 `%ProgramData%\Shentu`，只有
  SYSTEM 與 Administrators 能存取。
- `ssh_logins`、`processes`、`accounts_audit` 與 `log_search` 工具可在 Windows 使用（登入
  事件、程序清單、本機帳號、事件記錄）。
- SSH 登入沒成功的紀錄改為先讀 journald：ssh 與 sshd 單元的標記由 journald 自己填入，本機用戶不能偽造。
  journald 不存在、讀取時間到了上限（60 s），或沒有 sshd 紀錄時，才改讀文字紀錄檔（`auth.log`、`secure`）。
  本機任何人都能用 `logger` 寫入一行 sshd 紀錄，所以這時 `auth_events` 標為 partial，
  原因是新的 `unverified_source`，多次試圖登入的告警也會附註來源未驗證。
  不是 root 的用戶沒有權限看系統紀錄時，不再當成「沒有登入沒成功」。
- Amazon Linux 2 與 2023：套件漏洞改用 Amazon 的 ALAS 公告比對（讀每個套件庫的 `updateinfo`，
  先用 `repomd.xml` 裡的 sha256 驗證再暫存起來），Amazon Linux 2 的 extras 也算在內。
  已經不再有更新的 Amazon Linux 1 回報「說不出有沒有漏洞」。真的在 Amazon Linux 2023 的 VM 上錄製過；
  Amazon Linux 2 只有測試測到。
- Alpine Linux：從 apk 資料庫讀套件（OSV 比對），讀 OpenRC 服務與 runlevel，
  並把 `/etc/local.d`、busybox crond（`/etc/crontabs`、`/etc/periodic`）與 `/etc/inittab` 列為開機或定時自動執行的位置；
  busybox syslog 只讀 auth 類的 sshd 紀錄，並標為未驗證。真的在 Alpine 3.22 的 VM 上
  以 root 與用戶分別錄製過一次。
- SUSE：openSUSE Leap、Tumbleweed，以及 SLES、SLED、SLES for SAP
  （SLE 15 每個模組查一個 OSV ecosystem；OSV 沒有收錄的會列為沒有查）。
  Leap 用自製的測試資料驗證，SLES 還沒有在真的主機上試過。
- 每日報告會列出沒查成或只查了一部分的漏洞檢查；套件清單讀出 0 個時回報「說不出有沒有漏洞」，
  不再當成「沒有漏洞」。
- macOS（新增，只讀取，不用 sudo）：系統版本、用戶（dscl）、程序、開放的連接埠
  （netstat；macOS 不列出時改用 lsof）、應用程式的網路防護、SIP、Gatekeeper、FileVault、XProtect、
  launchd 與別的開機或定時自動執行的位置、sshd 設定，以及安裝的 app 與 Homebrew 套件。
  系統版本與 Apple 的軟體更新清單（gdmf.apple.com）比對；套件回報「說不出有沒有漏洞」，
  因為 OSV 沒有 Homebrew 的資料。只用自製的測試資料驗證過，還沒有在真的 Mac 上試過。
  登入項目（Background Task Management）不會讀取，所以 macOS 的開機自動執行位置都會標為 partial。
  periodic.conf 與 daily、weekly、monthly.local 逐行列出（不列沒有內容的行與說明行；說明行是以 # 開始、
  沒有 " ' $ ` 這幾個字元的行，這些檔案通常不長），periodic_conf_files 指到的檔案也會讀；
  與 Apple 公開版本相同的 /etc/defaults/periodic.conf 不列。
- 程式碼稽核的資料夾寫成 `/var/www/html/`（最後多一個 `/`）或 `/` 時，接續上次的位置稽核
  不會再把整個資料夾跳過。資料夾改為先整理成標準寫法，所以更新版本後的第一次稽核找不到上次的位置，
  會從開始完整檢查一次。
- sshd 設定：被 Include 的檔案（`Include sshd_config.d/*.conf`）裡有 `Match` 時，
  主檔案裡 Include 之後的設定也會照樣讀到（sshd 每讀完一個 Include 都會回到原本的狀態），
  例如之後的 `PermitRootLogin yes` 會報出來。Include 多於 4 次或設定檔多於 256 個時，列為沒有讀到。

### 已知問題

- 從原始碼建置現在需要 Go 1.26 以上（原本是 1.23）：Windows 的收集程式用到 golang.org/x/sys，這是第二個外部套件。
- Windows 版只讀不寫：不支援 `block_ip` 與 `unblock_ip`。
- Windows Server 2019 為 best effort：預期可用（相同的 Windows API，build 17763），但沒有在 GitHub 提供的測試機上驗證。
- `shentu setup` 還不能在 Windows 上執行，設定需要手動撰寫。
- Windows 執行檔沒有程式碼簽章，也沒有 MSI；SmartScreen 或防毒軟體可能發出警告。

## v0.2.5 — 2026-11-13

- `app_code_audit` 會跨檔追蹤呼叫：在一個檔案讀進來、在另一個檔案的危險呼叫用掉的輸入，
  會在危險呼叫處報出，並標明來源檔案。
- 框架路由模型：WordPress 的 hook、shortcode 與 REST 路由，Laravel 路由、Django URL、
  Flask 與 FastAPI 的 view，以及 Express handler 的參數都視為輸入，路由註冊在別的檔案也一樣。
- 新的規則類別：LDAP 注入、NoSQL 運算子注入、危險的檔案上傳、弱加密與寫死的憑證；
  TypeScript 檔案用 JavaScript 規則檢查。
- 稽核結果會在多次執行之間保留，大型應用程式分幾次巡邏就能掃完，不必一次跑完。
- 稽核依伺服器調整自己：記憶體上限取 min(1 GiB、可用記憶體的 25%、服務 cgroup 的 50%)，
  並行數依 CPU 數與系統負載決定。
- 誤報更少：`wp_send_json` 的輸出、`JSON_HEX_TAG` 的資料區塊、不是 collection 的物件上的
  MongoDB 查詢，以及 Django 的 `_meta.get_field` 檢查。

### 已知問題

- 分成多次執行的稽核，仍可能有少數結果和不限時間的單次執行不同；修正進行中。
- `php-deserialization-phar-wrapper` 會把 WordPress REST attachments controller 裡對上傳暫存路徑做的
  `filesize()` 報出來，這是誤報：那個路徑是 PHP 自己產生的，但引擎還分不出上傳檔的 `tmp_name`
  和客戶端填的 `name`。
- js-nosqli-mongo-query 會把 SQL 資料庫上的 TypeORM repository 呼叫當成 MongoDB 查詢，也就是 options
  的 where 由請求值組成的 find/findOne（例如 n8n 的公開 API 和查 credential 的地方）。TypeORM 會把
  這些值當成 SQL 參數，所以這些是誤報；v0.2.6 會改用能認出 TypeORM 的 receiver 檢查來區分。
- `js-cmdi-spawn-shell` 在指令和參數都固定、只有 options（例如 `cwd` 或 `env`）帶到請求值時，
  `spawn()` 和 `execFile()` 仍然會被報出。
- js-xss-response 不再對 Server-Sent Events 例外：在 text/event-stream 的 handler 裡寫
  res.write("data: " + 值) 會被報成 XSS（誤報），但不會因為 SSE 而漏報；依 handler 的
  Content-Type 分辨串流的功能排在 v0.2.6。
- `->get_settings()` 在任何 class 裡都會被當成 Elementor widget 的輸入，所以 `WP_Widget::get_settings()`
  和 WooCommerce `WC_Settings_Page::get_settings()` 回傳的值（由管理員存入）也會被報出來。要把來源
  限定在繼承 `\Elementor\Widget_Base` 的 class，引擎得支援依 class 限定 source，預定 v0.2.6。
  經由 ->get_settings() 讀到的值，也可能被追進 WordPress 後台的欄位定義，以及少數已經有防護的
  SQL 位置（例如先用 isset() 檢查，或在 ORDER BY FIELD() 裡用 $wpdb->prepare() 綁定），因此在這些
  地方會多出誤報。v0.2.6 會把這個來源限縮到 Elementor 元件。
- 在 `$wpdb->prepare()`／`->prepare()` 的格式字串裡，如果佔位符清單是由只回傳常數的 callback 產生
  （例如 `implode(',', array_map(fn($v) => '%d', $ids))`，或改用 `function ($v) { return '%d'; }` 的寫法），
  只要 `$ids` 來自請求，仍然會被當成輸入報出來。
  `array_fill(0, count($ids), '%d')` 和 `sizeof()` 的寫法已能辨識。要讀出 callback 的回傳值需要
  改引擎，預定 v0.2.6。
- `python-path-traversal-send-file` 會把 `zipfile.ZipFile(request.files[...])` 報出來，這是誤報：它開的是
  上傳的檔案串流，不是路徑。要在同一個參數裡分出請求的檔案串流和客戶端填寫的 filename，需要改引擎，預定 v0.2.6。

## v0.2.4 — 2026-11-09

- 規則改用專屬格式並在 CI 檢查，起始共 33 條規則。
- `accounts_audit` 會報出共用的 SSH 金鑰、`ld.so.preload`，以及不屬於任何套件的 PAM 模組。
- `processes` 會標出挖礦程式。
- 巡邏時每個 webshell 報一行。

## v0.2.3 — 2026-11-09

- `app_code_audit`：離線稽核網站應用程式自己的檔案。

## v0.2.2 — 2026-11-08

- `package_vulns` 對每個遭積極利用的 CVE 只報一次。

## v0.2.1 — 2026-11-08

- `shentu bot`：從 Telegram 和 Shentu 對話，配對有防護，權限分四個等級範圍。
- 用量追蹤，以及可選的每月 AI 預算。
- 第二輪模型比較：14 個模型、11 個情境。

## v0.2.0 — 2026-11-07

- 一個指令從安裝到運作：引導式設定。
- 站點盤點與應用程式相依套件掃描。

## v0.1.1 — 2026-11-07

- `package_vulns` 會標出遭積極利用的漏洞（CISA KEV）。
- Slack 與 Discord webhook。
- 每次發布前跑安全不變式測試、提示注入測試組與 govulncheck。

## v0.1.0 — 2026-11-07

- 首次發布：Linux 伺服器用的 `shentu chat` 與 `shentu patrol`，以及設定本機模型或 API 金鑰的
  `shentu setup`。
