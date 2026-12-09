# v0.6 Windows acceptance, button kit: on Windows, block_ip from a Telegram proposal button (Env.Remote) and [tools] block_max_per_hour,
# on a clean Windows Server VM (or a GitHub Windows runner). Run after #413 is in integ.
#   X1 IIS W3C log (hand-written applicationHost.config, no IIS installed) + an SQL injection sink in app_paths -> verified L2 group
#   X2 /ctl/say role=attack -> the proposal buttons; X3 a button blocks (count 1 of 2); X4 shentu chat blocks another (count 2)
#   X5 the next button is refused, block_rate_limit, nothing made; X6 shentu chat blocks that same address (not refused, counted)
#   X7 blockrate.json in the state directory: the three blocks, no temporary file left, its ACL as the state directory's
# Fakes only: Telegram is tgfake06w.py (127.0.0.1:8099; shentu built with -X main.telegramBotAPI), the models fakellm052r.py
# (bot, 18766) and fakellm06fw.py (chat, 18767). The Telegram token and the model key are random strings made here, written nowhere.
$ErrorActionPreference = 'Continue'
# Python: $env:ACC_PY when set (a GitHub runner's python), else the py launcher (the VM)
$PY = if ($env:ACC_PY) { $env:ACC_PY } else { 'py' }
$A = 'C:\acc'; $O = "$A\out"; New-Item -ItemType Directory -Force "$O\ev" | Out-Null
# files written and read with .NET: on this guest Set-Content "path" value -Encoding (path positional) and Get-ChildItem
# -File were refused (winfw run 12-08 14:08), and the evidence was lost
$U8 = New-Object System.Text.UTF8Encoding $false
function wr($p, $t) { [IO.File]::WriteAllText($p, [string]$t, $U8) }
function ap($p, $t) { [IO.File]::AppendAllText($p, [string]$t + "`r`n", $U8) }
function wrl($p, $a) { wr $p ((@($a) -join "`r`n") + "`r`n") }
function apl($p, $a) { foreach ($x in @($a)) { ap $p $x } }
# read while the fakes still hold the file open for writing (ReadAllLines refuses that on the runners)
function lines($p) { if (-not (Test-Path $p)) { return @() }; $fs = [IO.File]::Open($p, 'Open', 'Read', 'ReadWrite'); try { $r = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8); @($r.ReadToEnd() -split "`r?`n" | Where-Object { $_ }) } finally { $fs.Dispose() } }
$SUM = "$O\summary.txt"; wr $SUM ''
function sum($s) { ap $SUM $s; Write-Output $s }
# a trial runs only the items listed in C:\acc\only.txt (e.g. X1,X2: the items depend on those before them); empty: all
$only = @(); if (Test-Path "$A\only.txt") { $only = @(([IO.File]::ReadAllText("$A\only.txt")).Trim() -split '[,\s]+' | Where-Object { $_ }) }
function want($id) { $only.Count -eq 0 -or $only -contains $id }
if ($only.Count) { sum "trial: only $($only -join ',')" }
function res($id, $ok, $what) { sum ("{0,-4} {1} {2}" -f $id, $(if ($ok) { 'PASS' } else { 'FAIL' }), $what) }
function rnd { -join ((1..24) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) }) }
$W = 'C:\accc'; New-Item -ItemType Directory -Force "$W\app" | Out-Null
icacls $W /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
Copy-Item "$A\shentu.exe" "$W\shentu.exe" -Force; Copy-Item "$A\app.py" "$W\app\app.py" -Force
$B = "$W\shentu.exe"; $ST = "$W\st"
$env:SHENTU_FAKE_KEY = "acc-fake-$(rnd)"; $env:TG_BOT_TOKEN = "1001:acc$(rnd)"
$common = @"
language = "English"
state_dir = "C:/accc/st"
[notify]
url = ""
[tools]
app_paths = ["C:/accc/app"]
block_max_per_hour = 2
[budget]
monthly_tokens = 2000000
[bot]
telegram_token = "`${TG_BOT_TOKEN}"
interaction = 3
answers = 2
confirm = 3
protection = 2
"@
foreach ($c in @(@('c.toml', 18766), @('c-chat.toml', 18767))) {
  "$common`n[llm]`nbase_url = `"http://127.0.0.1:$($c[1])/v1`"`nmodel = `"fake`"`napi_key_env = `"SHENTU_FAKE_KEY`"`nmax_steps = 10`nmax_tokens = 1024`ntimeout = `"60s`"`n" | Set-Content -Path "$W\$($c[0])" -Encoding ascii
}
$env:SHENTU_CONFIG = "$W\c.toml"
sum "os: $((Get-CimInstance Win32_OperatingSystem).Caption) build $((Get-CimInstance Win32_OperatingSystem).BuildNumber) start $(Get-Date -Format s) shentu sha $((Get-FileHash $B -Algorithm SHA256).Hash.Substring(0,16).ToLower()) (commit $(Get-Content "$A\commit.txt"))"
$pids = @()
function bg($file, $argv, $tag) { $p = Start-Process -FilePath $file -ArgumentList $argv -PassThru -WindowStyle Hidden -RedirectStandardError "$O\ev\$tag.err" -RedirectStandardOutput "$O\ev\$tag.out"; $script:pids += $p.Id; sum "started $tag pid $($p.Id)"; $p }
wr "$A\proposals.txt" '203.0.113.40 203.0.113.41'
wr "$A\tg-policy" 'y'
bg $PY @('-I', '-X', 'utf8', "$A\fakellm052r.py", '18766', "$O\ev\llm-bot.jsonl", "$A\proposals.txt") 'fakellm-bot' | Out-Null
bg $PY @('-I', '-X', 'utf8', "$A\fakellm06fw.py", '18767', "$O\ev\llm-chat.jsonl") 'fakellm-chat' | Out-Null
bg $PY @('-I', '-X', 'utf8', "$A\tgfake06w.py") 'tgfake' | Out-Null
Start-Sleep 3

# IIS config as it was, put back in the finally below even when the run stops on an error ($iis: null = not
# touched, true = an original kept in .accbak, false = none, the kit's removed)
$ic = "$env:windir\System32\inetsrv\config"; $bak = "$ic\applicationHost.config.accbak"; $iis = $null
function iisBack {
  if ($null -eq $iis) { return }
  if ($iis) { Move-Item -Force $bak "$ic\applicationHost.config" } else { Remove-Item -Force "$ic\applicationHost.config" -ErrorAction SilentlyContinue }
  sum "IIS config put back: $(if ($iis) { 'the original, from .accbak' } else { 'none before, the kit''s removed' }); .accbak left: $(Test-Path $bak); applicationHost.config present: $(Test-Path "$ic\applicationHost.config")"
}
try {
# ---------- X1 IIS W3C log, trusted ACL, a sink on the surface -> verified L2 group
if (want 'X1') {
# an IIS already configured (GitHub's runners have one): its config is set aside once for the kit's. An .accbak
# already there is the original from a run that stopped before putting it back: kept, never overwritten.
$had = (Test-Path $bak) -or (Test-Path "$ic\applicationHost.config")
sum "IIS applicationHost.config existed before: $had (.accbak from an earlier run: $(Test-Path $bak))"
if (-not (Test-Path $bak) -and (Test-Path "$ic\applicationHost.config")) { Copy-Item -Force "$ic\applicationHost.config" $bak }
$iis = $had
New-Item -ItemType Directory -Force $ic | Out-Null
wr "$ic\applicationHost.config" "<?xml version=`"1.0`" encoding=`"UTF-8`"?>`r`n<configuration>`r`n  <system.applicationHost>`r`n    <sites>`r`n      <site name=`"acc`" id=`"1`">`r`n        <logFile directory=`"C:\inetpub\logs\LogFiles`" logFormat=`"W3C`" />`r`n      </site>`r`n    </sites>`r`n  </system.applicationHost>`r`n</configuration>"
New-Item -ItemType Directory -Force 'C:\inetpub' | Out-Null
icacls 'C:\inetpub' /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
$LD = 'C:\inetpub\logs\LogFiles\W3SVC1'; New-Item -ItemType Directory -Force $LD | Out-Null
$LF = "$LD\u_ex$((Get-Date).ToUniversalTime().ToString('yyMMdd')).log"
function w3c($ip, $q) { "$((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')) 10.0.0.5 GET /index.php $q 80 - $ip Mozilla/5.0+acc - 200 0 0 15" }
wrl $LF @('#Software: Microsoft Internet Information Services 10.0', '#Version: 1.0',
  '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken', (w3c '198.51.100.20' 'id=1'))
icacls 'C:\inetpub' /T > "$O\ev\x1-inetpub-acl.txt"
& $B patrol --daily *> "$O\ev\x1-daily.out"; $d = $LASTEXITCODE
& $B patrol *> "$O\ev\x1-baseline.out"; $b0 = $LASTEXITCODE
apl $LF @((w3c '203.0.113.40' 'id=1%20AND%20SLEEP(5)'), (w3c '203.0.113.41' 'id=1%20AND%20SLEEP(5)'))
& $B patrol *> "$O\ev\x1-attack.out"; $a1 = $LASTEXITCODE
Copy-Item "$ST\attacks.json" "$O\ev\x1-attacks.json" -ErrorAction SilentlyContinue
$g = @(); if (Test-Path "$ST\attacks.json") { $j = Get-Content "$ST\attacks.json" -Raw | ConvertFrom-Json; $g = @($j.groups.PSObject.Properties.Value | Where-Object { $_.level -in 'L2', 'L3' -and -not $_.unverified -and $_.ips -contains '203.0.113.40' -and $_.ips -contains '203.0.113.41' }) }
res 'X1' ($g.Count -ge 1) "patrol --daily rc=$d, baseline rc=$b0, attack rc=${a1}: verified L2/L3 groups with .40 and .41: $(($g | ForEach-Object { $_.key }) -join ', ')"

}
# ---------- the bot, paired with tgfake's user 1001
wr "$ST\bot.json" ('{"chat_id":1001,"user_id":1001,"user_name":"acc","paired_at":"' + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') + '","levels":[0,0,0,0]}')
bg $B @('bot') 'bot' | Out-Null
Start-Sleep 8
sum "bot.json: can_act=$((Get-Content "$ST\bot.json" -Raw | ConvertFrom-Json).can_act)"
function tg($path) { (Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:8099/ctl/$path").Content }
function sent { if (Test-Path "$O\tg-sent.jsonl") { @(lines "$O\tg-sent.jsonl" | ForEach-Object { $_ | ConvertFrom-Json }) } else { @() } }
function since($n) { @(sent | Select-Object -Skip $n) }
# ,$m: Windows PowerShell 5.1 unrolls a one-message array, and a lone PSCustomObject there has no Count
function waitfor($n, [scriptblock]$pred, $secs) { $t0 = Get-Date; while (((Get-Date) - $t0).TotalSeconds -lt $secs) { $m = @(since $n | Where-Object $pred); if ($m.Count) { return ,$m }; Start-Sleep 2 }; ,@() }
function rule($ip) { [bool](Get-NetFirewallRule -Name ('Shentu-Block-' + ($ip -replace ':', '-')) -ErrorAction SilentlyContinue) }
function chat($tag, $text) { $env:SHENTU_CONFIG = "$W\c-chat.toml"; [IO.File]::WriteAllText("$O\ev\$tag.in", "y`r`n", [Text.Encoding]::ASCII); $co = (cmd /c "`"$B`" chat `"$text`" < `"$O\ev\$tag.in`" 2>&1" | Out-String); $env:SHENTU_CONFIG = "$W\c.toml"; wr "$O\ev\$tag.out" $co; $co }

# ---------- X2 a Telegram request dispatches an attack sub-agent: its proposals come as buttons
if (want 'X2') {
$n = @(sent).Count
tg "say?text=$([uri]::EscapeDataString('role=attack ip=203.0.113.40 look at this address'))" | Out-Null
$m = waitfor $n { @($_.buttons | Where-Object { $_ -match '^d[0-9a-f]{12}:b\d+$' }).Count -ge 2 } 180
$btn = @(); if ($m.Count) { $btn = @($m[-1].buttons | Where-Object { $_ -match '^d[0-9a-f]{12}:b\d+$' }) }
wr "$O\ev\x2-tg.json" (since $n | ConvertTo-Json -Depth 6)
res 'X2' ($btn.Count -eq 2) "proposal buttons: $($btn -join ' ') ($((Get-Content "$ST\bot.json" -Raw | ConvertFrom-Json).buttons | ConvertTo-Json -Compress -Depth 4))"
}
# ---------- X3 the first button (.40): blocked from Telegram, counted 1 of 2
if (want 'X3') {
$n = @(sent).Count; tg "press?data=$($btn[0])" | Out-Null
$m = waitfor $n { $_.text -match '203\.0\.113\.40' -and $_.text -match 'Blocked|blocked' } 120
wr "$O\ev\x3-tg.json" (since $n | ConvertTo-Json -Depth 6)
res 'X3' ((rule '203.0.113.40') -and $m.Count) "button 1: rule .40=$(rule '203.0.113.40'), reply: $(($m | Select-Object -Last 1).text)"
}
# ---------- X4 shentu chat blocks another (.51): count 2, the cap
if (want 'X4') {
$co = chat 'x4-chat' 'do block_ip ip=203.0.113.51 ttl=1h'
res 'X4' (rule '203.0.113.51') "shentu chat .51: rule=$(rule '203.0.113.51')"
}
# ---------- X5 the second button (.41): refused past block_max_per_hour, nothing made
if (want 'X5') {
$n = @(sent).Count; tg "press?data=$($btn[1])" | Out-Null
$m = waitfor $n { $_.text -match 'block_rate_limit' } 120
wr "$O\ev\x5-tg.json" (since $n | ConvertTo-Json -Depth 6)
$log = @(lines "$ST\log.jsonl" | Where-Object { $_ -match 'block_max_per_hour' })
# the refusal is for the count of blocks, so the button is not spent (#419): the reply says it can be pressed again
$again = @($m | Where-Object { $_.text -match 'can be pressed again' }).Count
res 'X5' ($m.Count -and $again -and -not (rule '203.0.113.41') -and $log.Count) "button 2: rule .41=$(rule '203.0.113.41'), reply: $(($m | Select-Object -Last 1).text); log lines naming the cap: $($log.Count)"
}
# ---------- X5b the same button again: refused for the cap again (not "no longer works"), nothing made, nothing counted
if (want 'X5b') {
$n = @(sent).Count; tg "press?data=$($btn[1])" | Out-Null
$m = waitfor $n { $_.text -match 'block_rate_limit|no longer works' } 120
wr "$O\ev\x5b-tg.json" (since $n | ConvertTo-Json -Depth 6)
res 'X5b' ($m.Count -and $m[-1].text -match 'block_rate_limit' -and -not (rule '203.0.113.41')) "button 2 again: rule .41=$(rule '203.0.113.41'), reply: $(($m | Select-Object -Last 1).text)"
}
# ---------- X6 shentu chat blocks .41 past the cap: not refused, counted
if (want 'X6') {
$co = chat 'x6-chat' 'do block_ip ip=203.0.113.41 ttl=1h'
res 'X6' (rule '203.0.113.41') "shentu chat .41 past the cap: rule=$(rule '203.0.113.41')"
}
# ---------- X7 blockrate.json: the three blocks, in order; no temporary file; its ACL
if (want 'X7') {
$br = @(); if (Test-Path "$ST\blockrate.json") { $br = @(Get-Content "$ST\blockrate.json" -Raw | ConvertFrom-Json) }
$tmp = @(Get-ChildItem $ST -Filter 'blockrate.json.*.tmp' -ErrorAction SilentlyContinue)
icacls "$ST\blockrate.json" > "$O\ev\x7-blockrate-acl.txt"; icacls $ST > "$O\ev\x7-state-acl.txt"
$aclF = (Get-Acl "$ST\blockrate.json").Access | Where-Object { $_.IdentityReference -notmatch 'SYSTEM|Administrators|Users|OWNER RIGHTS' }
res 'X7' ((($br | ForEach-Object { $_.ip }) -join ' ') -eq '203.0.113.40 203.0.113.51 203.0.113.41' -and $tmp.Count -eq 0 -and -not $aclF) "blockrate.json: $(($br | ForEach-Object { $_.ip }) -join ' '); tmp files $($tmp.Count); other ACEs: $(($aclF | ForEach-Object { $_.IdentityReference }) -join ',')"

}
# ---------- clean up: unblock all, stop the processes this run started (their PIDs); IIS config as it was in the finally
foreach ($ip in '203.0.113.40', '203.0.113.41', '203.0.113.51') { chat "unblock-$ip" "do unblock_ip ip=$ip" | Out-Null }
sum "rules left in group Shentu: $(@(Get-NetFirewallRule -Group Shentu -ErrorAction SilentlyContinue).Count)"
foreach ($p in $pids) { Stop-Process -Id $p -Force -ErrorAction SilentlyContinue }
sum "stopped pids $($pids -join ','): still running $(@($pids | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue }).Count)"
} finally { iisBack }
$hits = @(Get-ChildItem -LiteralPath $O -Recurse | Where-Object { -not $_.PSIsContainer } | Select-String -SimpleMatch -Pattern $env:SHENTU_FAKE_KEY, ($env:TG_BOT_TOKEN -split ':')[1] -List).Count
res 'K1' ($hits -eq 0) "fake model key or Telegram token found in $hits evidence files"
Remove-Item Env:SHENTU_FAKE_KEY, Env:TG_BOT_TOKEN
sum "end $(Get-Date -Format s); PASS $(@(Get-Content $SUM | Where-Object { $_ -match '^\S+\s+PASS ' }).Count) FAIL $(@(Get-Content $SUM | Where-Object { $_ -match '^\S+\s+FAIL ' }).Count)"
