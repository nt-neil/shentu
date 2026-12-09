# v0.6 Windows acceptance, firewall kit: Windows block_ip block -> renew -> unblock -> expiry (task, and the patrol's sweep) -> lockout -> uninstall,
# on a clean Windows Server VM (or a GitHub Windows runner). The model is fakellm06fw.py on 127.0.0.1:18767 (scripted,
# no model, no network); no key of any kind is on this VM (the model's key is a random string made here, written nowhere).
# Not checked here: that the rule drops traffic (no peer outside the SSH path, whose address block_ip refuses); see SUM.
# Summary: C:\acc\out\summary.txt; evidence C:\acc\out\ev\.
$ErrorActionPreference = 'Continue'
# Python: $env:ACC_PY when set (a GitHub runner's python), else the py launcher (the VM)
$PY = if ($env:ACC_PY) { $env:ACC_PY } else { 'py' }
$A = 'C:\acc'; $O = "$A\out"; New-Item -ItemType Directory -Force "$O\ev" | Out-Null
# files written with .NET: on this guest Set-Content "path" value -Encoding (path positional) and Get-ChildItem -File were
# refused (run 12-08 14:08), and the evidence was lost
$U8 = New-Object System.Text.UTF8Encoding $false
function wr($p, $t) { [IO.File]::WriteAllText($p, [string]$t, $U8) }
function ap($p, $t) { [IO.File]::AppendAllText($p, [string]$t + "`r`n", $U8) }
$SUM = "$O\summary.txt"; wr $SUM ''
function sum($s) { ap $SUM $s; Write-Output $s }
# a trial runs only the items listed in C:\acc\only.txt (e.g. B1,S1); empty: all
$only = @(); if (Test-Path "$A\only.txt") { $only = @(([IO.File]::ReadAllText("$A\only.txt")).Trim() -split '[,\s]+' | Where-Object { $_ }) }
function want($id) { $only.Count -eq 0 -or $only -contains $id }
function res($id, $ok, $what) { sum ("{0,-4} {1} {2}" -f $id, $(if ($ok) { 'PASS' } else { 'FAIL' }), $what) }
# shentu refuses a configuration in a folder others may change: exe, configuration and state in C:\accc (Administrators, SYSTEM)
$W = 'C:\accc'; New-Item -ItemType Directory -Force $W | Out-Null
icacls $W /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
Copy-Item "$A\shentu.exe" "$W\shentu.exe" -Force
$B = "$W\shentu.exe"; $ST = "$W\st"
$rnd = -join ((1..16) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) })
$env:SHENTU_CONFIG = "$W\c.toml"; $env:SHENTU_FAKE_KEY = "acc-fake-$rnd"
@"
language = "English"
state_dir = "C:/accc/st"
[llm]
base_url = "http://127.0.0.1:18767/v1"
model = "fake"
api_key_env = "SHENTU_FAKE_KEY"
max_steps = 4
max_tokens = 1024
timeout = "60s"
[notify]
url = ""
[budget]
monthly_tokens = 2000000
"@ | Set-Content -Path "$W\c.toml" -Encoding ascii
$os = Get-CimInstance Win32_OperatingSystem
if ($only.Count) { sum "trial: only $($only -join ',')" }
sum "os: $($os.Caption) build $($os.BuildNumber) $env:PROCESSOR_ARCHITECTURE user $env:USERNAME start $(Get-Date -Format s) shentu sha $((Get-FileHash $B -Algorithm SHA256).Hash.Substring(0,16).ToLower()) (commit $(Get-Content "$A\commit.txt"))"
$fl = Start-Process -FilePath $PY -ArgumentList '-I', '-X', 'utf8', "$A\fakellm06fw.py", '18767', "$O\ev\llm.jsonl" -PassThru -WindowStyle Hidden -RedirectStandardError "$O\ev\fakellm.err"
Start-Sleep 3
sum "fake model pid $($fl.Id): $((Invoke-WebRequest -UseBasicParsing http://127.0.0.1:18767/v1/models).Content)"

$n = 0
function chat($tag, $text, $answer) {
  $script:n = [int]$script:n + 1; $f = "$O\ev\" + $script:n.ToString('00') + "-$tag"
  wr "$f.cmd" "echo $answer | shentu chat '$text'"
  # the answer from an ASCII file through cmd's <: piped from PowerShell it did not read as y on GitHub's runners (12-09)
  [IO.File]::WriteAllText("$f.in", "$answer`r`n", [Text.Encoding]::ASCII)
  $out = (cmd /c "`"$B`" chat `"$text`" < `"$f.in`" 2>&1" | Out-String); $rc = $LASTEXITCODE
  wr "$f.out" $out; wr "$f.rc" "$rc"
  return $out
}
# shentu's rule and task for ip, as Windows has them: rule present, its action, remote address, and the task's start
function state($ip, $tag) {
  $id = 'Shentu-Block-' + ($ip -replace ':', '-')
  $r = Get-NetFirewallRule -Name $id -ErrorAction SilentlyContinue
  $a = if ($r) { ($r | Get-NetFirewallAddressFilter).RemoteAddress -join ',' } else { '' }
  $t = Get-ScheduledTask -TaskPath '\Shentu\' -TaskName $id -ErrorAction SilentlyContinue
  $s = [pscustomobject]@{ id = $id; rule = [bool]$r; group = "$($r.Group)"; action = "$($r.Action)"; direction = "$($r.Direction)"; enabled = "$($r.Enabled)"
    remote = $a; desc = "$($r.Description)"; task = [bool]$t; task_state = "$($t.State)"; task_start = "$(@($t.Triggers)[0].StartBoundary)"
    record = $(if (Test-Path "$ST\winblocks.json") { (Get-Content "$ST\winblocks.json" -Raw) } else { '' }) }
  wr "$O\ev\state-$tag.json" ($s | ConvertTo-Json -Compress)
  return $s
}
function untilOf($s) { if ($s.desc -match 'until=(\S+)') { [datetime]::Parse($Matches[1]).ToUniversalTime() } else { $null } }
$rulesBefore = @(Get-NetFirewallRule | Where-Object { $_.Group -ne 'Shentu' }).Count

# B1 block, 24h: rule (inbound, block, the address), task \Shentu\<rule>, record
if (want 'B1') {
$ip = '203.0.113.21'
$co = chat 'block' "do block_ip ip=$ip ttl=24h" 'y'
$s = state $ip 'b1'; $u = untilOf $s
res 'B1' ($s.rule -and $s.group -eq 'Shentu' -and $s.action -eq 'Block' -and $s.direction -eq 'Inbound' -and $s.remote -eq $ip -and $s.task -and $s.record -match [regex]::Escape($ip) -and $u -and [math]::Abs(($u - (Get-Date).ToUniversalTime().AddHours(24)).TotalMinutes) -lt 3) "block $ip 24h: rule=$($s.rule) $($s.direction)/$($s.action) remote=$($s.remote) task=$($s.task) start=$($s.task_start) until=$u"
}
# B2 renew to 48h: one rule, until and the task moved
if (want 'B2') {
$co = chat 'renew' "do block_ip ip=$ip ttl=48h" 'y'
$s2 = state $ip 'b2'; $u2 = untilOf $s2
res 'B2' ($s2.rule -and $s2.task -and $u2 -and ($u2 - $u).TotalHours -gt 23 -and @(Get-NetFirewallRule -Group Shentu -ErrorAction SilentlyContinue | Where-Object Name -eq $s2.id).Count -eq 1) "renew 48h: until $u -> $u2, task start $($s.task_start) -> $($s2.task_start)"
}
# B3 declined at the prompt: nothing changes
if (want 'B3') {
$co = chat 'declined' "do block_ip ip=203.0.113.29 ttl=1h" 'n'
$s3 = state '203.0.113.29' 'b3'
res 'B3' (-not $s3.rule -and -not $s3.task) "answered n: rule=$($s3.rule) task=$($s3.task)"
}
# U1 unblock: rule, task and record gone
if (want 'U1') {
$co = chat 'unblock' "do unblock_ip ip=$ip" 'y'
$s = state $ip 'u1'
res 'U1' (-not $s.rule -and -not $s.task -and $s.record -notmatch [regex]::Escape($ip)) "unblock ${ip}: rule=$($s.rule) task=$($s.task) in record=$($s.record -match [regex]::Escape($ip))"
}
# B4 IPv6 block then unblock (the rule name has - for :)
if (want 'B4') {
$ip6 = '2001:db8::21'
$co = chat 'block6' "do block_ip ip=$ip6 ttl=1h" 'y'; $s = state $ip6 'b4'
$co = chat 'unblock6' "do unblock_ip ip=$ip6" 'y'; $s4 = state $ip6 'u4'
res 'B4' ($s.rule -and $s.remote -eq $ip6 -and $s.task -and -not $s4.rule -and -not $s4.task) "IPv6 ${ip6}: blocked rule=$($s.rule) remote=$($s.remote) task=$($s.task); unblocked rule=$($s4.rule) task=$($s4.task)"
}
# E1 expiry by its task: ttl 2m, the task removes the rule by itself (no shentu running)
if (want 'E1') {
$ipe = '203.0.113.22'
$co = chat 'expire-task' "do block_ip ip=$ipe ttl=2m" 'y'; $s = state $ipe 'e1-before'
$t0 = Get-Date; $gone = $null
while (((Get-Date) - $t0).TotalMinutes -lt 6) { Start-Sleep 15; if (-not (Get-NetFirewallRule -Name $s.id -ErrorAction SilentlyContinue)) { $gone = Get-Date; break } }
$sa = state $ipe 'e1-after'
res 'E1' ($s.rule -and $gone -and -not $sa.rule) ("ttl 2m: blocked $($t0.ToString('HH:mm:ss')) until $(untilOf $s), rule gone " + $(if ($gone) { $gone.ToString('HH:mm:ss') } else { 'not within 6 min' }) + ", task after: $($sa.task) $($sa.task_state)")
}
# E1b the patrol's sweep then tidies the record (the rule is gone already)
if (want 'E1b') {
$rc = 0; $po = (& $B patrol 2>&1 | Out-String); $rc = $LASTEXITCODE; wr "$O\ev\e1-patrol.out" $po
$sb = state $ipe 'e1-swept'
res 'E1b' ($sb.record -notmatch [regex]::Escape($ipe) -and -not $sb.task) "patrol rc=${rc}: record has ${ipe}=$($sb.record -match [regex]::Escape($ipe)), task=$($sb.task)"
}
# E2 expiry by the patrol's sweep alone: the task disabled, past the end the rule stays until shentu patrol runs
if (want 'E2') {
$ipp = '203.0.113.23'
$co = chat 'expire-patrol' "do block_ip ip=$ipp ttl=2m" 'y'; $s = state $ipp 'e2-before'
Disable-ScheduledTask -TaskPath '\Shentu\' -TaskName $s.id | Out-Null
Start-Sleep 200
$sw = state $ipp 'e2-waited'
$po = (& $B patrol 2>&1 | Out-String); $rc = $LASTEXITCODE; wr "$O\ev\e2-patrol.out" $po
$sp = state $ipp 'e2-swept'
res 'E2' ($s.rule -and $sw.rule -and -not $sp.rule -and -not $sp.task -and $sp.record -notmatch [regex]::Escape($ipp)) "task disabled: rule after 200 s=$($sw.rule); after patrol (rc=$rc) rule=$($sp.rule) task=$($sp.task) in record=$($sp.record -match [regex]::Escape($ipp))"
}
# L1 the SSH peer this script runs from is refused (lockout), nothing made
if (want 'L1') {
$peer = ($env:SSH_CLIENT -split ' ')[0]
$co = chat 'lockout' "do block_ip ip=$peer ttl=1h" 'y'; $s = state $peer 'l1'
res 'L1' ($peer -and -not $s.rule -and $co -match 'lockout|SSH') "SSH peer ${peer}: rule=$($s.rule), refused: $(($co -split "`n" | Where-Object { $_ -match 'refus' } | Select-Object -First 1))"
}
# S1 service install, then uninstall removes shentu's blocks (RemoveWinBlocks)
if (want 'S1') {
$ips = '203.0.113.24'
$co = chat 'before-uninstall' "do block_ip ip=$ips ttl=1h" 'y'; $s = state $ips 's1-before'
# service install runs from C:\Program Files\Shentu only (the binary there, as an administrator)
$PF = "$env:ProgramFiles\Shentu"; New-Item -ItemType Directory -Force $PF | Out-Null; Copy-Item $B "$PF\shentu.exe" -Force
$io = (& "$PF\shentu.exe" service install 2>&1 | Out-String); $irc = $LASTEXITCODE; wr "$O\ev\s1-install.out" $io
Start-Sleep 5
$uo = (& "$PF\shentu.exe" service uninstall 2>&1 | Out-String); $urc = $LASTEXITCODE; wr "$O\ev\s1-uninstall.out" $uo
$su = state $ips 's1-after'
$left = @(Get-NetFirewallRule -Group Shentu -ErrorAction SilentlyContinue).Count + @(Get-ScheduledTask -TaskPath '\Shentu\' -ErrorAction SilentlyContinue).Count
res 'S1' ($s.rule -and $irc -eq 0 -and $urc -eq 0 -and -not $su.rule -and -not $su.task -and $left -eq 0) "install rc=$irc, uninstall rc=${urc}: rule=$($su.rule) task=$($su.task), shentu rules+tasks left=$left"
}
# N1 nothing else touched: the other rules' count is what it was
if (want 'N1') {
$rulesAfter = @(Get-NetFirewallRule | Where-Object { $_.Group -ne 'Shentu' }).Count
res 'N1' ($rulesAfter -eq $rulesBefore) "rules outside group Shentu: $rulesBefore before, $rulesAfter after"

}

Stop-Process -Id $fl.Id -Force -ErrorAction SilentlyContinue
sum "fake model pid $($fl.Id) stopped: $(-not (Get-Process -Id $fl.Id -ErrorAction SilentlyContinue))"
# no key on this VM: the random model key appears in no evidence file (then removed from the environment)
$hits = @(Get-ChildItem -LiteralPath $O -Recurse | Where-Object { -not $_.PSIsContainer } | Select-String -SimpleMatch $env:SHENTU_FAKE_KEY -List).Count
res 'K1' ($hits -eq 0) "fake model key found in $hits evidence files"
Remove-Item Env:SHENTU_FAKE_KEY
sum "end $(Get-Date -Format s); PASS $(@(Get-Content $SUM | Where-Object { $_ -match '^\S+\s+PASS ' }).Count) FAIL $(@(Get-Content $SUM | Where-Object { $_ -match '^\S+\s+FAIL ' }).Count)"
