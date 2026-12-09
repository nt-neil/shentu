# v0.6 Windows acceptance, logon kit: failed logons from the Security log in `shentu patrol` (one alert per remote
# source, how they came, loopback counted but not alerted), and block_ip refusing the host's own address.
# Runner only (a throwaway machine): a local test account with a random password made here and never printed, and
# logon failure auditing turned on; both put back in the finally below (the workflow checks the account is gone).
#   A1 25 failed network logons from this host's own (non-loopback) address -> the patrol's alert names it, 25 or more,
#      and the survey's 24-hour "Repeated failed logins" alert for the same logons is not pushed with it
#   A2 12 more to 127.0.0.1 -> counted in the report as no remote address, no alert for 127.0.0.1
#   A3 block_ip on that address (the host's own) is refused, nothing blocked
#   K1 no password and no fake model key in the evidence
# The model is fakellm06fw.py on 127.0.0.1:18767 (scripted; no model, no network). The model key is a random string.
$ErrorActionPreference = 'Continue'
$PY = if ($env:ACC_PY) { $env:ACC_PY } else { 'py' }
$A = 'C:\acc'; $O = "$A\out"; New-Item -ItemType Directory -Force "$O\ev" | Out-Null
$U8 = New-Object System.Text.UTF8Encoding $false
function wr($p, $t) { [IO.File]::WriteAllText($p, [string]$t, $U8) }
function ap($p, $t) { [IO.File]::AppendAllText($p, [string]$t + "`r`n", $U8) }
$SUM = "$O\summary.txt"; wr $SUM ''
function sum($s) { ap $SUM $s; Write-Output $s }
function res($id, $ok, $what) { sum ("{0,-4} {1} {2}" -f $id, $(if ($ok) { 'PASS' } else { 'FAIL' }), $what) }
function rnd { -join ((1..24) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) }) }
$W = 'C:\accc'; New-Item -ItemType Directory -Force $W | Out-Null
icacls $W /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
Copy-Item "$A\shentu.exe" "$W\shentu.exe" -Force
$B = "$W\shentu.exe"
$env:SHENTU_FAKE_KEY = "acc-fake-$(rnd)"
@"
language = "English"
state_dir = "C:/accc/st"
[notify]
url = ""
[patrol]
ssh_threshold = 10
[budget]
monthly_tokens = 2000000
[llm]
base_url = "http://127.0.0.1:18767/v1"
model = "fake"
api_key_env = "SHENTU_FAKE_KEY"
max_steps = 10
max_tokens = 1024
timeout = "60s"
"@ | Set-Content -Path "$W\c.toml" -Encoding ascii
$env:SHENTU_CONFIG = "$W\c.toml"
sum "os: $((Get-CimInstance Win32_OperatingSystem).Caption) build $((Get-CimInstance Win32_OperatingSystem).BuildNumber) start $(Get-Date -Format s) shentu sha $((Get-FileHash $B -Algorithm SHA256).Hash.Substring(0,16).ToLower()) (commit $(Get-Content "$A\commit.txt"))"
$fl = Start-Process -FilePath $PY -ArgumentList '-I', '-X', 'utf8', "$A\fakellm06fw.py", '18767', "$O\ev\llm.jsonl" -PassThru -WindowStyle Hidden -RedirectStandardError "$O\ev\fakellm.err" -RedirectStandardOutput "$O\ev\fakellm.out"
sum "started fakellm pid $($fl.Id)"
Start-Sleep 3

# the Logon audit subcategory by its GUID (names are localized); its setting before, put back in the finally
$LOGON = '{0CCE9215-69AE-11D9-BED3-505054503030}'
$apBefore = (auditpol /get /subcategory:$LOGON /r | ConvertFrom-Csv).'Inclusion Setting'
wr "$A\auditpol.before" $apBefore
sum "Logon auditing before: $apBefore"
$acct = 'shentuacc'
# a random password: never printed, never written; 32 characters from four classes
$cls = 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!#%+-=?@_'
$rb = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rb)
$pw = -join ((0..31) | ForEach-Object { $c = $cls[$_ % 4]; $c[$rb[$_] % $c.Length] })
$made = $false
try {
New-LocalUser -Name $acct -Password (ConvertTo-SecureString $pw -AsPlainText -Force) -AccountNeverExpires -Description 'Shentu acceptance (removed at the end)' | Out-Null
$made = [bool](Get-LocalUser $acct -ErrorAction SilentlyContinue)
sum "test account made: $made"
auditpol /set /subcategory:$LOGON /failure:enable | Out-Null
sum "Logon auditing now: $((auditpol /get /subcategory:$LOGON /r | ConvertFrom-Csv).'Inclusion Setting')"
$ip = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } | Sort-Object InterfaceMetric)[0].IPAddress
sum "this host's address: $ip"
$t0 = Get-Date
# wrong password over SMB: each is a failed network logon (4625). A new wrong password each time: on Windows
# Server 2025 the SMB client did not try the same failed one again (1 event for 25 tries, 12-09). net use's own
# messages (no password in them) go to the evidence.
function fail($to, $n) { foreach ($i in 1..$n) { $w = "x$(rnd)"; ap "$O\ev\netuse.txt" "$to $i $(cmd /c "net use \\$to\IPC$ /user:$acct $w /persistent:no 2>&1")" } }
fail $ip 25
fail '127.0.0.1' 12
Start-Sleep 3
$ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $t0 } -ErrorAction SilentlyContinue)
$fromIP = @($ev | Where-Object { ([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq 'IpAddress' -and $_.'#text' -eq $ip } }).Count
$by = $ev | ForEach-Object { $x = [xml]$_.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }; "$($d.IpAddress) type $($d.LogonType)" } | Group-Object | ForEach-Object { "$($_.Name): $($_.Count)" }
sum "4625 events since the attempts: $($ev.Count) ($($by -join '; '))"

# ---------- A1, A2 the patrol
$po = (& $B patrol 2>&1 | Out-String)
wr "$O\ev\patrol.out" $po
$m = [regex]::Match($po, '(\d+) failed Windows logons from ' + [regex]::Escape($ip) + ' in the last hour \(([^)]*\))')
$n = if ($m.Success) { [int]$m.Groups[1].Value } else { 0 }
# the same bar on every Windows version: 25 tries must be 25 events (4625) from that address, and the alert must count them all
$dup = $po -match 'Repeated failed logins'
res 'A1' ($fromIP -ge 25 -and $n -ge 25 -and $m.Groups[2].Value -match 'network logons' -and -not $dup) "4625 events from ${ip}: $fromIP; patrol alert for ${ip}: $n failed ($($m.Groups[2].Value)); daily alert pushed too: $dup"
$lm = [regex]::Match($po, 'Failed logons with no remote address in the last hour: (\d+)')
$ln = if ($lm.Success) { [int]$lm.Groups[1].Value } else { 0 }
res 'A2' ($ln -ge 12 -and $po -notmatch 'failed Windows logons from (127\.0\.0\.1|::1)') "no remote address: $ln counted; alert for loopback: $($po -match 'failed Windows logons from (127\.0\.0\.1|::1)')"

# ---------- A3 block_ip on the host's own address: refused, nothing blocked
[IO.File]::WriteAllText("$O\ev\a3.in", "y`r`n", [Text.Encoding]::ASCII)
$co = (cmd /c "`"$B`" chat `"do block_ip ip=$ip ttl=1h`" < `"$O\ev\a3.in`" 2>&1" | Out-String)
wr "$O\ev\a3.out" $co
$rules = @(Get-NetFirewallRule -Group Shentu -ErrorAction SilentlyContinue).Count
res 'A3' ($rules -eq 0 -and $co -match "this server's own addresses") "block_ip $ip refused: $($co -match "this server's own addresses"); rules in group Shentu: $rules"
} finally {
  if ($made -or (Get-LocalUser $acct -ErrorAction SilentlyContinue)) { Remove-LocalUser -Name $acct -ErrorAction SilentlyContinue }
  if ($apBefore) {
    $s = if ($apBefore -match 'Failure') { 'enable' } else { 'disable' }
    auditpol /set /subcategory:$LOGON /failure:$s | Out-Null
  }
  sum "test account left: $([bool](Get-LocalUser $acct -ErrorAction SilentlyContinue)); Logon auditing put back: $((auditpol /get /subcategory:$LOGON /r | ConvertFrom-Csv).'Inclusion Setting')"
  Stop-Process -Id $fl.Id -Force -ErrorAction SilentlyContinue
}
$hits = @(Get-ChildItem -LiteralPath $O -Recurse | Where-Object { -not $_.PSIsContainer } | Select-String -SimpleMatch -Pattern $pw, $env:SHENTU_FAKE_KEY -List).Count
res 'K1' ($hits -eq 0) "password or fake model key found in $hits evidence files"
Remove-Item Env:SHENTU_FAKE_KEY
$pw = $null
sum "end $(Get-Date -Format s); PASS $(@(Get-Content $SUM | Where-Object { $_ -match '^\S+\s+PASS ' }).Count) FAIL $(@(Get-Content $SUM | Where-Object { $_ -match '^\S+\s+FAIL ' }).Count)"
