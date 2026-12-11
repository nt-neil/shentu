# v0.6 Windows acceptance, DNS kit: the daily patrol's role-bound Windows fix (CVE-2026-122851, Windows DNS Server)
# on a server with the DNS Server role (the workflow installs it; runner only, a throwaway machine).
#   D1 the patrol alerts for CVE-2026-122851 exactly when this host lacks the fix (its build short of MSRC's, the KB
#      not installed), saying the KB to install, and its DNSSEC words agree with TrustAnchors.dns
#   D2 the vulnerability check ran: the daily report is there (its heading, so an empty output is not a pass), and
#      neither "Not checked for vulnerabilities" nor "Not checked for role-specific"
# The fixed builds are MSRC's (api.msrc.microsoft.com affectedProduct, read 12-09), written here by hand so that the
# kit does not judge Shentu by Shentu's own reading of the same data.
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

$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = [string]$cv.CurrentBuild; $ubr = [int]$cv.UBR
$fix = @{ '14393' = @(9782, '5134786'); '17763' = @(9623, '5134640'); '20348' = @(6016, '5133464'); '26100' = @(34029, '5134635') }[$build]
$kbs = @(Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object { $_.HotFixID })
$has = $ubr -ge $fix[0] -or ($build -eq '26100' -and $ubr -eq 33917) -or ($kbs -contains "KB$($fix[1])") -or ($build -eq '26100' -and $kbs -contains 'KB5134633')
$svc = Get-Service DNS -ErrorAction SilentlyContinue
$ta = "$env:windir\System32\dns\TrustAnchors.dns"
$anch = (Test-Path $ta) -and @(Get-Content $ta | ForEach-Object { ($_ -split ';')[0] } | Where-Object { $_ -match '(^|\s)(DS|DNSKEY)(\s|$)' }).Count -gt 0
sum "build $build.$ubr; MSRC fix $($fix[0]) KB$($fix[1]); installed KBs: $($kbs -join ' '); has the fix: $has; DNS service: $($svc.Status); trust anchors: $anch"

$t0 = Get-Date
$po = (& $B patrol -daily -dry-run 2>&1 | Out-String)
$pc = $LASTEXITCODE; $ps = [int]((Get-Date) - $t0).TotalSeconds
wr "$O\ev\patrol.out" $po
$alert = $po -match 'lacks the fix for CVE-2026-122851'
$words = if ($anch) { 'it has DNSSEC trust anchors' } else { 'whether DNSSEC validation is on could not be confirmed' }
$ok = $svc -and $fix -and $(if ($has) { -not $alert } else { $alert -and $po -match [regex]::Escape("$words. Install KB$($fix[1]).") })
res 'D1' $ok "alert for CVE-2026-122851: $alert (want $(-not $has)); words: $words"
# D2 failed: why goes into the summary (the patrol's exit code, its seconds, and its own not-checked lines, which
# name the feed and its error: an HTTP status, a timeout, DNS), so a runner's network is told from Shentu's bug. No retry.
function why($id, $po, $pc, $ps, $pat) {
  sum "$id why: patrol exit $pc after ${ps}s"
  $m = @([regex]::Matches($po, "(?m)^[^\r\n]*($pat)[^\r\n]*") | ForEach-Object { $_.Value.Trim() })
  if (-not $m.Count) { $m = @($po -split "\r?\n" | Where-Object { $_.Trim() } | Select-Object -Last 3) }
  foreach ($l in $m) { sum "$id why: $l" }
}
$okD2 = ($po -match '(?m)^Daily security report' -and $po -notmatch 'Not checked for vulnerabilities' -and $po -notmatch 'Not checked for role-specific')
res 'D2' $okD2 "daily report: $($po -match '(?m)^Daily security report'); vulnerability check ran: $($po -notmatch 'Not checked for vulnerabilities'); role-specific checked: $($po -notmatch 'Not checked for role-specific')"
if (-not $okD2) { why 'D2' $po $pc $ps 'Not checked for vulnerabilities|Not checked for role-specific' }
if ($fl) { Stop-Process -Id $fl.Id -Force -ErrorAction SilentlyContinue }
sum "end $(Get-Date -Format s); PASS $(@(Get-Content $SUM | Where-Object { $_ -match '^\S+\s+PASS ' }).Count) FAIL $(@(Get-Content $SUM | Where-Object { $_ -match '^\S+\s+FAIL ' }).Count)"
