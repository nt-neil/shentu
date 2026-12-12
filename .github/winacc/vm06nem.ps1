# v0.6 Windows acceptance, ASP.NET kit: the daily patrol's role-bound .NET Framework fix (CVE-2026-142748) on a
# server with IIS and its ASP.NET 4.x role service (the workflow installs Web-Asp-Net45; runner only, a throwaway machine),
# or, with ACC_NEM=35, its ASP.NET 3.5 role service alone (Web-Asp-Net): MSRC lists 3.5 with the 4.x installed, one KB.
#   N1 the patrol alerts for CVE-2026-142748 exactly when this host lacks the fix (the KB for its .NET Framework version
#      not installed), critical, saying it is exploited (on CISA's KEV list) or, with the list not read, that exploit
#      code is public, and the KB to install
#   N2 the vulnerability check ran: the daily report is there (its heading, so an empty output is not a pass), no
#      "Not checked for vulnerabilities", no not-checked line for CVE-2026-142748
# The KBs are MSRC's (api.msrc.microsoft.com affectedProduct and the 2026-Dec CVRF, read 12-09), written here by hand
# so that the kit does not judge Shentu by Shentu's own reading of the same data. A later .NET update the runner
# image may carry is not known here: the kit then reports the KBs it saw, and the run is read by hand.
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
$build = [string]$cv.CurrentBuild
$rel = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
$ver = if ($rel -ge 533320) { '4.8.1' } elseif ($rel -ge 528040) { '4.8' } elseif ($rel -ge 394802) { '4.6.2-4.7.2' } else { 'older' }
$fix = @{ '20348|4.8.1' = '5137284'; '20348|4.8' = '5137287'; '26100|4.8.1' = '5137282'; '17763|4.8' = '5137289'; '17763|4.6.2-4.7.2' = '5137290'; '14393|4.8' = '5137295'; '14393|4.6.2-4.7.2' = '5134786' }["$build|$ver"]
$kbs = @(Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object { $_.HotFixID })
$has = $kbs -contains "KB$fix"
$comp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' -ErrorAction SilentlyContinue
$only35 = $env:ACC_NEM -eq '35'
$role = if ($only35) { $comp.ASPNET -eq 1 -and $comp.ASPNET45 -ne 1 } else { $comp.ASPNET45 -eq 1 }
$svc = Get-Service W3SVC -ErrorAction SilentlyContinue
sum "build $build; .NET Release $rel ($ver); MSRC fix KB$fix; installed KBs: $($kbs -join ' '); has the fix: $has; W3SVC: $($svc.Status); ASPNET: $($comp.ASPNET); ASPNET45: $($comp.ASPNET45); want $(if ($only35) { 'ASP.NET 3.5 alone' } else { 'ASP.NET 4.x' }): $role"

$t0 = Get-Date
$po = (& $B patrol -daily -dry-run 2>&1 | Out-String)
$pc = $LASTEXITCODE; $ps = [int]((Get-Date) - $t0).TotalSeconds
wr "$O\ev\patrol.out" $po
$alert = $po -match 'lacks the fix for CVE-2026-142748'
# the words: exploited, once CISA's KEV list has it (since 2026-12-09); exploit code public before. The kit reads
# the list itself: with CVE-2026-142748 on it, the exploit-code words fail N1 (the mark did not take), unless the
# patrol said it could not read the list. With the list unread here, either words pass.
$kevW = $po -match [regex]::Escape("CISA lists it as actively exploited. Install KB$fix now.")
$pocW = $po -match [regex]::Escape("exploit code for it is public. Install KB$fix as soon as possible.")
try {
  $kl = Invoke-RestMethod 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json' -TimeoutSec 60
  $listed = [bool]($kl.vulnerabilities | Where-Object { $_.cveID -eq 'CVE-2026-142748' })
  $kevRead = "read, CVE-2026-142748 listed: $listed"
} catch { $listed = $false; $kevRead = "unread ($($_.Exception.Message))" }
$patrolNoKEV = $po -match 'CISA KEV list unavailable'
$words = $kevW -or ($pocW -and (-not $listed -or $patrolNoKEV))
$said = if ($kevW) { 'exploited (KEV)' } elseif ($pocW) { 'exploit code public' } else { 'neither' }
$ok = $svc -and $role -and $fix -and $(if ($has) { -not $alert } else { $alert -and $words })
res 'N1' $ok "alert for CVE-2026-142748: $alert (want $(-not $has)); KB$fix; words: $said; CISA KEV list by the kit: $kevRead; patrol says KEV unavailable: $patrolNoKEV"
# N2 failed: why goes into the summary (the patrol's exit code, its seconds, and its own not-checked lines, which
# name the feed and its error: an HTTP status, a timeout, DNS), so a runner's network is told from Shentu's bug. No retry.
function why($id, $po, $pc, $ps, $pat) {
  sum "$id why: patrol exit $pc after ${ps}s"
  $m = @([regex]::Matches($po, "(?m)^[^\r\n]*($pat)[^\r\n]*") | ForEach-Object { $_.Value.Trim() })
  if (-not $m.Count) { $m = @($po -split "\r?\n" | Where-Object { $_.Trim() } | Select-Object -Last 3) }
  foreach ($l in $m) { sum "$id why: $l" }
}
$okN2 = ($po -match '(?m)^Daily security report' -and $po -notmatch 'Not checked for vulnerabilities' -and $po -notmatch 'CVE-2026-142748: [^\r\n]*cannot be told|CVE-2026-142748: [^\r\n]*lists no fix')
res 'N2' $okN2 "daily report: $($po -match '(?m)^Daily security report'); vulnerability check ran: $($po -notmatch 'Not checked for vulnerabilities'); CVE-2026-142748 not left unchecked: $($po -notmatch 'CVE-2026-142748: [^\r\n]*(cannot be told|lists no fix)')"
if (-not $okN2) { why 'N2' $po $pc $ps 'Not checked for vulnerabilities|CVE-2026-142748: [^\r\n]*(cannot be told|lists no fix)' }
if ($fl) { Stop-Process -Id $fl.Id -Force -ErrorAction SilentlyContinue }
sum "end $(Get-Date -Format s); PASS $(@(Get-Content $SUM | Where-Object { $_ -match '^\S+\s+PASS ' }).Count) FAIL $(@(Get-Content $SUM | Where-Object { $_ -match '^\S+\s+FAIL ' }).Count)"
