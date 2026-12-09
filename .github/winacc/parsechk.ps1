# parsechk.ps1 <file>: PowerShell's own parser on file; prints PARSE-OK, or each error and PARSE-FAILED
param($f)
$e = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$null, [ref]$e)
if ($e.Count -eq 0) { 'PARSE-OK ' + $f } else { $e | ForEach-Object { '{0}:{1} {2}' -f $f, $_.Extent.StartLineNumber, $_.Message }; 'PARSE-FAILED' }
