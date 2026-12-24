# PSScriptAnalyzer over every PowerShell file of the product, the packages and the tests. CI only.
$ErrorActionPreference = 'Stop'
Import-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -ErrorAction Stop
# Invoke-ScriptAnalyzer accepts a single path, not an array of paths.
$issues = foreach ($path in 'agents/windows','packaging','scripts') {
  if (-not (Test-Path -LiteralPath $path -PathType Container)) { throw "Missing analysis directory: $path" }
  Invoke-ScriptAnalyzer -Path $path -Recurse -Severity Error -ErrorAction Stop
}
$issues | Format-Table -AutoSize
if ($issues) { exit 1 }
Write-Host 'PASS: no analyzer error'
