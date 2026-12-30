#Requires -Version 5.1
# Run with -InstalledGuard only on a registered Home test host. All jobs expired in 1970.
param([switch]$InstalledGuard)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$tokens=$null
$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\agents\windows\Runner.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw ($errors | Out-String)}
foreach ($name in 'Test-PackageName','Test-JobPackages','ConvertTo-HomeGuardBytes','Invoke-HomeGuardAdmission') {
 $fn=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
 if (-not $fn) { throw "Missing runner function: $name" }
 . ([scriptblock]::Create($fn.Extent.Text))
}
$settings=[pscustomobject]@{channel='windows-update';profile='managed'}
$offer=[pscustomobject]@{id='20493be5-c72c-461b-88ac-99753b0e26c1';action='windows-update';deadline=[long]1;packages=@('KB2267602');reservation='omit';profile='restricted'}
$bytes=ConvertTo-HomeGuardBytes $offer
$expected='{"id":"20493be5-c72c-461b-88ac-99753b0e26c1","action":"windows-update","deadline":1,"packages":["KB2267602"],"excluded":[],"profile":"managed"}'
if ($bytes -isnot [byte[]] -or [Text.Encoding]::UTF8.GetString($bytes) -cne $expected) {throw 'Unexpected Windows job bytes'}
if ($InstalledGuard) {
 $path=Join-Path $env:ProgramFiles 'Patchplan Home Guard\patchplan-guard.exe'
 $manifest=Get-Content -LiteralPath (Join-Path $env:ProgramFiles 'Patchplan Home Guard\manifest.json') -Raw | ConvertFrom-Json
 if ((Get-FileHash -LiteralPath $path).Hash -ne $manifest.files.'patchplan-guard.exe') {throw 'Guard hash mismatch'}
 $before=[Console]::InputEncoding
 try {
  [Console]::InputEncoding=[Text.Encoding]::UTF8
  $rc=Invoke-HomeGuardAdmission $path 'windows-update' $bytes
 } finally {[Console]::InputEncoding=$before}
 if ($rc -ne 13) {throw "Expected expired job, received $rc"}
}
$offer | Add-Member -NotePropertyName excluded -NotePropertyValue $null
$offer.packages=@()
if ([Text.Encoding]::UTF8.GetString((ConvertTo-HomeGuardBytes $offer)) -notmatch '"packages":\[\],"excluded":\[\]') {throw 'Bulk arrays'}
$settings.channel='winget'
$offer.action='winget'
$offer.packages=@('Vendor.App')
$offer.excluded=@('Vendor.Skip')
if ([Text.Encoding]::UTF8.GetString((ConvertTo-HomeGuardBytes $offer)) -notmatch '"packages":\["Vendor.App"\],"excluded":\["Vendor.Skip"\]') {throw 'WinGet arrays'}
$offer.PSObject.Properties.Remove('packages')
$rejected=$false
try {$null=ConvertTo-HomeGuardBytes $offer} catch {$rejected=$true}
if (!$rejected) {throw 'Missing package list became bulk'}
Write-Output 'PASS Windows Guard input'
