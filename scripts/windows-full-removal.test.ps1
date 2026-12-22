#Requires -Version 5.1
# exercise production retirement decisions and real directory moves on disposable
# fixture paths. No real Patchplan directory, scheduler task, credential or registry is modified.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
function Import-FixtureFunction([string]$File,[string[]]$Names) {
 $tokens=$null;$errors=$null
 $ast=[System.Management.Automation.Language.Parser]::ParseFile($File,[ref]$tokens,[ref]$errors)
 if ($errors.Count) {throw 'Uninstaller parse error.'}
 foreach ($name in $Names) {
  $definition=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
  if (!$definition) {throw "Missing function $name"}
  # Return the parsed function extent for dot-sourcing in the test scope.
  $definition.Extent.Text
 }
}
$uninstaller=Join-Path $root 'packaging\Uninstall-Runner.ps1'
$maintenance=Join-Path $root 'packaging\Maint-Windows.ps1'
foreach ($definition in (Import-FixtureFunction $uninstaller @('Assert-PlainPath','Assert-NoReparseTree','Test-HomeChannelPresent','Assert-HomeRetirementReady','Complete-HomeRetirement'))) {. ([scriptblock]::Create($definition))}
foreach ($definition in (Import-FixtureFunction $maintenance @('Invoke-Uninstall'))) {. ([scriptblock]::Create($definition))}
$work=Join-Path ([IO.Path]::GetTempPath()) ('pph-full-fixture-'+[guid]::NewGuid().ToString('N'))
$originalProgramFiles=$env:ProgramFiles
$script:taskNames=@()
# The task provider and protected-ACL check are isolated here. The real production
# path traversal checks, last-channel decision, archive conflict and filesystem move run.
function Get-HomeTask([string]$Name) {if ($Name -in $script:taskNames) {[pscustomobject]@{TaskName=$Name;TaskPath='\'}}}
function Assert-HomeProtected([string]$Path) {
 if (!$Path.StartsWith($work+'\',[StringComparison]::OrdinalIgnoreCase)) {throw 'Outside fixture.'}
}
function Confirm-Local([string]$Prompt,[string]$Expected) {
 if ($Expected -ne 'FULL') {throw 'Full removal did not request its explicit confirmation.'}
 $script:confirmed=$true
}
function Assert-HomeIdle([string]$Directory) {if (!$script:confirmed -or $script:busy) {throw 'Fixture mutation check blocked.'}}
New-Item -ItemType Directory -Path $work | Out-Null
try {
 $env:ProgramFiles=$work
 $guard=Join-Path $work 'Patchplan Home Guard'
 New-Item -ItemType Directory -Path $guard | Out-Null
 [IO.File]::WriteAllText((Join-Path $guard 'manifest.json'),'synthetic installed manifest')
 [IO.File]::WriteAllText((Join-Path $guard 'home.id'),'synthetic pin')
 New-Item -ItemType Directory -Path (Join-Path $guard 'windows-update') | Out-Null
 [IO.File]::WriteAllText((Join-Path $guard 'windows-update\replay-evidence'),'synthetic replay evidence')
 $original=(Get-FileHash -LiteralPath (Join-Path $guard 'manifest.json')).Hash
 foreach ($name in 'Windows Update','WinGet System') {
  $runtime=Join-Path $work ('PatchplanHomeAgent - '+$name)
  New-Item -ItemType Directory -Path $runtime | Out-Null
  Complete-HomeRetirement $guard
  if (!(Test-Path -LiteralPath $guard) -or (Test-Path -LiteralPath ($guard+'.retired'))) {throw 'A remaining channel runtime did not prevent retirement.'}
  Remove-Item -LiteralPath $runtime
  $script:taskNames=@('Patchplan Home Agent - '+$name)
  Complete-HomeRetirement $guard
  if (!(Test-Path -LiteralPath $guard) -or (Test-Path -LiteralPath ($guard+'.retired'))) {throw 'A remaining root task did not prevent retirement.'}
  $script:taskNames=@()
 }
 New-Item -ItemType Directory -Path ($guard+'.retired') | Out-Null
 $denied=$false
 try {Assert-HomeRetirementReady $guard} catch {$denied=$_.Exception.Message -like 'Existing protected archive*'}
 if (!$denied -or !(Test-Path -LiteralPath $guard) -or !(Test-Path -LiteralPath ($guard+'.retired'))) {throw 'Conflicting archive preflight failed.'}
 Remove-Item -LiteralPath ($guard+'.retired')
 # CLI/menu dispatch uses the existing local confirmation and forwards the selected channel.
 $script:confirmed=$false;$script:busy=$true;$Full=$true;$Channel='winget'
 $stub=Join-Path $guard 'Uninstall-Runner.ps1'
 @'
[CmdletBinding(SupportsShouldProcess=$true)]
param([string]$Channel,[switch]$WinGetSystem,[switch]$FullRemoval)
[pscustomobject]@{Channel=$Channel;WinGet=$WinGetSystem.IsPresent;Full=$FullRemoval.IsPresent}
'@ | Set-Content -LiteralPath $stub -Encoding ASCII
 $denied=$false
 try {Invoke-Uninstall} catch {$denied=$_.Exception.Message -like 'Fixture mutation check blocked*'}
 if (!$denied) {throw 'Active mutation did not block full-removal dispatch.'}
 $script:confirmed=$false;$script:busy=$false
 $result=Invoke-Uninstall
 if (!$script:confirmed -or $result.Channel -ne 'winget' -or !$result.WinGet -or !$result.Full) {throw 'WinGet full-removal dispatch differs.'}
 $Channel='windows-update';$script:confirmed=$false
 $result=Invoke-Uninstall
 if (!$script:confirmed -or $result.Channel -ne 'windows-update' -or $result.WinGet -or !$result.Full) {throw 'Windows Update full-removal dispatch differs.'}
 # Run from a script inside the fixture Guard directory, as the real local
 # uninstaller does. The directory must be movable while its script is active.
 $retireScript=Join-Path $guard 'Retire-Fixture.ps1'
 'Complete-HomeRetirement $PSScriptRoot' | Set-Content -LiteralPath $retireScript -Encoding ASCII
 & $retireScript
 $retired=$guard+'.retired'
 if ((Test-Path -LiteralPath $guard) -or !(Test-Path -LiteralPath $retired) -or
     (Get-FileHash -LiteralPath (Join-Path $retired 'manifest.json')).Hash -ne $original -or
     !(Test-Path -LiteralPath (Join-Path $retired 'home.id')) -or
     !(Test-Path -LiteralPath (Join-Path $retired 'windows-update\replay-evidence'))) {throw 'Last-channel retirement did not preserve the exact protected archive.'}
 Complete-HomeRetirement $guard
 Write-Host 'PASS: full removal dispatch, remaining channels and tasks, archive conflict, final directory retirement and replay history.'
} finally {
 $env:ProgramFiles=$originalProgramFiles
 Remove-Item -LiteralPath $work -Recurse -Force
}
