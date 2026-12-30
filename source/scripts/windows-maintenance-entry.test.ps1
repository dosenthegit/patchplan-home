#Requires -Version 5.1
# Every local way to change an installed Windows agent asks the Go engine first, with the task paused
# and both locks held. Runs the production scripts on a disposable directory tree. The scheduler,
# access control and the engine program are simulated; nothing is installed or changed outside it.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$case=Join-Path ([IO.Path]::GetTempPath()) ('pph-entry-'+[guid]::NewGuid().ToString('N'))
$saved=@($env:ProgramFiles,$env:PROCESSOR_ARCHITECTURE)
$env:ProgramFiles=$case;$env:PROCESSOR_ARCHITECTURE='AMD64'
# The scripts under test get a Windows directory of their own (Convert-Source). The variable of this
# process stays as it is: Windows PowerShell 5.1 finds the cryptographic provider through it, and
# without the provider Get-FileHash fails.
$systemRoot=$env:SystemRoot;$global:pphSystemRoot=Join-Path $case 'Windows'
$guard=Join-Path $case 'Patchplan Home Guard';$package=Join-Path $case 'package'
$runtime=Join-Path $case 'PatchplanHomeAgent - Windows Update'
$name='Patchplan Home Agent - Windows Update'

# --- simulated host
$acl=[pscustomobject]@{}
$acl | Add-Member ScriptMethod GetOwner {param($t) [pscustomobject]@{Value='S-1-5-32-544'}}
$acl | Add-Member ScriptMethod GetAccessRules {param($a,$b,$c) @()}
$acl | Add-Member ScriptMethod SetOwner {param($a)}
function global:Set-Acl {param([string]$LiteralPath,$AclObject)}
function global:Get-ScheduledTask {[CmdletBinding()]param() return $global:pphTask}
function global:Disable-ScheduledTask {param($InputObject) $global:pphCalls.Add('disable');$global:pphTask.Settings.Enabled=$false}
function global:Enable-ScheduledTask {param($TaskName,$TaskPath) $global:pphCalls.Add('enable');$global:pphTask.Settings.Enabled=$true}
function global:Unregister-ScheduledTask {param($InputObject,[switch]$Confirm) $global:pphCalls.Add('unregister')}
function global:Start-ScheduledTask {param($TaskName,$TaskPath) $global:pphCalls.Add('start')}
function global:Set-ScheduledTask {$global:pphCalls.Add('settings')}
function global:Read-Host {return 'UNEXPECTED'}
Set-Item function:global:Get-Acl {param([string]$LiteralPath) return $global:pphAcl}
$global:pphAcl=$acl;$global:pphCalls=[Collections.Generic.List[string]]::new()
# The engine answers with $global:pphAnswer and records whether the caller really held both locks.
function global:Invoke-FakeEngine([string]$Engine,[string[]]$Arguments) {
 $dir=$Arguments[1];$held=0
 foreach ($leaf in 'runner.lock','go-job.lock') {try {[IO.File]::Open((Join-Path $dir $leaf),'Open','ReadWrite','None').Dispose()} catch {$held++}}
 $global:pphCalls.Add(('engine{0}:{1}' -f $(if ($Arguments -contains '--lock-held') {'+lock'} else {''}),$held))
 if ($Arguments[0] -cne '--maintenance-check') {throw 'Unexpected engine call'}
 $answer=$global:pphAnswer
 if ($answer -is [array] -and $answer[0] -is [array]) {$answer=$answer[0];$global:pphAnswer=$global:pphAnswer[1]}
 $global:LASTEXITCODE=$answer[0]
 return $answer[1]
}
function Convert-Source([string]$File) {
 $text=[IO.File]::ReadAllText($File)
 $text=[regex]::Replace($text,'(?m)^#Requires.*$','')
 $text=$text.Replace('C:\Program Files\',$case+[IO.Path]::DirectorySeparatorChar).Replace("'C:\Program Files'","'$case'")
 $text=$text.Replace('$identity=[Security.Principal.WindowsIdentity]::GetCurrent()','$identity=[pscustomobject]@{IsSystem=$false}')
 $text=$text.Replace('-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)','$false')
 $text=$text.Replace("[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')","'S-1-5-32-544'")
 $text=$text.Replace('$env:SystemRoot','$global:pphSystemRoot')
 if ($text -match '(?i)env:(SystemRoot|windir)') {throw "$File would reach the real Windows directory"}
 return $text.Replace('$out=& $engine @arguments','$out=Invoke-FakeEngine $engine $arguments')
}
function New-Case([switch]$Same) {
 if (Test-Path -LiteralPath $case) {Remove-Item -LiteralPath $case -Recurse -Force}
 foreach ($d in $guard,$package,$runtime) {[void][IO.Directory]::CreateDirectory($d)}
 $scripts='Configure-Guard.ps1','Maint-Windows.ps1','ReleaseVerify.ps1','Setup.ps1','Uninstall-Runner.ps1','Upgrade-Windows.ps1','Windows-Deployment.ps1'
 foreach ($release in @(@($guard,'3.3.0'),@($package,$(if ($Same) {'3.3.0'} else {'3.3.1'})))) {
  $files=[ordered]@{}
  foreach ($n in $scripts) {
   $text=Convert-Source (Join-Path (Join-Path $root 'packaging') $n)
   if ($n -eq 'ReleaseVerify.ps1') {$text='function Assert-PatchplanPackage {return $true}'}
   [IO.File]::WriteAllText((Join-Path $release[0] $n),$text+"`n# "+$release[1])
  }
  foreach ($n in 'Runner.ps1','Transport.ps1','Inventory.ps1','patchplan-windows-inventory.exe','patchplan-guard.exe') {
   [IO.File]::WriteAllText((Join-Path $release[0] $n),$n+$release[1])
  }
  foreach ($f in Get-ChildItem -LiteralPath $release[0] -File) {$files[$f.Name]=(Get-FileHash -LiteralPath $f.FullName).Hash.ToLowerInvariant()}
  [IO.File]::WriteAllText((Join-Path $release[0] 'manifest.json'),(@{schema='patchplan-release-v1';profile='home';target='windows-amd64';version=$release[1];files=$files} | ConvertTo-Json -Compress))
  $pin=(Get-FileHash -LiteralPath (Join-Path $release[0] 'manifest.json')).Hash.ToLowerInvariant()
  [IO.File]::WriteAllText((Join-Path $release[0] 'approval.json'),(@{Version=$release[1];ManifestSHA256=$pin} | ConvertTo-Json -Compress))
  if ($release[0] -eq $guard) {[IO.File]::WriteAllText((Join-Path $guard 'home.id'),$pin)}
 }
 # The installed engine is the one of the installed release; the Guard directory has none.
 foreach ($n in 'Runner.ps1','Transport.ps1','Inventory.ps1','patchplan-windows-inventory.exe') {[IO.File]::Move((Join-Path $guard $n),(Join-Path $runtime $n))}
 foreach ($n in 'Setup.ps1','Upgrade-Windows.ps1') {[IO.File]::Delete((Join-Path $guard $n))}
 [IO.File]::WriteAllText((Join-Path $runtime 'runner.json'),(@{channel='windows-update';url='https://home.invalid';token=('a'*64);profile='inventory';allowPatch=$false;allowPatchAll=$false;allowReboot=$false;wingetSystem=$false} | ConvertTo-Json -Compress))
 [IO.File]::WriteAllText((Join-Path $runtime 'pending-go.json'),'job evidence')
 . (Join-Path $package 'Windows-Deployment.ps1')
 $global:pphTask=[pscustomobject]@{TaskPath='\';TaskName=$name;State='Ready';Principal=[pscustomobject]@{UserId='SYSTEM';LogonType='ServiceAccount';RunLevel='Highest'}
  Settings=[pscustomobject]@{Enabled=$true;ExecutionTimeLimit='PT0S';MultipleInstances='IgnoreNew';StopIfGoingOnBatteries=$false}
  Actions=@([pscustomobject]@{Execute=(Get-HomeTaskExecutable 'windows-update');WorkingDirectory=$runtime;Arguments=(Get-HomeTaskArguments $runtime 'windows-update')})}
 $global:pphCalls.Clear()
}
function Get-Tree {return (@(Get-ChildItem -LiteralPath $guard,$runtime -Recurse -File -Force | Where-Object {$_.Name -notin 'runner.lock','go-job.lock'} | Sort-Object FullName | ForEach-Object {$_.FullName+' '+(Get-FileHash -LiteralPath $_.FullName).Hash}) -join "`n")}

$idle=@(0,'{"journal":"none","mutationActive":false}')
$restart=@(3,'{"journal":"none","mutationActive":true,"restartPending":true,"reason":"a requested restart"}')
$busy=@(3,'{"journal":"executing","mutationActive":true,"reason":"execute worker running"}')
$unreadable=@(5,'{"error":"invalid job journal"}')
$silent=@(0,$null)
$entries=[ordered]@{
 'signed upgrade'={& (Join-Path $package 'Upgrade-Windows.ps1') -Server 'https://home.invalid'}
 'setup -Upgrade'={& (Join-Path $package 'Setup.ps1') -Server 'https://home.invalid' -Upgrade}
 'setup -Resume'={& (Join-Path $package 'Setup.ps1') -Server 'https://home.invalid' -Resume}
 'removal'={& (Join-Path $guard 'Uninstall-Runner.ps1') -Channel 'windows-update' -Confirm:$false}
 'removal from a package'={& (Join-Path $package 'Uninstall-Runner.ps1') -Channel 'windows-update' -Confirm:$false}
 'Repair'={& (Join-Path $guard 'Maint-Windows.ps1') -Operation Repair}
 'Uninstall'={& (Join-Path $guard 'Maint-Windows.ps1') -Operation Uninstall -Confirm REMOVE}
 'Guard provisioning'={& (Join-Path $guard 'Configure-Guard.ps1') -Channel 'windows-update' -Manifest (Join-Path $guard 'manifest.json') -StartUTC 0 -EndUTC 1440}
}
$refusals=@(@('requested restart',$restart,'PPH_RESTART_PENDING'),@('running installation',$busy,'PPH_JOURNAL_ACTIVE'),@('unreadable journal',$unreadable,'PPH_JOURNAL_INVALID'),@('engine without an answer',$silent,'PPH_ENGINE'))
$count=0
try {
 foreach ($entry in $entries.Keys) {
  foreach ($r in $refusals) {
   New-Case -Same:($entry -eq 'setup -Resume');$before=Get-Tree;$global:pphAnswer=$r[1];$message=''
   try {& $entries[$entry] *>$null} catch {$message=$_.Exception.Message}
   if ($message -notmatch $r[2]) {throw "${entry}, $($r[0]): '$message' (calls $($global:pphCalls -join ','))"}
   if ((Get-Tree) -cne $before) {throw "${entry}, $($r[0]): files were changed"}
   if (!$global:pphTask.Settings.Enabled -or $global:pphCalls -contains 'unregister') {throw "${entry}, $($r[0]): the agent was left paused or removed ($($global:pphCalls -join ','))"}
   foreach ($leaf in 'runner.lock','go-job.lock') {$p=Join-Path $runtime $leaf;if (Test-Path -LiteralPath $p) {[IO.File]::Open($p,'Open','ReadWrite','None').Dispose()}}
   $count++
  }
  # A tool that asks before it pauses the task asks again: the job may have started in between.
  New-Case;$before=Get-Tree;$message=''
  $global:pphAnswer=@($idle,$restart)
  if ($entry -in 'Repair','Uninstall') {
   try {& $entries[$entry] *>$null} catch {$message=$_.Exception.Message}
   if ($message -notmatch 'PPH_RESTART_PENDING' -or (Get-Tree) -cne $before -or !$global:pphTask.Settings.Enabled) {throw "${entry}: a restart requested after the first question was missed: '$message' ($($global:pphCalls -join ','))"}
   $count++
  }
  # When the host is idle the last question is asked with the task paused and both locks held.
  New-Case -Same:($entry -eq 'setup -Resume');$global:pphAnswer=$idle
  try {& $entries[$entry] *>$null} catch {}
  $asked=@($global:pphCalls | Where-Object {$_ -like 'engine*'})
  if (!$asked.Count -or $asked[-1] -cne 'engine+lock:2' -or $global:pphCalls.IndexOf('disable') -lt 0 -or $global:pphCalls.IndexOf('disable') -gt $global:pphCalls.IndexOf('engine+lock:2')) {throw "${entry}: engine not asked with the task paused and both locks held ($($global:pphCalls -join ','))"}
 }
 # A changed engine is never run; an agent cycle in progress is never disturbed.
 New-Case;[IO.File]::WriteAllText((Join-Path $package 'patchplan-windows-inventory.exe'),'changed');$global:pphAnswer=$idle
 . (Join-Path $package 'Windows-Deployment.ps1')
 $message='';try {$null=Lock-HomeChannel $runtime} catch {$message=$_.Exception.Message}
 if ($message -notmatch 'PPH_ENGINE' -or $global:pphCalls.Count) {throw "Changed engine: '$message'"}
 New-Case;$cycle=[IO.File]::Open((Join-Path $runtime 'go-job.lock'),'OpenOrCreate','ReadWrite','None')
 $message='';try {$null=Lock-HomeChannel $runtime} catch {$message=$_.Exception.Message} finally {$cycle.Dispose()}
 if ($message -notmatch 'PPH_TASK_BUSY' -or $global:pphCalls.Count) {throw "Running cycle: '$message'"}
 [IO.File]::Open((Join-Path $runtime 'runner.lock'),'Open','ReadWrite','None').Dispose()
 # No second reader, sender or store of job results in PowerShell.
 foreach ($file in @(Get-ChildItem -LiteralPath (Join-Path $root 'packaging') -Filter '*.ps1')+@(Get-ChildItem -LiteralPath (Join-Path (Join-Path $root 'agents') 'windows') -Filter '*.ps1')) {
  $text=[IO.File]::ReadAllText($file.FullName)
  # Since 3.4.1 the worker itself asks for a running Windows Installer, once, right before its first change.
  if ($file.Name -ceq 'Runner.ps1') {
   $question="[Threading.Mutex]::TryOpenExisting('Global\_MSIExecute', [ref]`$mutex)"
   if ($text.IndexOf($question) -lt $text.IndexOf('function Test-InstallerTransaction {') -or $text.IndexOf($question) -gt $text.IndexOf('function Get-InstallRefusal(')) {throw 'The question for the installer is not where it belongs'}
   $text=$text.Remove($text.IndexOf($question),$question.Length)
  }
  if ($text -match 'Get-HomeRecoveryPlan|Send-HomeSavedResult|Save-LastResult|Global\\_MSIExecute|-Operation report') {throw "$($file.Name) handles job results beside the engine"}
  if ($file.Name -notin 'Windows-Deployment.ps1','Runner.ps1' -and $text -match "'pending-go\.json'") {throw "$($file.Name) looks at the job journal itself"}
 }
 $maint=[IO.File]::ReadAllText((Join-Path (Join-Path $root 'packaging') 'Maint-Windows.ps1'));$rollback=$maint.Substring($maint.IndexOf('function Invoke-Rollback'))
 if ($rollback.IndexOf('(Lock-HomeChannel $dir)') -lt $rollback.IndexOf('Disable-ScheduledTask') -or $rollback.IndexOf('(Lock-HomeChannel $dir)') -gt $rollback.IndexOf('$marker=')) {throw 'Rollback must ask the engine after the pause and before the first change'}
 # 8 entry points with 4 refusals each, and 2 tools that ask twice.
 if ($entries.Count -ne 8 -or $count -ne 34) {throw "Expected 34 refusals at 8 entry points, checked $count at $($entries.Count)"}
 if ($env:SystemRoot -cne $systemRoot) {throw 'The test changed SystemRoot'}
 Write-Output "PASS: $($entries.Count) local entry points refuse an open restart, a running operation, an unreadable journal and a silent engine ($count refusals); the question is asked with the task paused and both locks held."
} finally {
 $env:ProgramFiles,$env:PROCESSOR_ARCHITECTURE=$saved
 Remove-Item -LiteralPath $case -Recurse -Force -ErrorAction SilentlyContinue
}
