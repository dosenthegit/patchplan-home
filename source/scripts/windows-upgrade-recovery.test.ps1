#Requires -Version 5.1
# recovery of an interrupted Windows upgrade or rollback. Runs the production code of
# Maint-Windows.ps1 -Operation RecoverUpgrade on a disposable directory tree, in child processes.
# No installation, scheduled task, network or change outside the temporary directory.
param([string]$Child='',[string]$Case='',[int]$Stop=0)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$maint=[IO.File]::ReadAllText((Join-Path $root 'packaging/Maint-Windows.ps1'))
$shared=[IO.File]::ReadAllText((Join-Path $root 'packaging/Windows-Deployment.ps1'))
function Get-Block([string]$Text,[string]$Begin,[string]$End) {
 $a=$Text.IndexOf($Begin);$b=$Text.IndexOf($End,$a)
 if ($a -lt 0 -or $b -lt 0) {throw "Missing block $Begin"}
 return $Text.Substring($a,$b-$a)
}
if ($Child -eq 'hold') {
 # Another deployment operation: owns the mutex until it is killed (abandoned) or told to end.
 $m=[Threading.Mutex]::new($false,'Global\PatchplanHomeDeployment')
 if (!$m.WaitOne(0)) {exit 3}
 [IO.File]::WriteAllText((Join-Path $Case 'held'),'1')
 while ($true) {Start-Sleep -Milliseconds 100}
}
if ($Child) {
 # recover: the production code, ended before command number $Stop. The commands of that code are
 # counted, not those that a command runs itself: in Windows PowerShell 5.1 Get-FileHash is a script
 # function that calls Test-Path. Every parameter is therefore handed on unchanged.
 # crash and fault: an end that nobody intended, for the check of Invoke-Child below.
 $global:stopAt=$Stop;$global:steps=0;$global:nested=0;$global:mode=$Child;$global:cut=Join-Path $Case 'child-cut'
 function global:Step {
  if ($global:nested) {return}
  $global:steps++
  if ($global:steps -ne $global:stopAt) {return}
  if ($global:mode -eq 'fault') {throw 'unexpected test failure'}
  if ($global:mode -eq 'recover') {
   # Only this place leaves the note that tells an intended power loss from any other end.
   $note=[IO.File]::Open($global:cut,'CreateNew','Write','None')
   try {$bytes=[Text.Encoding]::ASCII.GetBytes([string]$global:steps);$note.Write($bytes,0,$bytes.Length);$note.Flush($true)} finally {$note.Dispose()}
  }
  # No clean-up of any kind: a power loss, not an exception.
  [Diagnostics.Process]::GetCurrentProcess().Kill();Start-Sleep 30;[Environment]::Exit(98)
 }
 function global:Invoke-Counted([string]$Command,$Parameters) {
  Step;$global:nested++
  try {& $Command @Parameters} finally {$global:nested--}
 }
 function global:Remove-Item {[CmdletBinding()]param([Parameter(Position=0)][string[]]$Path,[Alias('PSPath')][string[]]$LiteralPath,[switch]$Force,[switch]$Recurse) Invoke-Counted 'Microsoft.PowerShell.Management\Remove-Item' $PSBoundParameters}
 function global:Get-FileHash {[CmdletBinding()]param([Parameter(Position=0)][string[]]$Path,[Alias('PSPath')][string[]]$LiteralPath,[string]$Algorithm='SHA256') Invoke-Counted 'Microsoft.PowerShell.Utility\Get-FileHash' $PSBoundParameters}
 function global:Test-Path {[CmdletBinding()]param([Parameter(Position=0)][string[]]$Path,[Alias('PSPath')][string[]]$LiteralPath,[string]$PathType='Any') Invoke-Counted 'Microsoft.PowerShell.Management\Test-Path' $PSBoundParameters}
 $env:ProgramFiles=$Case
 $code='param($Operation,$Confirm)'+"`n"+'$guard=Join-Path $env:ProgramFiles "Guard"'+"`n"+(Get-Block $maint '# BEGIN HOME RECOVERY' "if (Test-Path -LiteralPath `$upgradeMarker) {throw")
 # The engine is a program for Windows: its answer comes from a file in the agent directory.
 $call='$null=& $use --maintenance-check $dir --lock-held'
 if (!$code.Contains($call)) {throw 'The recovery no longer asks the job engine'}
 $code=$code.Replace($call,'$global:LASTEXITCODE=[int][IO.File]::ReadAllText((Join-Path $dir "engine-answer"))')
 try {& ([scriptblock]::Create($code)) 'RecoverUpgrade' 'RECOVER'}
 catch {[IO.File]::WriteAllText((Join-Path $Case 'child-error'),$_.Exception.Message);Write-Output ($_ | Out-String);Write-Output $_.ScriptStackTrace;exit 20}
 [IO.File]::WriteAllText((Join-Path $Case 'child-done'),[string]$global:steps)
 exit 0
}
if ((Get-Block $maint '# BEGIN HOME RECOVERY' '# END HOME RECOVERY') -cne (Get-Block $shared '# BEGIN HOME RECOVERY' '# END HOME RECOVERY')) {throw 'Recovery code differs between Maint-Windows.ps1 and Windows-Deployment.ps1'}
if ($shared -cnotmatch "Mutex\]::new\(\`$false,'Global\\PatchplanHomeDeployment'\)" -or $maint -cnotmatch "Mutex\]::new\(\`$false,'Global\\PatchplanHomeDeployment'\)") {throw 'RecoverUpgrade must use the deployment mutex'}
$shell=(Get-Process -Id $PID).Path
$killed=if ([IO.Path]::DirectorySeparatorChar -eq '\') {-1} else {137}   # the exit code after Process.Kill
$work=Join-Path ([IO.Path]::GetTempPath()) ('pph-recovery-'+[guid]::NewGuid().ToString('N'))
function Invoke-Child([string]$Mode,[string]$Directory,[int]$At=0) {
 # Exactly three ends are known: done, refused by the production code (PPH_...) and the power loss that
 # this call asked for. Everything else is a failure of the test and never counts as one of them.
 $ErrorActionPreference='Continue'   # 5.1 turns the first line on standard error into an exception
 $notes=@{};foreach ($n in 'cut','error','done') {$notes[$n]=Join-Path $Directory "child-$n";[IO.File]::Delete($notes[$n])}
 $out=& $shell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PSCommandPath -Child $Mode -Case $Directory -Stop $At 2>&1 | Out-String
 $code=$LASTEXITCODE;$found=@{}
 foreach ($n in $notes.Keys) {if ([IO.File]::Exists($notes[$n])) {$found[$n]=[IO.File]::ReadAllText($notes[$n])}}
 if ($found.Count -eq 1) {
  if ($code -eq 0 -and $found['done']) {return @{end='done';steps=[int]$found['done'];message='';out=$out}}
  if ($code -eq 20 -and $found['error'] -cmatch '^PPH_[A-Z]') {return @{end='refused';steps=0;message=$found['error'];out=$out}}
  if ($At -gt 0 -and $code -eq $killed -and $found['cut'] -ceq [string]$At) {return @{end='cut';steps=$At;message='';out=$out}}
 }
 throw "Unexpected end of the child process (mode $Mode, stop $At, exit $code, notes: $($found.Keys -join ',') $($found.Values -join ',')): $out"
}
# The state that Upgrade-Windows.ps1 leaves when the power fails after $Replaced of the files.
function New-Interrupted([string]$Directory,[int]$Replaced) {
 $guard=Join-Path $Directory 'Guard';$agent=Join-Path $Directory 'PatchplanHomeAgent - Windows Update'
 $tx=Join-Path $guard 'upgrade-backup-20261222T000000Z-0a1b2c3d'
 foreach ($d in $guard,$agent,$tx) {[void][IO.Directory]::CreateDirectory($d)}
 [IO.File]::WriteAllText((Join-Path $agent 'runner.lock'),'')
 [IO.File]::WriteAllText((Join-Path $agent 'runner.json'),'credentials')
 [IO.File]::WriteAllText((Join-Path $agent 'engine-answer'),'0')
 $engine=Join-Path $agent 'patchplan-windows-inventory.exe';[IO.File]::WriteAllText($engine,'engine')
 $files=@((Join-Path $guard 'guard.exe'),(Join-Path $guard 'manifest.json'),(Join-Path $agent 'Runner.ps1'),(Join-Path $guard 'Maint-Windows.ps1'))
 $records=@()
 for ($i=0;$i -lt 4;$i++) {
  $old=if ($i -lt 3) {'old '+$i} else {$null}   # the last file did not exist before
  if ($null -ne $old) {
   $blob=Join-Path $tx ('{0:D3}.bin' -f $i);[IO.File]::WriteAllText($blob,$old)
   $records+=[ordered]@{path=$files[$i];existed=$true;blob=(Split-Path -Leaf $blob);sha256=(Get-FileHash -LiteralPath $blob -Algorithm SHA256).Hash}
  } else {$records+=[ordered]@{path=$files[$i];existed=$false}}
  if ($i -lt $Replaced) {[IO.File]::WriteAllText($files[$i],'new '+$i)} elseif ($null -ne $old) {[IO.File]::WriteAllText($files[$i],$old)}
 }
 # The job engine is the one of the new release; the backup names both.
 [IO.File]::WriteAllText((Join-Path $tx '009.bin'),'engine')
 $digest=(Get-FileHash -LiteralPath $engine -Algorithm SHA256).Hash
 $records+=[ordered]@{path=$engine;existed=$true;blob='009.bin';sha256=$digest;next=('F'*64)}
 # A temporary file of the interrupted replacement; an unrelated file must stay.
 [IO.File]::WriteAllText($files[0]+'.home-new-'+('a'*32),'partial')
 [IO.File]::WriteAllText((Join-Path $guard 'guard.exe.notes'),'local note')
 [IO.File]::WriteAllText((Join-Path $tx 'backup.json'),(@{schema=1;operation='upgrade';from='1.0.0';to='2.0.0';files=$records} | ConvertTo-Json -Depth 5 -Compress))
 [IO.File]::WriteAllText((Join-Path $guard 'upgrade-transaction.json'),(@{schema=1;phase='replacing';backup=$tx} | ConvertTo-Json -Compress))
 return @{files=$files;guard=$guard;agent=$agent;tx=$tx}
}
function Assert-Restored($State,[string]$What) {
 for ($i=0;$i -lt 3;$i++) {if ([IO.File]::ReadAllText($State.files[$i]) -cne ('old '+$i)) {throw "${What}: $($State.files[$i]) is not the previous release"}}
 if (Test-Path -LiteralPath $State.files[3]) {throw "${What}: file of the new release remains"}
 foreach ($gone in (Join-Path $State.guard 'upgrade-transaction.json'),($State.files[0]+'.home-new-'+('a'*32))) {if (Test-Path -LiteralPath $gone) {throw "${What}: $gone remains"}}
 if (@(Get-ChildItem -LiteralPath $State.guard,$State.agent -Force | Where-Object {$_.Name -match 'home-recover'}).Count) {throw "${What}: temporary file remains"}
 if ([IO.File]::ReadAllText((Join-Path $State.guard 'guard.exe.notes')) -cne 'local note' -or [IO.File]::ReadAllText((Join-Path $State.agent 'runner.json')) -cne 'credentials') {throw "${What}: unrelated file changed"}
}
$holder=$null
try {
 for ($replaced=0;$replaced -le 4;$replaced++) {
  $dir=Join-Path $work "partial$replaced";$state=New-Interrupted $dir $replaced
  $r=Invoke-Child 'recover' $dir
  if ($r.end -ne 'done') {throw "Recovery failed after $replaced files: $($r.out)"}
  Assert-Restored $state "after $replaced files"
 }
 # An end that was not asked for is reported, also when the exit code is that of a power loss.
 foreach ($mode in 'crash','fault') {
  $dir=Join-Path $work "unexpected-$mode";$null=New-Interrupted $dir 4;$message=''
  try {$null=Invoke-Child $mode $dir 5} catch {$message=$_.Exception.Message}
  if ($message -notmatch "^Unexpected end of the child process \(mode $mode, stop 5") {throw "The test takes $mode for a simulated power loss: '$message'"}
 }
 $points=0;$ended=$false
 for ($at=1;$at -le 200;$at++) {
  $dir=Join-Path $work "cut$at";$state=New-Interrupted $dir 4
  $r=Invoke-Child 'recover' $dir $at
  if ($r.end -eq 'done') {$ended=$true;break}
  if ($r.end -ne 'cut') {throw "Interruption ${at}: $($r.out)"}
  $points++
  $again=Invoke-Child 'recover' $dir
  if ($again.end -ne 'done') {throw "Second recovery failed after interruption ${at}: $($again.out)"}
  if (Test-Path -LiteralPath $state.tx) {
   # The marker was already removed: a complete old release plus an unused backup directory that
   # the next upgrade removes.
   Remove-Item -LiteralPath $state.tx -Recurse -Force
  }
  Assert-Restored $state "interruption $at"
 }
 # Every command of the complete recovery was an interruption point.
 if (!$ended -or $points -lt 15 -or $points -ne $r.steps) {throw "Only $points interruption points were tested"}
 # The recovery itself is interrupted again and again in the same directory, later every time.
 $dir=Join-Path $work 'repeated';$state=New-Interrupted $dir 4;$repeated=0
 for ($at=3;$at -le $points;$at+=3) {
  $r=Invoke-Child 'recover' $dir $at
  if ($r.end -eq 'done') {break}
  if ($r.end -ne 'cut') {throw "Repeated interruption ${at}: $($r.out)"}
  $repeated++
 }
 if ($repeated -lt 5) {throw "Only $repeated repeated interruptions were tested"}
 $r=Invoke-Child 'recover' $dir
 if ($r.end -ne 'done') {throw "Recovery after $repeated interruptions failed: $($r.out)"}
 if (Test-Path -LiteralPath $state.tx) {Remove-Item -LiteralPath $state.tx -Recurse -Force}
 Assert-Restored $state "after $repeated interruptions"
 # A running operation owns the mutex: nothing may change. When it was killed, recovery proceeds.
 $dir=Join-Path $work 'busy';$state=New-Interrupted $dir 2
 $arguments='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Child hold -Case "{1}"' -f $PSCommandPath,$dir
 $holder=Start-Process -FilePath $shell -ArgumentList $arguments -PassThru
 for ($i=0;$i -lt 300 -and !(Test-Path -LiteralPath (Join-Path $dir 'held'));$i++) {Start-Sleep -Milliseconds 100}
 $before=(Get-FileHash -LiteralPath $state.files[0]).Hash
 $r=Invoke-Child 'recover' $dir
 if ($r.end -ne 'refused' -or $r.message -notmatch 'PPH_DEPLOY_BUSY' -or (Get-FileHash -LiteralPath $state.files[0]).Hash -ne $before -or !(Test-Path -LiteralPath (Join-Path $state.guard 'upgrade-transaction.json'))) {throw "Recovery ran during another operation: $($r.out)"}
 $holder.Kill();$holder.WaitForExit()
 $r=Invoke-Child 'recover' $dir
 if ($r.end -ne 'done') {throw "Recovery after a killed operation failed: $($r.out)"}
 Assert-Restored $state 'abandoned mutex'
 # Tampered, missing or foreign backups are refused and change nothing.
 $reasons=@{blob='upgrade backup changed';path='unexpected path';marker='unexpected upgrade marker';missing='recorded backup is missing'}
 foreach ($attack in 'blob','path','marker','missing') {
  $dir=Join-Path $work "bad-$attack";$state=New-Interrupted $dir 4
  $json=Join-Path $state.tx 'backup.json';$marker=Join-Path $state.guard 'upgrade-transaction.json'
  switch ($attack) {
   'blob' {[IO.File]::WriteAllText((Join-Path $state.tx '000.bin'),'evil')}
   'path' {$d=[IO.File]::ReadAllText($json) | ConvertFrom-Json;$d.files[0].path=(Join-Path $dir 'outside.txt');[IO.File]::WriteAllText($json,($d | ConvertTo-Json -Depth 5))}
   'marker' {[IO.File]::WriteAllText($marker,(@{schema=1;phase='replacing';backup=(Join-Path $dir 'upgrade-backup-1')} | ConvertTo-Json))}
   'missing' {Remove-Item -LiteralPath $state.tx -Recurse -Force}
  }
  $r=Invoke-Child 'recover' $dir
  if ($r.end -ne 'refused' -or $r.message -notmatch $reasons[$attack] -or [IO.File]::ReadAllText($state.files[0]) -cne 'new 0' -or !(Test-Path -LiteralPath $marker) -or (Test-Path -LiteralPath (Join-Path $dir 'outside.txt'))) {throw "Accepted ${attack}: $($r.out)"}
 }
 # The engine decides: an open restart or operation, or an engine that neither release named, stops
 # the recovery before the first change. A damaged journal is kept and does not stop it.
 foreach ($answer in '3','4','2','engine','5') {
  $dir=Join-Path $work "engine-$answer";$state=New-Interrupted $dir 4
  if ($answer -eq 'engine') {[IO.File]::WriteAllText((Join-Path $state.agent 'patchplan-windows-inventory.exe'),'another program')}
  else {[IO.File]::WriteAllText((Join-Path $state.agent 'engine-answer'),$answer)}
  $r=Invoke-Child 'recover' $dir
  if ($answer -eq '5') {if ($r.end -ne 'done') {throw "A damaged journal stopped the recovery: $($r.out)"};Assert-Restored $state 'damaged journal';continue}
  $reason=if ($answer -eq 'engine') {'engine cannot be verified'} else {"still open in .*\(exit $answer\)"}
  if ($r.end -ne 'refused' -or $r.message -notmatch $reason -or [IO.File]::ReadAllText($state.files[0]) -cne 'new 0' -or !(Test-Path -LiteralPath (Join-Path $state.guard 'upgrade-transaction.json'))) {throw "Recovered against the engine's answer ${answer}: $($r.out)"}
 }
 # G4: the power fails between the removed marker and the kept rollback copy. The copy is found
 # again; an incomplete, altered or foreign one never takes its place.
 & ([scriptblock]::Create((Get-Block $maint '# Finishes an archive step' '# END HOME RECOVERY')+"`nSet-Item function:global:Complete-HomeRollbackCopy `${function:Complete-HomeRollbackCopy}"))
 foreach ($case in 'complete','both','altered','missing','foreign','open') {
  $dir=Join-Path $work "keep-$case";$state=New-Interrupted $dir 4;$guard=$state.guard;$previous=Join-Path $guard 'previous-release'
  $json=Join-Path $state.tx 'backup.json';$d=[IO.File]::ReadAllText($json) | ConvertFrom-Json
  $d | Add-Member toPin $(if ($case -eq 'foreign') {'b'*64} else {'A'*64});[IO.File]::WriteAllText($json,($d | ConvertTo-Json -Depth 5))
  if ($case -ne 'open') {Remove-Item -LiteralPath (Join-Path $guard 'upgrade-transaction.json') -Force}
  if ($case -eq 'both') {[void][IO.Directory]::CreateDirectory($previous);[IO.File]::WriteAllText((Join-Path $previous 'older'),'x')}
  if ($case -eq 'altered') {[IO.File]::WriteAllText((Join-Path $state.tx '001.bin'),'evil')}
  if ($case -eq 'missing') {Remove-Item -LiteralPath (Join-Path $state.tx '001.bin') -Force}
  $kept=Complete-HomeRollbackCopy $guard ('a'*64)
  $want=$case -in 'complete','both'
  if ($kept -ne $want -or (Test-Path -LiteralPath (Join-Path $previous 'backup.json')) -ne $want -or (Test-Path -LiteralPath $state.tx) -eq $want -or (Test-Path -LiteralPath (Join-Path $previous 'older'))) {throw "Rollback copy, case ${case}: $kept"}
 }
 $upgrade=[IO.File]::ReadAllText((Join-Path $root 'packaging/Upgrade-Windows.ps1'))
 if ($upgrade.IndexOf('Complete-HomeRollbackCopy $base $oldPin') -lt 0 -or $upgrade.IndexOf('Complete-HomeRollbackCopy $base $oldPin') -gt $upgrade.IndexOf('foreach ($orphan in')) {throw 'The next upgrade must keep the copy before it removes leftovers'}
 Write-Output 'PASS: an interrupted archive step keeps the previous release for rollback; altered, incomplete and foreign copies are refused'
 Write-Output "PASS: interrupted Windows upgrade restored after 0-4 replaced files and after $points interruptions of the recovery itself, $repeated of them in a row; deployment mutex respected; altered backups refused"
} finally {
 if ($holder -and !$holder.HasExited) {$holder.Kill()}
 Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
