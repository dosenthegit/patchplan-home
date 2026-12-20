#Requires -Version 5.1
# Pure PowerShell tests; no enrollment, network or system changes.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
foreach ($file in Get-ChildItem -LiteralPath "$root\packaging","$root\agents\windows" -Filter '*.ps1' -File) {
 $source=Get-Content -LiteralPath $file.FullName -Raw
 if ($file.Name -eq 'install-online-windows.ps1') {
  $transport=(Get-Content -LiteralPath "$root\agents\windows\Transport.ps1" -Raw).Split([string[]]@('# END HOME TLS'),[StringSplitOptions]::None)[0]
  $verifier=Get-Content -LiteralPath "$root\packaging\ReleaseVerify.ps1" -Raw
  $version=(Get-Content -LiteralPath "$root\package.json" -Raw | ConvertFrom-Json).agentVersion
  if (!$version) {throw 'Missing package version in fixture'}
  # Expand the exact launcher template, including the release verifier and a synthetic public key.
  $source=$source.Replace('@@HOME_TLS@@',$transport).Replace('@@VERSION@@',$version).Replace('@@WINDOWS_PIN@@',('a'*64)).Replace('@@RELEASE_PUBLIC_KEY@@',[Convert]::ToBase64String([byte[]]::new(32))).Replace('@@RELEASE_VERIFY_PS@@',$verifier)
  if ($source -match '@@[A-Z_]+@@') {throw 'Unexpanded launcher template marker'}
 }
 $tokens=$null;$errors=$null
 $null=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
 if ($errors.Count) {throw "$($file.Name): $($errors | Out-String)"}
}
. "$root\packaging\Windows-Deployment.ps1"
function Assert-Equal($Actual,$Expected,[string]$Message) {if ($Actual -cne $Expected) {throw "${Message}: expected $Expected, received $Actual"}}
function Assert-Rejected([scriptblock]$Test) { $denied=$false;try {& $Test | Out-Null} catch {$denied=$true};if (!$denied) {throw 'Expected fail-closed rejection.'}}
foreach ($channel in 'windows-update','winget') {
 foreach ($access in 'Inventory','Managed','Full') {
  $policy=[pscustomobject]@{profile='managed';channel=$channel;device='00000000-0000-0000-0000-000000000001';manifestSHA256=('a'*64);startUTC=60;endUTC=120;allowPatch=$true;allowPatchAll=$true;allowReboot=$false}
  $clean=Get-HomeCleanPolicy $policy $access $channel
  Assert-Equal $clean.device '00000000-0000-0000-0000-000000000001' 'Device preserved'
  Assert-Equal $clean.manifestSHA256 ('a'*64) 'Pin preserved'
  Assert-Equal $clean.startUTC 0 'Explicit clean window start'
  Assert-Equal $clean.endUTC 1440 'Explicit clean window end'
  Assert-Equal $clean.allowPatch ($access -ne 'Inventory') 'Selected patch'
  Assert-Equal $clean.allowPatchAll ($access -eq 'Full') 'Bulk'
  Assert-Equal $clean.allowReboot ($access -eq 'Full' -and $channel -eq 'windows-update') 'Restart'
  $local=[pscustomobject]@{channel=$channel;url='https://home.invalid';token=('b'*64);profile='managed';allowPatch=$clean.allowPatch;allowPatchAll=$clean.allowPatchAll;allowReboot=$clean.allowReboot;wingetSystem=($channel -eq 'winget')}
  Assert-HomeSettings $local 'https://home.invalid' $channel
  Assert-HomeGuardPolicy $local $clean $channel ('a'*64)
  Assert-Rejected {Assert-HomeGuardPolicy $local $clean $channel ('c'*64)}
  $policy.profile='restricted'
  Assert-Rejected {Get-HomeCleanPolicy $policy $access $channel}
 }
}
$local=[pscustomobject]@{channel='windows-update';url='https://home.invalid';token=('a'*64);profile='inventory';allowPatch=$true;allowPatchAll=$false;allowReboot=$false;wingetSystem=$false}
Assert-Rejected {Assert-HomeSettings $local 'https://home.invalid' 'windows-update'}
$local.profile='managed';$local.allowPatch=$false
$policy=[pscustomobject]@{channel='windows-update';profile='managed';manifestSHA256=('a'*64);allowPatch=$true;allowPatchAll=$false;allowReboot=$false}
Assert-Rejected {Assert-HomeGuardPolicy $local $policy 'windows-update' ('a'*64)}
# Verify task action and SYSTEM principal matching without creating any task.
$runtime=Join-Path $env:ProgramFiles 'PatchplanHomeAgent - Windows Update'
$task=[pscustomobject]@{Principal=[pscustomobject]@{UserId='SYSTEM';LogonType='ServiceAccount';RunLevel='Highest'};Actions=@([pscustomobject]@{Execute=(Get-HomeTaskExecutable 'windows-update');WorkingDirectory=$runtime;Arguments=(Get-HomeTaskArguments $runtime 'windows-update')})}
Assert-HomeTask $task $runtime 'windows-update'
$task.Actions[0].Arguments+=' -Unexpected'
Assert-Rejected {Assert-HomeTask $task $runtime 'windows-update'}
$task.Principal.UserId='Users'
Assert-Rejected {Assert-HomeTask $task $runtime 'windows-update'}
Write-Output 'PASS: parsing, Home permissions, retained CLEAN policies, invalid pins, policy escalation and task identity.'
& {
 function Assert-HomeProtected([string]$Path) {if (!(Test-Path -LiteralPath $Path)) {throw 'fixture missing'}}
 function Invoke-PatchplanRequest {
  param($Server,$Operation,$Payload,$Token,$TlsPolicy,$CertPath,[switch]$UseDotNet)
  if ($Operation -ne 'report' -or $Payload.code -ne 'GUARD_JSON_INVALID' -or $Payload.message -match 'private' -or $Payload.packageOutput) {throw 'Unexpected request'}
  return @{ok=$confirmed}
 }
 $dir=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
 New-Item -ItemType Directory -Path $dir | Out-Null
 try {
  $path=Join-Path $dir 'pending-go.json'
  $id='3a3b55a3-e9bb-4ac1-8135-cde566f67425'
  $fixture=@{phase='result';offer=@{id=$id;action='windows-update'};result=@{id=$id;state='action';code='GUARD_JSON_INVALID';message='private';packageOutput='private'}}
  $fixture | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path -Encoding UTF8
  $plan=Get-HomeRecoveryPlan $dir 'windows-update'
  $confirmed=$false
  Send-HomeSavedResult $plan @{} 'https://home.invalid'
  if (!(Test-Path $path)) {throw 'Lost unconfirmed result'}
  $confirmed=$true
  Send-HomeSavedResult $plan @{} 'https://home.invalid'
  if ((Test-Path $path) -or !(Test-Path "$dir\reported-$id.json")) {throw 'Missing confirmed archive'}
  # H-04: a stale reservation is preserved and no longer blocks; an unknown phase still does.
  $fixture.phase='claiming'
  $fixture | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path -Encoding UTF8
  if ((Get-HomeRecoveryPlan $dir 'windows-update').phase -cne 'claiming') {throw 'Stale reservation blocked recovery'}
  $fixture.phase='invalid'
  $fixture | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path -Encoding UTF8
  Assert-Rejected {Get-HomeRecoveryPlan $dir 'windows-update'}
  # An installation step that holds executor.lock blocks recovery without being touched.
  $fixture.phase='executing'
  $fixture | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path -Encoding UTF8
  $held=[IO.File]::Open((Join-Path $dir 'executor.lock'),'OpenOrCreate','ReadWrite','None')
  try {Assert-Rejected {Get-HomeRecoveryPlan $dir 'windows-update'}} finally {$held.Dispose()}
  Write-Output 'PASS: report-only recovery, acknowledgement, stale reservations preserved, active installation respected.'
 } finally {Remove-Item -LiteralPath $dir -Recurse -Force}
}
