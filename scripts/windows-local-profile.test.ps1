# Exercise real production admission functions; the final Guard call is a spy.
# No package-manager, restart, or actual host policy invocation occurs.
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\agents\windows\Runner.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw 'Runner parse failed.'}
foreach($name in 'Test-LocalJob','Test-PackageName','Test-JobPackages','Test-LocalAction','Get-MaintenanceDenial','ConvertTo-HomeGuardBytes','ConvertFrom-GuardStatus'){
 $fn=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
 if (!$fn) {throw ('Missing production function '+$name)}
 . ([scriptblock]::Create($fn.Extent.Text))
}
$script:guardCalls=0
function Get-GuardDenial($Offer) {$script:guardCalls++; return 'GUARD_SPY'}
$uri=[uri]'https://example.invalid'
foreach($channel in 'windows-update','winget'){
 foreach($profile in 'inventory','managed','full'){
  $settings=[pscustomobject]@{channel=$channel;profile=$(if($profile -eq 'full'){'managed'}else{$profile});allowPatch=($profile -ne 'inventory');allowPatchAll=($profile -eq 'full');allowReboot=($profile -eq 'full')}
  $pkg=if($channel -eq 'winget'){'Vendor.App'}else{'KB1234567'}
  foreach($kind in 'single','all','reboot','bad','other','expired'){
   $offer=[pscustomobject]@{id='12345678-1234-1234-1234-123456789012';action=$channel;packages=@($pkg);deadline=[DateTimeOffset]::UtcNow.AddMinutes(2).ToUnixTimeMilliseconds();profile='managed';allowPatchAll=$true;allowReboot=$true}
   if($kind -eq 'all'){$offer.packages=@()}
   if($kind -eq 'reboot'){$offer.action='reboot';$offer.packages=@()}
   if($kind -eq 'bad'){$offer.packages=@('--force')}
   if($kind -eq 'other'){$offer.action='execute-script'}
   if($kind -eq 'expired'){$offer.deadline=1}
   $allowed=($profile -ne 'inventory' -and $kind -eq 'single') -or ($profile -eq 'full' -and ($kind -eq 'all' -or ($kind -eq 'reboot' -and $channel -eq 'windows-update')))
   $before=$script:guardCalls
   $result=Get-MaintenanceDenial $offer
   if (($result -eq 'GUARD_SPY') -ne $allowed -or ($script:guardCalls -gt $before) -ne $allowed) {throw ('Admission mismatch: '+$channel+' '+$profile+' '+$kind)}
  }
 }
}
# What the agent may report about local rights comes from one strictly checked Guard answer.
$good='{"schema":1,"guard":"3.3.0","channel":"winget","profile":"managed","patch":true,"bulk":false,"restart":false}'
$status=ConvertFrom-GuardStatus $good 'winget' 'managed'
if ($status -is [string] -or !$status.patch -or $status.bulk -or $status.guard -cne '3.3.0') {throw 'Valid Guard status refused'}
if ((ConvertFrom-GuardStatus $good 'winget' 'restricted') -cne 'GUARD_PROFILE_MISMATCH') {throw 'Other profile accepted'}
foreach ($bad in '{}',$good.Replace('"schema":1','"schema":2'),$good.Replace('winget','linux'),$good.Replace('3.3.0','3.3'),$good.Replace('"bulk":false','"bulk":"false"'),$good.Replace('}',',"extra":1}')) {
 if ((ConvertFrom-GuardStatus $bad 'winget' 'managed') -cne 'GUARD_POLICY_INVALID') {throw ('Invalid Guard status accepted: '+$bad)}
}
Write-Output 'PASS: strict Guard status.'
Write-Output 'PASS: local Windows profile matrix; malicious offer fields do not elevate local permissions.'
