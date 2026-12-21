#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory)][uri]$Server,[ValidateSet('windows-update','winget')][string]$Channel='windows-update')
$ErrorActionPreference='Stop'
@@HOME_TLS@@
$Version='@@VERSION@@'
$PackageHash='@@WINDOWS_PIN@@'
# 3.3.0 (P0-A): compare this launcher's SHA-256 with the release trust sheet published outside
# the Home server. It embeds the release key and the verifier, so that comparison is the only
# trust decision: the server can distribute packages but cannot make this launcher accept them.
$ReleasePublicKey='@@RELEASE_PUBLIC_KEY@@'
@@RELEASE_VERIFY_PS@@
if (!$ReleasePublicKey) {throw 'This is an UNSIGNED DEVELOPMENT build. It cannot be installed: no release key is embedded.'}
$releaseKeyBytes=ConvertFrom-PatchplanPublicKey $ReleasePublicKey
$releaseKeyId=Get-PatchplanKeyId $releaseKeyBytes
function Confirm-ReleaseKey([string]$Purpose) {
 Write-Host "Release key ID: $releaseKeyId"
 Write-Host 'Compare it with the independently published release trust sheet. It becomes the local release trust root.'
 if ((Read-Host "Type the key ID to $Purpose") -cne $releaseKeyId) {throw 'Release key not approved. No changes made.'}
}
if (![Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {throw 'Use elevated 64-bit PowerShell on x64 Windows.'}
if ($Server.Scheme -ne 'https' -or $Server.AbsolutePath -ne '/' -or $Server.UserInfo -or $Server.Query -or $Server.Fragment) {throw 'Use the exact HTTPS origin.'}
$origin=$Server.GetLeftPart([UriPartial]::Authority)
$name=if ($Channel -eq 'winget') {'WinGet System'} else {'Windows Update'}
$dir=Join-Path $env:ProgramFiles ('PatchplanHomeAgent - '+$name)
$config=Join-Path $dir 'runner.json'
$secret=$null
# A successful enrollment response may be stored in a protected temporary
# file if the final rename failed. Repair promotes it after package verification.
$credentialFile=$config
if (!(Test-Path -LiteralPath $config) -and (Test-Path -LiteralPath ($config+'.new')) -and (Get-Item -LiteralPath ($config+'.new')).Length -gt 0) {$credentialFile=$config+'.new'}
$existing=Test-Path -LiteralPath $credentialFile
$taskName='Patchplan Home Agent - '+$name
$localGuard=Join-Path $env:ProgramFiles 'Patchplan Home Guard'
function Invoke-InstalledRemoval([string]$Mode) {
 $local=Join-Path $localGuard 'Uninstall-Runner.ps1'
 $helper=Join-Path $localGuard 'Windows-Deployment.ps1'
 if (!(Test-Path -LiteralPath $local) -or !(Test-Path -LiteralPath $helper)) {return $false}
 foreach ($path in @($localGuard,$local,$helper,(Join-Path $localGuard 'home.id'),(Join-Path $localGuard 'manifest.json'))) {
  if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Unsafe local uninstaller path.'}
  $acl=Get-Acl -LiteralPath $path
  if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-18','S-1-5-32-544') {throw 'Unsafe local uninstaller owner.'}
  foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin 'S-1-5-18','S-1-5-32-544') {throw 'Unsafe local uninstaller permissions.'}}
 }
 $mf=Join-Path $localGuard 'manifest.json'
 if ((Get-FileHash -LiteralPath $mf).Hash -ne (Get-Content -LiteralPath (Join-Path $localGuard 'home.id'))) {throw 'Local release pin differs.'}
 $m=Get-Content -LiteralPath $mf -Raw | ConvertFrom-Json
 if ($m.profile -cne 'home' -or $m.target -cne 'windows-amd64' -or (Get-FileHash -LiteralPath $local).Hash -ne $m.files.'Uninstall-Runner.ps1' -or (Get-FileHash -LiteralPath $helper).Hash -ne $m.files.'Windows-Deployment.ps1') {throw 'Local uninstaller differs from pinned build.'}
 & $local -Channel $Channel -WinGetSystem:($Channel -eq 'winget') -FullRemoval:($Mode -ceq 'FULL') -Confirm:$false | Out-Host
 return $true
}
$localMaint=Join-Path $localGuard 'Maint-Windows.ps1'
if ($existing -and (Test-Path -LiteralPath $localMaint)) {
 Write-Host 'This host has the local Home maintenance tool. Use it directly; repair and removal work offline:'
 Write-Host "  & '$localMaint' -Operation Repair -Channel $Channel"
 Write-Host "  & '$localMaint' -Operation Uninstall -Channel $Channel   (add -Full to retire Guard)"
 Write-Host "  & '$localMaint' -Operation Upgrade -Download -Channel $Channel"
 Write-Host "  & '$localMaint' -Operation Status -Channel $Channel"
 $local=Read-Host 'Select 1) Repair  2) Upgrade  3) Uninstall with the local tool, or press Enter to exit'
 switch ($local) {
  '1' {& $localMaint -Operation Repair -Channel $Channel}
  '2' {& $localMaint -Operation Upgrade -Download -Channel $Channel}
  '3' {& $localMaint -Operation Uninstall -Channel $Channel}
 }
 return
}
if (!$existing -and ((Test-Path -LiteralPath $dir) -or (Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -eq '\' -and $_.TaskName -eq $taskName }))) {
 Write-Host 'An incomplete deployment exists without usable credentials. No new code will be requested until it is removed.'
 $removeMode=Read-Host 'Type REMOVE to remove the incomplete channel or press Enter to cancel'
 if ($removeMode -ceq 'REMOVE') {
  if (!(Invoke-InstalledRemoval $removeMode)) {throw 'Use Uninstall-Runner.ps1 from an independently verified Home ZIP, then run the installation command again.'}
  Write-Host 'Run the installation command again with a fresh code.'
 }
 return
}
if ($existing) {
 foreach ($p in @($dir,$credentialFile)) {
  if ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Unsafe installed path'}
  $acl=Get-Acl -LiteralPath $p
  $trusted=@('S-1-5-18','S-1-5-32-544')
  if ($trusted -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) {throw 'Untrusted installed owner'}
  foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
   if ($rule.AccessControlType -eq 'Allow' -and -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and ($rule.FileSystemRights.value__ -band 0x500d0156) -and $trusted -notcontains $rule.IdentityReference.Value) {throw 'Untrusted installed write access'}
  }
 }
 $settings=$null
 try {$settings=Get-Content -LiteralPath $credentialFile -Raw | ConvertFrom-Json -ErrorAction Stop} catch {Write-Warning 'Installed credentials are unreadable.'}
 if (!$settings -or $settings.token -cnotmatch '^[a-f0-9]{64}$') {
  if ((Read-Host 'Type REMOVE to uninstall this incomplete local channel, or press Enter to cancel') -ceq 'REMOVE') {
   if (!(Invoke-InstalledRemoval 'REMOVE')) {throw 'Use Uninstall-Runner.ps1 from an independently verified Home ZIP.'}
  }
  return
 }
 if ($settings.url.TrimEnd('/') -cne $origin -or $settings.channel -cne $Channel) {throw 'Installed credentials do not match this channel and server.'}
 $token=$settings.token
 Write-Host 'Existing Home agent: 1) Repair  2) Upgrade  3) Uninstall  0) Cancel'
 $choice=Read-Host 'Select local operation'
 if ($choice -eq '0') {return}
 if ($choice -notin '1','2','3') {throw 'Invalid selection'}
 if ($choice -eq '2') {
  Write-Host 'Upgrade migrates this host to the verified release: it installs the offline maintenance tool and the release trust store.'
  Confirm-ReleaseKey 'approve the migration'
  if ((Read-Host "Type UPGRADE to approve build $Version") -cne 'UPGRADE') {return}
 }
 if ($choice -eq '1') {Confirm-ReleaseKey 'approve this package'}
 if ($choice -eq '3') {
  $removeMode=Read-Host 'Type REMOVE for channel removal or FULL to also retire Guard if no channels remain'
  if ($removeMode -cnotin 'REMOVE','FULL') {return}
  if (Invoke-InstalledRemoval $removeMode) {return}
 }
} else {
 if ((Test-Path "$env:ProgramFiles\Patchplan Home Guard") -or (Test-Path "$env:ProgramFiles\Patchplan Home Guard.retired")) {
  Write-Host 'Shared or retained Guard detected. After verified download you can recover previous permissions or confirm a clean installation. The following selection applies to a new or clean install.'
 }
 Write-Host 'Choose local permissions: 1) Inventory only  2) Managed (selected patches)  3) Full (bulk updates; reboot for Windows Update)'
 $choice=Read-Host 'Select [1]'
 if (!$choice) {$choice='1'}
 if ($choice -notin '1','2','3') {throw 'Invalid selection'}
 $access=@{'1'='Inventory';'2'='Managed';'3'='Full'}[$choice]
 Confirm-ReleaseKey 'trust it'
 $secret=Read-Host 'One-time enrollment code' -AsSecureString
 $ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
 try {$token=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)} finally {[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)}
 if ($token -cnotmatch '^home-[a-f0-9]{64}$') {throw 'Invalid enrollment code'}
}
$d=Join-Path $env:ProgramFiles ('PatchplanHomeStage-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $d -ErrorAction Stop | Out-Null
$stageRoot=$d
try {
 & icacls.exe $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
 if ($LASTEXITCODE) {throw 'Cannot secure staging directory'}
 & icacls.exe $d /setowner '*S-1-5-32-544'
 if ($LASTEXITCODE) {throw 'Cannot secure staging owner'}
 $zip=Join-Path $d 'agent.zip'
 $uri=$origin+"/install/package/$Channel/patchplan-home-$Version-windows-amd64.zip"
 Invoke-HomeTls -Download -Send {
  param($tlsOptions)
  Invoke-WebRequest @tlsOptions -DisableKeepAlive -UseBasicParsing -Uri $uri -Headers @{Authorization="Bearer $token"} -MaximumRedirection 0 -TimeoutSec 60 -OutFile $zip -ErrorAction Stop
 }
 Remove-Variable token
 Write-Host "Package TLS policy: $script:PatchplanSuccessfulTls"
 if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -cne $PackageHash.ToUpperInvariant()) {throw 'Agent ZIP differs from the build. No code executed.'}
 # Extract into a fresh directory and verify signature, edition, target, version and every file
 # before any package code runs.
 $pkg=Expand-PatchplanZip $zip (Join-Path $d 'pkg')
 $installedVersion=''
 if (Test-Path -LiteralPath (Join-Path $localGuard 'approval.json')) {$installedVersion=[string](Get-Content -LiteralPath (Join-Path $localGuard 'approval.json') -Raw | ConvertFrom-Json).Version}
 $mode=if ($existing -and $choice -eq '2') {'upgrade'} elseif ($installedVersion -or $existing) {'inspect'} else {'install'}
 $verified=Test-PatchplanRelease -Directory $pkg -PublicKey $releaseKeyBytes -Mode $mode -Installed $(if ($mode -eq 'upgrade') {$installedVersion} else {''})
 Write-Host "Verified Patchplan Home release $($verified.version) for $($verified.target) (key $($verified.keyId))."
 $d=$pkg
 if ($existing) {
  switch ($choice) {
   '1' {
    $repair=@{Server=$Server;Channel=$Channel;Resume=$true;TrustKey=$ReleasePublicKey}
    if ($script:PatchplanSuccessfulTls -cin 'SystemDefault','Tls13','Tls12' -and ($settings.tlsPolicy -ne $script:PatchplanSuccessfulTls -or $settings.tlsTransport -ne 'dotnet')) {
     if ((Read-Host "Type TLS to use the successful download policy $script:PatchplanSuccessfulTls with .NET for this channel, or press Enter to retain its current settings") -ceq 'TLS') {$repair.TlsPolicy=$script:PatchplanSuccessfulTls}
    }
    & "$d\Setup.ps1" @repair
   }
   '2' {& "$d\Setup.ps1" -Server $Server -Channel $Channel -Upgrade -TrustKey $ReleasePublicKey}
   '3' {& "$d\Uninstall-Runner.ps1" -Channel $Channel -WinGetSystem:($Channel -eq 'winget') -FullRemoval:($removeMode -ceq 'FULL') -Confirm:$false}
  }
 } else {
  $downloadTls=$script:PatchplanSuccessfulTls
  if ($downloadTls -cnotin 'SystemDefault','Tls13','Tls12') {throw 'Missing verified download TLS setting.'}
  $opts=@{Server=$Server;Channel=$Channel;Access=$access;EnrollmentSecret=$secret;TlsPolicy=$downloadTls;TrustKey=$ReleasePublicKey}
  if ($Channel -eq 'winget') {
   if ((Read-Host 'Review WinGet terms locally; type ACCEPT to accept package and source agreements') -cne 'ACCEPT') {return}
   $opts.AcceptWinGetAgreements=$true
  }
  & "$d\Setup.ps1" @opts
 }
} finally {
 Remove-Item -LiteralPath $stageRoot -Recurse -Force -ErrorAction SilentlyContinue
}
