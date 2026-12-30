#Requires -Version 5.1
# No network, elevation, enrollment or system configuration changes required.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../agents/windows/Transport.ps1')
$before=[Net.ServicePointManager]::SecurityProtocol
$attempts=[Collections.Generic.List[string]]::new()
function Assert-Restored {
 if ([Net.ServicePointManager]::SecurityProtocol -ne $before) {throw 'TLS setting was not restored'}
}
$result=Invoke-HomeTls -Send {
 param($opts)
 $attempts.Add($mode)
 if ($mode -eq 'SystemDefault') {throw [Net.WebException]::new('test',[Net.WebExceptionStatus]::SecureChannelFailure)}
 return 'ok'
}
if ($result -ne 'ok' -or ($attempts -join ',') -notin 'SystemDefault,Tls13','SystemDefault,Tls12' -or $script:PatchplanSuccessfulTls -ne $attempts[1]) {throw 'Incorrect fallback'}
Assert-Restored
$attempts.Clear()
try {
 Invoke-HomeTls -Send {
  param($opts)
  $attempts.Add($mode)
  throw [Net.WebException]::new('test',[Net.WebExceptionStatus]::SecureChannelFailure)
 }
 throw 'Expected handshake failure'
} catch {if ($_.Exception.Message -notlike 'PPH_TLS_001*') {throw}}
if (($attempts -join ',') -notin 'SystemDefault,Tls13,Tls12','SystemDefault,Tls12') {throw 'Incorrect retry order'}
Assert-Restored
foreach ($status in 'TrustFailure','Timeout','ProtocolError','NameResolutionFailure','ReceiveFailure') {
 $attempts.Clear()
 try {
  Invoke-HomeTls -Send {
   param($opts)
   $attempts.Add($mode)
   throw [Net.WebException]::new('test',[Net.WebExceptionStatus]$status)
  }
  throw 'Expected transport rejection'
 } catch {if ($_.Exception.Message -ne 'test') {throw}}
 if ($attempts.Count -ne 1) {throw "Unexpected retry for $status"}
 Assert-Restored
}
$attempts.Clear()
Invoke-HomeTls -Policy Tls12 -Send {param($opts) $attempts.Add($mode)}
if (($attempts -join ',') -ne 'Tls12') {throw 'Explicit TLS policy ignored'}
Assert-Restored
foreach ($status in 'ReceiveFailure','ConnectionClosed','KeepAliveFailure') {
 $attempts.Clear()
 $result=Invoke-HomeTls -Download -Send {
  param($opts)
  $attempts.Add($mode)
  if ($mode -eq 'SystemDefault') {throw [Net.WebException]::new('test',[Net.WebExceptionStatus]$status)}
  return 'ok'
 }
 if ($result -ne 'ok' -or ($attempts -join ',') -notin 'SystemDefault,Tls13','SystemDefault,Tls12') {throw 'GET retry failed'}
 Assert-Restored
}
Write-Output 'PASS: TLS policy, fallback order, error boundaries, restoration'
# Simulate the reported download failure and ensure the first POST uses its successful policy.
& {
 $seen=[Collections.Generic.List[string]]::new()
 function Invoke-RestMethod {
  param($Uri,$Method,$ContentType,$Body,$Headers,$TimeoutSec,$MaximumRedirection,$UseBasicParsing,$DisableKeepAlive,$SslProtocol,$ErrorAction)
  if (!$DisableKeepAlive -or $Method -ne 'Post') {throw 'Unexpected request'}
  $seen.Add($mode)
  if ($mode -eq 'SystemDefault') {throw 'Lost download policy'}
  return @{channel='windows-update'}
 }
 Invoke-HomeTls -Download -Send {
  param($opts)
  if ($mode -eq 'SystemDefault') {throw [Net.WebException]::new('test',[Net.WebExceptionStatus]::ReceiveFailure)}
 }
 $selected=$script:PatchplanSuccessfulTls
 foreach ($operation in 'enroll','poll','report') {
  $null=Invoke-PatchplanRequest -Server 'https://home.invalid' -Operation $operation -Token ('a'*64) -Payload @{channel='windows-update'} -TlsPolicy $selected -UseDotNet
 }
 if ($seen.Count -ne 3 -or ($seen -join ',') -ne (@($selected,$selected,$selected) -join ',')) {throw 'TLS selection was lost'}
 Assert-Restored
}
Write-Output 'PASS: the policy that worked for the download is used for enroll, poll and report'
