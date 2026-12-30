# Exercise the real manifest verifier with a fresh Ed25519 key and a complete
# signed fixture package. No fixture executable is started or installed.
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'packaging\ReleaseVerify.ps1')
$work=Join-Path ([IO.Path]::GetTempPath()) ('pph-release-fixture-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
 $public=& go run (Join-Path $PSScriptRoot 'windows-release-fixture.go') (Join-Path $root 'packaging\release-contents.json') $work
 if ($LASTEXITCODE -ne 0) {throw 'Cannot generate signed fixture.'}
 $pub=[Convert]::FromBase64String($public)
 $stage=Join-Path $work 'package'
 $verified=Test-PatchplanRelease -Directory $stage -PublicKey $pub -Mode install
 if ($verified.components.api -ne 1 -or $verified.version -ne '3.2.1') {throw 'Verified release mismatch.'}
 $manifest=Join-Path $stage 'release.json'
 $raw=[IO.File]::ReadAllText($manifest)
 foreach($bad in '"1"','true','1.0','2','null','[1]'){
  [IO.File]::WriteAllText($manifest,$raw.Replace('"api":1,',('"api":'+$bad+',')),[Text.Encoding]::ASCII)
  $rejected=$false
  try {$null=Test-PatchplanRelease -Directory $stage -PublicKey $pub -Mode install} catch {
   if ($_.Exception.Message -cne 'Invalid release components.') {throw}
   $rejected=$true
  }
  if (!$rejected) {throw 'Invalid API type accepted.'}
 }
 # A separately signed but unsupported API must still be rejected.
 Copy-Item -LiteralPath (Join-Path $work 'unsupported\release.json') -Destination $manifest -Force
 Copy-Item -LiteralPath (Join-Path $work 'unsupported\release.sig') -Destination (Join-Path $stage 'release.sig') -Force
 $rejected=$false
 try {$null=Test-PatchplanRelease -Directory $stage -PublicKey $pub -Mode install} catch {
  if ($_.Exception.Message -cne 'Invalid release components.') {throw}
  $rejected=$true
 }
 if (!$rejected) {throw 'Signed incompatible API accepted.'}
 Write-Output 'PASS: signed manifest, integer API across PowerShell versions, invalid types and unsupported signed API rejected.'
} finally {Remove-Item -LiteralPath $work -Recurse -Force}
