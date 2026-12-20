# Isolated test of the actual receipt function. The HTTP call is a spy, not a network request.
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\packaging\Uninstall-Runner.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw 'Uninstaller parse failed.'}
$fn=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Send-HomeUninstallReceipt'},$true)
if (!$fn) {throw 'Missing receipt function.'}
. ([scriptblock]::Create($fn.Extent.Text))
$script:calls=0;$script:offline=$false
function Invoke-RestMethod {
 [CmdletBinding()]param([string]$Uri,[string]$Method,[hashtable]$Headers,[string]$ContentType,[string]$Body,[int]$TimeoutSec,[int]$MaximumRedirection,[switch]$UseBasicParsing)
 $script:calls++
 if($Uri -cne 'https://example.invalid/api/runner/uninstall' -or $Method -ne 'Post' -or $MaximumRedirection -ne 0 -or $TimeoutSec -ne 5 -or $Headers.Authorization -cne ('Bearer '+('a'*64)) -or ($Body | ConvertFrom-Json).channel -cne 'windows-update'){throw 'Unexpected receipt request.'}
 if($script:offline){throw 'Offline fixture.'}
 return [pscustomobject]@{ok=$true}
}
$settings=[pscustomobject]@{url='https://example.invalid';token=('a'*64)}
if (!(Send-HomeUninstallReceipt $settings 'windows-update') -or $script:calls -ne 1){throw 'Receipt rejected.'}
$script:offline=$true
if (Send-HomeUninstallReceipt $settings 'windows-update'){throw 'Offline receipt reported success.'}
foreach($url in 'http://example.invalid','https://example.invalid/path','https://user@example.invalid','https://example.invalid/?q=1'){
 $settings.url=$url
 if (Send-HomeUninstallReceipt $settings 'windows-update'){throw 'Invalid origin accepted.'}
}
if($script:calls -ne 2){throw 'Invalid origin caused a request.'}
Write-Output 'PASS: Windows removal receipt is HTTPS-only, non-redirecting and best-effort.'
