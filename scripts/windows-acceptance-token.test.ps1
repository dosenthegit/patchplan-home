#Requires -Version 5.1
# Non-destructive K-24 regression test, run by CI under Windows PowerShell 5.1 and PowerShell 7.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-acceptance-token.ps1')

$first = $null
$second = $null
$firstPtr = [IntPtr]::Zero
$secondPtr = [IntPtr]::Zero
try {
    $first = New-HomeAcceptanceEnrollmentSecret
    $second = New-HomeAcceptanceEnrollmentSecret
    foreach ($item in $first,$second) {
        if ($item -isnot [System.Security.SecureString] -or $item.Length -ne 69 -or -not $item.IsReadOnly()) {
            throw 'The acceptance fixture must be a read-only SecureString of length 69.'
        }
    }
    # Unmarshal only these synthetic values to check the actual enrollment grammar.
    # Do not log either value; always zero the unmanaged buffers.
    $firstPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($first)
    $secondPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($second)
    $firstCode = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($firstPtr)
    $secondCode = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($secondPtr)
    if ($firstCode -cnotmatch '^home-[a-f0-9]{64}$' -or $secondCode -cnotmatch '^home-[a-f0-9]{64}$') {
        throw 'The synthetic enrollment code has an invalid format.'
    }
    if ($firstCode -ceq $secondCode) { throw 'Synthetic enrollment codes were unexpectedly identical.' }
    Write-Output 'PASS: fresh synthetic SecureString enrollment fixtures match the Windows enrollment grammar.'
} finally {
    if ($firstPtr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($firstPtr) }
    if ($secondPtr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($secondPtr) }
    if ($null -ne $first) { $first.Dispose() }
    if ($null -ne $second) { $second.Dispose() }
    $firstCode = $null
    $secondCode = $null
}
