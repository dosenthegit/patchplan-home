# Patchplan Home 3.3.0 release verification for Windows (PowerShell 5.1, no external modules).
#
# Same rules as packaging/release_verify.py and Guard release-verify:
#  * release.json: schema patchplan-home-release-v2, product patchplan-home, edition home,
#    platform-arch target, versions, components (api 1), keyId, sorted unique file list with
#    size and SHA-256; release.sig: base64 Ed25519 signature over the exact release.json bytes.
#  * The directory holds exactly the listed files plus release.json and release.sig: no
#    directories, no reparse points. Every size and SHA-256 matches.
#  * Ed25519 verification follows RFC 8032 5.1.7 with canonical-S and point-encoding checks.
# The bytes are authenticated by the signature; the release builder's signer only signs
# canonical JSON, so this verifier does not re-encode JSON (PowerShell 5.1 has no canonical
# encoder). Duplicate or case-variant keys are rejected by ConvertFrom-Json.
# Untestable in the 3.3.0 build environment (no PowerShell): see TEST-MATRIX (BLOCKED).

Add-Type -AssemblyName System.Numerics
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$script:PPReleaseTrustDir = 'C:\Program Files\Patchplan Home Release Trust'
# K-06: the single, versioned definition of a complete Home release, copied verbatim from
# packaging/release-contents.json (scripts/check-shared-sources.py enforces the copy).
# BEGIN RELEASE CONTENTS
$script:PPReleaseContentsJson = '{"edition":"home","launchers":["patchplan-home-{version}-linux-install.py","patchplan-home-{version}-windows-install.ps1"],"metadata":["INSTALL-SHA256SUMS","RELEASE-INDEX.json","RELEASE-INDEX.sig","RELEASE-STATUS","RELEASE-TRUST.txt","SHA256SUMS"],"package":"patchplan-home-{version}-{target}.zip","packageFiles":{"linux":["approval.json","check-runtime.py","configure-guard-linux.py","enroll.py","install.sh","maint-linux.py","manifest.json","patchplan-agent-{target}","patchplan-guard","patchplan-home-agent-go.openrc","patchplan-home-agent-go.service","patchplan-home-agent-go.timer","patchplan-home-maint","preflight-linux.py","recover-linux.py","release_verify.py","setup.sh","trust-linux.py","uninstall-linux.py","upgrade-linux.py"],"windows":["Configure-Guard.ps1","Install-Runner.ps1","Inventory.ps1","Maint-Windows.ps1","ReleaseVerify.ps1","Runner.ps1","Setup.ps1","Transport.ps1","Uninstall-Runner.ps1","Upgrade-Windows.ps1","Windows-Deployment.ps1","approval.json","manifest.json","patchplan-guard.exe","patchplan-windows-inventory.exe"]},"product":"patchplan-home","schema":"patchplan-home-release-contents-v1","targets":["linux-amd64","linux-arm64","windows-amd64"]}'
# END RELEASE CONTENTS
function Get-PatchplanRequiredFiles([string]$Target) {
    $c = $script:PPReleaseContentsJson | ConvertFrom-Json
    if ($c.schema -cne 'patchplan-home-release-contents-v1' -or $c.product -cne 'patchplan-home' -or $c.edition -cne 'home' -or $Target -cnotin @($c.targets)) { throw 'Release is for another platform or architecture.' }
    $platform = $Target.Split('-')[0]
    return @($c.packageFiles.$platform | ForEach-Object { $_.Replace('{target}', $Target) })
}
function Get-PatchplanExpectedDistributed([string]$Version) {
    if (-not (Test-PPVersion $Version)) { throw 'Invalid release version.' }
    $c = $script:PPReleaseContentsJson | ConvertFrom-Json
    $names = @($c.targets | ForEach-Object { $c.package.Replace('{version}', $Version).Replace('{target}', $_) })
    $names += @($c.launchers | ForEach-Object { $_.Replace('{version}', $Version) })
    return $names
}
$script:PPP = [Numerics.BigInteger]::Subtract([Numerics.BigInteger]::Pow([Numerics.BigInteger]2, 255), [Numerics.BigInteger]19)
$script:PPQ = [Numerics.BigInteger]::Add([Numerics.BigInteger]::Pow([Numerics.BigInteger]2, 252), [Numerics.BigInteger]::Parse('27742317777372353535851937790883648493'))

function ConvertTo-PPMod([Numerics.BigInteger]$Value) {
    $r = [Numerics.BigInteger]::Remainder($Value, $script:PPP)
    if ($r.Sign -lt 0) { $r = [Numerics.BigInteger]::Add($r, $script:PPP) }
    return $r
}
function PPMul([Numerics.BigInteger]$A, [Numerics.BigInteger]$B) { return [Numerics.BigInteger]::Remainder([Numerics.BigInteger]::Multiply($A, $B), $script:PPP) }
function PPAdd([Numerics.BigInteger]$A, [Numerics.BigInteger]$B) { return ConvertTo-PPMod ([Numerics.BigInteger]::Add($A, $B)) }
function PPSub([Numerics.BigInteger]$A, [Numerics.BigInteger]$B) { return ConvertTo-PPMod ([Numerics.BigInteger]::Subtract($A, $B)) }
function PPInv([Numerics.BigInteger]$A) { return [Numerics.BigInteger]::ModPow($A, [Numerics.BigInteger]::Subtract($script:PPP, [Numerics.BigInteger]2), $script:PPP) }

$script:PPD = ConvertTo-PPMod ([Numerics.BigInteger]::Multiply([Numerics.BigInteger](-121665), (PPInv ([Numerics.BigInteger]121666))))
$script:PPI = [Numerics.BigInteger]::ModPow([Numerics.BigInteger]2, [Numerics.BigInteger]::Divide([Numerics.BigInteger]::Subtract($script:PPP, [Numerics.BigInteger]1), [Numerics.BigInteger]4), $script:PPP)

function ConvertFrom-PPLittleEndian([byte[]]$Bytes) {
    # BigInteger(byte[]) is little-endian two's complement: append 0 to keep it positive.
    $copy = New-Object byte[] ($Bytes.Length + 1)
    [Array]::Copy($Bytes, $copy, $Bytes.Length)
    return [Numerics.BigInteger]::new($copy)
}

function Add-PPPoint($P1, $P2) {
    $a = PPMul (PPSub $P1[1] $P1[0]) (PPSub $P2[1] $P2[0])
    $b = PPMul (PPAdd $P1[1] $P1[0]) (PPAdd $P2[1] $P2[0])
    $c = PPMul (PPMul (PPMul ([Numerics.BigInteger]2) $P1[3]) $P2[3]) $script:PPD
    $d = PPMul (PPMul ([Numerics.BigInteger]2) $P1[2]) $P2[2]
    $e = PPSub $b $a; $f = PPSub $d $c; $g = PPAdd $d $c; $h = PPAdd $b $a
    return ,@((PPMul $e $f), (PPMul $g $h), (PPMul $f $g), (PPMul $e $h))
}

function Get-PPScalarMultiple([Numerics.BigInteger]$Scalar, $Point) {
    $q = @([Numerics.BigInteger]0, [Numerics.BigInteger]1, [Numerics.BigInteger]1, [Numerics.BigInteger]0)
    $s = $Scalar
    while ($s.Sign -gt 0) {
        if (-not $s.IsEven) { $q = Add-PPPoint $q $Point }
        $Point = Add-PPPoint $Point $Point
        $s = [Numerics.BigInteger]::Divide($s, [Numerics.BigInteger]2)
    }
    return ,$q
}

function Get-PPRecoverX([Numerics.BigInteger]$Y, [int]$Sign) {
    if ($Y.CompareTo($script:PPP) -ge 0) { return $null }
    $y2 = PPMul $Y $Y
    $x2 = PPMul (PPSub $y2 ([Numerics.BigInteger]1)) (PPInv (PPAdd (PPMul $script:PPD $y2) ([Numerics.BigInteger]1)))
    if ($x2.IsZero) { if ($Sign -ne 0) { return $null } else { return [Numerics.BigInteger]0 } }
    $exp = [Numerics.BigInteger]::Divide([Numerics.BigInteger]::Add($script:PPP, [Numerics.BigInteger]3), [Numerics.BigInteger]8)
    $x = [Numerics.BigInteger]::ModPow($x2, $exp, $script:PPP)
    if (-not (PPSub (PPMul $x $x) $x2).IsZero) { $x = PPMul $x $script:PPI }
    if (-not (PPSub (PPMul $x $x) $x2).IsZero) { return $null }
    $odd = if ($x.IsEven) { 0 } else { 1 }
    if ($odd -ne $Sign) { $x = [Numerics.BigInteger]::Subtract($script:PPP, $x) }
    return $x
}

function ConvertFrom-PPPoint([byte[]]$Bytes) {
    if ($Bytes.Length -ne 32) { return $null }
    $copy = [byte[]]$Bytes.Clone()
    $sign = ($copy[31] -shr 7) -band 1
    $copy[31] = $copy[31] -band 0x7f
    $y = ConvertFrom-PPLittleEndian $copy
    $x = Get-PPRecoverX $y $sign
    if ($null -eq $x) { return $null }
    return ,@($x, $y, [Numerics.BigInteger]1, (PPMul $x $y))
}

$script:PPGy = PPMul ([Numerics.BigInteger]4) (PPInv ([Numerics.BigInteger]5))
$script:PPGx = Get-PPRecoverX $script:PPGy 0
$script:PPG = @($script:PPGx, $script:PPGy, [Numerics.BigInteger]1, (PPMul $script:PPGx $script:PPGy))

function Test-PPPointEqual($A, $B) {
    return ((PPSub (PPMul $A[0] $B[2]) (PPMul $B[0] $A[2])).IsZero -and (PPSub (PPMul $A[1] $B[2]) (PPMul $B[1] $A[2])).IsZero)
}

function Test-PatchplanEd25519([byte[]]$PublicKey, [byte[]]$Message, [byte[]]$Signature) {
    if ($null -eq $PublicKey -or $null -eq $Signature -or $PublicKey.Length -ne 32 -or $Signature.Length -ne 64) { return $false }
    $a = ConvertFrom-PPPoint $PublicKey
    $rBytes = [byte[]]$Signature[0..31]
    $r = ConvertFrom-PPPoint $rBytes
    $s = ConvertFrom-PPLittleEndian ([byte[]]$Signature[32..63])
    if ($null -eq $a -or $null -eq $r -or $s.CompareTo($script:PPQ) -ge 0) { return $false }
    $sha = [Security.Cryptography.SHA512]::Create()
    try {
        $buffer = New-Object byte[] (64 + $Message.Length)
        [Array]::Copy($rBytes, 0, $buffer, 0, 32)
        [Array]::Copy($PublicKey, 0, $buffer, 32, 32)
        [Array]::Copy($Message, 0, $buffer, 64, $Message.Length)
        $digest = $sha.ComputeHash($buffer)
        $k = [Numerics.BigInteger]::Remainder((ConvertFrom-PPLittleEndian $digest), $script:PPQ)
    } finally { $sha.Dispose() }
    $left = Get-PPScalarMultiple $s $script:PPG
    $right = Add-PPPoint $r (Get-PPScalarMultiple $k $a)
    return (Test-PPPointEqual $left $right)
}

function Get-PatchplanKeyId([byte[]]$PublicKey) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($PublicKey)).Replace('-', '').Substring(0, 16).ToLowerInvariant()) }
    finally { $sha.Dispose() }
}

function ConvertFrom-PatchplanPublicKey([string]$Text) {
    if ($Text -cnotmatch '^[A-Za-z0-9+/]{43}=\z') { throw 'Trusted key must be the base64 raw 32-byte Ed25519 public key.' }
    $bytes = [Convert]::FromBase64String($Text)
    if ($bytes.Length -ne 32 -or $null -eq (ConvertFrom-PPPoint $bytes)) { throw 'Invalid Ed25519 public key.' }
    return ,$bytes
}

function Test-PPVersion([string]$Value) { return ($Value -cmatch '^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\z') }
function Compare-PPVersion([string]$A, [string]$B) { return ([version]$A).CompareTo([version]$B) }

function Assert-PPNames($Object, [string[]]$Names, [string]$What) {
    $actual = @($Object.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object)
    $expected = @($Names | Sort-Object)
    if (($actual -join ',') -cne ($expected -join ',')) { throw "Unexpected $What fields." }
}

# Extracts a flat release ZIP into a new directory. Rejects directories, paths, duplicates
# (case-insensitive), oversize or lying entries. Nothing is executed.
function Expand-PatchplanZip([string]$Archive, [string]$Destination) {
    if (Test-Path -LiteralPath $Destination) { throw 'Staging directory already exists.' }
    $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        if ($zip.Entries.Count -lt 1 -or $zip.Entries.Count -gt 66) { throw 'Invalid package entry count.' }
        $names = @{}
        $total = [long]0
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z' -or $names.ContainsKey($entry.FullName.ToLowerInvariant()) -or
                $entry.Length -lt 0 -or $entry.Length -gt 134217728) { throw ('Invalid package entry: ' + $entry.FullName) }
            $names[$entry.FullName.ToLowerInvariant()] = $true
            $total += $entry.Length
        }
        if ($total -gt 268435456) { throw 'Package too large.' }
        New-Item -ItemType Directory -Path $Destination -ErrorAction Stop | Out-Null
        foreach ($entry in $zip.Entries) {
            $target = Join-Path $Destination $entry.FullName
            $source = $entry.Open()
            try {
                $out = [IO.File]::Open($target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                try {
                    $buffer = New-Object byte[] 1048576
                    $written = [long]0
                    while (($read = $source.Read($buffer, 0, $buffer.Length)) -gt 0) {
                        $written += $read
                        if ($written -gt $entry.Length) { throw 'Package entry larger than declared.' }
                        $out.Write($buffer, 0, $read)
                    }
                    if ($written -ne $entry.Length) { throw 'Package entry shorter than declared.' }
                    $out.Flush($true)
                } finally { $out.Dispose() }
            } finally { $source.Dispose() }
        }
    } finally { $zip.Dispose() }
    return $Destination
}

# Verifies a staged release directory. Mode: install, upgrade, repair, rollback, inspect.
function Test-PatchplanRelease {
    param([Parameter(Mandatory)][string]$Directory, [Parameter(Mandatory)][byte[]]$PublicKey,
          [string]$Target = 'windows-amd64', [Parameter(Mandatory)][ValidateSet('install','upgrade','repair','rollback','inspect')][string]$Mode,
          [string]$Installed = '', [string]$Expect = '')
    $dirItem = Get-Item -LiteralPath $Directory -Force
    if (-not $dirItem.PSIsContainer -or ($dirItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe staging directory.' }
    $raw = [IO.File]::ReadAllBytes((Join-Path $Directory 'release.json'))
    if ($raw.Length -lt 2 -or $raw.Length -gt 262144 -or @($raw | Where-Object { $_ -lt 0x20 -or $_ -gt 0x7e }).Count) { throw 'Invalid release manifest encoding.' }
    $m = [Text.Encoding]::ASCII.GetString($raw) | ConvertFrom-Json -ErrorAction Stop
    Assert-PPNames $m @('schema','product','edition','platform','arch','target','version','components','files','keyId') 'release'
    if ($m.schema -cne 'patchplan-home-release-v2' -or $m.product -cne 'patchplan-home' -or $m.edition -cne 'home') { throw 'Not a Patchplan Home release.' }
    if ($m.platform -cnotin 'linux','windows' -or $m.arch -cnotin 'amd64','arm64' -or $m.target -cne ($m.platform + '-' + $m.arch) -or -not (Test-PPVersion $m.version)) { throw 'Invalid release target or version.' }
    Assert-PPNames $m.components @('agent','guard','api') 'components'
    if (-not (Test-PPVersion $m.components.agent) -or -not (Test-PPVersion $m.components.guard) -or ($m.components.api -isnot [int] -and $m.components.api -isnot [long]) -or $m.components.api -ne 1) { throw 'Invalid release components.' }
    if ($m.keyId -cnotmatch '^[a-f0-9]{16}\z' -or $m.files -isnot [array] -or $m.files.Count -lt 1 -or $m.files.Count -gt 64) { throw 'Invalid release key or file list.' }
    $listed = @{}
    $previous = ''
    foreach ($f in $m.files) {
        Assert-PPNames $f @('name','size','sha256') 'file'
        if ($f.name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z' -or $f.name -cin 'release.json','release.sig' -or
            $listed.ContainsKey($f.name.ToLowerInvariant()) -or [string]::CompareOrdinal($f.name, $previous) -le 0 -or
            ($f.size -isnot [int] -and $f.size -isnot [long]) -or $f.size -le 0 -or $f.size -gt 134217728 -or $f.sha256 -cnotmatch '^[a-f0-9]{64}\z') { throw 'Invalid, duplicate or unsorted release file entry.' }
        $listed[$f.name.ToLowerInvariant()] = $f
        $previous = $f.name
    }
    $sigText = [IO.File]::ReadAllText((Join-Path $Directory 'release.sig'), [Text.Encoding]::ASCII)
    if ($sigText.EndsWith("`n")) { $sigText = $sigText.Substring(0, $sigText.Length - 1) }
    if ($sigText -cnotmatch '^[A-Za-z0-9+/]{86}==\z') { throw 'Invalid release signature encoding.' }
    if ($m.keyId -cne (Get-PatchplanKeyId $PublicKey) -or -not (Test-PatchplanEd25519 $PublicKey $raw ([Convert]::FromBase64String($sigText)))) {
        throw 'Release signature does not match the trusted key.'
    }
    if ($m.target -cne $Target) { throw 'Release is for another platform or architecture.' }
    $entries = @(Get-ChildItem -LiteralPath $Directory -Force)
    if ($entries.Count -ne $m.files.Count + 2) { throw 'Staged files differ from the signed release.' }
    foreach ($item in $entries) {
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Staged files differ from the signed release.' }
        if ($item.Name -cin 'release.json','release.sig') { continue }
        $f = $listed[$item.Name.ToLowerInvariant()]
        if (-not $f -or $item.Name -cne $f.name -or $item.Length -ne $f.size -or
            (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $f.sha256) { throw ('Staged file differs from the signed release: ' + $item.Name) }
    }
    # K-06: a correctly signed but incomplete package is refused.
    $missing = @(Get-PatchplanRequiredFiles $m.target | Where-Object { -not $listed.ContainsKey($_.ToLowerInvariant()) -or $listed[$_.ToLowerInvariant()].name -cne $_ })
    if ($missing.Count) { throw ('Signed release lacks required files: ' + ($missing -join ', ')) }
    switch ($Mode) {
        'install' { if ($Installed) { throw 'Install mode requires no installed version.' } }
        'inspect' { }
        default {
            if (-not (Test-PPVersion $Installed)) { throw 'Invalid installed version.' }
            $c = Compare-PPVersion $m.version $Installed
            if (($Mode -eq 'upgrade' -and $c -le 0) -or ($Mode -eq 'repair' -and $c -ne 0) -or ($Mode -eq 'rollback' -and ($c -ge 0 -or $m.version -cne $Expect))) {
                throw 'Release version is not allowed for this operation (no downgrade).'
            }
        }
    }
    return $m
}

# Local release trust store (shared with Guard). A bootstrap never replaces an existing store.
function Get-PatchplanTrustKeys {
    $path = Join-Path $script:PPReleaseTrustDir 'release-keys.json'
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    foreach ($p in @($script:PPReleaseTrustDir, $path)) {
        if ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe release trust path.' }
        $acl = Get-Acl -LiteralPath $p
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-18','S-1-5-32-544') { throw 'Unsafe release trust owner.' }
        foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin 'S-1-5-18','S-1-5-32-544') { throw 'Unsafe release trust permissions.' }
        }
    }
    $store = Get-Content -LiteralPath $path -Raw -Encoding ASCII | ConvertFrom-Json -ErrorAction Stop
    if ($store.schema -cne 'patchplan-home-trust-v1' -or $store.keys -isnot [array] -or $store.keys.Count -lt 1 -or $store.keys.Count -gt 8) { throw 'Invalid release trust store.' }
    foreach ($k in $store.keys) {
        $bytes = ConvertFrom-PatchplanPublicKey $k.publicKey
        if ($k.id -cne (Get-PatchplanKeyId $bytes) -or $k.source -cnotin 'bootstrap','rotation','local' -or ($k.added -isnot [int] -and $k.added -isnot [long])) { throw 'Invalid release trust store key.' }
    }
    return @($store.keys)
}

function Initialize-PatchplanTrust([string]$PublicKey) {
    $bytes = ConvertFrom-PatchplanPublicKey $PublicKey
    $id = Get-PatchplanKeyId $bytes
    $keys = @(Get-PatchplanTrustKeys)
    if ($keys.Count) {
        if (-not @($keys | Where-Object { $_.id -ceq $id }).Count) {
            throw 'This host already trusts other release keys. A different key is never accepted silently.'
        }
        return
    }
    $dir = $script:PPReleaseTrustDir
    $fresh = $dir + '.new-' + [guid]::NewGuid().ToString('N')
    New-Item -ItemType Directory -Path $fresh -ErrorAction Stop | Out-Null
    try {
        & icacls.exe $fresh /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE) { throw 'Cannot protect the release trust store.' }
        $added = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        $json = '{"keys":[{"added":' + $added + ',"id":"' + $id + '","publicKey":"' + $PublicKey + '","source":"bootstrap"}],"schema":"patchplan-home-trust-v1","sequence":0}'
        [IO.File]::WriteAllText((Join-Path $fresh 'release-keys.json'), $json, [Text.Encoding]::ASCII)
        & icacls.exe $fresh /setowner '*S-1-5-32-544' /T | Out-Null
        if ($LASTEXITCODE) { throw 'Cannot secure the release trust store owner.' }
        if (Test-Path -LiteralPath $dir) { throw 'Release trust directory appeared concurrently; local review required.' }
        [IO.Directory]::Move($fresh, $dir)
    } finally { if (Test-Path -LiteralPath $fresh) { Remove-Item -LiteralPath $fresh -Recurse -Force } }
    Write-Host "PPH_TRUST: release key $id installed as the local trust root."
}

# Verifies a package directory with the local store, or (no store yet) with the offered key.
function Assert-PatchplanPackage([string]$Directory, [string]$Mode, [string]$Installed = '', [string]$OfferedKey = '') {
    $keys = @(Get-PatchplanTrustKeys)
    $raw = [IO.File]::ReadAllText((Join-Path $Directory 'release.json'), [Text.Encoding]::ASCII) | ConvertFrom-Json -ErrorAction Stop
    if ($keys.Count) {
        if ($OfferedKey -and -not @($keys | Where-Object { $_.id -ceq (Get-PatchplanKeyId (ConvertFrom-PatchplanPublicKey $OfferedKey)) }).Count) {
            throw 'The offered release key is not trusted on this host.'
        }
        $match = @($keys | Where-Object { $_.id -ceq [string]$raw.keyId })
        if (-not $match.Count) { throw 'The package is not signed by a release key this host trusts.' }
        $public = ConvertFrom-PatchplanPublicKey $match[0].publicKey
    } else {
        if (-not $OfferedKey) { throw 'No local release trust store. Install with the verified launcher, which supplies the published release key.' }
        $public = ConvertFrom-PatchplanPublicKey $OfferedKey
    }
    $m = Test-PatchplanRelease -Directory $Directory -PublicKey $public -Mode $Mode -Installed $Installed
    Write-Host ("PPH_VERIFY: release {0} for {1} signed by {2} verified." -f $m.version, $m.target, $m.keyId)
    return $m
}
