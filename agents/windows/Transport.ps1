function Invoke-HomeTls {
 param([scriptblock]$Send,[string]$Policy='SystemDefault',[switch]$Download)
 $desktop=$PSVersionTable.PSVersion.Major -lt 6
 $prior=[Net.ServicePointManager]::SecurityProtocol
 $modes=if ($Policy -eq 'SystemDefault') { @('SystemDefault','Tls13','Tls12') } else { @($Policy) }
 try {
  foreach ($mode in $modes) {
   $options=@{}
   if ($desktop) {
    try {
     if ($mode -eq 'SystemDefault') { [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]0 }
     else { [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]$mode }
    } catch { continue }
   } elseif ($mode -ne 'SystemDefault') {
    $type=(Get-Command Invoke-WebRequest -CommandType Cmdlet).Parameters['SslProtocol'].ParameterType
    if (!$type -or ![Enum]::IsDefined($type,$mode)) { continue }
    $options.SslProtocol=$mode
   }
   try {
    $result=& $Send $options
    $script:PatchplanSuccessfulTls=$mode
    return $result
   } catch {
    $failure=$_.Exception
    $handshake=$false
    while ($failure) {
     if ($failure -is [Net.WebException]) {
      if ($Download) { Write-Warning ("Home download {0} failed ({1})" -f $mode,$failure.Status) }
      if ($failure.Response -or ($failure.Status -ne [Net.WebExceptionStatus]::SecureChannelFailure -and !($Download -and $failure.Status -in 'ReceiveFailure','ConnectionClosed','KeepAliveFailure'))) { throw }
      $handshake=$true
     }
     if ($failure -is [ComponentModel.Win32Exception] -and $failure.NativeErrorCode -eq -2146893007) { $handshake=$true }
     if ($failure -is [Security.Authentication.AuthenticationException] -and $failure.Message -match 'protocol version|ProtocolVersion|handshake.failure|HandshakeFailure') { $handshake=$true }
     if ($failure.PSObject.Properties['Response'] -and $failure.Response) { throw }
     $failure=$failure.InnerException
    }
    if (!$handshake) { throw }
   }
  }
  throw 'PPH_TLS_001: HTTPS negotiation or transfer failed. Check Windows Schannel, certificate chain and HTTPS proxy settings.'
 } finally {
  if ($desktop) { [Net.ServicePointManager]::SecurityProtocol=$prior }
 }
}
# END HOME TLS

# K-26: .NET creates a StreamWriter for redirected stdin even when the caller uses
# its BaseStream. On Windows PowerShell 5.1 the default console input encoding can
# emit a UTF-8 preamble. Select the encoding before starting the process.
function Start-HomeUtf8InputProcess([Diagnostics.ProcessStartInfo]$StartInfo) {
    if (-not $StartInfo.RedirectStandardInput -or $StartInfo.UseShellExecute) { throw 'Redirected subprocess input required.' }
    $utf8 = [Text.UTF8Encoding]::new($false,$true)
    if ($StartInfo.PSObject.Properties['StandardInputEncoding']) {
        $StartInfo.StandardInputEncoding = $utf8
        return [Diagnostics.Process]::Start($StartInfo)
    }
    # .NET Framework lacks StandardInputEncoding; use the existing Guard pattern.
    $previousInput = [Console]::InputEncoding
    try {
        [Console]::InputEncoding = $utf8
        return [Diagnostics.Process]::Start($StartInfo)
    } finally { [Console]::InputEncoding = $previousInput }
}

# Send exact UTF-8 bytes and EOF, not a StreamWriter flush with an implicit BOM.
# No retry or subprocess termination: a package operation may already be active.
function Send-HomeUtf8ProcessInput([Diagnostics.Process]$Process,[string]$Text) {
    $stream = $Process.StandardInput.BaseStream
    try {
        if ($Process.StandardInput.Encoding.GetPreamble().Length -ne 0) { throw 'Unexpected subprocess input preamble.' }
        $bytes = [Text.UTF8Encoding]::new($false,$true).GetBytes($Text)
        $stream.Write($bytes,0,$bytes.Length)
    } finally { $stream.Dispose() }
}

function Get-PatchplanCurl {
    $system = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { 'Sysnative' } else { 'System32' }
    $path = Join-Path $env:SystemRoot "$system\curl.exe"
    if ([IO.File]::Exists($path)) { return $path }
}

function ConvertTo-PatchplanCurlValue([string]$Value) {
    return '"' + $Value.Replace('\','\\').Replace('"','\"').Replace([string][char]13,'\r').Replace([string][char]10,'\n') + '"'
}

function Get-PatchplanForbiddenHint([string]$Content) {
    $reply = try { ConvertFrom-Json -InputObject $Content -ErrorAction Stop } catch { $null }
    if ($reply -and $reply.PSObject.Properties['code'] -and $reply.code -is [string]) {
        switch -CaseSensitive ($reply.code) {
            'network_boundary' { return ' The request did not arrive through the configured HTTPS reverse proxy. Check PATCHPLAN_BACKEND_TRANSPORT and PATCHPLAN_TRUSTED_PROXIES on the server.' }
            'transport_not_secure' { return ' The HTTPS address was reached without TLS. Check the reverse proxy configuration.' }
            'agent_https_required' { return ' Configure the Patchplan agent origin as an HTTPS URL.' }
        }
    }
    return ' Check the reverse proxy and Patchplan container logs for the denial reason.'
}

function Invoke-PatchplanRequest {
    param(
        [uri]$Server,
        [ValidateSet('download','enroll','poll','report')][string]$Operation,
        [hashtable]$Payload,
        [string]$Token,
        [ValidateSet('SystemDefault','Tls12','Tls13')][string]$TlsPolicy = 'SystemDefault',
        [string]$CertPath,
        [switch]$AllowHttp,
        [switch]$UseDotNet
    )

    if (-not $Server.IsAbsoluteUri -or $Server.AbsolutePath -ne '/' -or $Server.Query -or
        $Server.Fragment -or $Server.UserInfo -or
        ($Server.Scheme -ne 'https' -and -not ($Server.Scheme -eq 'http' -and $AllowHttp))) {
        throw 'Invalid Patchplan server origin.'
    }
    if ($Token -cnotmatch '^(home-)?[a-f0-9]{64}$') { throw 'Invalid agent credential.' }
    $uri = $Server.GetLeftPart([UriPartial]::Authority) + '/api/runner/' + $Operation
    $body = ConvertTo-Json -InputObject $Payload -Compress -Depth 6
    $certificate = $null
    if ($CertPath) {
        if ($Server.Scheme -ne 'https' -or $CertPath -notmatch '^Cert:\\(CurrentUser|LocalMachine)\\My\\[a-f0-9]{40}$') {
            throw 'Invalid certificate store path for Patchplan.'
        }
        $certificate = Get-Item -LiteralPath $CertPath
        if (-not $certificate.HasPrivateKey) { throw 'The device certificate must have an accessible private key.' }
    }

    $curl = if (-not $UseDotNet -and $TlsPolicy -ne 'SystemDefault') { Get-PatchplanCurl }
    if (-not $curl) {
        $request = @{Uri=$uri; Method='Post'; ContentType='application/json; charset=utf-8'
            Body=[Text.Encoding]::UTF8.GetBytes($body); Headers=@{Authorization='Bearer '+$Token}
            TimeoutSec=30; MaximumRedirection=0; UseBasicParsing=$true; DisableKeepAlive=$true}
        if ($certificate) { $request.Certificate = $certificate }
        return Invoke-HomeTls -Policy $TlsPolicy -Send {
            param($tlsOptions)
            Invoke-RestMethod @request @tlsOptions -ErrorAction Stop
        }
    }

    # Pass headers and JSON on stdin so credentials stay out of process arguments.
    $lines = @(
        ('url = ' + (ConvertTo-PatchplanCurlValue $uri))
        ('proto = "=' + $Server.Scheme + '"')
        ('header = "Authorization: Bearer ' + $Token + '"')
        'header = "Content-Type: application/json; charset=utf-8"'
        ('data-binary = ' + (ConvertTo-PatchplanCurlValue $body))
        'silent'
        'connect-timeout = 10'
        'max-time = 30'
        ('max-filesize = ' + $(if ($Operation -eq 'poll' -and $Payload.ContainsKey('windowsRuntimeArtifact')) { '8000000' } else { '2000000' }))
        'write-out = "\n%{http_code}"'
    )
    if ($Server.Scheme -eq 'https') {
        $version = if ($TlsPolicy -eq 'Tls13') { '1.3' } else { '1.2' }
        $lines += 'tlsv' + $version
        if ($TlsPolicy -ne 'SystemDefault') { $lines += 'tls-max = ' + $version }
    }
    if ($certificate) { $lines += 'cert = ' + (ConvertTo-PatchplanCurlValue $CertPath.Substring(6)) }

    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $curl
    $start.Arguments = '--disable --config -'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    $process = Start-HomeUtf8InputProcess $start
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        Send-HomeUtf8ProcessInput $process (($lines -join "`n") + "`n")
        if (-not $process.WaitForExit(35000)) {
            $process.Kill()
            throw "Patchplan ${Operation}: curl timed out."
        }
        if ($process.ExitCode -ne 0) {
            $reason = switch ($process.ExitCode) {
                6 { 'DNS lookup failed' }
                7 { 'could not connect to the server' }
                28 { 'connection timed out' }
                35 { 'TLS handshake failed' }
                58 { 'could not use the client certificate' }
                60 { 'server certificate validation failed' }
                default { 'transport failed' }
            }
            $failure = [InvalidOperationException]::new("Patchplan ${Operation}: $reason (curl exit $($process.ExitCode)).")
            $failure.Data['patchplanCurlExit'] = $process.ExitCode
            throw $failure
        }
        $response = $output.GetAwaiter().GetResult()
        if ($response -notmatch '(?s)^(.*)\n(\d{3})$') { throw "Patchplan ${Operation}: missing HTTP status." }
        $content = $Matches[1]
        $status = [int]$Matches[2]
        if ($status -lt 200 -or $status -ge 300) {
            $hint = switch ($status) {
                401 { ' Check the token or enrollment code and the selected agent channel.' }
                403 { Get-PatchplanForbiddenHint $content }
                default { '' }
            }
            $failure = [InvalidOperationException]::new("Patchplan ${Operation}: HTTP $status.$hint")
            $failure.Data['patchplanHttpStatus'] = $status
            throw $failure
        }
        $script:PatchplanSuccessfulTls=$TlsPolicy
        return $content | ConvertFrom-Json
    } finally { $process.Dispose() }
}
