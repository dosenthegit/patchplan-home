# Test-only helper for the disposable Windows acceptance VM.
# Generates a syntactically valid synthetic enrollment code; never contacts a server.
function New-HomeAcceptanceEnrollmentSecret {
    $secret = [System.Security.SecureString]::new()
    $bytes = [byte[]]::new(32)
    $rng = $null
    try {
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($bytes)
        foreach ($character in 'home-'.ToCharArray()) {
            $secret.AppendChar($character)
        }
        $hex = '0123456789abcdef'
        foreach ($value in $bytes) {
            $secret.AppendChar($hex[($value -shr 4)])
            $secret.AppendChar($hex[($value -band 15)])
        }
        $secret.MakeReadOnly()
        return $secret
    } catch {
        $secret.Dispose()
        throw
    } finally {
        [Array]::Clear($bytes, 0, $bytes.Length)
        if ($null -ne $rng) { $rng.Dispose() }
    }
}
