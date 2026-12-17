param(
    [Parameter(Mandatory)][string[]] $Paths,
    [Parameter(Mandatory)][string] $Thumbprint,
    [Parameter(Mandatory)][bool] $Production
)

$ErrorActionPreference = 'Stop'
if ($Thumbprint -notmatch '^[0-9A-F]{40}$') { throw 'Missing or invalid signing certificate pin.' }

foreach ($path in $Paths) {
    $signature = Get-AuthenticodeSignature -LiteralPath $path
    $cert = $signature.SignerCertificate
    if (!$cert -or $cert.Thumbprint -ne $Thumbprint) {
        throw "Unexpected signer for $path"
    }
    if ($Production) {
        if (!$signature.TimeStamperCertificate) { throw "Missing timestamp on $path" }
    } elseif ($signature.Status -ne 'Valid') {
        # Only the disposable test runner trusts the pinned self-signed certificate.
        $file = Join-Path $env:RUNNER_TEMP 'signpath-test.cer'
        Export-Certificate -Cert $cert -FilePath $file | Out-Null
        Import-Certificate -FilePath $file -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
        $signature = Get-AuthenticodeSignature -LiteralPath $path
    }
    if ($signature.Status -ne 'Valid') {
        throw "Authenticode verification failed for ${path}: $($signature.StatusMessage)"
    }
    Write-Host "Verified $path with $($cert.Subject) ($($cert.Thumbprint))"
}
