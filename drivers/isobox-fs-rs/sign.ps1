[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Test', 'Release')]
    [string]$Mode,

    [Parameter(Mandatory)]
    [string]$PfxPath,

    [Parameter(Mandatory)]
    [string[]]$Files,

    [string]$KernelDriver,

    [string]$PfxPassword = $env:ISOBOX_SIGN_PFX_PASSWORD,

    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'

function Resolve-SignTool {
    $candidates = @()
    if ($env:WindowsSdkBinPath) {
        $candidates += (Join-Path $env:WindowsSdkBinPath 'signtool.exe')
    }
    $roots = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'),
        (Join-Path $env:ProgramFiles 'Windows Kits\10\bin')
    )
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $versions = Get-ChildItem -LiteralPath $root -Directory |
            Sort-Object Name -Descending
        foreach ($version in $versions) {
            $candidates += (Join-Path $version.FullName 'x64\signtool.exe')
        }
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            return $candidate
        }
    }
    throw 'signtool.exe not found; install the Windows SDK or run the WDK install action.'
}

if (-not (Test-Path -LiteralPath $PfxPath)) {
    throw "Signing certificate not found: $PfxPath"
}
if ([string]::IsNullOrWhiteSpace($PfxPassword)) {
    throw 'PFX password is required (pass -PfxPassword or set ISOBOX_SIGN_PFX_PASSWORD).'
}

$resolvedFiles = [System.Collections.Generic.List[string]]::new()
foreach ($file in $Files) {
    if (-not (Test-Path -LiteralPath $file)) {
        throw "File to sign not found: $file"
    }
    $resolvedFiles.Add((Resolve-Path -LiteralPath $file).Path)
}
$resolvedKernel = $null
if ($KernelDriver) {
    if (-not (Test-Path -LiteralPath $KernelDriver)) {
        throw "Kernel driver not found: $KernelDriver"
    }
    $resolvedKernel = (Resolve-Path -LiteralPath $KernelDriver).Path
    if (-not ($resolvedFiles | Where-Object { $_ -ieq $resolvedKernel })) {
        $resolvedFiles.Add($resolvedKernel)
    }
}
if ($Mode -eq 'Release' -and -not $resolvedKernel) {
    throw 'Release mode requires -KernelDriver so the kernel-mode signature policy can be verified.'
}

$signtool = Resolve-SignTool
$securePassword = ConvertTo-SecureString -String $PfxPassword -AsPlainText -Force
$certificate = Get-PfxCertificate -FilePath $PfxPath -Password $securePassword -ErrorAction Stop

foreach ($file in $resolvedFiles) {
    $args = @('sign', '/fd', 'SHA256', '/f', $PfxPath, '/p', $PfxPassword)
    if ($Mode -eq 'Release' -and -not [string]::IsNullOrWhiteSpace($TimestampUrl)) {
        $args += @('/tr', $TimestampUrl, '/td', 'SHA256')
    }
    $args += $file
    & $signtool @args
    if ($LASTEXITCODE -ne 0) {
        throw "signtool sign failed for $file (exit $LASTEXITCODE)"
    }
}

if ($Mode -eq 'Test') {
    foreach ($file in $resolvedFiles) {
        $signature = Get-AuthenticodeSignature -FilePath $file -ErrorAction Stop
        if ($null -eq $signature.SignerCertificate) {
            throw "Signature missing after signing: $file"
        }
        if ($signature.Status -in @('HashMismatch', 'NotSigned', 'NotSupportedFileFormat')) {
            throw "Signature verification failed for $file ($($signature.Status))"
        }
        if ($signature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint) {
            throw "Signed with unexpected certificate for $file"
        }
        Write-Host ("Test-signed {0} ({1})" -f (Split-Path -Leaf $file), $signature.SignerCertificate.Subject)
    }
    return
}

foreach ($file in $resolvedFiles) {
    & $signtool verify /pa /v $file
    if ($LASTEXITCODE -ne 0) {
        throw "Authenticode verification (/pa) failed for $file"
    }
    $signature = Get-AuthenticodeSignature -FilePath $file -ErrorAction Stop
    if ($signature.Status -ne 'Valid') {
        throw "Signature status for $file is $($signature.Status), expected Valid"
    }
    Write-Host ("Signed {0} by {1}" -f (Split-Path -Leaf $file), $signature.SignerCertificate.Subject)
}

& $signtool verify /kp /v $resolvedKernel
if ($LASTEXITCODE -ne 0) {
    throw @(
        "Kernel-mode signature policy verification (/kp) failed for $resolvedKernel."
        'Windows 10 1607+ requires a Microsoft attestation/WHQL-signed driver to load on production systems;'
        'a standalone Authenticode/EV signature is not sufficient. See docs/driver-ci-signing.md.'
    ) -join ' '
}
Write-Host "Kernel-mode signature policy verified for $(Split-Path -Leaf $resolvedKernel)."
