param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'
$driverDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Resolve-Path (Join-Path $driverDir '..\..')

$kitsRoot = 'C:\Program Files (x86)\Windows Kits\10'
$includeRoot = Join-Path $kitsRoot 'Include'
$versions = Get-ChildItem $includeRoot -Directory |
    Where-Object { Test-Path (Join-Path $_.FullName 'km\fltKernel.h') } |
    Sort-Object Name -Descending
if (-not $versions) {
    throw "No WDK km headers found under $includeRoot"
}
$wdkVersion = $versions[0].Name

# Some WDK installs omit specstrings.h/other shared headers in the newest
# version; borrow shared headers from the newest complete version.
$sharedSource = Join-Path $includeRoot $wdkVersion
if (-not (Test-Path (Join-Path $sharedSource 'shared\specstrings.h'))) {
    $sharedVersion = Get-ChildItem $includeRoot -Directory |
        Where-Object { Test-Path (Join-Path $_.FullName 'shared\specstrings.h') } |
        Sort-Object Name -Descending |
        Select-Object -First 1
    if (-not $sharedVersion) {
        throw 'No WDK version with shared\specstrings.h found'
    }
    $sharedSource = $sharedVersion.FullName
}
$libSource = Join-Path $kitsRoot "Lib\$wdkVersion\km\x64"
if (-not (Test-Path $libSource)) {
    throw "WDK km x64 libs not found at $libSource"
}

$compatRoot = Join-Path $repoRoot 'target\wdk-compat'
$destInclude = Join-Path $compatRoot "Include\$wdkVersion"
$destLib = Join-Path $compatRoot "Lib\$wdkVersion\km"
New-Item -ItemType Directory -Force -Path $destInclude, $destLib | Out-Null

function Ensure-Junction([string]$Link, [string]$Target) {
    if (-not (Test-Path -LiteralPath $Link)) {
        New-Item -ItemType Junction -Path $Link -Target $Target | Out-Null
    }
}

Ensure-Junction (Join-Path $destInclude 'km') (Join-Path $includeRoot "$wdkVersion\km")
Ensure-Junction (Join-Path $destInclude 'shared') (Join-Path $sharedSource 'shared')
Ensure-Junction (Join-Path $destLib 'x64') $libSource

$env:WDKContentRoot = $compatRoot
Push-Location $driverDir
try {
    if ($Configuration -eq 'Release') {
        cargo build --release
    } else {
        cargo build
    }
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build failed with exit code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}

$profile = if ($Configuration -eq 'Release') { 'release' } else { 'debug' }
$dll = Join-Path $driverDir "target\x86_64-pc-windows-msvc\$profile\isobox_fs.dll"
if (-not (Test-Path $dll)) {
    throw "Driver artifact not found at $dll"
}
$outDir = Join-Path $driverDir 'build'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$out = Join-Path $outDir 'isobox-fs.sys'
Copy-Item $dll $out -Force
Write-Host "Built $out"
