param(
    [string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'
$driverDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Resolve-Path (Join-Path $driverDir '..\..')
$buildDir = Join-Path $driverDir 'build'
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null

$kitsRoot = 'C:\Program Files (x86)\Windows Kits\10'
$wdkVersion = Get-ChildItem (Join-Path $kitsRoot 'Include') -Directory |
    Where-Object { Test-Path (Join-Path $_.FullName 'km\fltKernel.h') } |
    Sort-Object Name -Descending |
    Select-Object -First 1
if (-not $wdkVersion) {
    throw "No WDK km headers found under $kitsRoot\Include"
}
$incRoot = Join-Path $kitsRoot ("Include\{0}" -f $wdkVersion.Name)
$libRoot = Join-Path $kitsRoot ("Lib\{0}\km\x64" -f $wdkVersion.Name)

$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
$vsPath = if (Test-Path $vswhere) {
    & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
} else {
    Get-ChildItem 'C:\Program Files\Microsoft Visual Studio' -Directory -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
}
if (-not $vsPath) {
    throw 'Visual Studio C++ toolchain not found'
}
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) {
    throw "vcvars64.bat not found at $vcvars"
}

$out = Join-Path $buildDir 'isobox-fs.sys'
$cmd = Join-Path $buildDir 'build-driver.cmd'
$cmdText = @"
@echo off
set "PATH=C:\Program Files (x86)\Microsoft Visual Studio\Installer;%PATH%"
call "$vcvars" >nul
cd /d "$driverDir"
cl /nologo /c /W4 /WX /GS- /Zl /O2 /wd4324 /D_AMD64_ /DAMD64 /D_WIN64 ^
  /I"$incRoot\km" /I"$incRoot\shared" /I"$incRoot\km\crt" ^
  /Fo"$buildDir\\" policy_wire.c virt_core.c reg_virt.c icmp_policy.c sid_util.c isobox_fs.c
if errorlevel 1 exit /b 1
link /nologo /DRIVER /SUBSYSTEM:NATIVE /OUT:"$out" /ENTRY:DriverEntry /NODEFAULTLIB ^
  /LIBPATH:"$libRoot" ^
  "$buildDir\policy_wire.obj" "$buildDir\virt_core.obj" "$buildDir\reg_virt.obj" ^
  "$buildDir\icmp_policy.obj" "$buildDir\sid_util.obj" "$buildDir\isobox_fs.obj" ^
  ntoskrnl.lib fltMgr.lib wdmsec.lib BufferOverflowK.lib libcntpr.lib
exit /b %errorlevel%
"@
Set-Content -Path $cmd -Value $cmdText -Encoding ASCII
& cmd.exe /c "`"$cmd`""
if ($LASTEXITCODE -ne 0) {
    throw "Driver build failed with exit code $LASTEXITCODE"
}
Write-Host "Built $out"
