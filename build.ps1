<#
  Build the launcher and hook DLL (x64) using the Visual Studio toolchain.

  Usage:
    pwsh build.ps1            # configure (if needed) + build
    pwsh build.ps1 -Clean     # wipe build/ first
    pwsh build.ps1 -Test      # build, then run both test suites
#>
param(
    [switch]$Clean,
    [switch]$Test
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

# Locate Visual Studio (vswhere is the supported discovery mechanism).
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) { throw "vswhere.exe not found; is Visual Studio installed?" }
$vs = & $vswhere -latest -property installationPath
if (-not $vs) { throw "No Visual Studio installation found." }

$cmake  = Join-Path $vs 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
$ninja  = Join-Path $vs 'Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe'
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
foreach ($p in $cmake, $ninja, $vcvars) {
    if (-not (Test-Path $p)) { throw "Required tool missing: $p" }
}

$build = Join-Path $root 'build'
if ($Clean -and (Test-Path $build)) { Remove-Item -Recurse -Force $build }

$cfg = "`"$cmake`" -G Ninja -DCMAKE_MAKE_PROGRAM=`"$ninja`" -DCMAKE_C_COMPILER=cl -S `"$root`" -B `"$build`""
$bld = "`"$cmake`" --build `"$build`""
cmd /c "`"$vcvars`" >nul && $cfg && $bld"
if ($LASTEXITCODE -ne 0) { throw "Build failed ($LASTEXITCODE)." }

Write-Host "`nBuilt: $build\bin\aws-profile-hider.exe + aph-hook64.dll" -ForegroundColor Green

if ($Test) {
    & pwsh -NoProfile -File (Join-Path $root 'test\test.ps1')
    & pwsh -NoProfile -File (Join-Path $root 'test\test-integration.ps1')
}
