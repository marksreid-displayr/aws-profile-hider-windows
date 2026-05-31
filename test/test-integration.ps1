<#
  End-to-end injection test.

  Proves the hook actually redirects file opens for the launched process tree:
    1. A child (cmd /c type <config>) sees only the kept sections.
    2. A grandchild (cmd /c cmd /c type <config>) also sees the redacted view
       (process-tree propagation).
    3. The real file on disk is unchanged (no host-wide effect).

  Usage:  pwsh test\test-integration.ps1 [-Exe path\to\aws-profile-hider.exe]
#>
param(
    [string]$Exe = "$PSScriptRoot\..\build\bin\aws-profile-hider.exe"
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $Exe)) {
    Write-Error "Launcher not found at $Exe. Build first (see README)."
    exit 1
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("aph-itest-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$cfg = Join-Path $work 'config'
Copy-Item "$PSScriptRoot\fixtures\sample-config" $cfg

$failures = 0
$env:AWS_CONFIG_FILE = $cfg
$env:AWS_PROFILE = 'dev'
Remove-Item Env:DRY_RUN -ErrorAction SilentlyContinue
# Credentials file does not exist here; config-only keeps the test focused.
$env:APH_CONFIG_ONLY = '1'

function Check([string]$desc, [string]$output, [string[]]$present, [string[]]$absent) {
    foreach ($s in $present) {
        if ($output -match [regex]::Escape("[$s]")) { Write-Host "  [PASS] ${desc}: [$s] present" }
        else { Write-Host "  [FAIL] ${desc}: [$s] missing"; $script:failures++ }
    }
    foreach ($s in $absent) {
        if ($output -match [regex]::Escape("[$s]")) { Write-Host "  [FAIL] ${desc}: [$s] leaked"; $script:failures++ }
        else { Write-Host "  [PASS] ${desc}: [$s] hidden" }
    }
}

Write-Host "=== child sees redacted config ==="
$childOut = & $Exe cmd /c type $cfg | Out-String
Check 'child' $childOut @('profile dev','default') @('profile prod','profile other','sso-session my-sso')

Write-Host "=== grandchild sees redacted config (propagation) ==="
$grandOut = & $Exe cmd /c cmd /c type $cfg | Out-String
Check 'grandchild' $grandOut @('profile dev','default') @('profile prod','profile other','sso-session my-sso')

Write-Host "=== relative open from inside the config's directory ==="
$relBat = Join-Path $work 'rel.cmd'
Set-Content $relBat "@echo off`r`npushd `"$work`"`r`ntype config`r`npopd"
$relOut = & $Exe cmd /c $relBat | Out-String
Check 'relative' $relOut @('profile dev','default') @('profile prod','profile other','sso-session my-sso')

Write-Host "=== real file on disk is untouched ==="
$diskOut = Get-Content $cfg -Raw
Check 'disk' $diskOut @('profile dev','profile prod','profile other','sso-session my-sso') @()

Remove-Item -Recurse -Force $work

Write-Host "========================================="
if ($failures -eq 0) { Write-Host "INTEGRATION TESTS PASSED!"; exit 0 }
else { Write-Host "$failures CHECK(S) FAILED"; exit 1 }
