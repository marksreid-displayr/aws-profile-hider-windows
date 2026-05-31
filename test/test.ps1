<#
  DRY_RUN parity tests — port of the Linux test.sh.

  Runs the launcher in DRY_RUN mode (prints the redacted config to stdout, no
  injection) and asserts which [sections] survive for each AWS_PROFILE.

  Usage:  pwsh test\test.ps1 [-Exe path\to\aws-profile-hider.exe]
#>
param(
    [string]$Exe = "$PSScriptRoot\..\build\bin\aws-profile-hider.exe"
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $Exe)) {
    Write-Error "Launcher not found at $Exe. Build first (see README)."
    exit 1
}

$fixture = "$PSScriptRoot\fixtures\sample-config"
$failures = 0

function Run-Test {
    param(
        [string]$Profile,         # 'UNSET' for no AWS_PROFILE, '' for empty
        [string[]]$Present,       # @('EMPTY') means output must be empty
        [string[]]$Absent
    )

    Write-Host "========================================="
    Write-Host "Testing AWS_PROFILE='$Profile'"
    Write-Host "========================================="

    if ($Profile -eq 'UNSET') {
        Remove-Item Env:AWS_PROFILE -ErrorAction SilentlyContinue
    } else {
        $env:AWS_PROFILE = $Profile
    }
    $env:AWS_CONFIG_FILE = $fixture
    $env:DRY_RUN = '1'

    $output = & $Exe 2>$null | Out-String

    if ($Present.Count -eq 1 -and $Present[0] -eq 'EMPTY') {
        if (($output -replace '\s', '') -eq '') {
            Write-Host "  [PASS] Output is empty"
        } else {
            Write-Host "  [FAIL] Expected empty output, got:`n$output"
            $script:failures++
        }
    } else {
        foreach ($sec in $Present) {
            if ($output -match [regex]::Escape("[$sec]")) {
                Write-Host "  [PASS] Section [$sec] present"
            } else {
                Write-Host "  [FAIL] Section [$sec] missing`n--- Output ---`n$output"
                $script:failures++
            }
        }
    }

    foreach ($sec in $Absent) {
        if ($output -match [regex]::Escape("[$sec]")) {
            Write-Host "  [FAIL] Section [$sec] present but should be hidden`n--- Output ---`n$output"
            $script:failures++
        } else {
            Write-Host "  [PASS] Section [$sec] absent"
        }
    }
}

$all = @('default', 'profile dev', 'profile prod', 'profile bootstrap', 'sso-session my-sso', 'profile other', 'services extra-services')

# Unset / empty profile -> empty output
Run-Test 'UNSET' @('EMPTY') $all
Run-Test ''      @('EMPTY') $all

# default
Run-Test 'default' @('default') @('profile dev','profile prod','profile bootstrap','sso-session my-sso','profile other','services extra-services')

# dev -> dev + default (source_profile)
Run-Test 'dev' @('profile dev','default') @('profile prod','profile bootstrap','sso-session my-sso','profile other','services extra-services')

# prod -> prod + bootstrap (source_profile) + my-sso (sso_session)
Run-Test 'prod' @('profile prod','profile bootstrap','sso-session my-sso') @('default','profile dev','profile other','services extra-services')

# other -> other + extra-services (services)
Run-Test 'other' @('profile other','services extra-services') @('default','profile dev','profile prod','profile bootstrap','sso-session my-sso')

Write-Host "========================================="
if ($failures -eq 0) {
    Write-Host "ALL TESTS PASSED SUCCESSFULLY!"
    exit 0
} else {
    Write-Host "$failures CHECK(S) FAILED"
    exit 1
}
