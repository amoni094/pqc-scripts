# Schannel group ordering for GPO / Intune (Win11 24H2+).
# Prefers x25519_mlkem768 then secp256r1_mlkem768, keeps classical fallbacks.
# Also writes the policy ECC curve-order key used by GPO.
# Requires Administrator. Idempotent. -DryRun / PQC_DRY_RUN=1

[CmdletBinding()]
param(
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $DryRun) {
    if ($env:PQC_DRY_RUN -eq '1' -or $env:PQC_DRY_RUN -eq 'true' -or $env:PQC_DRY_RUN -eq 'yes') {
        $DryRun = $true
    }
}

function Write-PqcStatus {
    param([ValidateSet('applied', 'skipped', 'failed')][string]$Status, [string]$Detail)
    Write-Output "$Status|$Detail"
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal $id
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$want = @('x25519_mlkem768', 'secp256r1_mlkem768', 'curve25519', 'nistP256')
$policyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010003'

$build = 0
try {
    $build = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
} catch {
    try { $build = [int](Get-CimInstance Win32_OperatingSystem).BuildNumber } catch { $build = 0 }
}
if ($build -gt 0 -and $build -lt 26100) {
    Write-Host "OS build $build < 26100 — need Windows 11 24H2+ for Schannel ML-KEM."
    Write-PqcStatus failed "OS build $build < 26100 (need Win11 24H2+)"
    exit 1
}

if (-not (Test-IsAdmin)) {
    if ($DryRun) {
        Write-Host "Dry-run: would Enable-TlsEccCurve and set $policyKey EccCurves (needs Administrator)"
        Write-PqcStatus applied 'dry-run: would prefer x25519_mlkem768'
        exit 0
    }
    Write-Host 'Must run as Administrator.'
    Write-PqcStatus failed 'not running as Administrator'
    exit 1
}

function Get-CurveNames {
    $list = @()
    try { $list = @(Get-TlsEccCurve) } catch { return @() }
    $names = @()
    foreach ($c in $list) {
        if ($null -eq $c) { continue }
        if ($c -is [string]) { $names += $c; continue }
        $n = $null
        foreach ($prop in @('Name', 'EccCurveName', 'CurveName')) {
            if ($c.PSObject.Properties.Name -contains $prop -and $c.$prop) { $n = [string]$c.$prop; break }
        }
        if (-not $n) { $n = [string]$c }
        $names += $n
    }
    return $names
}

$names = Get-CurveNames
$policyOk = $false
try {
    if (Test-Path -LiteralPath $policyKey) {
        $existing = (Get-ItemProperty -LiteralPath $policyKey -ErrorAction SilentlyContinue).EccCurves
        if ($existing) {
            $arr = @($existing)
            if ($arr.Count -ge 1 -and $arr[0] -eq $want[0]) { $policyOk = $true }
        }
    }
} catch { $policyOk = $false }

$liveOk = ($names.Count -ge 1 -and $names[0] -eq $want[0])
if ($liveOk -and $policyOk) {
    Write-Host 'x25519_mlkem768 already at position 0 (live + policy).'
    Write-PqcStatus applied 'already at position 0'
    exit 0
}

if ($DryRun) {
    Write-Host "Dry-run: would Enable-TlsEccCurve -Name $($want[0]) -Position 0"
    Write-Host "Dry-run: would Enable-TlsEccCurve -Name $($want[1]) -Position 1"
    Write-Host "Dry-run: would set $policyKey EccCurves = $($want -join ',')"
    Write-Warning 'This affects ALL Schannel clients system-wide. Servers rejecting large ClientHello may fail.'
    Write-PqcStatus applied 'dry-run: would prefer x25519_mlkem768'
    exit 0
}

if (Get-Command Enable-TlsEccCurve -ErrorAction SilentlyContinue) {
    try {
        Enable-TlsEccCurve -Name $want[0] -Position 0
        Enable-TlsEccCurve -Name $want[1] -Position 1
    } catch {
        Write-Host "Enable-TlsEccCurve failed: $_"
        Write-PqcStatus failed "Enable-TlsEccCurve: $_"
        exit 1
    }
} else {
    Write-Warning 'Enable-TlsEccCurve cmdlet missing; writing policy registry only.'
}

if (-not (Test-Path -LiteralPath $policyKey)) {
    New-Item -Path $policyKey -Force | Out-Null
}
New-ItemProperty -LiteralPath $policyKey -Name 'EccCurves' -PropertyType MultiString -Value $want -Force | Out-Null
Write-Warning 'This affects ALL Schannel clients system-wide. Servers rejecting large ClientHello may fail.'
Write-PqcStatus applied 'preferred x25519_mlkem768 then secp256r1_mlkem768'
exit 0
