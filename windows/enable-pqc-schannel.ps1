# Enables X25519MLKEM768 as the preferred TLS group in Windows Schannel.
# Affects all Schannel clients: WinHTTP, .NET, inbox curl, store apps.
# Requires Administrator and Windows 11 24H2+ (build 26100+).
# Flags: -DryRun   Env: PQC_DRY_RUN=1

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

$build = 0
try {
    $build = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
} catch {
    try { $build = [int](Get-CimInstance Win32_OperatingSystem).BuildNumber } catch { $build = 0 }
}
if ($build -lt 26100) {
    Write-Host "OS build $build < 26100 — need Windows 11 24H2+ for Schannel ML-KEM."
    Write-PqcStatus failed "OS build $build < 26100 (need Win11 24H2+)"
    exit 1
}

if (-not (Test-IsAdmin)) {
    if ($DryRun) {
        Write-Host "Dry-run: would Enable-TlsEccCurve -Name 'x25519_mlkem768' -Position 0 (needs Administrator)"
        Write-Host "Dry-run: would Enable-TlsEccCurve -Name 'secp256r1_mlkem768' -Position 1"
        Write-PqcStatus applied 'dry-run: would prefer x25519_mlkem768'
        exit 0
    }
    Write-Host 'Must run as Administrator.'
    Write-PqcStatus failed 'not running as Administrator'
    exit 1
}

$kb = $null
try { $kb = Get-HotFix -Id KB5089573 -ErrorAction SilentlyContinue } catch { $kb = $null }
if (-not $kb) {
    Write-Warning 'KB5089573 is not installed; the ECC curve cmdlet may still work.'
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
$want0 = 'x25519_mlkem768'
$want1 = 'secp256r1_mlkem768'
$already = ($names.Count -ge 2 -and $names[0] -eq $want0 -and $names[1] -eq $want1) -or
    ($names.Count -ge 1 -and $names[0] -eq $want0)

if ($already -and $names.Count -ge 1 -and $names[0] -eq $want0) {
    Write-Host 'x25519_mlkem768 already at position 0.'
    Write-Host 'Get-TlsEccCurve:'
    Get-TlsEccCurve | Out-Host
    Write-Warning 'This affects ALL Schannel clients system-wide. Servers rejecting large ClientHello may fail.'
    Write-PqcStatus applied 'already at position 0'
    exit 0
}

if ($DryRun) {
    Write-Host "Dry-run: would Enable-TlsEccCurve -Name '$want0' -Position 0"
    Write-Host "Dry-run: would Enable-TlsEccCurve -Name '$want1' -Position 1"
    Write-Warning 'This affects ALL Schannel clients system-wide. Servers rejecting large ClientHello may fail.'
    Write-PqcStatus applied 'dry-run: would prefer x25519_mlkem768'
    exit 0
}

try {
    Enable-TlsEccCurve -Name $want0 -Position 0
    Enable-TlsEccCurve -Name $want1 -Position 1
} catch {
    Write-Host "Enable-TlsEccCurve failed: $_"
    Write-PqcStatus failed "Enable-TlsEccCurve: $_"
    exit 1
}

Write-Host 'Get-TlsEccCurve:'
Get-TlsEccCurve | Out-Host
Write-Warning 'This affects ALL Schannel clients system-wide. Servers rejecting large ClientHello may fail.'
Write-PqcStatus applied 'preferred x25519_mlkem768 then secp256r1_mlkem768'
exit 0
