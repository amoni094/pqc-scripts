# Import PQC ADMX templates and create/link a 'PQC Hardening' GPO.
# Requires RSAT GroupPolicy module and Domain Admin (or GPO create + link rights).
# Flags: -DryRun  -OU <distinguishedName>   Env: PQC_DRY_RUN=1

[CmdletBinding()]
param(
    [switch]$DryRun,
    [string]$OU = ''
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

function Test-RegularFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return $false }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    return -not $item.PSIsContainer
}

if (-not (Get-Module -ListAvailable -Name GroupPolicy)) {
    Write-Host 'GroupPolicy module not found. Install RSAT:'
    Write-Host '  Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0'
    Write-Host '  (Server: Install-WindowsFeature GPMC)'
    Write-PqcStatus failed 'GroupPolicy module missing (install RSAT)'
    exit 1
}
Import-Module GroupPolicy -ErrorAction Stop

if (-not (Test-IsAdmin)) {
    if ($DryRun) {
        Write-Host 'Dry-run: would copy ADMX and New-GPO ''PQC Hardening'' (needs Administrator)'
        Write-PqcStatus applied 'dry-run: would create PQC Hardening GPO'
        exit 0
    }
    Write-Host 'Must run as Administrator.'
    Write-PqcStatus failed 'not running as Administrator'
    exit 1
}

$here = $PSScriptRoot
if (-not $here) { $here = Split-Path -Parent $MyInvocation.MyCommand.Path }
$admxNames = @('pqc-chrome.admx', 'pqc-edge.admx', 'pqc-firefox.admx')
$admlNames = @('pqc-chrome.adml', 'pqc-edge.adml', 'pqc-firefox.adml')
foreach ($n in $admxNames) {
    $p = Join-Path $here $n
    if (-not (Test-RegularFile $p)) {
        Write-PqcStatus failed "missing $n next to deploy-gpo.ps1"
        exit 1
    }
}

$destRoot = Join-Path $env:SystemRoot 'PolicyDefinitions'
$destEn = Join-Path $destRoot 'en-US'
$gpoName = 'PQC Hardening'
$ffPrefs = '{"security.tls.enable_kyber":{"Value":true,"Status":"locked"},"security.tls.version.min":{"Value":3,"Status":"locked"},"security.tls.version.max":{"Value":4,"Status":"locked"}}'

if ($OU) {
    if ($OU -match '[\r\n]' -or $OU -notmatch '^(OU|DC|CN)=.+(,(OU|DC|CN)=.+)+$') {
        Write-Host 'Invalid -OU: expected a distinguishedName such as OU=Workstations,DC=example,DC=com'
        Write-PqcStatus failed 'invalid -OU distinguishedName'
        exit 1
    }
}

if ($DryRun) {
    Write-Host "Dry-run: would copy ADMX -> $destRoot and ADML -> $destEn"
    Write-Host "Dry-run: would New-GPO -Name '$gpoName' and link to domain root or -OU"
    Write-Host 'Dry-run: would Set-GPRegistryValue for Chrome, Edge, Firefox, Schannel ECC'
    Write-PqcStatus applied 'dry-run: would deploy PQC Hardening GPO'
    exit 0
}

if (-not (Test-Path -LiteralPath $destRoot)) {
    New-Item -ItemType Directory -Path $destRoot -Force | Out-Null
}
if (-not (Test-Path -LiteralPath $destEn)) {
    New-Item -ItemType Directory -Path $destEn -Force | Out-Null
}

foreach ($n in $admxNames) {
    $src = Join-Path $here $n
    $dst = Join-Path $destRoot $n
    Copy-Item -LiteralPath $src -Destination $dst -Force
}
$admlSrcDir = Join-Path $here 'en-US'
foreach ($n in $admlNames) {
    $src = Join-Path $admlSrcDir $n
    if (Test-RegularFile $src) {
        Copy-Item -LiteralPath $src -Destination (Join-Path $destEn $n) -Force
    }
}

$gpo = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue
if (-not $gpo) {
    $gpo = New-GPO -Name $gpoName -Comment 'Lock Chrome/Edge PQC KEM, Firefox TLS 1.3 prefs, Schannel ECC order'
}

$linkTarget = $OU
if (-not $linkTarget) {
    try {
        $dom = Get-ADDomain
        $linkTarget = $dom.DistinguishedName
    } catch {
        Write-Host "Could not resolve domain root (install RSAT AD module or pass -OU). $($_.Exception.Message)"
        Write-PqcStatus failed 'no -OU and Get-ADDomain failed'
        exit 1
    }
}

$existing = Get-GPInheritance -Target $linkTarget -ErrorAction SilentlyContinue
$linked = $false
if ($existing) {
    foreach ($l in @($existing.GpoLinks)) {
        if ($l.DisplayName -eq $gpoName) { $linked = $true }
    }
}
if (-not $linked) {
    New-GPLink -Name $gpoName -Target $linkTarget | Out-Null
}

Set-GPRegistryValue -Name $gpoName -Key 'HKLM\Software\Policies\Google\Chrome' -ValueName 'PostQuantumKeyAgreementEnabled' -Type DWord -Value 1 | Out-Null
Set-GPRegistryValue -Name $gpoName -Key 'HKLM\Software\Policies\Microsoft\Edge' -ValueName 'PostQuantumKeyAgreementEnabled' -Type DWord -Value 1 | Out-Null
Set-GPRegistryValue -Name $gpoName -Key 'HKLM\Software\Policies\Mozilla\Firefox' -ValueName 'SSLVersionMin' -Type String -Value 'tls1.3' | Out-Null
Set-GPRegistryValue -Name $gpoName -Key 'HKLM\Software\Policies\Mozilla\Firefox' -ValueName 'Preferences' -Type String -Value $ffPrefs | Out-Null
Set-GPRegistryValue -Name $gpoName -Key 'HKLM\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010003' -ValueName 'EccCurves' -Type MultiString -Value @('x25519_mlkem768', 'secp256r1_mlkem768', 'curve25519', 'nistP256') | Out-Null

Write-Host "GPO '$gpoName' created/updated and linked to $linkTarget"
Write-PqcStatus applied "GPO $gpoName linked to $linkTarget"
exit 0
