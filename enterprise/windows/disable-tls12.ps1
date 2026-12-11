# Disable TLS 1.2 for Schannel clients.
# WARNING: This will break connections to any server that does not support TLS 1.3. Test thoroughly before deploying to production.
# Requires Administrator. Idempotent. -DryRun / PQC_DRY_RUN=1. -TestHost HOST[:PORT]

[CmdletBinding()]
param(
    [switch]$DryRun,
    [string]$TestHost = '',
    [switch]$Force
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

Write-Warning 'This will break connections to any server that does not support TLS 1.3. Test thoroughly before deploying to production.'

function Test-ValidHost {
    param([string]$HostPort)
    return $HostPort -match '^[A-Za-z0-9._-]+(:[0-9]{1,5})?$'
}

function Invoke-Tls13Precheck {
    param([string]$HostPort)
    if (-not $HostPort) {
        if ($Force) {
            Write-Host 'No -TestHost; -Force skips the TLS 1.3 pre-check.'
            return
        }
        Write-Host 'Refusing to disable TLS 1.2 without -TestHost HOST[:PORT] (or -Force).'
        Write-Host 'Example: -TestHost cloudflare.com:443'
        Write-PqcStatus failed 'missing -TestHost'
        exit 1
    }
    if (-not (Test-ValidHost $HostPort)) {
        Write-Host "Invalid -TestHost (hostname[:port] only): $HostPort"
        Write-PqcStatus failed 'invalid -TestHost'
        exit 1
    }
    $hostName = $HostPort
    $port = 443
    if ($HostPort -match '^(.+):(\d+)$') {
        $hostName = $Matches[1]
        $port = [int]$Matches[2]
        if ($port -lt 1 -or $port -gt 65535) {
            Write-PqcStatus failed 'invalid -TestHost port'
            exit 1
        }
    }
    Write-Host "Pre-check: TLS 1.3 to ${hostName}:${port}"
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls13
    } catch {
        Write-Host 'This PowerShell cannot select TLS 1.3 via ServicePointManager; trying SslStream.'
    }
    $ok = $false
    $proto = ''
    try {
        $tcp = New-Object Net.Sockets.TcpClient
        $tcp.ReceiveTimeout = 15000
        $tcp.SendTimeout = 15000
        $tcp.Connect($hostName, $port)
        $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, ({ $true }))
        $ssl.AuthenticateAsClient($hostName)
        $proto = [string]$ssl.SslProtocol
        $ssl.Dispose()
        $tcp.Close()
        if ($proto -match 'Tls13|Tls1[._]?3') { $ok = $true }
    } catch {
        Write-Host "TLS handshake failed: $($_.Exception.Message)"
    }
    if (-not $ok) {
        Write-Host "TLS 1.3 handshake to ${hostName}:${port} failed (got '$proto'). Not disabling TLS 1.2."
        Write-PqcStatus failed "TLS 1.3 pre-check failed for ${hostName}:${port}"
        exit 1
    }
    Write-Host "TLS 1.3 OK ($proto). Hosts that only speak TLS 1.2 will break after this change."
}

if (-not (Test-IsAdmin)) {
    if ($DryRun) {
        Write-Host 'Dry-run: would set Schannel TLS 1.2 Client Enabled=0 DisabledByDefault=1 (needs Administrator)'
        Write-PqcStatus applied 'dry-run: would disable TLS 1.2'
        exit 0
    }
    Write-Host 'Must run as Administrator.'
    Write-PqcStatus failed 'not running as Administrator'
    exit 1
}

Invoke-Tls13Precheck -HostPort $TestHost

$path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client'
$already = $false
if (Test-Path -LiteralPath $path) {
    try {
        $p = Get-ItemProperty -LiteralPath $path
        if ($p.Enabled -eq 0 -and $p.DisabledByDefault -eq 1) { $already = $true }
    } catch { $already = $false }
}
if ($already) {
    Write-Host 'TLS 1.2 Client already disabled in Schannel.'
    Write-PqcStatus applied 'already disabled'
    exit 0
}

if ($DryRun) {
    Write-Host "Dry-run: would New-Item $path Enabled=0 DisabledByDefault=1"
    Write-PqcStatus applied 'dry-run: would disable TLS 1.2'
    exit 0
}

$hadKey = Test-Path -LiteralPath $path
$origEnabled = $null
$origDisabled = $null
if ($hadKey) {
    try {
        $p = Get-ItemProperty -LiteralPath $path
        if ($null -ne $p.PSObject.Properties['Enabled']) { $origEnabled = $p.Enabled }
        if ($null -ne $p.PSObject.Properties['DisabledByDefault']) { $origDisabled = $p.DisabledByDefault }
    } catch { }
}

try {
    if (-not $hadKey) {
        New-Item -Path $path -Force | Out-Null
    }
    New-ItemProperty -LiteralPath $path -Name 'Enabled' -PropertyType DWord -Value 0 -Force | Out-Null
    New-ItemProperty -LiteralPath $path -Name 'DisabledByDefault' -PropertyType DWord -Value 1 -Force | Out-Null
} catch {
    Write-Host "Registry write failed; rolling back. $($_.Exception.Message)"
    try {
        if (-not $hadKey) {
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
        } else {
            if ($null -ne $origEnabled) {
                New-ItemProperty -LiteralPath $path -Name 'Enabled' -PropertyType DWord -Value $origEnabled -Force | Out-Null
            } elseif (Get-ItemProperty -LiteralPath $path -Name 'Enabled' -ErrorAction SilentlyContinue) {
                Remove-ItemProperty -LiteralPath $path -Name 'Enabled' -Force -ErrorAction SilentlyContinue
            }
            if ($null -ne $origDisabled) {
                New-ItemProperty -LiteralPath $path -Name 'DisabledByDefault' -PropertyType DWord -Value $origDisabled -Force | Out-Null
            } elseif (Get-ItemProperty -LiteralPath $path -Name 'DisabledByDefault' -ErrorAction SilentlyContinue) {
                Remove-ItemProperty -LiteralPath $path -Name 'DisabledByDefault' -Force -ErrorAction SilentlyContinue
            }
        }
    } catch {
        Write-Host "Rollback also failed: $($_.Exception.Message)"
    }
    Write-PqcStatus failed "registry write failed: $($_.Exception.Message)"
    exit 1
}
Write-Host 'Schannel TLS 1.2 Client: Enabled=0 DisabledByDefault=1'
Write-PqcStatus applied 'disabled TLS 1.2 client (Schannel)'
exit 0
