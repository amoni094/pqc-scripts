# READ-ONLY PQC audit. No writes. No Administrator required.
# Usage: .\check-pqc-status.ps1 [-Json] [-Human] [-Siem]
# Exit: 0=all pass, 1=any fail, 2=partial (skip without fail)

[CmdletBinding()]
param(
    [switch]$Json,
    [switch]$Human,
    [switch]$Siem
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$mode = 'json'
if ($Human) { $mode = 'human' }
elseif ($Siem) { $mode = 'siem' }
elseif ($Json) { $mode = 'json' }

function Get-FileVersionMajor {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path).FileVersion
        if ($v -match '^(\d+)') { return [int]$Matches[1] }
    } catch { }
    return $null
}

function Test-RegularReadable {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return $false }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    return -not $item.PSIsContainer
}

function Test-MozillaPrefs {
    param([string]$File)
    if (-not (Test-RegularReadable $File)) { return $false }
    $t = Get-Content -LiteralPath $File -Raw -ErrorAction SilentlyContinue
    if (-not $t) { return $false }
    if ($t -notmatch 'security\.tls\.enable_kyber') { return $false }
    if ($t -notmatch 'enable_kyber[^\n]*true') { return $false }
    if ($t -notmatch 'security\.tls\.version\.min') { return $false }
    if ($t -notmatch 'security\.tls\.version\.max') { return $false }
    if ($t -notmatch 'version\.min[^\n]*\b3\b') { return $false }
    if ($t -notmatch 'version\.max[^\n]*\b4\b') { return $false }
    return $true
}

function Scan-Mozilla {
    param([string]$Kind, [string[]]$Roots, [string]$PolicyPath)
    $found = 0
    $ok = 0
    foreach ($root in $Roots) {
        if (-not $root) { continue }
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $dirs = Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like '*.default*' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }
        foreach ($d in $dirs) {
            $found++
            $uj = Join-Path $d.FullName 'user.js'
            $pj = Join-Path $d.FullName 'prefs.js'
            if ((Test-MozillaPrefs $uj) -or (Test-MozillaPrefs $pj)) { $ok++ }
        }
    }
    $polOk = $false
    if ($PolicyPath -and (Test-RegularReadable $PolicyPath)) {
        $pt = Get-Content -LiteralPath $PolicyPath -Raw -ErrorAction SilentlyContinue
        if ($pt -and $pt -match 'security\.tls\.enable_kyber') { $polOk = $true }
    }
    if ($found -eq 0 -and -not $polOk) {
        return @{ status = 'skip'; detail = "$Kind not found (no profiles, no enterprise policies.json)" }
    }
    if ($polOk) {
        return @{ status = 'pass'; detail = "enterprise policies.json locks PQC prefs; profiles scanned=$found ok=$ok" }
    }
    if ($found -gt 0 -and $ok -eq $found) {
        return @{ status = 'pass'; detail = "all $ok profiles have the 3 PQC prefs" }
    }
    return @{ status = 'fail'; detail = "$Kind profiles with 3 PQC prefs: $ok/$found (and no enterprise policies.json)" }
}

function Test-FirstPqc {
    param([string]$List)
    if (-not $List) { return $false }
    $first = ($List -split ',')[0].Trim()
    return ($first -match 'mlkem|sntrup|kyber')
}

$checks = [ordered]@{}

$chromeExe = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
$chromeVer = Get-FileVersionMajor $chromeExe
$chromePol = $null
try {
    $chromePol = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Google\Chrome' -ErrorAction SilentlyContinue).PostQuantumKeyAgreementEnabled
} catch { $chromePol = $null }
if ($null -eq $chromeVer -and $null -eq $chromePol) {
    $checks['chrome'] = @{ status = 'skip'; detail = 'Chrome not found and no policy readable' }
} elseif ($null -ne $chromeVer -and $chromeVer -lt 116) {
    $checks['chrome'] = @{ status = 'fail'; detail = "Chrome $chromeVer < 116" }
} elseif ($chromePol -eq 1) {
    $checks['chrome'] = @{ status = 'pass'; detail = "PostQuantumKeyAgreementEnabled=1; version $($chromeVer)" }
} else {
    $checks['chrome'] = @{ status = 'fail'; detail = "Chrome present but PostQuantumKeyAgreementEnabled not set (HKLM)" }
}

$edgeExe = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
if (-not (Test-Path -LiteralPath $edgeExe)) {
    $edgeExe = 'C:\Program Files\Microsoft\Edge\Application\msedge.exe'
}
$edgeVer = Get-FileVersionMajor $edgeExe
$edgePol = $null
try {
    $edgePol = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -ErrorAction SilentlyContinue).PostQuantumKeyAgreementEnabled
} catch { $edgePol = $null }
if ($null -eq $edgeVer -and $null -eq $edgePol) {
    $checks['edge'] = @{ status = 'skip'; detail = 'Edge not found and no policy readable' }
} elseif ($null -ne $edgeVer -and $edgeVer -lt 116) {
    $checks['edge'] = @{ status = 'fail'; detail = "Edge $edgeVer < 116" }
} elseif ($edgePol -eq 1) {
    $checks['edge'] = @{ status = 'pass'; detail = "PostQuantumKeyAgreementEnabled=1; version $($edgeVer)" }
} else {
    $checks['edge'] = @{ status = 'fail'; detail = 'Edge present but PostQuantumKeyAgreementEnabled not set (HKLM)' }
}

$ffRoot = Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles'
$ffPol = 'C:\Program Files\Mozilla Firefox\distribution\policies.json'
$checks['firefox'] = Scan-Mozilla -Kind 'firefox' -Roots @($ffRoot) -PolicyPath $ffPol

$tbRoot = Join-Path $env:APPDATA 'Thunderbird\Profiles'
$checks['thunderbird'] = Scan-Mozilla -Kind 'thunderbird' -Roots @($tbRoot) -PolicyPath $null

$outlookStatus = 'skip'
$outlookDetail = 'Get-TlsEccCurve not available'
$tls12Disabled = $false
try {
    $tls12Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client'
    if (Test-Path -LiteralPath $tls12Path) {
        $p = Get-ItemProperty -LiteralPath $tls12Path -ErrorAction SilentlyContinue
        if ($null -ne $p -and $p.Enabled -eq 0 -and $p.DisabledByDefault -eq 1) { $tls12Disabled = $true }
    }
} catch { }
try {
    if (Get-Command Get-TlsEccCurve -ErrorAction SilentlyContinue) {
        $curves = @(Get-TlsEccCurve)
        $first = $null
        if ($curves.Count -gt 0) {
            $c0 = $curves[0]
            if ($c0 -is [string]) { $first = $c0 }
            else {
                foreach ($prop in @('Name', 'EccCurveName', 'CurveName')) {
                    if ($c0.PSObject.Properties.Name -contains $prop -and $c0.$prop) { $first = [string]$c0.$prop; break }
                }
                if (-not $first) { $first = [string]$c0 }
            }
        }
        if ($first -eq 'x25519_mlkem768') {
            $outlookStatus = 'pass'
            $outlookDetail = "x25519_mlkem768 at position 0; TLS1.2 disabled=$tls12Disabled"
        } else {
            $outlookStatus = 'fail'
            $outlookDetail = "Get-TlsEccCurve[0]='$first' (want x25519_mlkem768); TLS1.2 disabled=$tls12Disabled"
        }
    }
} catch {
    $outlookStatus = 'skip'
    $outlookDetail = "Get-TlsEccCurve error: $($_.Exception.Message)"
}
$checks['outlook'] = @{ status = $outlookStatus; detail = $outlookDetail }

function Get-KexFromSshFile {
    param([string]$File)
    if (-not (Test-RegularReadable $File)) { return $null }
    $inStar = $false
    foreach ($line in (Get-Content -LiteralPath $File -ErrorAction SilentlyContinue)) {
        $line = "$line".TrimEnd("`r")
        if ($line -match '^[Hh]ost\s+\*\s*$') { $inStar = $true; continue }
        if ($line -match '^[Hh]ost\s+') { $inStar = $false; continue }
        if ($inStar -and $line -match '^\s*KexAlgorithms\s+(.+)$') { return $Matches[1].Trim() }
    }
    return $null
}

$sshCmd = Get-Command ssh -ErrorAction SilentlyContinue
if (-not $sshCmd) {
    $checks['ssh_client'] = @{ status = 'skip'; detail = 'ssh.exe not found' }
} else {
    $userCfg = Join-Path $env:USERPROFILE '.ssh\config'
    $sysCfg = 'C:\ProgramData\ssh\ssh_config'
    $kex = Get-KexFromSshFile $userCfg
    if (-not $kex) { $kex = Get-KexFromSshFile $sysCfg }
    if (-not $kex) {
        $checks['ssh_client'] = @{ status = 'skip'; detail = 'ssh present but KexAlgorithms not readable' }
    } elseif (Test-FirstPqc $kex) {
        $checks['ssh_client'] = @{ status = 'pass'; detail = "KexAlgorithms starts with PQC ($kex)" }
    } else {
        $checks['ssh_client'] = @{ status = 'fail'; detail = "KexAlgorithms does not start with PQC ($kex)" }
    }
}

$sshdCfg = 'C:\ProgramData\ssh\sshd_config'
if (-not (Test-Path -LiteralPath $sshdCfg)) {
    $checks['ssh_server'] = @{ status = 'skip'; detail = 'sshd_config not present' }
} elseif (-not (Test-RegularReadable $sshdCfg)) {
    $checks['ssh_server'] = @{ status = 'skip'; detail = 'sshd_config not readable without admin' }
} else {
    $sshdKex = $null
    foreach ($line in (Get-Content -LiteralPath $sshdCfg -ErrorAction SilentlyContinue)) {
        $line = "$line".TrimEnd("`r")
        if ($line -match '^\s*KexAlgorithms\s+(.+)$') { $sshdKex = $Matches[1].Trim(); break }
    }
    if (-not $sshdKex) {
        $checks['ssh_server'] = @{ status = 'fail'; detail = 'sshd_config readable but KexAlgorithms not set' }
    } elseif (Test-FirstPqc $sshdKex) {
        $checks['ssh_server'] = @{ status = 'pass'; detail = "sshd KexAlgorithms starts with PQC" }
    } else {
        $checks['ssh_server'] = @{ status = 'fail'; detail = "sshd KexAlgorithms does not start with PQC ($sshdKex)" }
    }
}

$proxyBits = @()
foreach ($n in @('https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY')) {
    $val = [Environment]::GetEnvironmentVariable($n)
    if ($val) { $proxyBits += "$n set" }
}
try {
    $wp = (Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue).ProxyEnable
    if ($wp -eq 1) { $proxyBits += 'IE/WinINET ProxyEnable=1' }
} catch { }
if ($proxyBits.Count -gt 0) {
    $checks['proxy'] = @{ status = 'fail'; detail = "TLS inspection may defeat PQC: $($proxyBits -join '; '). Scripts only protect traffic that is NOT intercepted." }
} else {
    $checks['proxy'] = @{ status = 'pass'; detail = 'no https_proxy/HTTPS_PROXY/system proxy detected' }
}

$failN = 0; $skipN = 0; $passN = 0
foreach ($k in $checks.Keys) {
    switch ($checks[$k].status) {
        'pass' { $passN++ }
        'fail' { $failN++ }
        'skip' { $skipN++ }
    }
}
$overall = 'pass'
if ($failN -gt 0) { $overall = 'fail' }
elseif ($skipN -gt 0) { $overall = 'partial' }

$ts = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
$hn = $env:COMPUTERNAME
$os = "windows:$([Environment]::OSVersion.Version.ToString())"

if ($mode -eq 'human') {
    '{0,-14} {1,-8} {2}' -f 'CHECK', 'STATUS', 'DETAIL'
    foreach ($k in $checks.Keys) {
        '{0,-14} {1,-8} {2}' -f $k, $checks[$k].status, $checks[$k].detail
    }
    Write-Output ""
    Write-Output "overall=$overall  hostname=$hn  os=$os  time=$ts"
} elseif ($mode -eq 'siem') {
    $hnSiem = ($hn -replace '[\r\n\t]+', ' ' -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', '')
    $osSiem = ($os -replace '[\r\n\t]+', ' ' -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', '')
    Write-Output "timestamp=$ts hostname=$hnSiem os=$osSiem overall=$overall"
    foreach ($k in $checks.Keys) {
        $d = ($checks[$k].detail -replace '[\r\n\t]+', ' ' -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', '')
        $st = ($checks[$k].status -replace '[\r\n\t]+', ' ')
        Write-Output "checks.$k.status=$st checks.$k.detail=$d"
    }
} else {
    $obj = [ordered]@{
        timestamp = $ts
        hostname  = $hn
        os        = $os
        checks    = [ordered]@{}
        overall   = $overall
    }
    foreach ($k in $checks.Keys) {
        $obj.checks[$k] = [ordered]@{ status = $checks[$k].status; detail = $checks[$k].detail }
    }
    $obj | ConvertTo-Json -Depth 6 -Compress:$false
}

if ($failN -gt 0) { exit 1 }
if ($skipN -gt 0) { exit 2 }
exit 0
