# Harden OpenSSH *server* on Windows (C:\ProgramData\ssh\sshd_config).
# Requires Administrator. Idempotent. -DryRun / PQC_DRY_RUN=1
# HostKeyAlgorithms change will reject ssh-rsa client keys. Ensure all clients use Ed25519 or ECDSA keys first.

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

function Test-RegularFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return $false }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    return -not $item.PSIsContainer
}

Write-Warning 'HostKeyAlgorithms change will reject ssh-rsa client keys. Ensure all clients use Ed25519 or ECDSA keys first.'
Write-Warning 'Dropping ssh-rsa does not disconnect currently-authenticated sessions; future logins presenting ssh-rsa keys will fail.'
Write-Warning 'Restart-Service sshd WILL disconnect active SSH sessions.'

$sshdCmd = Get-Command sshd -ErrorAction SilentlyContinue
if (-not $sshdCmd) {
    $cand = 'C:\Windows\System32\OpenSSH\sshd.exe'
    if (Test-Path -LiteralPath $cand) { $sshdCmd = Get-Command $cand }
}
if (-not $sshdCmd) {
    Write-Host 'sshd.exe not found. Aborting.'
    Write-PqcStatus failed 'sshd.exe not found'
    exit 1
}

$verRaw = & ssh -V 2>&1 | Out-String
$verRaw = $verRaw.Trim()
Write-Host "ssh -V: $verRaw"
$m = [regex]::Match($verRaw, 'OpenSSH_(\d+)(?:\.(\d+))?')
if (-not $m.Success) {
    Write-Host "Could not parse OpenSSH version from: $verRaw"
    Write-PqcStatus failed 'unparsed ssh version'
    exit 1
}
$major = [int]$m.Groups[1].Value
$kex10 = 'mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256'
$kex9 = 'sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256'
if ($major -ge 10) { $kex = $kex10 }
elseif ($major -ge 9) { $kex = $kex9 }
else {
    Write-Host 'OpenSSH < 9.0 — no PQC KexAlgorithms available; upgrade OpenSSH'
    Write-PqcStatus skipped "OpenSSH $major < 9.0"
    exit 2
}

$hostKeys = 'ssh-ed25519,ecdsa-sha2-nistp256'
$ciphers = 'chacha20-poly1305@openssh.com,aes256-gcm@openssh.com'
$macs = 'hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com'
$cfg = 'C:\ProgramData\ssh\sshd_config'

if (-not (Test-IsAdmin)) {
    if ($DryRun) {
        Write-Host "Dry-run: would harden $cfg as Administrator (OpenSSH $major)"
        Write-PqcStatus applied 'dry-run: would set sshd PQC algorithms'
        exit 0
    }
    Write-Host 'Must run as Administrator.'
    Write-PqcStatus failed 'not running as Administrator'
    exit 1
}

$keyPath = 'C:\ProgramData\ssh\ssh_host_ed25519_key'
if ((Test-Path -LiteralPath $keyPath) -and (Test-Path -LiteralPath ($keyPath + '.pub'))) {
    Write-Host "Ed25519 host key already present at $keyPath"
} elseif ($DryRun) {
    Write-Host "Dry-run: would generate $keyPath"
} else {
    $sk = Get-Command ssh-keygen -ErrorAction SilentlyContinue
    if ($sk) {
        & ssh-keygen -t ed25519 -f $keyPath -N '' -q
        Write-Host "Generated $keyPath"
    } else {
        Write-Host 'ssh-keygen not found; skip Ed25519 host key generation'
    }
}

if (-not (Test-Path -LiteralPath $cfg)) {
    Write-Host "$cfg not found."
    Write-PqcStatus failed 'sshd_config missing'
    exit 1
}
if (-not (Test-RegularFile $cfg)) {
    Write-Host "$cfg is not a regular file (symlink/reparse?)."
    Write-PqcStatus failed 'sshd_config is not a regular file'
    exit 1
}

function Test-LineHas {
    param([string]$Key, [string]$Want)
    foreach ($line in (Get-Content -LiteralPath $cfg)) {
        $line = "$line".TrimEnd("`r")
        if ($line -match "^(\s*)$([regex]::Escape($Key))\s+" -and $line.Contains($Want)) { return $true }
    }
    return $false
}

if ((Test-LineHas 'KexAlgorithms' $kex) -and (Test-LineHas 'HostKeyAlgorithms' $hostKeys) -and (Test-LineHas 'Ciphers' $ciphers) -and (Test-LineHas 'MACs' $macs)) {
    Write-Host "$cfg already has the desired algorithm lists."
    Write-PqcStatus applied "already set (OpenSSH $major)"
    exit 0
}

if ($DryRun) {
    Write-Host "Dry-run: would backup $cfg, set algorithm lists, sshd -t, Restart-Service sshd"
    Write-PqcStatus applied 'dry-run: would harden sshd'
    exit 0
}

$bak = "$cfg.pqc.bak"
$rollback = "$cfg.pqc.rollback"
foreach ($p in @($bak, $rollback)) {
    if (Test-Path -LiteralPath $p) {
        $item = Get-Item -LiteralPath $p -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            Write-PqcStatus failed 'backup path is a reparse point'
            exit 1
        }
    }
}
if (-not (Test-Path -LiteralPath $bak)) {
    Copy-Item -LiteralPath $cfg -Destination $bak
    Write-Host "Backed up $cfg -> $bak"
}
Copy-Item -LiteralPath $cfg -Destination $rollback -Force

$seen = @{ KexAlgorithms = $false; HostKeyAlgorithms = $false; Ciphers = $false; MACs = $false }
$want = @{ KexAlgorithms = $kex; HostKeyAlgorithms = $hostKeys; Ciphers = $ciphers; MACs = $macs }
$out = New-Object System.Collections.Generic.List[string]
foreach ($line in (Get-Content -LiteralPath $cfg)) {
    $raw = "$line".TrimEnd("`r")
    $replaced = $false
    foreach ($k in @('KexAlgorithms', 'HostKeyAlgorithms', 'Ciphers', 'MACs')) {
        if ($raw -match "^(\s*)$([regex]::Escape($k))\s+") {
            $out.Add("$k $($want[$k])") | Out-Null
            $seen[$k] = $true
            $replaced = $true
            break
        }
    }
    if (-not $replaced) { $out.Add($raw) | Out-Null }
}
foreach ($k in @('KexAlgorithms', 'HostKeyAlgorithms', 'Ciphers', 'MACs')) {
    if (-not $seen[$k]) { $out.Add("$k $($want[$k])") | Out-Null }
}

$dir = Split-Path -Parent $cfg
$tmp = Join-Path $dir ('.sshd_config.pqc.' + [guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $tmp) {
    Write-PqcStatus failed 'temp path collision'
    exit 1
}
try {
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [IO.File]::WriteAllLines($tmp, $out, $utf8)
    if (-not (Test-RegularFile $cfg)) {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        Write-PqcStatus failed 'sshd_config is not a regular file'
        exit 1
    }
    Move-Item -LiteralPath $tmp -Destination $cfg -Force
} catch {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    throw
}

$sshdPath = $sshdCmd.Source
$test = & $sshdPath -t -f $cfg 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) {
    Write-Host "sshd -t failed; restoring $rollback"
    Write-Host $test
    if (Test-RegularFile $rollback) {
        Copy-Item -LiteralPath $rollback -Destination $cfg -Force
        $retest = & $sshdPath -t -f $cfg 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            Write-Host "sshd -t still fails after restoring $rollback"
            Write-Host $retest
            Write-PqcStatus failed 'sshd -t failed; rollback restored but still invalid'
            exit 1
        }
        Write-PqcStatus failed 'sshd -t failed; rolled back and re-tested OK'
        exit 1
    }
    Write-PqcStatus failed 'sshd -t failed; rollback copy unavailable'
    exit 1
}

try {
    Restart-Service sshd -ErrorAction Stop
} catch {
    Write-Host "Config valid but Restart-Service sshd failed: $($_.Exception.Message)"
}

Write-Host "Updated $cfg (OpenSSH $major). Classical KEX fallbacks kept."
Write-PqcStatus applied "sshd PQC algorithms (OpenSSH $major)"
exit 0
