# Prefer PQC KexAlgorithms in the Windows OpenSSH client.
# OpenSSH 10+: mlkem768x25519-sha256; 9.x: sntrup761x25519-sha512.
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

$sshCmd = Get-Command ssh -ErrorAction SilentlyContinue
if (-not $sshCmd) {
    Write-Host 'ssh.exe not found. Skipping.'
    Write-PqcStatus skipped 'ssh.exe not found'
    exit 2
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
if ($major -ge 10) {
    $kex = $kex10
} elseif ($major -ge 9) {
    $kex = $kex9
} else {
    Write-Host 'OpenSSH < 9.0 — no PQC KexAlgorithms available; upgrade OpenSSH'
    Write-PqcStatus skipped "OpenSSH $major < 9.0"
    exit 0
}

function Ensure-SshDir {
    param([string]$Dir)
    if (Test-Path -LiteralPath $Dir) { return }
    if ($DryRun) {
        Write-Host "Dry-run: would create $Dir with user-only ACL"
        return
    }
    New-Item -ItemType Directory -Path $Dir -Force | Out-Null
    $user = "$env:USERDOMAIN\$env:USERNAME"
    if (-not $env:USERDOMAIN) { $user = $env:USERNAME }
    & icacls.exe $Dir '/inheritance:r' | Out-Null
    & icacls.exe $Dir '/grant:r' "${user}:(OI)(CI)F" | Out-Null
}

function Test-KexAlready {
    param([string]$File)
    if (-not (Test-Path -LiteralPath $File)) { return $false }
    $lines = Get-Content -LiteralPath $File -ErrorAction SilentlyContinue
    foreach ($line in $lines) {
        $line = "$line".TrimEnd("`r")
        if ($line -match '^\s*KexAlgorithms\s+' -and $line.Contains($kex)) { return $true }
    }
    return $false
}

function Set-SshKex {
    param([string]$File)
    $dir = Split-Path -Parent $File
    Ensure-SshDir $dir
    if (Test-KexAlready $File) {
        Write-Host "$File already has the desired KexAlgorithms."
        return
    }
    if ($DryRun) {
        Write-Host "Dry-run: would set KexAlgorithms in $File"
        return
    }
    $utf8 = New-Object System.Text.UTF8Encoding $false
    $kexLine = "    KexAlgorithms $kex"
    if (-not (Test-Path -LiteralPath $File)) {
        [System.IO.File]::WriteAllLines($File, [string[]]@('Host *', $kexLine), $utf8)
        Write-Host "Created $File"
        return
    }
    $lines = @(Get-Content -LiteralPath $File)
    $out = New-Object System.Collections.Generic.List[string]
    $inStar = $false
    $have = $false
    $done = $false
    foreach ($line in $lines) {
        $line = "$line".TrimEnd("`r")
        if ($line -match '^[Hh]ost\s+\*\s*$') {
            if (-not $done) { $inStar = $true }
            $out.Add($line)
            continue
        }
        if ($line -match '^[Hh]ost\s+') {
            if ($inStar -and -not $have) {
                $out.Add($kexLine)
                $have = $true
                $done = $true
            }
            $inStar = $false
            $out.Add($line)
            continue
        }
        if ($inStar -and $line -match '^\s*KexAlgorithms\s+') {
            $out.Add($kexLine)
            $have = $true
            $done = $true
            continue
        }
        $out.Add($line)
    }
    if ($inStar -and -not $have) {
        $out.Add($kexLine)
        $have = $true
        $done = $true
    }
    if (-not $done) {
        $out.Add('')
        $out.Add('Host *')
        $out.Add($kexLine)
    }
    [System.IO.File]::WriteAllLines($File, [string[]]$out.ToArray(), $utf8)
    if (Get-Command Assert-PqcNoDraftKyber -ErrorAction SilentlyContinue) {
        Assert-PqcNoDraftKyber $File
    } else {
        $t = Get-Content -LiteralPath $File -Raw -ErrorAction SilentlyContinue
        if ($t -and ($t -match 'X25519Kyber768Draft00|x25519_kyber768' -or ($t -match '(?i)kyber768' -and $t -notmatch '(?i)mlkem'))) {
            Write-Error 'BUG: Draft Kyber name in generated config — this is a script error, not a user error. Please report at https://github.com/amoni094/pqc-scripts/issues'
            exit 1
        }
    }
    Write-Host "Updated $File"
}

$userCfg = Join-Path $env:USERPROFILE '.ssh\config'
Set-SshKex $userCfg

if (Test-IsAdmin) {
    $sysCfg = Join-Path $env:ProgramData 'ssh\ssh_config'
    $sysDir = Join-Path $env:ProgramData 'ssh'
    if ((Test-Path -LiteralPath $sysDir) -or (Test-Path -LiteralPath $sysCfg)) {
        Set-SshKex $sysCfg
    } else {
        Set-SshKex $sysCfg
    }
}

Write-Warning 'Classical fallbacks (curve25519-sha256) are kept — do not remove them or old servers will fail'
Write-Host 'Verify:'
try {
    $g = & ssh -G localhost 2>$null | Select-String -Pattern 'kexalgorithms'
    if ($g) { $g | ForEach-Object { Write-Host $_.Line } }
    else { Write-Host 'verify manually: ssh -G <host> | grep kex' }
} catch {
    Write-Host 'verify manually: ssh -G <host> | grep kex'
}

if ($DryRun) {
    Write-PqcStatus applied "dry-run: would set KexAlgorithms (OpenSSH $major)"
} else {
    Write-PqcStatus applied "KexAlgorithms for OpenSSH $major"
}
exit 0
