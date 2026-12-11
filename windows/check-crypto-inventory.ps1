# Shallow cryptographic inventory. Read-only. No admin required (system stores skipped if unreadable).
# Usage: check-crypto-inventory.ps1 [-Format json|human|sarif|cyclonedx]
[CmdletBinding()]
param(
    [ValidateSet('json', 'human', 'sarif', 'cyclonedx')]
    [string]$Format = 'json'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
$script:ScriptVersion = '2.1.0'
$items = New-Object System.Collections.Generic.List[object]

function Add-Item {
    param(
        [string]$Type,
        [string]$Path,
        [string]$Algorithm,
        [string]$KeySize = '',
        [string]$Expiry = '',
        [string]$Action = ''
    )
    [void]$items.Add([ordered]@{
            type       = $Type
            path       = $Path
            algorithm  = $Algorithm
            key_size   = $KeySize
            expiry     = $Expiry
            action     = $Action
        })
}

function Test-RegularFile {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $i = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $i) { return $false }
    if ($i.PSIsContainer) { return $false }
    if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    return $true
}

function Scan-SshPub {
    param([string]$Path)
    if (-not (Test-RegularFile $Path)) { return }
    try {
        $line = Get-Content -LiteralPath $Path -TotalCount 1 -ErrorAction Stop
    } catch { return }
    if ($line -match '^ssh-rsa') {
        $bits = 'unknown'
        $sk = Get-Command ssh-keygen -ErrorAction SilentlyContinue
        if ($sk) {
            try { $bits = ((& ssh-keygen -lf $Path 2>$null | Select-Object -First 1) -split '\s+')[0] } catch { }
        }
        Add-Item ssh-key $Path 'RSA' $bits '' 'Replace RSA key with Ed25519: ssh-keygen -t ed25519'
    } elseif ($line -match '^ssh-dss') {
        Add-Item ssh-key $Path 'DSA' '' '' 'DSA is obsolete; generate Ed25519: ssh-keygen -t ed25519'
    } elseif ($line -match '^ssh-ed25519') {
        Add-Item ssh-key $Path 'Ed25519' '' '' 'OK — modern host/user key'
    } elseif ($line -match '^ecdsa-sha2-nistp256') {
        Add-Item ssh-key $Path 'ECDSA-P256' '' '' 'ECDSA P-256 is classical; prefer Ed25519'
    } elseif ($line -match '^ecdsa-sha2-') {
        Add-Item ssh-key $Path 'ECDSA' '' '' 'ECDSA is classical; prefer Ed25519'
    }
}

$userSsh = Join-Path $HOME '.ssh'
if (Test-Path -LiteralPath $userSsh) {
    Get-ChildItem -LiteralPath $userSsh -Filter 'id_*.pub' -ErrorAction SilentlyContinue | ForEach-Object {
        Scan-SshPub $_.FullName
    }
}
$hostDir = Join-Path $env:ProgramData 'ssh'
if (Test-Path -LiteralPath $hostDir) {
    Get-ChildItem -LiteralPath $hostDir -Filter 'ssh_host_*.pub' -ErrorAction SilentlyContinue | ForEach-Object {
        Scan-SshPub $_.FullName
    }
}

$cutoff = Get-Date '2030-01-01'
function Scan-X509 {
    param($Cert, [string]$Location)
    if ($null -eq $Cert) { return }
    $algo = 'unknown'
    $bits = ''
    try {
        if ($Cert.PublicKey -and $Cert.PublicKey.Oid) {
            $oid = $Cert.PublicKey.Oid.Value
            if ($oid -eq '1.2.840.113549.1.1.1') { $algo = 'RSA' }
            elseif ($oid -eq '1.2.840.10045.2.1') {
                $algo = 'ECDSA'
                try {
                    $pn = $Cert.PublicKey.EncodedParameters
                    # P-256 often 256-bit
                    if ($Cert.PublicKey.Key -and $Cert.PublicKey.Key.KeySize -eq 256) { $algo = 'ECDSA-P256' }
                } catch { }
            }
        }
        if ($Cert.PublicKey.Key) { $bits = [string]$Cert.PublicKey.Key.KeySize }
    } catch { }
    $exp = ''
    try { $exp = $Cert.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { }
    $after2030 = $false
    try { if ($Cert.NotAfter -gt $cutoff) { $after2030 = $true } } catch { $after2030 = $true }
    $action = 'none'
    if (($algo -eq 'RSA' -or $algo -eq 'ECDSA-P256') -and $after2030) {
        $action = "Classical $algo cert expires after 2030; plan ML-DSA/composite replacement when PKI allows"
    }
    if ($algo -eq 'RSA' -or $algo -eq 'ECDSA-P256' -or $action -ne 'none') {
        Add-Item tls-cert $Location $algo $bits $exp $action
    }
}

foreach ($storePath in @('Cert:\CurrentUser\My', 'Cert:\CurrentUser\Root', 'Cert:\LocalMachine\My')) {
    try {
        if (-not (Test-Path -LiteralPath $storePath)) { continue }
        # Enumerate one cert at a time; do not materialize the whole store.
        Get-ChildItem -LiteralPath $storePath -ErrorAction SilentlyContinue | ForEach-Object {
            Scan-X509 $_ $storePath
        }
    } catch {
        # skip store if no access (LocalMachine without admin)
    }
}

$gpg = Get-Command gpg -ErrorAction SilentlyContinue
if ($gpg) {
    try {
        & gpg --list-keys --with-colons 2>$null | ForEach-Object {
            $parts = $_ -split ':'
            if ($parts.Count -lt 5) { return }
            if ($parts[0] -ne 'pub') { return }
            $algo = $parts[3]; $len = $parts[2]
            switch ($algo) {
                '1' { Add-Item gpg-key 'gpg' 'RSA' $len '' 'GnuPG RSA key; ML-KEM not yet in GnuPG stable' }
                '2' { Add-Item gpg-key 'gpg' 'RSA' $len '' 'GnuPG RSA key; ML-KEM not yet in GnuPG stable' }
                '3' { Add-Item gpg-key 'gpg' 'RSA' $len '' 'GnuPG RSA key; ML-KEM not yet in GnuPG stable' }
                '17' { Add-Item gpg-key 'gpg' 'DSA' $len '' 'DSA GPG key is obsolete' }
                '19' { Add-Item gpg-key 'gpg' 'ECDSA' $len '' 'ECDSA GPG key is classical' }
                '22' { Add-Item gpg-key 'gpg' 'Ed25519' $len '' 'OK for signatures; encryption still classical unless experimental PQC' }
            }
        }
    } catch { }
} else {
    Add-Item gpg-key '' 'n/a' '' '' 'gpg not installed; skipped'
}

$kbx = Join-Path $HOME '.gnupg\pubring.kbx'
if (Test-RegularFile $kbx) {
    Add-Item credential $kbx 'OpenPGP' '' '' 'pubring.kbx present; ML-KEM not yet in GnuPG stable'
}

$home = $HOME
if (Test-Path -LiteralPath $home) {
    Get-ChildItem -LiteralPath $home -Recurse -Depth 4 -Include *.p12, *.pfx -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
        if ($_.FullName -match '\\node_modules\\|\\\.git\\|\\\.cache\\') { return }
        Add-Item code-signing $_.FullName 'PKCS12' '' '' 'PKCS#12 may hold classical certs; inventory privately, do not commit'
    }
}

$hn = $env:COMPUTERNAME
if (-not $hn) { $hn = 'unknown' }
$ts = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
$uuid = [guid]::NewGuid().ToString()

if ($Format -eq 'human') {
    '{0,-12} {1,-40} {2,-14} {3,-8} {4,-24} {5}' -f 'TYPE', 'PATH', 'ALGO', 'SIZE', 'EXPIRY', 'ACTION'
    if ($items.Count -eq 0) { Write-Output '(no items)' }
    foreach ($it in $items) {
        $p = $it.path
        if ($p.Length -gt 40) { $p = $p.Substring(0, 40) }
        '{0,-12} {1,-40} {2,-14} {3,-8} {4,-24} {5}' -f $it.type, $p, $it.algorithm, $it.key_size, $it.expiry, $it.action
    }
} elseif ($Format -eq 'json') {
    ([ordered]@{ generated = $ts; hostname = $hn; items = @($items) }) | ConvertTo-Json -Compress -Depth 6
} elseif ($Format -eq 'sarif') {
    $results = @()
    foreach ($it in $items) {
        if ($it.action -eq '' -or $it.action -eq 'none' -or $it.action.StartsWith('OK')) { continue }
        $results += @{
            ruleId    = 'pqc/inventory'
            level     = 'warning'
            message   = @{ text = ('{0}: {1} — {2}' -f $it.type, $it.path, $it.action) }
            locations = @(@{ physicalLocation = @{ artifactLocation = @{ uri = $(if ($it.path) { $it.path } else { 'unknown' }) } } })
        }
    }
    @{
        '$schema' = 'https://json.schemastore.org/sarif-2.1.0.json'
        version   = '2.1.0'
        runs      = @(@{
                tool    = @{ driver = @{ name = 'pqc-scripts'; version = $script:ScriptVersion; rules = @(@{ id = 'pqc/inventory'; name = 'crypto-inventory'; shortDescription = @{ text = 'Classical crypto artifact' } }) } }
                results = $results
            })
    } | ConvertTo-Json -Compress -Depth 8
} elseif ($Format -eq 'cyclonedx') {
    $comps = @()
    foreach ($it in $items) {
        $comps += @{
            type             = 'cryptographic-asset'
            name             = ($it.type + ' ' + $(if ($it.path) { $it.path } else { $it.algorithm }))
            cryptoProperties = @{
                algorithm           = $(if ($it.algorithm) { $it.algorithm } else { 'unknown' })
                algorithmProperties = @{ primitive = 'pke'; parameterSetIdentifier = $(if ($it.key_size) { $it.key_size } else { 'unknown' }) }
            }
            evidence         = @{ occurrences = @(@{ location = $(if ($it.path) { $it.path } else { $it.type }) }) }
        }
    }
    @{
        bomFormat       = 'CycloneDX'
        specVersion     = '1.5'
        version         = 1
        serialNumber    = ('urn:uuid:' + $uuid)
        metadata        = @{ timestamp = $ts; tools = @(@{ vendor = 'pqc-scripts'; name = 'check-crypto-inventory'; version = $script:ScriptVersion }) }
        components      = $comps
        vulnerabilities = @()
    } | ConvertTo-Json -Compress -Depth 8
}

exit 0
