# Read-only PQC posture audit. No writes. No admin required.
# Usage: check-pqc-status.ps1 [-Format json|human|siem|sarif|cyclonedx] [-Profile hybrid|cnsa2|bsi]
# Exit: 0 all pass, 1 any fail, 2 partial (skip/warn without fail)
[CmdletBinding()]
param(
    [ValidateSet('json', 'human', 'siem', 'sarif', 'cyclonedx')]
    [string]$Format = 'json',
    [ValidateSet('hybrid', 'cnsa2', 'bsi')]
    [string]$Profile = 'hybrid',
    [switch]$Json,
    [switch]$Human,
    [switch]$Siem
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
$script:ScriptVersion = '2.1.0'

if ($Json) { $Format = 'json' }
if ($Human) { $Format = 'human' }
if ($Siem) { $Format = 'siem' }

$checks = [ordered]@{}

function Set-Check {
    param([string]$Name, [ValidateSet('pass', 'fail', 'skip', 'warn')][string]$Status, [string]$Detail)
    $d = [string]$Detail
    $d = $d -replace '[\t\r\n]', ' '
    $checks[$Name] = @{ status = $Status; detail = $d }
}

function Test-ReadableFile {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return $false }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
    if (-not $item.PSIsContainer) { return $true }
    return $false
}

function Get-RegDword {
    param([string]$Path, [string]$Name)
    try {
        $p = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return [int]$p.$Name
    } catch { return $null }
}

function Test-JsonTruePref {
    param([string]$Path, [string]$Key)
    if (-not (Test-ReadableFile $Path)) { return $false }
    try {
        $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
        return [bool]($raw -match ('"{0}"\s*:\s*true' -f [regex]::Escape($Key)))
    } catch { return $false }
}

function Test-HasToken {
    param([string]$Hay, [string]$Needle)
    if ([string]::IsNullOrEmpty($Hay)) { return $false }
    return $Hay.ToLowerInvariant().Contains($Needle.ToLowerInvariant())
}

Set-Check chrome skip 'not checked'
Set-Check firefox skip 'not checked'
Set-Check edge skip 'not checked'
Set-Check thunderbird skip 'not checked'
Set-Check openssl skip 'not checked'
Set-Check ssh_client skip 'not checked'
Set-Check ssh_server skip 'not checked'
Set-Check proxy skip 'not checked'
Set-Check draft_names skip 'not checked'
Set-Check ssh_host_keys skip 'not checked'
Set-Check ssh_user_keys skip 'not checked'
Set-Check tls_live_probe skip 'not checked'

# Chrome
$chromePol = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
$v = Get-RegDword -Path $chromePol -Name 'PostQuantumKeyAgreementEnabled'
if ($null -eq $v) { Set-Check chrome skip 'Chrome policy not present' }
elseif ($v -eq 1) { Set-Check chrome pass 'PostQuantumKeyAgreementEnabled=1' }
else { Set-Check chrome fail "PostQuantumKeyAgreementEnabled=$v" }

# Edge
$edgePol = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
$v = Get-RegDword -Path $edgePol -Name 'PostQuantumKeyAgreementEnabled'
if ($null -eq $v) { Set-Check edge skip 'Edge policy not present' }
elseif ($v -eq 1) { Set-Check edge pass 'PostQuantumKeyAgreementEnabled=1' }
else { Set-Check edge fail "PostQuantumKeyAgreementEnabled=$v" }

# Firefox policies.json
$ff = Join-Path ${env:ProgramFiles} 'Mozilla Firefox\distribution\policies.json'
if (-not (Test-ReadableFile $ff)) { $ff = Join-Path ${env:ProgramFiles(x86)} 'Mozilla Firefox\distribution\policies.json' }
if (Test-ReadableFile $ff) {
    $raw = Get-Content -LiteralPath $ff -Raw -ErrorAction SilentlyContinue
    if ($raw -match '"security.tls.enable_kyber"\s*:\s*true' -and $raw -match '"security.tls.version.min"\s*:\s*3') {
        Set-Check firefox pass 'enable_kyber=true and TLS min=1.3'
    } else { Set-Check firefox fail 'kyber/TLS min prefs not both set true/3' }
} else { Set-Check firefox skip 'Firefox policies.json not present' }

# Thunderbird
$tb = Join-Path ${env:ProgramFiles} 'Mozilla Thunderbird\distribution\policies.json'
if (-not (Test-ReadableFile $tb)) { $tb = Join-Path ${env:ProgramFiles(x86)} 'Mozilla Thunderbird\distribution\policies.json' }
if (Test-ReadableFile $tb) {
    $raw = Get-Content -LiteralPath $tb -Raw -ErrorAction SilentlyContinue
    if ($raw -match '"security.tls.enable_kyber"\s*:\s*true') { Set-Check thunderbird pass 'enable_kyber=true' }
    else { Set-Check thunderbird fail 'enable_kyber not true' }
} else { Set-Check thunderbird skip 'Thunderbird policies.json not present' }

# OpenSSL / Schannel groups
$opensslOut = ''
$opensslCmd = Get-Command openssl -ErrorAction SilentlyContinue
if ($opensslCmd) {
    try { $opensslOut = & openssl list -kem-algorithms 2>$null | Out-String } catch { $opensslOut = '' }
    try { $opensslOut += (& openssl list -public-key-algorithms 2>$null | Out-String) } catch { }
}
$has768 = (Test-HasToken $opensslOut 'X25519MLKEM768')
$has1024 = (Test-HasToken $opensslOut 'ML-KEM-1024') -or (Test-HasToken $opensslOut 'MLKEM1024')
$hasP384 = (Test-HasToken $opensslOut 'SecP384r1MLKEM1024')
$hasP256 = (Test-HasToken $opensslOut 'SecP256r1MLKEM768')
$aes = $false
if ($opensslCmd) {
    try { $aes = [bool]((& openssl ciphers -v AES256 2>$null | Select-Object -First 1)) } catch { $aes = $false }
}
# Schannel curve names as extra signal
$schannelHas = $false
try {
    $curves = @(Get-TlsEccCurve -ErrorAction SilentlyContinue)
    foreach ($c in $curves) {
        $n = [string]$c
        if ($n -match 'mlkem|MLKEM') { $schannelHas = $true }
        if ($n -match 'x25519_mlkem768') { $has768 = $true }
        if ($n -match 'secp384r1_mlkem1024') { $hasP384 = $true; $has1024 = $true }
        if ($n -match 'secp256r1_mlkem768') { $hasP256 = $true }
    }
} catch { }

switch ($Profile) {
    'cnsa2' {
        if ($has1024 -or $hasP384) {
            if ($aes -or $true) {
                if ($aes) { Set-Check openssl pass 'ML-KEM-1024/SecP384r1MLKEM1024 present; AES-256 available (cnsa2)' }
                else { Set-Check openssl warn 'ML-KEM-1024 present but AES-256 not confirmed (cnsa2 requires AES-256)' }
            }
        } elseif ($has768) {
            Set-Check openssl warn 'X25519MLKEM768 is not fully CNSA 2.0; ML-KEM-1024 required'
        } else {
            Set-Check openssl fail 'no ML-KEM-1024 or X25519MLKEM768 (cnsa2)'
        }
    }
    'bsi' {
        if ($has768 -or $hasP256 -or $hasP384) { Set-Check openssl pass 'BSI group present' }
        else { Set-Check openssl fail 'no BSI-accepted hybrid ML-KEM group' }
    }
    default {
        if ($has768 -or $schannelHas) { Set-Check openssl pass 'X25519MLKEM768 present' }
        elseif ($opensslCmd) { Set-Check openssl fail 'X25519MLKEM768 not listed' }
        else { Set-Check openssl skip 'openssl not in PATH; Schannel ML-KEM not listed' }
    }
}

function Test-SshPqcKex { param([string]$Blob) return [bool]($Blob -match 'mlkem768x25519-sha256|sntrup761x25519-sha512') }

# SSH client
$sshCmd = Get-Command ssh -ErrorAction SilentlyContinue
$sshCfg = Join-Path $HOME '.ssh\config'
$cfgBlob = ''
if (Test-ReadableFile $sshCfg) { $cfgBlob = Get-Content -LiteralPath $sshCfg -Raw -ErrorAction SilentlyContinue }
$q = ''
if ($sshCmd) { try { $q = & ssh -Q kex 2>$null | Out-String } catch { $q = '' } }
if (-not $sshCmd) { Set-Check ssh_client skip 'ssh not in PATH' }
elseif ((Test-SshPqcKex $q) -or (Test-SshPqcKex $cfgBlob)) { Set-Check ssh_client pass 'PQC KEX offered or configured' }
else { Set-Check ssh_client fail 'no mlkem/sntrup KEX in ssh -Q or ~/.ssh/config' }

# SSH server
$sshd = 'C:\ProgramData\ssh\sshd_config'
if (-not (Test-ReadableFile $sshd)) { $sshd = Join-Path $env:ProgramData 'ssh\sshd_config' }
if (Test-ReadableFile $sshd) {
    $blob = Get-Content -LiteralPath $sshd -Raw -ErrorAction SilentlyContinue
    if (Test-SshPqcKex $blob) { Set-Check ssh_server pass 'PQC KexAlgorithms in sshd_config' }
    else { Set-Check ssh_server fail 'no mlkem/sntrup in sshd_config' }
} else { Set-Check ssh_server skip 'sshd_config not readable' }

# Proxy
$proxyHits = New-Object System.Collections.Generic.List[string]
foreach ($n in @('https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY', 'ALL_PROXY', 'all_proxy')) {
    $ev = [Environment]::GetEnvironmentVariable($n)
    if (-not [string]::IsNullOrWhiteSpace($ev)) { [void]$proxyHits.Add($n) }
}
try {
    $wp = & netsh winhttp show proxy 2>$null | Out-String
    if ($wp -and ($wp -notmatch 'Direct access') -and ($wp -match 'Proxy Server')) { [void]$proxyHits.Add('winhttp') }
} catch { }
try {
    $ie = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    if ($ie -and $ie.ProxyEnable -eq 1) { [void]$proxyHits.Add('InternetSettings') }
} catch { }
if ($proxyHits.Count -gt 0) {
    Set-Check proxy fail ("proxy configured ({0}); TLS inspection would terminate PQC" -f ($proxyHits -join ' '))
} else { Set-Check proxy pass 'no proxy environment detected' }

function Test-DraftKyberFile {
    param([string]$Path)
    if (-not (Test-ReadableFile $Path)) { return $false }
    try {
        $t = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
        if ($t -match 'X25519Kyber768Draft00|x25519_kyber768') { return $true }
        if ($t -match '(?i)kyber768|(?i)(?<!ml)kyber') {
            $lines = $t -split "`n" | Where-Object { $_ -match '(?i)kyber' -and $_ -notmatch '(?i)mlkem|ML-KEM' }
            if ($lines) { return $true }
        }
    } catch { return $false }
    return $false
}

$draftHits = New-Object System.Collections.Generic.List[string]
foreach ($f in @(
        (Join-Path $HOME '.ssh\config'),
        'C:\ProgramData\ssh\sshd_config',
        'C:\ProgramData\ssh\ssh_config',
        (Join-Path $env:ProgramData 'ssh\sshd_config')
    )) {
    if (Test-DraftKyberFile $f) { [void]$draftHits.Add($f) }
}
if ($draftHits.Count -gt 0) {
    Set-Check draft_names fail ("Obsolete draft Kyber name in SSH config — replace with mlkem768x25519-sha256 ({0})" -f ($draftHits -join ' '))
} else {
    $any = $false
    foreach ($f in @((Join-Path $HOME '.ssh\config'), 'C:\ProgramData\ssh\sshd_config')) {
        if (Test-ReadableFile $f) { $any = $true }
    }
    if ($any) { Set-Check draft_names pass 'no draft Kyber names in SSH configs' }
    else { Set-Check draft_names skip 'no SSH config files readable' }
}

# Host keys
$hostDir = 'C:\ProgramData\ssh'
if (-not (Test-Path -LiteralPath $hostDir)) { $hostDir = Join-Path $env:ProgramData 'ssh' }
$hasEd = $false; $hasRsa = $false; $hasEcdsa = $false; $readable = $false
if (Test-Path -LiteralPath $hostDir) {
    Get-ChildItem -LiteralPath $hostDir -Filter 'ssh_host_*.pub' -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
        try {
            $line = (Get-Content -LiteralPath $_.FullName -TotalCount 1 -ErrorAction Stop)
            $readable = $true
            if ($line -match '^ssh-ed25519') { $hasEd = $true }
            elseif ($line -match '^ssh-rsa|^ssh-dss') { $hasRsa = $true }
            elseif ($line -match '^ecdsa-sha2-') { $hasEcdsa = $true }
        } catch { }
    }
}
if (-not $readable) {
    Set-Check ssh_host_keys skip 'host keys not readable (need access to ssh_host_*.pub)'
} elseif (($hasEd -or $hasEcdsa) -and -not $hasRsa) {
    Set-Check ssh_host_keys pass 'only Ed25519/ECDSA host keys'
} elseif ($hasEd -and $hasRsa) {
    Set-Check ssh_host_keys warn 'Ed25519 host key present but RSA also active; consider removing RSA host key after all clients migrate'
} elseif ($hasRsa -and -not $hasEd -and -not $hasEcdsa) {
    Set-Check ssh_host_keys fail 'No Ed25519 host key; generate with ssh-keygen -t ed25519 -f C:\ProgramData\ssh\ssh_host_ed25519_key'
} else {
    Set-Check ssh_host_keys warn 'host keys present but mix is unclassified'
}

# User keys
$userSsh = Join-Path $HOME '.ssh'
$uEd = $false; $uRsa = $false; $uAny = $false
if (Test-Path -LiteralPath $userSsh) {
    Get-ChildItem -LiteralPath $userSsh -Filter 'id_*.pub' -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
        try {
            $line = Get-Content -LiteralPath $_.FullName -TotalCount 1 -ErrorAction Stop
            $uAny = $true
            if ($line -match '^ssh-ed25519') { $uEd = $true }
            elseif ($line -match '^ssh-rsa|^ssh-dss') { $uRsa = $true }
        } catch { }
    }
}
if (-not $uAny) { Set-Check ssh_user_keys skip 'no ~/.ssh/id_*.pub keys' }
elseif ($uRsa) { Set-Check ssh_user_keys warn 'RSA SSH user key found. Generate Ed25519: ssh-keygen -t ed25519' }
elseif ($uEd) { Set-Check ssh_user_keys pass 'Ed25519 user key present' }
else { Set-Check ssh_user_keys skip 'user keys present but neither RSA nor Ed25519' }

# TLS live probe
function Get-TlsGroups {
    switch ($Profile) {
        'cnsa2' { return 'SecP384r1MLKEM1024:X25519MLKEM768:X25519' }
        'bsi' { return 'SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024:X25519' }
        default { return 'X25519MLKEM768:X25519' }
    }
}

$groups = Get-TlsGroups
$probeOut = ''
$probeOk = $false
if ($opensslCmd) {
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $opensslCmd.Source
        $psi.Arguments = "s_client -connect pq.cloudflareresearch.com:443 -groups $groups"
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $p = New-Object System.Diagnostics.Process
        $p.StartInfo = $psi
        [void]$p.Start()
        $p.StandardInput.WriteLine()
        $p.StandardInput.Close()
        if (-not $p.WaitForExit(5000)) {
            try { $p.Kill() } catch { }
            Set-Check tls_live_probe skip 'connection timed out after 5s'
            $probeOk = $true
        } else {
            $probeOut = $p.StandardOutput.ReadToEnd() + $p.StandardError.ReadToEnd()
        }
    } catch {
        Set-Check tls_live_probe skip ("openssl probe failed: {0}" -f $_.Exception.Message)
        $probeOk = $true
    }
} else {
    # curl fallback
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curl) {
        try {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $curl.Source
            $psi.Arguments = '-sS -o NUL -w %{certs} --max-time 5 https://pq.cloudflareresearch.com/'
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.UseShellExecute = $false
            $p = New-Object System.Diagnostics.Process
            $p.StartInfo = $psi
            [void]$p.Start()
            if (-not $p.WaitForExit(5000)) {
                try { $p.Kill() } catch { }
                Set-Check tls_live_probe skip 'connection timed out after 5s'
                $probeOk = $true
            } else {
                $probeOut = $p.StandardOutput.ReadToEnd() + $p.StandardError.ReadToEnd()
            }
        } catch {
            Set-Check tls_live_probe skip 'curl probe failed'
            $probeOk = $true
        }
    } else {
        Set-Check tls_live_probe skip 'openssl not available'
        $probeOk = $true
    }
}
if (-not $probeOk) {
    if ([string]::IsNullOrWhiteSpace($probeOut) -or ($probeOut -notmatch '(?i)Negotiated|Server Temp Key|group|MLKEM|X25519|Kyber')) {
        Set-Check tls_live_probe skip 'connection failed or unexpected output (offline?)'
    } elseif ($probeOut -match '(?i)X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM768|MLKEM1024') {
        Set-Check tls_live_probe pass 'negotiated PQC group'
    } elseif ($probeOut -match '(?i)Kyber768|X25519Kyber768|kyber') {
        Set-Check tls_live_probe warn 'draft Kyber name in live probe'
    } elseif ($probeOut -match '(?i)X25519|P-256|P-384|secp256r1|prime256v1|ECDH') {
        Set-Check tls_live_probe fail 'classical only'
    } else {
        Set-Check tls_live_probe skip 'could not parse negotiated group from probe output'
    }
}

$pass_n = 0; $fail_n = 0; $skip_n = 0; $warn_n = 0
foreach ($k in $checks.Keys) {
    switch ($checks[$k].status) {
        'pass' { $pass_n++ }
        'fail' { $fail_n++ }
        'warn' { $warn_n++ }
        default { $skip_n++ }
    }
}
$overall = 'pass'
if ($fail_n -gt 0) { $overall = 'fail' }
elseif ($skip_n -gt 0 -or $warn_n -gt 0) { $overall = 'partial' }

$hn = $env:COMPUTERNAME
if (-not $hn) { $hn = 'unknown' }
$os = 'Windows'
$ts = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')

function Get-RuleId { param([string]$n) return ('pqc/' + ($n -replace '_', '-')) }

$order = @('chrome', 'firefox', 'edge', 'thunderbird', 'openssl', 'ssh_client', 'ssh_server', 'proxy', 'draft_names', 'ssh_host_keys', 'ssh_user_keys', 'tls_live_probe')
$nameMap = @{
    chrome = 'Chrome TLS KEM'; firefox = 'Firefox TLS KEM'; edge = 'Edge TLS KEM'
    thunderbird = 'Thunderbird TLS KEM'; openssl = 'OpenSSL KEM'
    ssh_client = 'SSH client KEX'; ssh_server = 'SSH server KEX'
    proxy = 'HTTP(S) proxy'; draft_names = 'Draft Kyber names'
    ssh_host_keys = 'SSH host keys'; ssh_user_keys = 'SSH user keys'
    tls_live_probe = 'TLS live probe KEM'
}

function Get-Algo {
    param([string]$detail)
    foreach ($a in @('SecP384r1MLKEM1024', 'SecP256r1MLKEM768', 'X25519MLKEM768', 'ML-KEM-1024', 'ML-KEM-768', 'mlkem768x25519-sha256', 'X25519', 'ssh-ed25519', 'ssh-rsa')) {
        if ($detail -and $detail.ToLowerInvariant().Contains($a.ToLowerInvariant())) { return $a }
    }
    return 'unknown'
}
function Get-Param {
    param([string]$algo)
    if ($algo -match '1024') { return '1024' }
    if ($algo -match '768') { return '768' }
    if ($algo -match 'ed25519') { return '25519' }
    if ($algo -match 'rsa') { return 'rsa' }
    return 'unknown'
}

if ($Format -eq 'json') {
    $obj = [ordered]@{
        generated = $ts
        hostname  = $hn
        os        = $os
        profile   = $Profile
        overall   = $overall
        checks    = [ordered]@{}
    }
    foreach ($k in $order) {
        $obj.checks[$k] = @{ status = $checks[$k].status; detail = $checks[$k].detail }
    }
    $obj | ConvertTo-Json -Compress -Depth 6
} elseif ($Format -eq 'siem') {
    $parts = New-Object System.Collections.Generic.List[string]
    [void]$parts.Add(("pqc_status generated={0} hostname={1} os={2} profile={3} overall={4}" -f $ts, $hn, $os, $Profile, $overall))
    foreach ($k in $order) {
        $d = ($checks[$k].detail -replace '\\', '\\' -replace '"', '\"')
        [void]$parts.Add(("{0}_status={1} {0}_detail=""{2}""" -f $k, $checks[$k].status, $d))
    }
    Write-Output ($parts -join ' ')
} elseif ($Format -eq 'human') {
    '{0,-16} {1,-8} {2}' -f 'CHECK', 'STATUS', 'DETAIL'
    '{0,-16} {1,-8} {2}' -f '----', '------', '------'
    foreach ($k in $order) {
        '{0,-16} {1,-8} {2}' -f $k, $checks[$k].status, $checks[$k].detail
    }
    Write-Output ("`noverall={0} profile={1} pass={2} fail={3} warn={4} skip={5}" -f $overall, $Profile, $pass_n, $fail_n, $warn_n, $skip_n)
} elseif ($Format -eq 'sarif') {
    $rules = @()
    $seen = @{}
    $results = @()
    foreach ($k in $order) {
        $rid = Get-RuleId $k
        if (-not $seen.ContainsKey($rid)) {
            $seen[$rid] = $true
            $rules += @{ id = $rid; name = $k; shortDescription = @{ text = "PQC check: $k" } }
        }
        $st = $checks[$k].status
        if ($st -eq 'fail' -or $st -eq 'warn') {
            $results += @{
                ruleId  = $rid
                level   = $(if ($st -eq 'fail') { 'error' } else { 'warning' })
                message = @{ text = $checks[$k].detail }
            }
        }
    }
    $doc = @{
        '$schema' = 'https://json.schemastore.org/sarif-2.1.0.json'
        version   = '2.1.0'
        runs      = @(@{
                tool    = @{ driver = @{ name = 'pqc-scripts'; version = $script:ScriptVersion; rules = $rules } }
                results = $results
            })
    }
    $doc | ConvertTo-Json -Compress -Depth 8
} elseif ($Format -eq 'cyclonedx') {
    $components = @()
    foreach ($k in $order) {
        $algo = Get-Algo $checks[$k].detail
        $loc = $checks[$k].detail
        if ($loc.Length -gt 240) { $loc = $loc.Substring(0, 240) }
        $components += @{
            type             = 'cryptographic-asset'
            name             = $(if ($nameMap.ContainsKey($k)) { $nameMap[$k] } else { $k })
            cryptoProperties = @{
                algorithm            = $algo
                algorithmProperties  = @{ primitive = 'kem'; parameterSetIdentifier = (Get-Param $algo) }
            }
            evidence         = @{ occurrences = @(@{ location = $loc }) }
        }
    }
    $doc = @{
        bomFormat        = 'CycloneDX'
        specVersion      = '1.5'
        version          = 1
        serialNumber     = 'urn:uuid:2703ad09-1a68-4e03-9b8a-7ac3a7c7a4cf'
        metadata         = @{
            timestamp = $ts
            tools     = @(@{ vendor = 'pqc-scripts'; name = 'check-pqc-status'; version = $script:ScriptVersion })
        }
        components       = $components
        vulnerabilities  = @()
    }
    $doc | ConvertTo-Json -Compress -Depth 8
}

if ($overall -eq 'fail') { exit 1 }
if ($overall -eq 'partial') { exit 2 }
exit 0
