# Shared PQC helpers for Windows scripts. Dot-source this file; do not execute it.
# Pipe-safe: callers may download this to %TEMP% and dot-source it.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path variable:PqcDryRun)) { $script:PqcDryRun = $false }
if (-not (Test-Path variable:PqcVerbose)) { $script:PqcVerbose = $false }
if ($env:PQC_DRY_RUN -eq '1') { $script:PqcDryRun = $true }
if ($env:PQC_VERBOSE -eq '1') { $script:PqcVerbose = $true }

function Parse-PqcArgs {
    param([object[]]$Argv)
    foreach ($a in @($Argv)) {
        switch -Regex ("$a") {
            '^--dry-run$|^-n$' { $script:PqcDryRun = $true }
            '^--verbose$|^-v$' { $script:PqcVerbose = $true }
        }
    }
}

function Write-PqcLog {
    param([string]$Message)
    Write-Host $Message
}

function Write-PqcVerbose {
    param([string]$Message)
    if ($script:PqcVerbose) { Write-Host "  $Message" }
}

function Test-PqcAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal $id
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-PqcExe {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    try {
        $item = Get-Item -LiteralPath $Path -Force
        if ($item.PSIsContainer) { return $false }
        if ($item.Length -le 0) { return $false }
        return $true
    } catch { return $false }
}

function Get-PqcAppPath {
    param([string]$ExeName)
    foreach ($hive in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths')) {
        $k = Join-Path $hive $ExeName
        if (Test-Path -LiteralPath $k) {
            $p = $null
            try { $p = (Get-ItemProperty -LiteralPath $k).'(default)' } catch { }
            if (Test-PqcExe $p) { return $p }
            Write-PqcVerbose "Ignoring stale App Paths $k -> $p"
        }
    }
    return $null
}

function Test-NotReparse {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to write through a reparse point: $Path"
    }
}

function Merge-PqcUserJs {
    param([string]$Path)
    $PrefLines = @(
        'user_pref("security.tls.enable_kyber", true);',
        'user_pref("security.tls.version.min", 3);',
        'user_pref("security.tls.version.max", 4);'
    )
    $PrefStrip = 'user_pref\s*\(\s*[''"]security\.tls\.(enable_kyber|version\.min|version\.max)[''"]'
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
        throw "Profile directory missing: $dir"
    }
    Test-NotReparse $dir
    if (Test-Path -LiteralPath $Path) {
        Test-NotReparse $Path
        $item = Get-Item -LiteralPath $Path -Force
        if ($item.PSIsContainer) { throw "user.js path is a directory: $Path" }
    }
    if ($script:PqcDryRun) {
        Write-PqcVerbose "dry-run: would merge PQC prefs into $Path"
        return
    }
    $kept = @()
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $kept = [System.IO.File]::ReadAllLines($Path) | Where-Object { $_ -notmatch $PrefStrip }
        while ($kept.Count -gt 0 -and [string]::IsNullOrWhiteSpace($kept[-1])) {
            if ($kept.Count -eq 1) { $kept = @(); break }
            $kept = $kept[0..($kept.Count - 2)]
        }
    }
    $text = ((($kept + $PrefLines) -join "`n") + "`n")
    $enc = New-Object System.Text.UTF8Encoding $false
    $tmp = [System.IO.Path]::GetTempFileName()
    try {
        [System.IO.File]::WriteAllText($tmp, $text, $enc)
        if (Test-Path -LiteralPath $Path) {
            Test-NotReparse $Path
            $item = Get-Item -LiteralPath $Path -Force
            if ($item.PSIsContainer) { throw "user.js path is a directory: $Path" }
        }
        Move-Item -LiteralPath $tmp -Destination $Path -Force
    } catch {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        throw
    }
}

function Add-PqcUniqueDir {
    param($List, [string]$Dir)
    if (-not $Dir) { return }
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { return }
    $full = [System.IO.Path]::GetFullPath($Dir)
    if ($List -notcontains $full) { [void]$List.Add($full) }
}

function Get-PqcMozillaProfiles {
    param([string]$Root)
    $found = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return @() }

    $ini = Join-Path $Root 'profiles.ini'
    if (Test-Path -LiteralPath $ini -PathType Leaf) {
        $isRel = $true; $path = $null; $isDefault = $false
        foreach ($line in [System.IO.File]::ReadAllLines($ini)) {
            if ($line -match '^\s*\[') {
                if ($path) {
                    if ($path -match '(^|[\\/])\.\.([\\/]|$)') { $path = $null }
                }
                if ($path) {
                    $dir = if ($isRel) { Join-Path $Root $path } else { $path }
                    $leaf = Split-Path -Leaf $dir
                    if ($isDefault -or $leaf -match '\.(default-release|default-esr|default)$') {
                        Add-PqcUniqueDir $found $dir
                    }
                }
                $isRel = $true; $path = $null; $isDefault = $false
                continue
            }
            if ($line -match '^\s*IsRelative=(\d)') { $isRel = $Matches[1] -eq '1'; continue }
            if ($line -match '^\s*Path=(.+)$') { $path = $Matches[1].Trim().TrimEnd([char]13); continue }
            if ($line -match '^\s*Default=1') { $isDefault = $true; continue }
        }
        if ($path) {
            if ($path -match '(^|[\\/])\.\.([\\/]|$)') { $path = $null }
        }
        if ($path) {
            $dir = if ($isRel) { Join-Path $Root $path } else { $path }
            $leaf = Split-Path -Leaf $dir
            if ($isDefault -or $leaf -match '\.(default-release|default-esr|default)$') {
                Add-PqcUniqueDir $found $dir
            }
        }
    }

    $profilesDir = Join-Path $Root 'Profiles'
    if (Test-Path -LiteralPath $profilesDir -PathType Container) {
        Get-ChildItem -LiteralPath $profilesDir -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '\.(default-release|default-esr|default)$' } |
            ForEach-Object { Add-PqcUniqueDir $found $_.FullName }
    }
    return @($found)
}

function Set-PqcDword {
    param([string]$Key, [string]$Name, [int]$Value)
    if ($script:PqcDryRun) {
        Write-PqcVerbose "dry-run: would set $Key $Name=$Value"
        return
    }
    if (-not (Test-Path -LiteralPath $Key)) {
        New-Item -Path $Key -Force | Out-Null
    }
    New-ItemProperty -Path $Key -Name $Name -PropertyType DWord -Value $Value -Force | Out-Null
    $read = Get-ItemProperty -LiteralPath $Key
    if ([int]$read.$Name -ne $Value) { throw "Read-back mismatch for $Key\$Name" }
}

function Find-PqcChrome {
    $p = Get-PqcAppPath 'chrome.exe'
    if ($p) { return $p }
    foreach ($c in @(
        (Join-Path ${env:ProgramFiles} 'Google\Chrome\Application\chrome.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe'),
        (Join-Path $env:LOCALAPPDATA 'Google\Chrome\Application\chrome.exe')
    )) { if (Test-PqcExe $c) { return $c } }
    return $null
}

function Get-PqcChromeVersion {
    param([string]$Exe)
    if ($Exe -and (Test-PqcExe $Exe)) {
        try { return [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Exe).ProductVersion } catch { }
    }
    foreach ($rk in @('HKLM:\SOFTWARE\Google\Chrome\BLBeacon', 'HKLM:\SOFTWARE\WOW6432Node\Google\Chrome\BLBeacon')) {
        if (Test-Path $rk) {
            $v = $null
            try { $v = (Get-ItemProperty $rk).version } catch { }
            if ($v) { return [string]$v }
        }
    }
    return $null
}

function Find-PqcEdge {
    $p = Get-PqcAppPath 'msedge.exe'
    if ($p) { return $p }
    foreach ($c in @(
        (Join-Path ${env:ProgramFiles} 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\Application\msedge.exe')
    )) { if (Test-PqcExe $c) { return $c } }
    return $null
}

function Find-PqcFirefox {
    $p = Get-PqcAppPath 'firefox.exe'
    if ($p) { return $p }
    foreach ($c in @(
        (Join-Path ${env:ProgramFiles} 'Mozilla Firefox\firefox.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Mozilla Firefox\firefox.exe')
    )) { if (Test-PqcExe $c) { return $c } }
    return $null
}

function Find-PqcThunderbird {
    $p = Get-PqcAppPath 'thunderbird.exe'
    if ($p) { return $p }
    foreach ($c in @(
        (Join-Path ${env:ProgramFiles} 'Mozilla Thunderbird\thunderbird.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Mozilla Thunderbird\thunderbird.exe')
    )) { if (Test-PqcExe $c) { return $c } }
    return $null
}

function Find-PqcOutlook {
    $p = Get-PqcAppPath 'OUTLOOK.EXE'
    if ($p) { return $p }
    foreach ($c in @(
        (Join-Path $env:ProgramFiles 'Microsoft Office\root\Office16\OUTLOOK.EXE'),
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Office\root\Office16\OUTLOOK.EXE')
    )) { if (Test-PqcExe $c) { return $c } }
    try {
        $app = Get-AppxPackage -Name 'Microsoft.OutlookForWindows' -ErrorAction SilentlyContinue
        if ($app -and $app.InstallLocation -and (Test-Path -LiteralPath $app.InstallLocation)) {
            return $app.InstallLocation
        }
    } catch { }
    return $null
}

function Invoke-PqcFirefox {
    param([switch]$RequireInstalled)
    $exe = Find-PqcFirefox
    $root = Join-Path $env:APPDATA 'Mozilla\Firefox'
    $profiles = @(Get-PqcMozillaProfiles -Root $root)
    if (-not $exe) {
        if ($RequireInstalled -and $profiles.Count -gt 0) {
            # dedicated script: leftover profiles are still writable
        } elseif ($RequireInstalled) {
            return @{ Status = 'failed'; Detail = 'Firefox not found' }
        } else {
            return @{ Status = 'skipped'; Detail = 'not installed' }
        }
    }
    if ($profiles.Count -eq 0) {
        return @{ Status = 'failed'; Detail = 'Firefox present but no profile (start Firefox once)' }
    }
    $ok = 0
    $names = @()
    foreach ($p in $profiles) {
        try {
            Merge-PqcUserJs -Path (Join-Path $p 'user.js')
            $ok++
            $names += (Split-Path -Leaf $p)
        } catch {
            Write-PqcLog "FAILED $(Join-Path $p 'user.js') : $($_.Exception.Message)"
        }
    }
    if ($ok -eq 0) { return @{ Status = 'failed'; Detail = 'no profile could be updated' } }
    $verb = $(if ($script:PqcDryRun) { 'would write' } else { 'wrote' })
    return @{ Status = 'applied'; Detail = "$verb 3 prefs to $($names -join ', ') ($ok profile(s))" }
}

function Invoke-PqcThunderbird {
    param([switch]$RequireInstalled)
    $exe = Find-PqcThunderbird
    $root = Join-Path $env:APPDATA 'Thunderbird'
    $profiles = @(Get-PqcMozillaProfiles -Root $root)
    if (-not $exe) {
        if ($RequireInstalled -and $profiles.Count -gt 0) {
            # dedicated script: leftover profiles are still writable
        } elseif ($RequireInstalled) {
            return @{ Status = 'failed'; Detail = 'Thunderbird not found' }
        } else {
            return @{ Status = 'skipped'; Detail = 'not installed' }
        }
    }
    if ($profiles.Count -eq 0) {
        return @{ Status = 'failed'; Detail = 'Thunderbird present but no profile (start Thunderbird once)' }
    }
    $ok = 0
    $names = @()
    foreach ($p in $profiles) {
        try {
            Merge-PqcUserJs -Path (Join-Path $p 'user.js')
            $ok++
            $names += (Split-Path -Leaf $p)
        } catch {
            Write-PqcLog "FAILED $(Join-Path $p 'user.js') : $($_.Exception.Message)"
        }
    }
    if ($ok -eq 0) { return @{ Status = 'failed'; Detail = 'no profile could be updated' } }
    $verb = $(if ($script:PqcDryRun) { 'would write' } else { 'wrote' })
    return @{ Status = 'applied'; Detail = "$verb 3 prefs to $($names -join ', ') ($ok profile(s))" }
}

function Invoke-PqcChrome {
    param([switch]$RequireInstalled)
    $exe = Find-PqcChrome
    $ver = Get-PqcChromeVersion -Exe $exe
    if (-not $exe -and -not $ver) {
        if ($RequireInstalled) { return @{ Status = 'failed'; Detail = 'Chrome not found' } }
        return @{ Status = 'skipped'; Detail = 'not installed' }
    }
    $major = 0
    if ($ver -and $ver -match '^(\d+)') { $major = [int]$Matches[1] }
    if ($major -gt 0 -and $major -lt 116) {
        return @{ Status = 'failed'; Detail = "Chrome $ver is older than 116; policy not written" }
    }
    if (-not (Test-PqcAdmin)) {
        if ($script:PqcDryRun) {
            $vlabel = $(if ($ver) { "v$ver" } else { 'version unknown' })
            return @{ Status = 'applied'; Detail = "would set policy (needs Administrator to actually write) ($vlabel detected)" }
        }
        return @{ Status = 'failed'; Detail = 'needs Administrator to write HKLM policy' }
    }
    try {
        Set-PqcDword -Key 'HKLM:\SOFTWARE\Policies\Google\Chrome' -Name 'PostQuantumKeyAgreementEnabled' -Value 1
    } catch {
        return @{ Status = 'failed'; Detail = $_.Exception.Message }
    }
    $vlabel = $(if ($ver) { "v$ver" } else { 'version unknown' })
    $verb = $(if ($script:PqcDryRun) { 'would set' } else { 'set' })
    return @{ Status = 'applied'; Detail = "$verb policy ($vlabel detected)" }
}

function Invoke-PqcEdge {
    param([switch]$RequireInstalled)
    $exe = Find-PqcEdge
    if (-not $exe) {
        if ($RequireInstalled) { return @{ Status = 'failed'; Detail = 'Edge not found' } }
        return @{ Status = 'skipped'; Detail = 'not installed' }
    }
    $ver = $null
    try { $ver = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($exe).ProductVersion } catch { }
    $major = 0
    if ($ver -and $ver -match '^(\d+)') { $major = [int]$Matches[1] }
    if ($major -gt 0 -and $major -lt 116) {
        return @{ Status = 'failed'; Detail = "Edge $ver is older than 116; policy not written" }
    }
    if (-not (Test-PqcAdmin)) {
        if ($script:PqcDryRun) {
            $vlabel = $(if ($ver) { "v$ver" } else { 'version unknown' })
            return @{ Status = 'applied'; Detail = "would set policy (needs Administrator to actually write) ($vlabel detected)" }
        }
        return @{ Status = 'failed'; Detail = 'needs Administrator to write HKLM policy' }
    }
    try {
        Set-PqcDword -Key 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -Name 'PostQuantumKeyAgreementEnabled' -Value 1
    } catch {
        return @{ Status = 'failed'; Detail = $_.Exception.Message }
    }
    $vlabel = $(if ($ver) { "v$ver" } else { 'version unknown' })
    $verb = $(if ($script:PqcDryRun) { 'would set' } else { 'set' })
    return @{ Status = 'applied'; Detail = "$verb policy ($vlabel detected)" }
}

function Set-PqcSchannelClient {
    param([string]$Protocol, [int]$Enabled, [int]$DisabledByDefault)
    $base = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$Protocol\Client"
    if ($script:PqcDryRun) {
        Write-PqcVerbose "dry-run: would set $base Enabled=$Enabled DisabledByDefault=$DisabledByDefault"
        return
    }
    if (-not (Test-Path -LiteralPath $base)) { New-Item -Path $base -Force | Out-Null }
    New-ItemProperty -Path $base -Name 'Enabled' -PropertyType DWord -Value $Enabled -Force | Out-Null
    New-ItemProperty -Path $base -Name 'DisabledByDefault' -PropertyType DWord -Value $DisabledByDefault -Force | Out-Null
    $read = Get-ItemProperty -LiteralPath $base
    if ([int]$read.Enabled -ne $Enabled -or [int]$read.DisabledByDefault -ne $DisabledByDefault) {
        throw "Read-back mismatch for $base"
    }
}

function Test-PqcInteractive {
    try { return [Environment]::UserInteractive -and -not [Console]::IsInputRedirected } catch { return $false }
}

function Invoke-PqcOutlook {
    param([switch]$RequireInstalled)
    $exe = Find-PqcOutlook
    if (-not $exe) {
        if ($RequireInstalled) { return @{ Status = 'failed'; Detail = 'Outlook not found' } }
        return @{ Status = 'skipped'; Detail = 'not installed' }
    }
    if (-not (Test-PqcAdmin)) {
        if ($script:PqcDryRun) {
            return @{ Status = 'applied'; Detail = 'would enable TLS 1.3 client (needs Administrator to actually write)' }
        }
        return @{ Status = 'failed'; Detail = 'needs Administrator to write Schannel keys' }
    }
    try {
        Set-PqcSchannelClient -Protocol 'TLS 1.3' -Enabled 1 -DisabledByDefault 0
    } catch {
        return @{ Status = 'failed'; Detail = $_.Exception.Message }
    }
    $legacy = $false
    if ($env:PQC_DISABLE_TLS12 -eq '1') { $legacy = $true }
    elseif (-not $script:PqcDryRun -and (Test-PqcInteractive)) {
        Write-PqcLog 'WARNING: Disabling TLS 1.2/1.1/1.0 is MACHINE-WIDE (every Schannel client).'
        $ans = Read-Host 'Type DISABLE to turn off TLS 1.2/1.1/1.0 (anything else skips)'
        if ($ans -eq 'DISABLE') { $legacy = $true }
    }
    if ($legacy) {
        try {
            Set-PqcSchannelClient -Protocol 'TLS 1.2' -Enabled 0 -DisabledByDefault 1
            Set-PqcSchannelClient -Protocol 'TLS 1.1' -Enabled 0 -DisabledByDefault 1
            Set-PqcSchannelClient -Protocol 'TLS 1.0' -Enabled 0 -DisabledByDefault 1
        } catch {
            return @{ Status = 'failed'; Detail = $_.Exception.Message }
        }
        $verb = $(if ($script:PqcDryRun) { 'would enable' } else { 'enabled' })
        return @{ Status = 'applied'; Detail = "$verb TLS 1.3 and disabled 1.2/1.1/1.0 for Schannel clients" }
    }
    $verb = $(if ($script:PqcDryRun) { 'would enable' } else { 'enabled' })
    return @{ Status = 'applied'; Detail = "$verb TLS 1.3 client; TLS 1.2 left enabled (safer default)" }
}

function Write-PqcSummary {
    param($Rows)
    Write-Host ''
    Write-Host 'PQC hardening summary'
    Write-Host '---------------------'
    $fail = 0
    foreach ($r in $Rows) {
        $st = $r.Status
        if ($st -eq 'failed') { $fail++ }
        Write-Host ("{0,-12} {1,-11} {2}" -f $r.Name, $st, $r.Detail)
    }
    return $fail
}
