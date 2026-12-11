# Detect installed apps and apply PQC hardening. Skips missing apps.
# Requires Administrator for Chrome/Edge/Outlook; Firefox/Thunderbird use %APPDATA%.
# Flags: --dry-run / -n   --verbose / -v
# Env:   PQC_DRY_RUN=1   PQC_VERBOSE=1   (needed when using irm | iex)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Import-PqcCommon {
    if (Get-Command Invoke-PqcChrome -ErrorAction SilentlyContinue) { return }
    $here = $null
    if ($PSScriptRoot) { $here = $PSScriptRoot }
    elseif ($PSCommandPath) { $here = Split-Path -Parent $PSCommandPath }
    $local = if ($here) { Join-Path $here 'lib\Common.ps1' } else { $null }
    if ($local -and (Test-Path -LiteralPath $local)) { . $local; return }
    $url = 'https://raw.githubusercontent.com/amoni094/pqc-scripts/main/windows/lib/Common.ps1'
    $tmp = [System.IO.Path]::GetTempFileName()
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $tmp
        if (-not (Test-Path -LiteralPath $tmp) -or (Get-Item -LiteralPath $tmp).Length -le 0) {
            throw 'Fetched Common.ps1 was empty'
        }
        . $tmp
    } finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
}

Import-PqcCommon
Parse-PqcArgs $args
if ($script:PqcDryRun) { Write-Host 'Dry-run: no files or registry keys will be written.' }
Write-PqcProxyWarning
if ($script:PqcProfile -eq 'cnsa2') {
    Write-Warning 'Profile cnsa2: preferring SecP384r1MLKEM1024 group order. Browser support for ML-KEM-1024 is not yet universal; warn your users.'
} elseif ($script:PqcProfile -eq 'bsi') {
    Write-Warning 'Profile bsi: preferring SecP256r1MLKEM768 as first group (BSI TR-02102 primary recommendation).'
}

$chrome = Invoke-PqcChrome
$firefox = Invoke-PqcFirefox
$edge = Invoke-PqcEdge
$thunderbird = Invoke-PqcThunderbird
$outlook = Invoke-PqcOutlook

function Invoke-PqcSiblingScript {
    param([string]$Name)
    $here = $null
    if ($PSScriptRoot) { $here = $PSScriptRoot }
    elseif ($PSCommandPath) { $here = Split-Path -Parent $PSCommandPath }
    $local = if ($here) { Join-Path $here $Name } else { $null }
    $path = $null
    $tmpDownload = $null
    if ($local -and (Test-Path -LiteralPath $local)) {
        $path = $local
    } else {
        $url = "https://raw.githubusercontent.com/amoni094/pqc-scripts/main/windows/$Name"
        $tmpDownload = [System.IO.Path]::GetTempFileName()
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $tmpDownload
        $path = $tmpDownload
    }
    try {
        $invokeArgs = @()
        if ($script:PqcDryRun) { $invokeArgs += '-DryRun' }
        $out = & $path @invokeArgs
        $rc = $LASTEXITCODE
        $last = $null
        foreach ($line in @($out)) {
            if ("$line" -match '^(applied|skipped|failed)\|') { $last = "$line" }
        }
        if ($last) {
            $st, $detail = $last.Split('|', 2)
            return @{ Status = $st; Detail = $detail }
        }
        switch ($rc) {
            0 { return @{ Status = 'applied'; Detail = $Name } }
            2 { return @{ Status = 'skipped'; Detail = $Name } }
            default { return @{ Status = 'failed'; Detail = "$Name exit $rc" } }
        }
    } finally {
        if ($tmpDownload) { Remove-Item -LiteralPath $tmpDownload -Force -ErrorAction SilentlyContinue }
    }
}

$schannel = Invoke-PqcSiblingScript 'enable-pqc-schannel.ps1'
$ssh = Invoke-PqcSiblingScript 'enable-pqc-ssh.ps1'

$rows = @(
    @{ Name = 'Chrome'; Status = $chrome.Status; Detail = $chrome.Detail }
    @{ Name = 'Firefox'; Status = $firefox.Status; Detail = $firefox.Detail }
    @{ Name = 'Edge'; Status = $edge.Status; Detail = $edge.Detail }
    @{ Name = 'Thunderbird'; Status = $thunderbird.Status; Detail = $thunderbird.Detail }
    @{ Name = 'Outlook'; Status = $outlook.Status; Detail = $outlook.Detail }
    @{ Name = 'Schannel'; Status = $schannel.Status; Detail = $schannel.Detail }
    @{ Name = 'SSH'; Status = $ssh.Status; Detail = $ssh.Detail }
)
$fail = Write-PqcSummary $rows
exit $fail
