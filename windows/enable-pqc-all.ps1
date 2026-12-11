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
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) 'pqc-Common.ps1'
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $tmp
    if (-not (Test-Path -LiteralPath $tmp) -or (Get-Item -LiteralPath $tmp).Length -le 0) {
        throw 'Fetched Common.ps1 was empty'
    }
    . $tmp
}

Import-PqcCommon
Parse-PqcArgs $args
if ($script:PqcDryRun) { Write-Host 'Dry-run: no files or registry keys will be written.' }

$chrome = Invoke-PqcChrome
$firefox = Invoke-PqcFirefox
$edge = Invoke-PqcEdge
$thunderbird = Invoke-PqcThunderbird
$outlook = Invoke-PqcOutlook

$rows = @(
    @{ Name = 'Chrome'; Status = $chrome.Status; Detail = $chrome.Detail }
    @{ Name = 'Firefox'; Status = $firefox.Status; Detail = $firefox.Detail }
    @{ Name = 'Edge'; Status = $edge.Status; Detail = $edge.Detail }
    @{ Name = 'Thunderbird'; Status = $thunderbird.Status; Detail = $thunderbird.Detail }
    @{ Name = 'Outlook'; Status = $outlook.Status; Detail = $outlook.Detail }
)
$fail = Write-PqcSummary $rows
exit $fail
