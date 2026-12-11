# Verify Chrome >= 116 and lock hybrid PQC via HKLM policy. Requires Administrator.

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
$r = Invoke-PqcChrome -RequireInstalled
Write-Host $r.Detail
if ($r.Status -ne 'applied') { exit 1 }
exit 0
