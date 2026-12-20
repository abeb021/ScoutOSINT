#Requires -Version 5.1
<#
.SYNOPSIS
Starts the ScoutOSINT local API and web UI on Windows.

.DESCRIPTION
Loads optional KEY=VALUE settings from an env file (default: .env next to this
script) into the process environment without printing secret values, then runs
`scout serve` in the foreground. Existing user/process environment variables are
used when an env file is not present or does not set them.
#>
[CmdletBinding()]
param(
    [string]$ScoutExe = "scout",
    [string]$DataDir = $(if ($env:SCOUT_DATA_DIR) { $env:SCOUT_DATA_DIR } else { Join-Path $env:LOCALAPPDATA "ScoutOSINT\data" }),
    [string]$HostAddress = "127.0.0.1",
    [int]$Port = 8765,
    [string]$LogLevel = "info",
    [string]$EnvFile = (Join-Path $PSScriptRoot ".env")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Import-ScoutEnvFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }
    foreach ($rawLine in Get-Content -LiteralPath $Path) {
        $line = $rawLine.Trim()
        if (-not $line -or $line.StartsWith("#")) {
            continue
        }
        $eq = $line.IndexOf("=")
        if ($eq -le 0) {
            continue
        }
        $name = $line.Substring(0, $eq).Trim()
        if ($name -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') {
            continue
        }
        $value = $line.Substring($eq + 1).Trim()
        if ($value.Length -ge 2 -and (
            ($value.StartsWith('"') -and $value.EndsWith('"')) -or
            ($value.StartsWith("'") -and $value.EndsWith("'"))
        )) {
            $value = $value.Substring(1, $value.Length - 2)
        }
        [Environment]::SetEnvironmentVariable($name, $value, "Process")
    }
}

Import-ScoutEnvFile -Path $EnvFile

if (-not $env:SCOUT_DATA_DIR) {
    $env:SCOUT_DATA_DIR = $DataDir
}
if (-not $env:SCOUT_ALLOWED_HOSTS) {
    $env:SCOUT_ALLOWED_HOSTS = "127.0.0.1,localhost"
}

Write-Host "Starting ScoutOSINT on http://${HostAddress}:${Port} (data: $env:SCOUT_DATA_DIR)"
& $ScoutExe serve --host $HostAddress --port $Port --data-dir $env:SCOUT_DATA_DIR --log-level $LogLevel
exit $LASTEXITCODE
