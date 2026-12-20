#Requires -Version 5.1
<#
.SYNOPSIS
Registers (or removes) a Windows Task Scheduler task that starts ScoutOSINT at logon.

.DESCRIPTION
The task launches deploy\windows\serve-scout.ps1 as the current user at logon.
It is configured to restart on failure and to run whether or not the machine is
on battery. No credentials are embedded; configure optional secrets in a local
.env file (mode restricted to your user) or user environment variables.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$TaskName = "ScoutOSINT",
    [string]$ServiceScript = (Join-Path $PSScriptRoot "serve-scout.ps1"),
    [string]$EnvFile = (Join-Path $PSScriptRoot ".env"),
    [string]$DataDir = $(Join-Path $env:LOCALAPPDATA "ScoutOSINT\data"),
    [string]$HostAddress = "127.0.0.1",
    [int]$Port = 8765,
    [string]$ScoutExe = "scout",
    [switch]$Unregister
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($Unregister) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        if ($PSCmdlet.ShouldProcess($TaskName, "Unregister scheduled task")) {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
            Write-Host "Removed scheduled task '$TaskName'."
        }
    } else {
        Write-Host "Scheduled task '$TaskName' is not registered."
    }
    exit 0
}

if (-not (Test-Path -LiteralPath $ServiceScript)) {
    throw "Service script not found: $ServiceScript"
}

$arguments = @(
    "-NoProfile",
    "-ExecutionPolicy", "Bypass",
    "-File", "`"$ServiceScript`"",
    "-ScoutExe", "`"$ScoutExe`"",
    "-DataDir", "`"$DataDir`"",
    "-HostAddress", "`"$HostAddress`"",
    "-Port", "$Port",
    "-EnvFile", "`"$EnvFile`""
) -join " "

$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $arguments
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero)
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited

if ($PSCmdlet.ShouldProcess($TaskName, "Register scheduled task")) {
    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $action `
        -Trigger $trigger `
        -Settings $settings `
        -Principal $principal `
        -Description "Start the ScoutOSINT local service at logon" `
        -Force | Out-Null
    Write-Host "Registered scheduled task '$TaskName'."
    Write-Host "Start it now with: schtasks /Run /TN `"$TaskName`""
}
