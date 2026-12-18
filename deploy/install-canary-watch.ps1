<#
Category: deployment script (layer 5, Windows scheduled task for the canary watcher).

Purpose: Registers a Windows Scheduled Task that runs `python -m llmguard canary watch` at
logon (and now) so the decoy watcher, the HTTP honeypot and, optionally, the DNS canary
resolver and self-owned alert delivery are always on without a terminal left open. By default
it only PRINTS the task definition (dry run); pass -Apply to register it. -Uninstall removes
the task. Output of the watcher goes to ~\.llmguard\canary-watch.log.

Where it fits: wraps llmguard/canary.py watch (which calls dnsguard.py with -Dns and alert.py
with -AlertUrl). Pair with `python -m llmguard alert receive` on the machine that should get
the alerts. See deploy/README.md and the README's canary section.

Main entry points:
  .\deploy\install-canary-watch.ps1                       # dry run, shows the task
  .\deploy\install-canary-watch.ps1 -Apply                # registers "llmguard canary watch"
  .\deploy\install-canary-watch.ps1 -Apply -Dns -AlertUrl http://127.0.0.1:18792/alert
  .\deploy\install-canary-watch.ps1 -Uninstall
  Parameters: -ProjectDir (default: this script's parent), -Python (default: python on PATH),
  -HoneypotPort 18789, -Interval 5, -Dns, -DnsPort 15353, -AlertUrl, -Apply, -Uninstall.

Reads/writes: creates/removes the scheduled task "llmguard canary watch" for the current user
(no elevation needed for a per-user task); the watcher writes ~\.llmguard\canary-watch.log and
~\.llmguard\canary\hits.log. Nothing else is touched.

Rules and invariants: no change without -Apply or -Uninstall. The command line is printed in
full before it is registered. Loopback only: honeypot, DNS resolver and alert receiver all bind
127.0.0.1 unless you change llmguard's own flags.

Tests: none automated (llmguard's tests never register tasks). Check with:
  Get-ScheduledTask -TaskName "llmguard canary watch" | Get-ScheduledTaskInfo
  Get-Content $env:USERPROFILE\.llmguard\canary-watch.log -Tail 20

Gotchas:
- The task runs with the "run only when user is logged on" setting so atime checks run as the
  same user that planted the decoys (another account would see different ACLs).
- Port 53 for DNS needs an elevated task; the default 15353 does not. Point containers at
  127.0.0.1:15353 (`--dns` cannot carry a port, so use the resolver's own port in the agent's
  resolver config or a port-forward rule) as documented in llmguard/dnsguard.py.
- Re-run with -Apply after changing flags: the task is replaced, not merged.
#>
[CmdletBinding()]
param(
    [string] $ProjectDir = (Split-Path -Parent $PSScriptRoot),
    [string] $Python = "python",
    [int]    $HoneypotPort = 18789,
    [int]    $Interval = 5,
    [switch] $Dns,
    [int]    $DnsPort = 15353,
    [string] $AlertUrl = "",
    [switch] $Apply,
    [switch] $Uninstall
)

$ErrorActionPreference = "Stop"
$TaskName = "llmguard canary watch"
$LogDir = Join-Path $env:USERPROFILE ".llmguard"
$LogFile = Join-Path $LogDir "canary-watch.log"

if ($Uninstall) {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -eq $existing) { Write-Host "task '$TaskName' is not registered"; exit 0 }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "removed task '$TaskName'"
    exit 0
}

$pyCmd = Get-Command $Python -ErrorAction SilentlyContinue
if ($null -eq $pyCmd) { Write-Error "python not found: $Python"; exit 2 }
$pyExe = $pyCmd.Source
if (-not (Test-Path (Join-Path $ProjectDir "llmguard\canary.py"))) {
    Write-Error "ProjectDir does not contain llmguard\canary.py: $ProjectDir"; exit 2
}

$watchArgs = @("-m", "llmguard", "canary", "watch", "--interval", "$Interval", "--honeypot", "$HoneypotPort")
if ($Dns) { $watchArgs += @("--dns", "$DnsPort") }
if ($AlertUrl -ne "") { $watchArgs += @("--alert-url", $AlertUrl) }

# cmd.exe does the log redirection; a scheduled task cannot redirect on its own.
$inner = ('"{0}" {1} >> "{2}" 2>&1' -f $pyExe, ($watchArgs -join " "), $LogFile)
$actionArgs = '/c set PYTHONIOENCODING=utf-8&& ' + $inner

Write-Host "Task name : $TaskName"
Write-Host "Run in    : $ProjectDir"
Write-Host "Command   : cmd.exe $actionArgs"
Write-Host "Trigger   : at logon of $env:USERNAME (and immediately when registered)"
Write-Host "Log       : $LogFile"

if (-not $Apply) {
    Write-Host ""
    Write-Host "Dry run. Re-run with -Apply to register the task, -Uninstall to remove it."
    exit 0
}

New-Item -ItemType Directory -Force $LogDir | Out-Null
$action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument $actionArgs -WorkingDirectory $ProjectDir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable -MultipleInstances IgnoreNew -Hidden
$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -ne $existing) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false }
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
    -Description "llmguard: watch canary decoys, run the honeypot (and DNS canary resolver), deliver alerts" | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host "registered and started '$TaskName'. Tail the log with:"
Write-Host "  Get-Content `"$LogFile`" -Tail 20 -Wait"
