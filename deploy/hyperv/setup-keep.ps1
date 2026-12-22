<#
Category: deployment script (Keep, Windows host). DRY RUN BY DEFAULT.

Purpose: The one-time, administrator part of the Keep: switches Hyper-V on, lets one user manage it, and registers
the four Hyper-V socket services that the sealed VM talks through. `moat run` itself never needs an administrator.

Where it fits: run once before building the VM image (deploy/hyperv/README.md). `moat run --check` shows what is
still missing and changes nothing.

Main entry points:
  .\deploy\hyperv\setup-keep.ps1                  # shows the plan and the current state, changes nothing
  .\deploy\hyperv\setup-keep.ps1 -Apply           # as administrator; asks you to type YES
  .\deploy\hyperv\setup-keep.ps1 -Revert          # as administrator; undoes everything except Hyper-V itself
  -User DOMAIN\name: who gets to use the Keep (default: you).

Reads/writes: -Apply enables the Windows feature Microsoft-Hyper-V (restart needed), adds -User to the group
Hyper-V Administrators, and writes four keys under HKLM ...\Virtualization\GuestCommunicationServices.

Rules and invariants: no change without -Apply or -Revert, an administrator and a typed YES. Downloads nothing,
restarts nothing, creates no VM and no virtual switch. Stops on Windows Home, which has no Hyper-V; unofficial ways
of adding it are not supported.

Tests: tests/test_keeprun.py checks that the script parses and that the service ids match the ones Moat uses. The
changes themselves have NOT been run anywhere yet.

Gotchas: members of Hyper-V Administrators can control every VM on the PC, so this is close to giving administrator
rights. The service ids come from the port numbers in llmguard/guest/agent.py. While Hyper-V is on, some older
emulators and VM programs run slower or not at all.
#>
[CmdletBinding()]
param(
    [string] $User = "$env:USERDOMAIN\$env:USERNAME",
    [switch] $Apply,
    [switch] $Revert
)
$ErrorActionPreference = "Stop"

$Key = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices"
$Services = [ordered]@{
    "4d4f4101-facb-11e6-bd58-64006a7986d3" = "Moat Keep control"
    "4d4f4102-facb-11e6-bd58-64006a7986d3" = "Moat Keep model"
    "4d4f4103-facb-11e6-bd58-64006a7986d3" = "Moat Keep DNS log"
    "4d4f4104-facb-11e6-bd58-64006a7986d3" = "Moat Keep egress log"
}
$GroupSid = "S-1-5-32-578"     # Hyper-V Administrators, under any display language

$edition = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").EditionID
$feature = Get-CimInstance Win32_OptionalFeature -Filter "Name='Microsoft-Hyper-V'"
$isOn = [bool]($feature -and $feature.InstallState -eq 1)
$principal = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host "Moat Keep: one-time Windows setup"
Write-Host "  Windows edition : $edition"
Write-Host "  Hyper-V         : $(if ($isOn) { 'on' } else { 'off' })"
Write-Host "  administrator   : $(if ($isAdmin) { 'yes' } else { 'no' })"

if ($edition -like "Core*" -and -not $Revert) {
    Write-Host "Windows Home has no Hyper-V, so the Keep cannot run on this PC. Nothing was changed." -ForegroundColor Red
    exit 1
}

Write-Host ""
if ($Revert) {
    Write-Host "Plan (undo):"
    Write-Host "  - remove $User from the group Hyper-V Administrators"
    Write-Host "  - remove the four socket service entries"
    Write-Host "  Hyper-V stays on, because other programs may use it. To switch it off yourself:"
    Write-Host "    Disable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All"
} else {
    Write-Host "Plan:"
    if (-not $isOn) { Write-Host "  - switch on the Windows feature Hyper-V (takes effect after a restart)" }
    Write-Host "  - add $User to the group Hyper-V Administrators (control over every VM on this PC)"
    foreach ($id in $Services.Keys) { Write-Host "  - register socket service $id ($($Services[$id]))" }
}
Write-Host ""

if (-not $Apply -and -not $Revert) {
    Write-Host "Nothing was changed. Add -Apply, from an administrator window, to do this."
    exit 0
}
if ($Apply -and $Revert) { throw "use either -Apply or -Revert" }
if (-not $isAdmin) { throw "this needs an administrator window" }
if ((Read-Host "Type YES to go ahead") -cne "YES") { Write-Host "Stopped. Nothing was changed."; exit 1 }

if ($Revert) {
    if (Get-LocalGroupMember -SID $GroupSid | Where-Object { $_.Name -eq $User }) {
        Remove-LocalGroupMember -SID $GroupSid -Member $User
    }
    foreach ($id in $Services.Keys) {
        if (Test-Path -LiteralPath "$Key\$id") { Remove-Item -LiteralPath "$Key\$id" }
    }
    Write-Host "Undone. Sign out and in again for the group change to count."
    exit 0
}

if (-not $isOn) {
    Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All -NoRestart | Out-Null
}
if (-not (Get-LocalGroupMember -SID $GroupSid | Where-Object { $_.Name -eq $User })) {
    Add-LocalGroupMember -SID $GroupSid -Member $User
}
if (-not (Test-Path -LiteralPath $Key)) { New-Item -Path $Key -Force | Out-Null }
foreach ($id in $Services.Keys) {
    if (-not (Test-Path -LiteralPath "$Key\$id")) { New-Item -Path "$Key\$id" | Out-Null }
    Set-ItemProperty -LiteralPath "$Key\$id" -Name "ElementName" -Value $Services[$id]
}
Write-Host "Done. Restart the PC, then run: moat run --check"
