<#
Category: deployment script (layer 3, WSL2 tier on Windows). DRY RUN BY DEFAULT.

Purpose: Plans a dedicated WSL2 distro that runs the LLM runner in its own lightweight VM,
isolated from the user's default distro and from the Windows host: a separate distro
(llmguard-runner) created from a rootfs tarball, a non-root service user inside it, the Windows
model store mounted READ-ONLY, Windows Firewall rules that block the distro's outbound traffic
except to loopback, and interop/appendWindowsPath disabled so a runner RCE cannot launch Windows
binaries. By default it only PRINTS the plan (wsl --import, the in-distro commands, the firewall
rules). Nothing runs until you pass -Apply and type YES.

Where it fits: the strongest local tier on Windows, an alternative to the Docker container for
people who do not run Docker Desktop. After setup, start the runner with run-ollama-wsl.sh inside
the distro and point llmguard's proxy at 127.0.0.1:<port>. config_audit's host.wsl check reports
whether the runner PID actually lives in this distro. See deploy/wsl/README.md.

Main entry points:
  .\deploy\wsl\setup-wsl-runner.ps1 -RootfsTar C:\path\to\rootfs.tar            # dry run (plan)
  .\deploy\wsl\setup-wsl-runner.ps1 -RootfsTar ... -ModelStore C:\models -Apply # prompts YES
  Parameters: -DistroName (llmguard-runner), -InstallDir, -RootfsTar (required for -Apply),
  -ModelStore (Windows models dir, mounted ro), -Port 11434, -ServiceUser ollama, -Apply.

Reads/writes: DRY RUN writes nothing. With -Apply: imports a WSL distro under -InstallDir,
writes /etc/wsl.conf and a service user inside it, adds Windows Firewall rules named
"llmguard-wsl-runner *", and marks the model mount read-only. It never touches the user's other
distros. Reverting: `wsl --unregister llmguard-runner` and remove the firewall rules (README).

Rules and invariants: no change without -Apply AND an interactive YES. Every change is printed
first. The distro is always WSL version 2. interop and appendWindowsPath are always disabled.
The model store is always mounted read-only. Never modifies the user's default distro.

Tests: none automated (cannot create a VM in unit tests). config_audit.parse_wsl_list /
wsl_runner_findings are unit-tested in tests/test_keep.py; this script is the apply side.

Gotchas:
- WSL2 egress filtering is done on the Windows side (the vEthernet (WSL) NAT), not inside the
  distro, because the distro could remove its own iptables rules. The rules match the WSL subnet.
- A rootfs tarball is required; the script does not download one (pick a minimal Ubuntu/Alpine
  rootfs). This keeps it offline and auditable.
- `wsl --import` needs WSL already installed on the host (`wsl --install` once, by the user).
#>
[CmdletBinding()]
param(
    [string] $DistroName  = "llmguard-runner",
    [string] $InstallDir  = (Join-Path $env:LOCALAPPDATA "llmguard\wsl\$($DistroName)"),
    [string] $RootfsTar   = "",
    [string] $ModelStore  = "",
    [int]    $Port        = 11434,
    [string] $ServiceUser = "ollama",
    [switch] $Apply
)
$ErrorActionPreference = "Stop"
function Say($m)  { Write-Host $m }
function Plan($m) { Write-Host ("  [plan] " + $m) -ForegroundColor Yellow }

$RuleIn  = "llmguard-wsl-runner allow loopback"
$RuleOut = "llmguard-wsl-runner block egress"

# In-distro provisioning, printed and (with -Apply) piped to the distro as root.
$WslConf = @"
[boot]
systemd=false
[automount]
enabled=true
options=metadata
[interop]
enabled=false
appendWindowsPath=false
[network]
hostname=$DistroName
"@

$Provision = @"
set -eu
id $ServiceUser >/dev/null 2>&1 || useradd -r -m -s /bin/sh $ServiceUser
install -d -o $ServiceUser -g $ServiceUser /home/$ServiceUser/.ollama
# model store is mounted read-only by Windows side; inside we only ever read /mnt/models
echo 'llmguard-runner provisioned'
"@

Say ""
Say "llmguard: dedicated WSL2 runner distro (plan)"
Say "  distro     : $DistroName   (WSL version 2)"
Say "  install dir: $InstallDir"
Say "  rootfs tar : $(if ($RootfsTar) { $RootfsTar } else { '<required for -Apply>' })"
Say "  model store: $(if ($ModelStore) { "$ModelStore  (mounted READ-ONLY at /mnt/models)" } else { '<none; pass -ModelStore>' })"
Say "  service usr: $ServiceUser  (non-root)"
Say "  runner port: 127.0.0.1:$Port"
Say ""

Plan "wsl --import $DistroName `"$InstallDir`" `"$RootfsTar`" --version 2"
Plan "wsl -d $DistroName -u root -- sh -c 'cat >/etc/wsl.conf' <<'EOF' (interop OFF, appendWindowsPath OFF):"
foreach ($l in ($WslConf -split "`n")) { Say ("        | " + $l.TrimEnd()) }
Plan "wsl -d $DistroName -u root -- sh -c '<provision: create non-root $ServiceUser, dirs>'"
if ($ModelStore) {
    Plan "mount the model store read-only inside the distro:"
    Plan "  wsl -d $DistroName -u root -- mkdir -p /mnt/models"
    Plan "  wsl -d $DistroName -u root -- mount -t drvfs '$ModelStore' /mnt/models -o ro,noexec,nosuid"
}
Say ""
Say "  Windows Firewall (egress block for the WSL NAT; applied on the HOST, not inside the distro):"
Plan "New-NetFirewallRule -DisplayName '$RuleOut' -Direction Outbound -Action Block -RemoteAddress Internet -Program Any -InterfaceAlias 'vEthernet (WSL)'"
Plan "New-NetFirewallRule -DisplayName '$RuleIn' -Direction Outbound -Action Allow -RemoteAddress 127.0.0.1/32,::1/128 -InterfaceAlias 'vEthernet (WSL)'"
Say ""
Plan "start the runner (after setup): wsl -d $DistroName -u $ServiceUser -- sh /mnt/.../run-ollama-wsl.sh --port $Port"
Say ""

if (-not $Apply) {
    Say "Dry run only. Re-run with -Apply (and -RootfsTar, -ModelStore) to make the changes above (you will be asked to confirm)."
    exit 0
}

# ---- apply
if (-not $RootfsTar -or -not (Test-Path -LiteralPath $RootfsTar)) { throw "-RootfsTar must point to an existing rootfs tarball for -Apply" }
if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) { throw "wsl.exe not found; run 'wsl --install' once first" }
$existing = (& wsl.exe -l -q) -replace "`0", ""
if ($existing -match [regex]::Escape($DistroName)) { throw "distro $DistroName already exists; 'wsl --unregister $DistroName' first if you want a clean one" }

$answer = Read-Host "Type YES to create distro '$DistroName', mount the model store read-only, and add the firewall rules"
if ($answer -ne "YES") { Say "Aborted; nothing changed."; exit 1 }

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
& wsl.exe --import $DistroName "$InstallDir" "$RootfsTar" --version 2
$WslConf | & wsl.exe -d $DistroName -u root -- sh -c 'cat >/etc/wsl.conf'
$Provision | & wsl.exe -d $DistroName -u root -- sh -s
if ($ModelStore) {
    & wsl.exe -d $DistroName -u root -- mkdir -p /mnt/models
    & wsl.exe -d $DistroName -u root -- mount -t drvfs "$ModelStore" /mnt/models -o ro,noexec,nosuid
}
if (-not (Get-NetFirewallRule -DisplayName $RuleOut -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $RuleIn  -Direction Outbound -Action Allow -RemoteAddress 127.0.0.1/32,::1/128 -InterfaceAlias 'vEthernet (WSL)' | Out-Null
    New-NetFirewallRule -DisplayName $RuleOut -Direction Outbound -Action Block -InterfaceAlias 'vEthernet (WSL)' | Out-Null
}
Say ""
Say "Done. Verify with: python -m llmguard audit   (host.wsl should now see '$DistroName')."
Say "Start the runner: wsl -d $DistroName -u $ServiceUser -- sh deploy/wsl/run-ollama-wsl.sh --port $Port"
