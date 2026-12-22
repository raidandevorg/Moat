"""
Category: library module (Keep, host: Hyper-V driver and outside seal check).

Purpose: Creates, inspects, starts and deletes the one-use Hyper-V VMs that `moat run` uses, and decides from the
outside whether a VM is sealed: no network adapter, no disk that can be written, no shared services, no graphics card,
no saved state. Also reports whether this PC can run the Keep at all.

Where it fits: used by keep.py only. Talks to Windows through powershell.exe and the Hyper-V module. The check from
the inside is guest/probes.py.

Main entry points:
- Spec: what one VM should be. HyperV(run=None): facts(), create(spec) -> vm id, inspect(name), start(name),
  destroy(name), leftovers().
- host_findings(facts, need_mb) -> list[Finding]: can this PC run it? A high finding means no.
- seal_findings(report, spec) -> list[Finding]: every way the VM differs from sealed; empty = sealed.
- service_id(port) -> str: the Hyper-V socket id that belongs to a Linux vsock port.

Reads/writes: facts() reads Windows edition, features, CPU, memory, group membership and the registered socket
services, all without admin rights. create / start / destroy change Hyper-V, and only VMs whose name starts with
PREFIX and whose notes hold MARK.

Rules and invariants:
- Never turns on a Windows feature, never asks for admin rights, never creates a virtual switch.
- The PowerShell text is constant. Values travel as JSON in an environment variable and are never pasted into code.
- seal_findings is default-deny: it wants an exact value for each setting, and a missing one is a finding.
- destroy and leftovers refuse any VM that is not marked as the Keep's own.

Tests: tests/test_keeprun.py: the facts and seal rules with made-up reports, the calls with a fake runner, and the
PowerShell text through PowerShell's own parser. NOT TESTED: every Hyper-V cmdlet call. No machine with Hyper-V was
available (the development PC runs Windows Home), so property names come from the documentation.

Gotchas: New-VM adds a network adapter even when none is asked for, so create() removes it. Service names are
translated on non-English Windows, so all of them are switched off rather than picked by name. Hyper-V sockets need
none of them. Secure Boot is off because the image is not signed by Microsoft; its hash is checked instead (keep.py).
"""
from __future__ import annotations

import json
import os
import subprocess
from dataclasses import asdict, dataclass

from .findings import Finding
from .guest import agent

PREFIX = "moat-keep-"
MARK = "Made by Moat. Safe to delete."
ENV_ARGS = "MOAT_KEEP_ARGS"
PORTS = (agent.PORT_CONTROL, agent.PORT_MODEL, agent.PORT_DNS, agent.PORT_EGRESS)
SERVICES_KEY = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices"


class KeepError(Exception):
    """Something the user should read; the message is the whole story."""


def service_id(port: int) -> str:
    return f"{port:08x}-facb-11e6-bd58-64006a7986d3"


@dataclass
class Spec:
    name: str
    boot_iso: str
    model_iso: str | None       # None in the escape suite
    memory_mb: int
    cpus: int
    folder: str

    def discs(self) -> list[str]:
        return [self.boot_iso] + ([self.model_iso] if self.model_iso else [])


_HEAD = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$a = $env:MOAT_KEEP_ARGS | ConvertFrom-Json
"""
_OWN = r"""
$vm = Get-VM -Name $a.name
if (@($vm).Count -ne 1 -or -not $vm.Name.StartsWith($a.prefix) -or $vm.Notes -ne $a.mark) { throw "not a VM made by Moat: $($a.name)" }
"""
SCRIPTS = {
    "facts": _HEAD + r"""
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$feature = Get-CimInstance Win32_OptionalFeature -Filter "Name='Microsoft-Hyper-V'"
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$services = @()
if (Test-Path -LiteralPath $a.key) { $services = @(Get-ChildItem -LiteralPath $a.key | ForEach-Object { $_.PSChildName.ToLower() }) }
@{
  edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
  caption = $os.Caption
  hypervisor = [bool]$cs.HypervisorPresent
  firmware = [bool]$cpu.VirtualizationFirmwareEnabled
  slat = [bool]$cpu.SecondLevelAddressTranslationExtensions
  feature = $(if ($feature) { [int]$feature.InstallState } else { 0 })
  cmdlets = [bool](Get-Command Get-VM -ErrorAction SilentlyContinue)
  rights = ($admin -or (@($id.Groups | ForEach-Object { $_.Value }) -contains 'S-1-5-32-578'))
  services = $services
  free_mb = [int]($os.FreePhysicalMemory / 1024)
  cpus = [int]$cs.NumberOfLogicalProcessors
} | ConvertTo-Json -Compress
""",
    "create": _HEAD + r"""
$vm = New-VM -Name $a.name -Generation 2 -MemoryStartupBytes ([int64]$a.memory_mb * 1MB) -NoVHD -Path $a.folder
try {
  Set-VM -VM $vm -Notes $a.mark
  Get-VMNetworkAdapter -VM $vm | Remove-VMNetworkAdapter
  Set-VM -VM $vm -StaticMemory -ProcessorCount $a.cpus -AutomaticStartAction Nothing -AutomaticStopAction TurnOff -CheckpointType Disabled -AutomaticCheckpointsEnabled $false
  Set-VMProcessor -VM $vm -ExposeVirtualizationExtensions $false
  Get-VMIntegrationService -VM $vm | Disable-VMIntegrationService
  foreach ($disc in $a.discs) { Add-VMDvdDrive -VM $vm -Path $disc }
  $boot = Get-VMDvdDrive -VM $vm | Where-Object { $_.Path -eq $a.discs[0] } | Select-Object -First 1
  Set-VMFirmware -VM $vm -EnableSecureBoot Off -FirstBootDevice $boot
} catch {
  Remove-VM -VM $vm -Force
  throw
}
@{ id = $vm.Id.ToString() } | ConvertTo-Json -Compress
""",
    "inspect": _HEAD + _OWN + r"""
function Count-Device($cmdlet) {
  if (-not (Get-Command $cmdlet -ErrorAction SilentlyContinue)) { return $null }
  return @(& $cmdlet -VM $vm).Count
}
@{
  name = $vm.Name
  state = [string]$vm.State
  generation = [int]$vm.Generation
  adapters = @(Get-VMNetworkAdapter -VM $vm).Count
  disks = @(Get-VMHardDiskDrive -VM $vm).Count
  discs = @(Get-VMDvdDrive -VM $vm | ForEach-Object { [string]$_.Path })
  services_on = @(Get-VMIntegrationService -VM $vm | Where-Object { $_.Enabled }).Count
  com_ports = @(Get-VMComPort -VM $vm | Where-Object { $_.Path }).Count
  dynamic_memory = [bool]$vm.DynamicMemoryEnabled
  memory_mb = [int]($vm.MemoryStartup / 1MB)
  nested = [bool](Get-VMProcessor -VM $vm).ExposeVirtualizationExtensions
  checkpoints = [string]$vm.CheckpointType
  snapshots = @(Get-VMSnapshot -VM $vm).Count
  start_action = [string]$vm.AutomaticStartAction
  stop_action = [string]$vm.AutomaticStopAction
  gpus = Count-Device 'Get-VMGpuPartitionAdapter'
  video3d = Count-Device 'Get-VMRemoteFx3dVideoAdapter'
  passthrough = Count-Device 'Get-VMAssignableDevice'
  fibre = Count-Device 'Get-VMFibreChannelHba'
} | ConvertTo-Json -Compress
""",
    "start": _HEAD + _OWN + "Start-VM -VM $vm\n'{}'\n",
    "destroy": _HEAD + r"""
if (-not (Get-VM | Where-Object { $_.Name -eq $a.name })) { '{}'; exit 0 }
""" + _OWN + r"""
if ([string]$vm.State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force }
Remove-VM -VM $vm -Force
'{}'
""",
    "leftovers": _HEAD + r"""
$names = @(Get-VM | Where-Object { $_.Name.StartsWith($a.prefix) -and $_.Notes -eq $a.mark } | ForEach-Object { $_.Name })
ConvertTo-Json -Compress -InputObject @{ names = $names }
""",
}


def _powershell(script: str, args: dict, timeout: float):
    root = os.environ.get("SystemRoot", r"C:\Windows")
    exe = os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    return subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True,
                          encoding="utf-8", errors="replace", timeout=timeout, stdin=subprocess.DEVNULL,
                          env={**os.environ, ENV_ARGS: json.dumps(args)})


class HyperV:
    def __init__(self, run=None) -> None:
        self.run = run or _powershell

    def call(self, what: str, timeout: float = 120, **args) -> dict:
        args = {"prefix": PREFIX, "mark": MARK, "key": SERVICES_KEY, **args}
        try:
            res = self.run(SCRIPTS[what], args, timeout)
        except (OSError, subprocess.SubprocessError) as exc:
            raise KeepError(f"could not ask Windows to {what}: {exc}") from exc
        if res.returncode != 0:
            raise KeepError(f"Hyper-V could not {what}: {' '.join((res.stderr or '').split())[:500] or 'no reason given'}")
        try:
            out = json.loads(res.stdout)
        except ValueError as exc:
            raise KeepError(f"Hyper-V gave no usable answer to {what}") from exc
        if not isinstance(out, dict):
            raise KeepError(f"Hyper-V gave no usable answer to {what}")
        return out

    def facts(self) -> dict:
        return self.call("facts")

    def create(self, spec: Spec) -> str:
        if not spec.name.startswith(PREFIX):
            raise ValueError("bad VM name")
        return str(self.call("create", **{**asdict(spec), "discs": spec.discs()})["id"])

    def inspect(self, name: str) -> dict:
        return self.call("inspect", name=name)

    def start(self, name: str) -> None:
        self.call("start", name=name)

    def destroy(self, name: str) -> None:
        self.call("destroy", name=name)

    def leftovers(self) -> list[str]:
        return [str(n) for n in self.call("leftovers").get("names") or []]


# ---------------------------------------------------------------- can this PC do it?

def host_findings(facts: dict, need_mb: int = 0) -> list[Finding]:
    target = str(facts.get("caption") or "this PC")
    out: list[Finding] = []
    edition = str(facts.get("edition") or "unknown")
    if edition.startswith("Core"):
        out.append(Finding("high", "keep.host", target, "this is a Windows Home edition, which has no Hyper-V",
                           "The Keep needs Windows Pro, Enterprise or Education. Moat will not run the model without it."))
    elif facts.get("feature") != 1 or not facts.get("cmdlets"):
        out.append(Finding("high", "keep.host", target, "Hyper-V is not switched on",
                           "deploy/hyperv/setup-keep.ps1 shows what to change. It needs an administrator and a restart."))
    # With a hypervisor running, Windows no longer reports these two.
    if not facts.get("hypervisor"):
        if not facts.get("firmware"):
            out.append(Finding("high", "keep.host", target, "CPU virtualisation is switched off in the PC's firmware (BIOS/UEFI)",
                               "Look for SVM Mode (AMD) or VT-x (Intel) in the firmware settings."))
        if not facts.get("slat"):
            out.append(Finding("high", "keep.host", target, "this CPU cannot run Hyper-V (no second-level address translation)"))
    if out:
        return out
    if not facts.get("rights"):
        out.append(Finding("high", "keep.host", target, "your account may not manage Hyper-V",
                           "It must be in the Hyper-V Administrators group; setup-keep.ps1 can add it. Sign in again afterwards."))
    missing = [service_id(p) for p in PORTS if service_id(p) not in (facts.get("services") or [])]
    if missing:
        out.append(Finding("high", "keep.host", target, "Moat's Hyper-V socket services are not registered",
                           "Run deploy/hyperv/setup-keep.ps1. Missing: " + ", ".join(missing)))
    if need_mb > int(facts.get("free_mb") or 0):
        out.append(Finding("high", "keep.host", target,
                           f"not enough free memory: the VM needs {need_mb} MB and {facts.get('free_mb')} MB are free"))
    return out


# ---------------------------------------------------------------- is the VM sealed, seen from outside?

_WANT = (("generation", 2, "wrong VM generation"), ("adapters", 0, "the VM has a network adapter"),
         ("disks", 0, "the VM has a disk it can write to"),
         ("services_on", 0, "services that exchange data with the host are switched on"),
         ("com_ports", 0, "the VM has a serial port to the host"),
         ("dynamic_memory", False, "memory is shared dynamically with other VMs"),
         ("nested", False, "the VM may run VMs of its own"),
         ("checkpoints", "Disabled", "the VM can be saved, which would keep its contents"),
         ("snapshots", 0, "a saved copy of the VM exists"), ("start_action", "Nothing", "the VM starts by itself"),
         ("stop_action", "TurnOff", "the VM's memory would be saved to disk"))
# None here means Windows has no command for that device type, so it cannot have been added either.
_WANT_IF_KNOWN = (("gpus", "the VM shares the graphics card"), ("video3d", "the VM shares the graphics card"),
                  ("passthrough", "a device is passed through to the VM"), ("fibre", "the VM has a storage adapter"))


def seal_findings(report: dict, spec: Spec) -> list[Finding]:
    out = []

    def bad(message: str, got) -> None:
        out.append(Finding("high", "keep.seal", spec.name, message, f"found: {got!r}"))

    for key, want, message in _WANT:
        got = report.get(key)
        if type(got) is not type(want) or got != want:
            bad(message if key in report else f"Hyper-V did not report {key}", got)
    for key, message in _WANT_IF_KNOWN:
        if key not in report:
            bad(f"Hyper-V did not report {key}", None)
        elif report[key] is not None and report[key] != 0:
            bad(message, report[key])
    discs = report.get("discs")
    norm = lambda paths: sorted(os.path.normcase(os.path.normpath(p)) for p in paths)  # noqa: E731
    if not isinstance(discs, list) or norm(map(str, discs)) != norm(spec.discs()):
        bad("the VM's discs are not the ones Moat attached", discs)
    return out
