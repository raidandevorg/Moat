<!--
Category: documentation (deploy/wsl/ guide: the WSL2 / Hyper-V runner tier).
Purpose: Explains the strongest local isolation tier on Windows (a dedicated WSL2 distro for the
runner) and the Linux equivalent (Kata Containers / Cloud Hypervisor), what each defends against,
how to set it up with the dry-run scripts here, and how llmguard verifies the runner's PID lives
in the VM. Read after deploy/README.md.
Where it fits: companion to setup-wsl-runner.ps1 and run-ollama-wsl.sh; referenced from
deploy/README.md and config_audit's host.wsl finding.
Reads/writes: documentation only.
Rules and invariants: every setup step is dry-run by default; this doc never tells you to run a
destructive command without the -Apply/--apply + typed-YES gate.
Tests: none; the "Verify" section is the manual test. config_audit.parse_wsl_list is unit-tested.
Gotchas: WSL2 is a shared-kernel VM, not a separate kernel per distro; it is stronger than a bare
container on Windows but weaker than Kata/Cloud Hypervisor on Linux. Said plainly below.
-->

# deploy/wsl/: the WSL2 runner tier (Windows) + Hyper-V / Kata notes

The container tier (`deploy/docker-compose.yml`) isolates the runner with namespaces, cap-drop
and seccomp. This tier adds a **VM boundary**: on Windows the runner lives in its own WSL2 distro
(a lightweight Hyper-V VM), separate from your default distro and from the Windows host.

## What it defends against (on top of the container tier)

| Control | Defends against |
|---|---|
| Dedicated distro `llmguard-runner` (not your default) | A runner RCE reaching your normal WSL files, keys, or dev environment. |
| `interop=false`, `appendWindowsPath=false` in `/etc/wsl.conf` | A compromised runner launching Windows `.exe`s (e.g. `cmd.exe`, `powershell.exe`) through WSL interop. |
| Non-root service user inside the distro | Runner RCE landing as root in the VM. |
| Model store mounted `drvfs ... -o ro,noexec,nosuid` at `/mnt/models` | Tampering with weights/templates at runtime; executing anything from the model dir. |
| Windows Firewall rule on the `vEthernet (WSL)` adapter blocking outbound | Exfiltration / phone-home. Enforced on the **Windows side** so the VM cannot remove its own rule; an in-distro `iptables` reject is added as defence in depth. |
| VM memory/CPU caps via `.wslconfig` (see below) | A runaway runner taking the host down. |

**Honest limit:** WSL2 distros share one kernel (the WSL2 kernel). This is a real VM boundary and
much stronger than a bare process on Windows, but a kernel 0-day is not contained the way a
separate-kernel VM (Kata, Cloud Hypervisor, a full Hyper-V guest) would contain it. For
threat models that need that, use the Linux Kata/Cloud Hypervisor option below on a Linux host.

## Set it up (dry-run first, always)

Prereqs: WSL installed once by you (`wsl --install`), and a minimal rootfs tarball (Ubuntu or
Alpine) downloaded yourself so the step stays offline and auditable.

```powershell
# 1. See the plan (changes nothing):
.\deploy\wsl\setup-wsl-runner.ps1 -RootfsTar C:\path\rootfs.tar -ModelStore C:\models

# 2. Apply it (asks for YES): imports the distro, writes /etc/wsl.conf, creates the service
#    user, mounts C:\models read-only at /mnt/models, adds the firewall rules.
.\deploy\wsl\setup-wsl-runner.ps1 -RootfsTar C:\path\rootfs.tar -ModelStore C:\models -Apply
```

Cap the VM's resources in `%USERPROFILE%\.wslconfig` (applies to all WSL2 VMs):

```
[wsl2]
memory=12GB
processors=4
swap=0
```

Start the runner inside the distro, then point llmguard's proxy at it from Windows:

```powershell
wsl -d llmguard-runner -u ollama -- sh deploy/wsl/run-ollama-wsl.sh --models /mnt/models --apply
python -m llmguard proxy serve --upstream http://127.0.0.1:11434
```

(Install Ollama inside the distro once, as the service user, before the first start.)

## Verify the runner really lives in the VM

```
python -m llmguard audit
```

`config_audit`'s `host.wsl` check reports where the runner PID lives:

- **Good:** it finds the `llmguard-runner` distro and does **not** find a native `ollama.exe` /
  `llama-server.exe` on the Windows host → the runner is in the VM.
- **Advisory (`low`) `host.wsl`:** a native `ollama.exe`/`llama-server.exe` is running on the host
  as well → you are still exposing the host-side runner; stop it (quit Ollama in the tray and
  disable "Start at login") so only the distro serves.

The check is informational: it never blocks startup (that is the container-escape preflight's job).

## Revert

```powershell
wsl --terminate llmguard-runner
wsl --unregister llmguard-runner          # deletes the distro and its disk
Remove-NetFirewallRule -DisplayName 'llmguard-wsl-runner *'
```

## Linux: Kata Containers / Cloud Hypervisor

On Linux, get a separate-kernel VM boundary by running the same `docker-compose.yml` under a VM
runtime instead of the default `runc`:

```yaml
# docker-compose.yml, per-service, with Kata installed and registered as a runtime:
services:
  ollama:
    runtime: kata            # or kata-clh for the Cloud Hypervisor VMM
```

or at the CLI: `docker run --runtime=kata-clh ...`. Each container then gets its own kernel in a
microVM. For GPU passthrough into the microVM you need **VFIO**: bind the GPU to `vfio-pci` on the
host (`driverctl set-override <pci-id> vfio-pci`), confirm the IOMMU group is clean, and pass the
device to Kata (`[hypervisor] ... cold_plug_vfio`/`hot_plug_vfio = "root-port"` in the Kata config,
plus `--device /dev/vfio/<group>`). VFIO gives the microVM exclusive access to the GPU, which also
satisfies the GPU-hygiene goal (no other process shares the device). Keep `cap_drop: ALL`, the
seccomp profile, read-only model mount and `internal: true` network from the container tier — the
VM runtime is added isolation, not a replacement for them.
