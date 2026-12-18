# Isolating the runner against side channels (Phase 7 item 3)

This builds on the Keep (Phase 3: `docker-compose.yml`, `wsl/`). The Keep stops a compromised
runner from reaching the host directly. This page is about the next layer: making sure the
runner does not share the *hardware* (CPU cores, GPU, caches) with things it should not learn
about. Background and sources: `docs/RESEARCH-side-channels.md`.

Nothing here is applied for you. Every change below is a manual step or a setting you add
yourself; llmguard only reports (`python -m llmguard audit`: `sidechannel.*`, `gpu.*`,
`host.wsl`). There is no helper script, so there is nothing to dry-run; if one is added later
it must print its plan and change nothing unless given `-Apply` / `--apply`, like
`deploy/wsl/setup-wsl-runner.ps1`.

## 1. Order of work

1. **Mitigations on.** `audit` should show no `high` or `medium` `sidechannel.*` finding.
   Install BIOS/UEFI and OS updates first; isolation does not replace them.
2. **Own tier.** Run the runner in the WSL2 runner VM (`deploy/wsl/`) or the hardened
   container (`deploy/docker-compose.yml`), not as a host process (`host.wsl` low finding).
3. **Own cores.** Give the tier whole physical cores that nothing sensitive uses (section 2).
4. **Own GPU.** Do not share the runner's GPU with sensitive work (section 3).
5. **Own runner per trust level.** One runner per trust level, so caches and batching are never
   shared between a trusted and an untrusted user or agent (research section 3.2).
6. **Pace the output** if anything other than this PC can see the proxy traffic:
   `python -m llmguard proxy serve --pace-ms 60` (research section 3.1).

## 2. CPU cores

Several CPU issues leak only between threads on the same physical core (SMT siblings). The
fix is to give the runner whole cores: both threads of each core it uses, and none of the
threads of the cores other work uses.

- **Find the siblings.** Linux: `cat /sys/devices/system/cpu/cpu*/topology/thread_siblings_list`.
  Windows: Task Manager, Performance, CPU shows cores vs logical processors; on most desktop
  CPUs logical processors 2n and 2n+1 share core n, but check before relying on it.
- **Docker (Linux host or Docker Desktop):** add to the runner service in
  `docker-compose.yml`, using the sibling pairs you found, for example
  `cpuset: "4-7"` for two whole cores on a CPU whose siblings are (4,5) and (6,7).
  `cpus:` only limits how much time the container gets; it does not keep it on its own cores.
- **WSL2 VM:** `processors=` in `%UserProfile%\.wslconfig` limits the count, not which cores.
  Hyper-V decides placement. Its core scheduler keeps a VM's virtual processors on whole cores;
  Microsoft documents how to check and select the scheduler type (research source [22]).
- **SMT off** (strongest, costs throughput): Linux boot parameter `nosmt`, or the BIOS/UEFI
  SMT setting. Only worth it on a machine that runs untrusted code next to secrets.
- **Linux core scheduling** is the middle ground the kernel documents (research source [28]).

## 3. GPU

- Consumer GPUs (an RTX 2060, for example) have no hardware partitioning. Isolation means:
  the runner has the GPU to itself while it handles sensitive prompts, and no untrusted
  program runs GPU code at the same time. `audit` reports other compute processes on the GPU
  (`gpu.*`).
- Keep the GPU driver current (LeftoverLocals and later GPU issues are fixed in drivers; on
  AMD the clearing mode is opt-in and needs an administrator; research section 3.3).
- Datacenter NVIDIA GPUs with MIG can give the runner its own slice of memory and compute.
- For the strongest tier, pass the whole GPU to the runner VM (VFIO with Kata, see
  `deploy/wsl/README.md`): nothing else can use it at all.

## 4. Memory and caches

- Keep the existing `mem_limit` (compose) or `memory=` (`.wslconfig`) caps: they bound how much
  of the host's memory the tier can touch, which also limits page-cache sharing.
- Do not mount host folders with secrets into the tier (Phase 3 already mounts models
  read-only and nothing else).

## 5. What this does not cover

Shared last-level cache between cores, memory bus contention and physical channels (power,
thermal, acoustic) are not removed by any of the steps above; only a separate machine removes
them. PLAN.md section 4 keeps physical channels out of scope.
