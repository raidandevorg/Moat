<!--
Category: documentation (deploy/ guide: how deploy/seccomp-ollama.json was derived).
Purpose: Records why the seccomp allowlist for the Ollama container looks the way it does, so a
future maintainer can trust it, regenerate it, or tighten it further. Explains the base, what was
removed and why, and the exact strace procedure to shrink it to only the syscalls your build uses.
Where it fits: companion to deploy/seccomp-ollama.json, referenced from docker-compose.yml and
deploy/README.md. Read before editing the profile.
Reads/writes: documentation only.
Rules and invariants: the profile must stay an allowlist (defaultAction SCMP_ACT_ERRNO), never
unconfined; every tightening step must be verified with a real pull + chat before shipping.
Tests: none; the "Verify" steps are the manual test.
Gotchas: syscall sets differ by glibc/musl, kernel and GPU driver; a profile that works on one
host can ERRNO a syscall on another, so widen from the base rather than from an empty list.
-->

# How `seccomp-ollama.json` was derived

`seccomp-ollama.json` is a **syscall allowlist**: `defaultAction` is `SCMP_ACT_ERRNO`, so any
syscall not listed returns `EPERM` instead of running. It is **not** `unconfined`. Passing
`seccomp=unconfined` (what many GPU/LLM compose files do "to make CUDA work") removes the single
most valuable container boundary; `config_audit` flags that as a `high` `container.seccomp` finding
and `escapecheck.py` tests that it is not in force.

## Base

The list is the **moby (Docker Engine) default seccomp profile**, which is itself a vetted
allowlist of ~300 syscalls that a normal containerised workload needs. That profile is the right
starting point because it already `ERRNO`s the dangerous syscalls for an unprivileged container and
has been exercised by the whole Docker ecosystem. llmguard copies its allow-list and then removes
groups the Ollama runner never needs, so the result is strictly tighter than the default.

## Removed relative to the Docker default

These groups are **left out entirely** (they fall through to the `ERRNO` default), because a
model runner never legitimately needs them and each is a known escape or tampering primitive:

| Removed | Why |
|---|---|
| `ptrace`, `process_vm_readv/writev` | Reading/writing another process's memory; debugging escapes. |
| `mount`, `umount2`, `pivot_root`, `chroot`, `move_mount`, `open_tree`, `fsopen/fsconfig/fsmount` | Remounting the rootfs or host paths; classic container breakout. |
| `init_module`, `finit_module`, `delete_module`, `create_module`, `query_module` | Loading kernel modules = instant host root. |
| `bpf` | Loading eBPF programs; kernel-level persistence/escape. |
| `kexec_load`, `kexec_file_load`, `reboot` | Replacing the running kernel / rebooting the host. |
| `perf_event_open` | Side channels and info leaks across tenants. |
| `swapon`, `swapoff`, `acct`, `nfsservctl`, `vm86*`, `sysfs` | Host-wide state no runner touches. |
| `settimeofday`, `clock_settime`, `clock_adjtime`, `adjtimex` | Changing the host clock. |
| `add_key`, `request_key`, `keyctl` | Kernel keyring access. |
| `setns`, `unshare` | Joining/creating namespaces. |
| `clone3` | `ERRNO`'d to `ENOSYS` so glibc falls back to filtered `clone`. |

`clone` itself is allowed but **arg-filtered** (index-0 mask `0x7E020000`) so it cannot create new
namespaces (`CLONE_NEWNS/NEWUSER/NEWPID/NEWNET/...`), mirroring the Docker default. With
`cap_drop: ALL` those flags already require a capability the container lacks; the filter is defence
in depth.

GPU note: NVIDIA/ROCm user-space talks to the driver through `ioctl` and `mmap`, both allowed, so
this profile runs CUDA without `seccomp=unconfined`. If a future driver needs a syscall that gets
`ERRNO`'d, add *that one syscall* to the allow group — never switch to unconfined.

## Referenced from compose

```yaml
security_opt:
  - no-new-privileges:true
  - seccomp=./seccomp-ollama.json   # path is relative to the compose file's directory
```

## Verify it still lets Ollama run (and is not unconfined)

```
# 1. Pull a model with the writable/egress override, serve hardened with this profile:
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.pull.yml up -d
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.pull.yml exec ollama ollama pull llama3.2
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.pull.yml down
docker compose -f deploy/docker-compose.yml up -d
# 2. A chat completes (profile is wide enough):
curl -s http://127.0.0.1:11434/api/generate -d '{"model":"llama3.2","prompt":"hi","stream":false}' | head
# 3. The profile is actually applied and is NOT unconfined:
docker inspect llmguard-ollama --format '{{.HostConfig.SecurityOpt}}'   # shows seccomp=... profile
python -m llmguard audit            # no container.seccomp high finding
```

## Tightening further (optional)

To shrink the allowlist to only what *your* build uses, record a clean run and keep just those
syscalls:

```
# run once under audit (not enforcing) to log every syscall, then build the minimal set:
docker run --rm --security-opt seccomp=unconfined --cap-add SYS_PTRACE \
  --entrypoint strace ollama/ollama:0.40.3 -f -qq -e trace=all -o /tmp/ollama.strace \
  sh -c 'ollama serve & sleep 20; ollama run llama3.2 "hi"'
# the syscalls named in /tmp/ollama.strace are the floor; never go below the glibc/runtime set.
```

Always widen from the moby base rather than from an empty list: a missing syscall is a silent
`EPERM` that can look like a model bug.
