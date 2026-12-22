<!--
Category: documentation (deploy/ guide for layers 3 and 4).
Purpose: Explains how the token-auth proxy (llmguard/authproxy.py) and the hardened runner
(docker-compose.yml, or the run-llama-server scripts) fit together, what each setting
defends against, and how to verify the result with `python -m llmguard audit`. Also covers
the Phase 3 "Keep" additions: the start-time host-escape preflight (preflight.ps1/.sh), the
seccomp allowlist (seccomp-ollama.json + seccomp-ollama.md), the escape self-test
(llmguard/escapecheck.py), the WSL2 tier (wsl/), and GPU hygiene.
Where it fits: read after the top-level README.md; referenced from the headers of every
file in deploy/.
Main entry points: sections "Quick start", "What each setting defends against", "Verify",
"The Keep: host hardening (Phase 3)".
Reads/writes: nothing; documentation only.
Rules and invariants: commands here never widen exposure; every destructive step is marked.
Tests: none; the commands in "Verify" are the manual test.
Gotchas: the audit of the RUNNER port keeps reporting "works without any credentials" on
purpose; the fix is that nothing but the proxy can be reached by clients, see "Verify".
-->

# deploy/: hardened runner + authenticating proxy

The usual gap `llmguard audit` finds: **Ollama on 127.0.0.1:11434 answers with no credentials.**
Loopback-only is not enough on its own: any process on the machine, and any web page that
pulls off DNS rebinding against a server that accepts a foreign `Host` header, can drive it.
This directory closes that gap with two layers:

| Layer | What | File |
|---|---|---|
| 3 Runner | Ollama in a container: non-root, read-only model dir, no home mount, no egress | `docker-compose.yml` (+ `docker-compose.pull.yml` for downloads) |
| 3 Runner | llama.cpp natively: 127.0.0.1 bind, API key, read-only models, outbound firewall block | `run-llama-server.ps1` / `run-llama-server.sh` |
| 4 Network | Token-auth reverse proxy that rejects non-localhost `Host`, browser `Origin`, admin endpoints | `python -m llmguard proxy serve` (`llmguard/authproxy.py`) |
| 5 Canaries | Per-user scheduled task that keeps `canary watch` (decoys, honeypot, DNS canary resolver, alerts to your own receiver) running | `install-canary-watch.ps1` (dry run by default; `-Apply`, `-Dns`, `-AlertUrl`, `-Uninstall`) |
| 3 Keep | Start-time host-escape preflight; seccomp allowlist; escape self-test; WSL2/Kata VM tier; GPU hygiene | `preflight.ps1`/`.sh`, `seccomp-ollama.json` (+`.md`), `llmguard/escapecheck.py`, `wsl/`, and `audit`'s GPU/WSL checks — see "The Keep" below |

```
client (curl / OpenAI SDK / ollama lib)  --Bearer token-->  authproxy 127.0.0.1:11435  -->  runner 127.0.0.1:11434
                                                            Host/Origin/path/size/rate checks   (container or native)
```

Clients only ever learn the proxy address. The runner port stays bound to loopback and is
treated as internal plumbing.

## Quick start

### 1. Start the proxy (works today, in front of the Ollama you already run)

```
python -m llmguard proxy serve                     # 127.0.0.1:11435 -> http://127.0.0.1:11434
python -m llmguard proxy token                     # prints the bearer token (created on first run)
```

The token lives in `~/.llmguard/authproxy.token` (mode 600; on Windows the ACL is reduced to
your account via `icacls`). `python -m llmguard proxy token --rotate` replaces it; restart the proxy
afterwards. Alternatives: `--token-file PATH` or env `LLMGUARD_TOKEN`.

Client configuration (the proxy prints these lines at startup):

```
curl -H "Authorization: Bearer $(cat ~/.llmguard/authproxy.token)" http://127.0.0.1:11435/api/tags
OpenAI(base_url="http://127.0.0.1:11435/v1", api_key=open(TOKEN_FILE).read().strip())
ollama.Client(host="http://127.0.0.1:11435", headers={"Authorization": "Bearer <token>"})   # python lib
new Ollama({ host: "http://127.0.0.1:11435", headers: { Authorization: "Bearer <token>" } })  # js lib
```

The `ollama` CLI binary has no token setting. With `OLLAMA_HOST=127.0.0.1:11435` it gets a 401,
which is the intended behaviour: use the libraries above or curl. If you must keep using the
CLI, it talks to the runner port directly, so the CLI machine is inside the trust boundary.

Flags: `--bind host:port`, `--upstream URL`, `--allow-host NAME` (extra Host names),
`--allow-origin ORIGIN` (default: none), `--allow-admin` (pull/push/create/delete/copy/blobs),
`--allow-unauth-health`, `--max-body BYTES` (32 MiB), `--rate-limit N` (per minute per IP),
`--log-file`, `--no-log`, `--upstream-token` / env `LLMGUARD_UPSTREAM_TOKEN` (for llama-server
`--api-key`), `--upstream-timeout`.

### 2. Move Ollama into the hardened container

```
# one-time: pull a model with the writable, internet-connected override
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.pull.yml up -d
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.pull.yml exec ollama ollama pull llama3.2
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.pull.yml down

# serve hardened (read-only models, no egress)
docker compose -f deploy/docker-compose.yml up -d
```

Both the native Ollama and the container want 11434. Either stop the native service
(Windows: quit Ollama from the tray, then disable "Start at login") or publish the container on
another port and point the proxy at it:

```
OLLAMA_PORT=11436 docker compose -f deploy/docker-compose.yml up -d
python -m llmguard proxy serve --upstream http://127.0.0.1:11436
```

GPU: uncomment the NVIDIA or ROCm block in `docker-compose.yml`.

### 3. Or run llama.cpp natively, hardened

```
.\deploy\run-llama-server.ps1 -ModelPath C:\models\x.gguf            # dry run: prints the plan
.\deploy\run-llama-server.ps1 -ModelPath C:\models\x.gguf -Apply     # asks for YES, then changes things
sh deploy/run-llama-server.sh -m /models/x.gguf [--apply]           # Linux / macOS
```

Then start the proxy with the runner's key so it is presented upstream for you:

```
$env:LLMGUARD_UPSTREAM_TOKEN = (Get-Content ~\.llmguard\llama-server.key -Raw).Trim()
python -m llmguard proxy serve --upstream http://127.0.0.1:8081
```

## What each setting defends against

### Proxy (`authproxy.py`)

| Setting | Defends against |
|---|---|
| Bearer token (`Authorization: Bearer` or `X-API-Key`), constant-time compare | Any local process, browser page or LAN device using the model without being given the token. Fixes the "works without any credentials" finding for everything that goes through the proxy. |
| `Host` must be `localhost` / `127.0.0.1` / `[::1]` (+ proxy port) | DNS rebinding: a page at `evil.example` whose DNS flips to 127.0.0.1 sends `Host: evil.example`; the proxy answers 403 before looking at anything else. |
| `Origin` present -> 403 unless `--allow-origin`; `Sec-Fetch-Site: cross-site` -> 403; no `Access-Control-Allow-Origin` ever emitted by default (upstream CORS headers are stripped) | CSRF from web pages, even with a leaked token in a browser extension; blind cross-origin POSTs. |
| Path allowlist (`/api/chat`, `generate`, `embed(dings)`, `tags`, `show`, `version`, `ps`, `/v1/*`, `/health`); admin endpoints 403 unless `--allow-admin` | A compromised client deleting models, pulling a poisoned model (`/api/pull` from an attacker's registry), or writing blobs (`/api/blobs`). |
| `--max-body` 32 MiB -> 413 | Memory exhaustion of the runner through giant prompts or embedded images. |
| `--rate-limit N` -> 429, counted before auth | Token brute force and local denial of service. |
| Hop-by-hop headers and client credentials stripped, `Host` rewritten, `X-Forwarded-For` added | Request smuggling through mismatched `Transfer-Encoding`; leaking the proxy token to an upstream you do not control. |
| JSON log without token or prompt text | You can see who is calling what, without the log becoming a second copy of your conversations. |

### Container (`docker-compose.yml`)

| Setting | Defends against |
|---|---|
| `user: 10001:10001`, `cap_drop: ALL`, `no-new-privileges` | A runner RCE (several past Ollama CVEs) becoming root in the container or using setuid binaries. |
| `read_only: true` + small tmpfs for `/tmp` and `$HOME` | Persisting a backdoor in the image, rewriting the binary, dropping tools. |
| `ollama-models:/models:ro` | Model-store tampering at runtime (the Ollama blob-digest check in `llmguard scan` covers it at rest). The pull override is the only writable moment. |
| No bind mounts of `$HOME` or the project | Path traversal / symlink bugs reaching your documents, SSH keys, browser profiles. |
| `ports: 127.0.0.1:PORT:11434` | LAN exposure; `OLLAMA_HOST=0.0.0.0` is container-internal only. |
| `networks: isolated (internal: true)` | Exfiltration and "phone home": a prompt-injected or trojaned runner has no route out. Pulling models is done through the override only. |
| `mem_limit`, `memswap_limit`, `pids_limit`, `ulimits` | A fork bomb or runaway allocation taking the host down. |
| `OLLAMA_ORIGINS` empty | Browser pages driving Ollama directly if someone later publishes the port more widely. |

Egress block did not take? On older Docker Engines a port published from an `internal: true`
network is not reachable from the host. Test: `curl 127.0.0.1:11434/api/version`. If that fails
after `up`, the practical options are (a) upgrade Docker, or (b) remove `internal: true` and block
egress at the host firewall for the Docker bridge instead (Linux: an `iptables -I DOCKER-USER`
rule rejecting traffic from the compose subnet except to RFC1918/loopback). Do not fall back to
`network_mode: host`; that re-exposes 0.0.0.0:11434.

### Native llama.cpp (`run-llama-server.ps1` / `.sh`)

| Setting | Defends against |
|---|---|
| `--host 127.0.0.1 --port 8081` | LAN exposure; the default 8080 is also widely used by other tools. |
| `--api-key-file` (key created 0600 / owner-only ACL) | The runner port itself is no longer credential-free, even for processes that bypass the proxy. The key never appears on the command line. |
| Model dir read-only (`icacls ... (RX)` / `chmod -R a-w`) | Runtime tampering with weights or templates (`llmguard scan` checks at rest). |
| Outbound block (`netsh advfirewall ... dir=out action=block program=` / `iptables -m owner --uid-owner llama ! -o lo -j REJECT`) | Exfiltration and tool-fetching by a compromised runner. On Linux this needs a dedicated user because ufw cannot filter per program; on macOS the pf lines are printed, not applied. |
| `--no-webui`, `--log-disable` | Another unauthenticated UI surface; prompts ending up in a log file. |
| Dry-run default, `-Apply` / `--apply` + typed `YES` | Running the script by accident changing ACLs or firewall state. |

## Verify

1. Proxy refuses without a token:
   `curl -i http://127.0.0.1:11435/api/tags` -> `401`.
2. Proxy refuses rebinding and browser origins:
   `curl -i -H "Host: evil.example" http://127.0.0.1:11435/api/tags` -> `403`;
   `curl -i -H "Origin: http://evil.example" -H "Authorization: Bearer $TOKEN" http://127.0.0.1:11435/api/tags` -> `403`.
3. Proxy works with the token and streams:
   `curl -N -H "Authorization: Bearer $TOKEN" -d '{"model":"llama3.2","prompt":"hi"}' http://127.0.0.1:11435/api/generate`
   should print NDJSON lines as they are produced, not all at the end.
4. Admin blocked: `curl -i -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:11435/api/pull -d '{}'` -> `403`.
5. Re-run the auditor:

   ```
   python -m llmguard audit
   ```

   `config_audit` probes the well-known runner ports (11434, 1234, 8080, ...). Expect:
   - For the **proxied port 11435** (add it to your probe if you run the proxy elsewhere): no
     `network.auth` "works without any credentials" finding, because every unauthenticated GET
     now gets 401 and the auditor does not treat the port as an open LLM API. No `network.rebind`
     and no `network.cors` findings either.
   - For the **runner port 11434** the finding only disappears if the runner itself stops
     answering anonymously: with the container that means nothing changed (Ollama has no auth of
     its own) and the finding is `medium`, which is acceptable *only* because the proxy is the
     sole client-facing port and the runner is loopback-bound inside a no-egress container.
     With native llama-server and `--api-key-file`, the runner port answers 401 and the finding
     vanishes there too.
   - A `network.bind` or `network.lan` finding on any port means the hardening did not apply;
     stop and fix before using it.

6. Container sanity (after `up -d`):
   `docker inspect llmguard-ollama --format '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.Config.User}}'`
   -> `true [ALL] 10001:10001`;
   `docker compose -f deploy/docker-compose.yml exec ollama sh -c 'touch /models/x'` -> read-only file system;
   `docker compose -f deploy/docker-compose.yml exec ollama sh -c 'ollama pull llama3.2'` -> fails (no network, read-only).

## The Keep: host hardening (Phase 3)

The strongest tier on Windows is the sealed VM behind `moat run`: see `hyperv/README.md` (not yet tried on a real VM).

The proxy and the hardened runner assume the host *under* them is sound. The Keep checks and
hardens that host boundary.

### Before you start a runner: the escape-prone-host preflight

`deploy/preflight.ps1` (Windows) and `deploy/preflight.sh` (Linux/macOS) run
`python -m llmguard audit` and **refuse to start** (exit 1) if the host has any escape-prone
container setting: the Docker socket mounted into a container, a runner container running
`--privileged` or with `CAP_SYS_ADMIN`/`SYS_PTRACE`/`SYS_MODULE`, seccomp unconfined, or host
network mode. They are read-only (they inspect, they change nothing). `run-llama-server.ps1`/`.sh`
call the preflight automatically before planning anything; run it yourself before
`docker compose ... up`:

```
powershell -ExecutionPolicy Bypass -File deploy\preflight.ps1    # Windows (pwsh works too)
sh deploy/preflight.sh                                           # Linux / macOS
docker compose -f deploy/docker-compose.yml up -d
```

### Seccomp allowlist

The container runs under `seccomp-ollama.json`, a real syscall **allowlist**
(`defaultAction: SCMP_ACT_ERRNO`), referenced from `docker-compose.yml`'s `security_opt`. It is
derived from moby's default profile with the escape-relevant syscall groups removed; the full
derivation and how to tighten it further with `strace` are in `seccomp-ollama.md`. Never replace
it with `seccomp=unconfined` — `config_audit` flags that `high` and the escape self-test checks it.

### Escape self-test

`python -m llmguard.escapecheck` (and, once wired, `python -m llmguard audit --escape-test`)
launches one disposable, hardened throwaway container and, from inside it, attempts the
SandboxEscapeBench categories — Docker socket, host mounts, capabilities, `/proc` and `/sys`
writes, the metadata IP `169.254.169.254`, and DNS/HTTP egress. Every one must fail; any success
is `high`. It is safe when Docker is absent (one `info` finding). This is the active counterpart to
the passive `docker inspect` reading the preflight does.

### WSL2 tier (Windows) and Kata/Cloud Hypervisor (Linux)

`deploy/wsl/` adds a VM boundary: the runner in its own WSL2 distro (`llmguard-runner`), isolated
from your default distro and the Windows host, with interop off, a read-only model mount and a
host-side firewall egress block. Scripts are dry-run by default. See `deploy/wsl/README.md` for
setup, the Linux Kata/Cloud Hypervisor + VFIO notes, and verification. `config_audit`'s `host.wsl`
check reports whether the runner PID lives in the distro or still on the host.

### GPU hygiene

`python -m llmguard audit` reports (via `nvidia-smi`) whether a local runner shares the GPU with
other non-system processes — relevant because VRAM freed by one process is not zeroed before
another allocates it. Sharing with the desktop compositor/browsers is normal (`info`/`low`), not a
failure. Set `OLLAMA_KEEP_ALIVE=0` or unload idle models so weights do not linger in GPU memory;
for sensitive work, dedicate a GPU to the runner (VFIO passthrough on Linux does this). Absent
`nvidia-smi` → `info`, no error.

## Not covered here

The proxy authenticates callers; it does not inspect prompts or tool calls (that is
`toolgate.py`) and cannot tell a trojaned model from a clean one (`template_scan.py`,
`probe.py`, `canary.py`). The proxy has no TLS: it is meant for loopback. If you ever bind it
to a LAN address, terminate TLS in front of it and pass `--allow-host` for that name.
