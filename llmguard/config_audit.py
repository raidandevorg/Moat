"""
Category: library module (auditor, layers 3-4 of the local-LLM defence plan).

Purpose: Checks how local LLM runners (Ollama, llama.cpp server, LM Studio, vLLM,
koboldcpp, text-generation-webui) are exposed on this machine: which address each port is
bound to, whether it answers from the LAN IP, whether it needs auth, whether it accepts a
foreign Host header (DNS rebinding) or a foreign Origin (any website can drive it), whether
OLLAMA_HOST / OLLAMA_ORIGINS are loose, and whether the runner version is below the last
known-vulnerable release. Phase 3 (the Keep) adds host/container-boundary inspection: it
parses `docker inspect` for escape-prone settings on running containers (the Docker socket
mounted in, --privileged, dangerous capabilities, seccomp or AppArmor off, host network or process list, a whole
disk / home / system folder mounted, raw disk devices),
reports whether a local runner shares the GPU with other processes (nvidia-smi), and reports
where the runner's PID lives relative to a dedicated WSL2 runner VM on Windows.
Phase 7 adds a read-only CPU side-channel mitigation report (sidechannel.*): on Linux the
kernel's /sys/devices/system/cpu/vulnerabilities table, SMT control and boot parameters that
switch mitigations off; on Windows the FeatureSettingsOverride registry values and the status
Windows reports through NtQuerySystemInformation; on macOS an info note.

Where it fits: called by __main__.py ("audit" / "all"). Uses findings.py. Talks only to
this machine, plus api.github.com when --online is passed. deploy/preflight.(ps1|sh) call
`python -m llmguard audit` and refuse to start a runner when any container.* finding is high.

Main entry points:
- audit(online=False) -> list[Finding]: run every check.
- parse_listeners(netstat_text) -> list[(addr, port)]: pure parser, unit-tested.
- check_env(env) -> list[Finding]: pure, unit-tested.
- parse_docker_inspect(containers) -> list[Finding]: pure; classifies one `docker inspect`
  JSON array. docker_findings(runner=None) runs docker and feeds it (info if docker absent).
- parse_gpu_apps(csv) / classify_gpu(apps): pure; gpu_findings(runner=None) runs nvidia-smi.
- parse_tasklist / parse_wsl_list: pure; wsl_runner_findings(...) reports runner location.
- version_lt(a, b) -> bool.
- sidechannel_findings(platform=None, reader=None): Phase 7 mitigation report (reader is
  injectable for tests). Pure classifiers: classify_linux_vulns(entries),
  classify_linux_smt(text), classify_linux_cmdline(text), classify_windows_override(override,
  mask), classify_windows_runtime(spec_flags, kva_flags). audit(sidechannel=False) skips it.
- RUNNERS: port -> runner name; MIN_SAFE: minimum versions with the CVEs behind them.

Reads/writes: runs `netstat -an` (or `ss -ltn`), `llama-server --version`, and (Phase 3)
`docker ps`/`docker inspect`, `nvidia-smi --query-compute-apps`, `tasklist`/`ps` and
`wsl -l -v` (all read-only). Reads env vars and, on Windows, HKCU/HKLM Environment registry
keys. Phase 7 reads (never writes) /sys/devices/system/cpu/vulnerabilities/*,
/sys/devices/system/cpu/smt/control, /proc/cmdline and /proc/cpuinfo on Linux; on Windows the
HKLM Memory Management FeatureSettingsOverride(/Mask) values, the CPU name key and two
NtQuerySystemInformation flag words (classes 201 and 196, via ctypes); `sysctl -n` on macOS.
Sends HTTP GETs to 127.0.0.1 and this host's LAN IP on the runner ports. With --online,
GETs GitHub's "latest release" endpoint (no user data sent). Writes nothing; starts nothing.

Rules and invariants: read-only. Never sends a prompt or pulls a model; only GETs
/api/version, /api/tags, /v1/models, /health. Never starts, stops or changes a container,
VM or firewall rule. Every network call has a 2 s timeout; every subprocess a short timeout.
Missing docker / nvidia-smi / wsl is an `info` finding, never a crash. The side-channel
report never changes a mitigation setting (that needs an administrator and a reboot) and never
raises: a failing reader degrades to info findings.

Tests: tests/test_llmguard.py covers parse_listeners, check_env, version_lt and the HTTP
checks. tests/test_keep.py covers parse_docker_inspect, parse_gpu_apps/classify_gpu,
parse_tasklist/parse_wsl_list and the absent-tool paths with faked subprocess output; tests/test_bench.py covers the
mount, device, AppArmor and process-list checks.
tests/test_sidechannel.py covers every side-channel classifier and the platform dispatch with
fake readers, plus one live read-only call. Not tested: registry reads, real runners, real
docker/nvidia-smi/wsl, --online, the real Linux /sys and macOS readers.

Gotchas:
- MIN_SAFE is a hand-kept table (Ollama and llama.cpp floors reviewed 2026-12-17); it is a floor, not a CVE feed. Use
  --online to also compare against the latest release.
- The LAN-IP probe runs from this machine, so a host firewall that allows loopback-to-self
  may differ from what another device sees. Treat "not reachable" as a hint, not proof.
- Port 8080 is shared by llama.cpp and LocalAI and many non-LLM apps; results there are
  labelled "llama.cpp / other" and only flagged if it answers like an LLM API.
- The GPU always hosts the display compositor and browsers on a desktop; sharing the GPU
  with those is normal and reported `low`/`info`, not `high`. The escape self-test
  (escapecheck.py) is the active counterpart to this module's passive container inspection.
- The NtQuerySystemInformation flag bits follow Microsoft's SpeculationControl module
  (KB4074629); only the bits listed near WIN_OVERRIDE_OFF are decoded. When in doubt, compare
  with Get-SpeculationControlSettings. A Windows default (SSBD off system-wide) is reported
  `low`, not as a fault. AMD CPUs do not need KVA shadowing, so "not required" is normal there.
- A Linux "Vulnerable" line is `medium`, not `high`: whether it matters depends on what else
  runs on the machine. `mitigations=off` on the kernel command line is `high`.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import urllib.request

from .findings import Finding

RUNNERS = {
    11434: "Ollama",
    1234: "LM Studio",
    8080: "llama.cpp server / other",
    8000: "vLLM / other",
    5001: "koboldcpp",
    7860: "text-generation-webui",
    5000: "text-generation-webui API",
}

# Minimum version with no CVE known to the author (2026-12). Raise these as advisories land.
MIN_SAFE = {
    # CVE-2024-37032 (<0.1.34), CVE-2024-39719..39722 (<0.1.47), CVE-2024-45436,
    # CVE-2025-0312/0315/0317 (<=0.3.14), CVE-2025-1975 (<=0.5.11),
    # CVE-2026-103663 /api/pull path traversal to code execution (0.14.3 up to 0.35.0)
    "Ollama": ("0.35.0", "ollama/ollama"),
    # CVE-2024-42477..42479 RPC (<b3561), CVE-2025-49847 (<b5662), CVE-2025-52566 (<b5721),
    # CVE-2026-34159 RPC (<b8492), CVE-2026-118375 RPC over RDMA (b8841 up to b11865)
    "llama.cpp": ("11865", "ggml-org/llama.cpp"),
}

PROBE_PATHS = ("/api/version", "/api/tags", "/v1/models", "/health")
FOREIGN_HOST = "llmguard-rebind-test.example"
FOREIGN_ORIGIN = "http://llmguard-evil-origin.example"


# ---------------------------------------------------------------- helpers

def version_lt(a: str, b: str) -> bool:
    def parts(v: str) -> list[int]:
        return [int(x) for x in re.findall(r"\d+", v)] or [0]
    pa, pb = parts(a), parts(b)
    n = max(len(pa), len(pb))
    return pa + [0] * (n - len(pa)) < pb + [0] * (n - len(pb))


def _is_loopback(addr: str) -> bool:
    a = addr.strip("[]").lower()
    return a.startswith("127.") or a in ("::1", "localhost", "::ffff:127.0.0.1")


def _is_wildcard(addr: str) -> bool:
    return addr.strip("[]") in ("0.0.0.0", "::", "*", "")


_ADDR_PORT = re.compile(r"^(\[?[0-9a-fA-F:.*%\w]*\]?)[:.](\d{1,5})$")


def parse_listeners(text: str) -> list[tuple[str, int]]:
    """Pull (local address, port) of listening TCP sockets out of netstat/ss output."""
    out = []
    for line in text.splitlines():
        if "LISTEN" not in line.upper():
            continue
        toks = line.split()
        if toks and toks[0].lower().startswith("udp"):
            continue
        for tok in toks:
            m = _ADDR_PORT.match(tok)
            if not m or not re.search(r"[\d*:]", m.group(1) or "*"):
                continue
            out.append((m.group(1) or "*", int(m.group(2))))
            break
    return out


def _listeners() -> list[tuple[str, int]]:
    for cmd in (["netstat", "-an"], ["ss", "-ltn"]):
        if shutil.which(cmd[0]):
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
                return parse_listeners(res.stdout)
            except (OSError, subprocess.SubprocessError):
                continue
    return []


def _lan_ip() -> str | None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # TEST-NET address; UDP connect sends no packet
        ip = s.getsockname()[0]
        return None if ip.startswith("127.") else ip
    except OSError:
        return None
    finally:
        s.close()


def _get(host: str, port: int, path: str, headers: dict | None = None):
    """Return (status, headers dict lowercased, body text[:4000]) or None if no connection."""
    try:
        conn = http.client.HTTPConnection(host, port, timeout=2)
        conn.request("GET", path, headers=headers or {})
        r = conn.getresponse()
        body = r.read(4000).decode("utf-8", errors="replace")
        hdrs = {k.lower(): v for k, v in r.getheaders()}
        conn.close()
        return r.status, hdrs, body
    except (OSError, http.client.HTTPException):
        return None


def _port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=1.5):
            return True
    except OSError:
        return False


# ---------------------------------------------------------------- env

def _registry_env() -> dict[str, str]:
    if os.name != "nt":
        return {}
    import winreg
    found = {}
    for hive, sub in ((winreg.HKEY_CURRENT_USER, r"Environment"),
                      (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")):
        try:
            with winreg.OpenKey(hive, sub) as k:
                for name in ("OLLAMA_HOST", "OLLAMA_ORIGINS"):
                    try:
                        found.setdefault(name, str(winreg.QueryValueEx(k, name)[0]))
                    except OSError:
                        pass
        except OSError:
            pass
    return found


def check_env(env: dict[str, str]) -> list[Finding]:
    out = []
    host = env.get("OLLAMA_HOST", "").strip()
    if host:
        h = re.sub(r"^\w+://", "", host)
        addr = h.rsplit(":", 1)[0] if h.count(":") == 1 or h.startswith("[") else h
        if _is_wildcard(addr) or addr == "":
            out.append(Finding("high", "env", "OLLAMA_HOST", f"OLLAMA_HOST={host} binds Ollama to every interface",
                               "Set it to 127.0.0.1:11434 and put an authenticating reverse proxy in front if you need remote access."))
        elif not _is_loopback(addr):
            out.append(Finding("medium", "env", "OLLAMA_HOST", f"OLLAMA_HOST={host} binds Ollama to a non-loopback address"))
    origins = env.get("OLLAMA_ORIGINS", "").strip()
    if origins:
        items = [o.strip() for o in origins.split(",") if o.strip()]
        if any("*" in o for o in items):
            out.append(Finding("high", "env", "OLLAMA_ORIGINS",
                               f"OLLAMA_ORIGINS={origins} lets web pages call your Ollama from your browser"))
        else:
            others = [o for o in items if not re.match(r"^\w+://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$", o)]
            if others:
                out.append(Finding("low", "env", "OLLAMA_ORIGINS", "extra browser origins allowed", ", ".join(others)))
    return out


# ---------------------------------------------------------------- runner checks

def _latest_release(repo: str) -> str | None:
    try:
        req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest",
                                     headers={"Accept": "application/vnd.github+json", "User-Agent": "llmguard"})
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.load(r).get("tag_name")
    except Exception:
        return None


def _version_findings(runner: str, version: str | None, target: str, online: bool) -> list[Finding]:
    if not version:
        return [Finding("info", "runner.version", target, f"could not read {runner} version; check it is current")]
    out = []
    floor, repo = MIN_SAFE[runner]
    if version_lt(version, floor):
        out.append(Finding("high", "runner.version", target,
                           f"{runner} {version} is older than {floor}, below which public CVEs exist. Update it."))
    else:
        out.append(Finding("info", "runner.version", target, f"{runner} {version} (>= known-vulnerable floor {floor})"))
    if online:
        latest = _latest_release(repo)
        if latest and version_lt(version, latest):
            out.append(Finding("low", "runner.version", target, f"{runner} {version} is behind latest release {latest}"))
    return out


def _llama_cpp_build() -> str | None:
    exe = shutil.which("llama-server") or shutil.which("llama-server.exe")
    if not exe:
        return None
    try:
        res = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"version:\s*(\d+)", res.stdout + res.stderr)
    return m.group(1) if m else None


def check_http(port: int, name: str, bound: list[str], lan_ip: str | None, online: bool,
               host: str = "127.0.0.1") -> list[Finding]:
    target = f"{name} on port {port}"
    out: list[Finding] = []

    hits = {}
    for path in PROBE_PATHS:
        r = _get(host, port, path)
        if r and r[0] == 200:
            hits[path] = r
    if not hits:
        if _port_open(host, port):
            out.append(Finding("info", "runner.http", target, "port open but no known LLM API answered"))
        return out
    is_llm = any(p in hits for p in ("/api/tags", "/v1/models", "/api/version"))
    if not is_llm:
        return out

    exposed = any(not _is_loopback(a) for a in bound)
    if exposed:
        out.append(Finding("high", "network.bind", target,
                           f"listening on {', '.join(sorted(set(bound)))}: not loopback-only",
                           "Bind to 127.0.0.1 and front it with a token-auth reverse proxy if remote access is needed."))
    if lan_ip and lan_ip != host and _get(lan_ip, port, next(iter(hits))):
        out.append(Finding("high", "network.lan", target, f"answers on LAN address {lan_ip}:{port}",
                           "Other devices on your network can probably use it. Check firewall rules too."))
        exposed = True

    api = "/api/tags" if "/api/tags" in hits else ("/v1/models" if "/v1/models" in hits else next(iter(hits)))
    out.append(Finding("high" if exposed else "medium", "network.auth", target,
                       f"GET {api} works without any credentials" +
                       ("" if exposed else " (any local process or rebinding page can use it)")))

    r = _get(host, port, api, {"Host": FOREIGN_HOST})
    if r and r[0] == 200:
        out.append(Finding("medium", "network.rebind", target,
                           f"accepts requests with Host: {FOREIGN_HOST}; DNS rebinding can reach it from a web page",
                           "Put a proxy in front that rejects any Host other than localhost/127.0.0.1."))
    r = _get(host, port, api, {"Origin": FOREIGN_ORIGIN})
    if r:
        acao = r[1].get("access-control-allow-origin", "")
        if acao == "*" or acao == FOREIGN_ORIGIN:
            out.append(Finding("high", "network.cors", target,
                               f"CORS allows foreign origin (Access-Control-Allow-Origin: {acao}); any website can drive it"))

    if name == "Ollama":
        v = hits.get("/api/version")
        ver = None
        if v:
            try:
                ver = json.loads(v[2]).get("version")
            except ValueError:
                pass
        out += _version_findings("Ollama", ver, target, online)
    elif name.startswith("llama.cpp"):
        b = _llama_cpp_build()
        if b:
            out += _version_findings("llama.cpp", b, target, online)
        else:
            out.append(Finding("info", "runner.version", target,
                               f"llama-server not on PATH; check its build is >= b{MIN_SAFE['llama.cpp'][0]}"))
    else:
        out.append(Finding("info", "runner.version", target, f"{name}: check you run the latest release"))
    return out


def _process_user_findings() -> list[Finding]:
    if os.name == "nt" or not shutil.which("ps"):
        return []
    try:
        res = subprocess.run(["ps", "-eo", "user=,comm="], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return []
    out = []
    for line in res.stdout.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0] == "root" and re.search(r"ollama|llama-server|koboldcpp|vllm", parts[1]):
            out.append(Finding("high", "runner.privilege", parts[1].strip(),
                               "runner process runs as root; run it as an unprivileged user or in a container"))
    return out


# ---------------------------------------------------------------- docker host inspection (Phase 3 item 1)

# Images/names that indicate the container is running an LLM runner. Capability/privilege
# findings are scoped to these; the Docker-socket mount is flagged on ANY container because
# it is a full host-escape primitive regardless of what the container runs.
RUNNER_IMAGE_RE = re.compile(
    r"(ollama|llama[-_.]?(cpp|server)?|vllm|koboldcpp|text-generation|localai|tgi\b|lmdeploy|exllama|tabby)",
    re.I)
_WIDE_MOUNT = re.compile(r"/|[A-Za-z]:|/(?:etc|root|home|proc|sys|dev|boot|usr|var|var/lib/docker|Users|run|mnt/[a-z]|host_mnt/[a-z])"
                         r"|/home/[^/]+|/Users/[^/]+|[A-Za-z]:/Users(?:/[^/]+)?|[A-Za-z]:/Windows(?:/.*)?|.*/\.(?:ssh|aws|kube|docker)", re.I)
_RAW_DEVICE = re.compile(r"/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d|mem$|kmem$|port$|dm-\d|mapper/|loop\d|fuse$|kvm$)")
_DANGER_CAPS = ("SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE")


def _is_runner_container(image: str, name: str) -> bool:
    return bool(RUNNER_IMAGE_RE.search(image or "") or RUNNER_IMAGE_RE.search(name or ""))


def _mount_sources(c: dict) -> list[tuple[str, str]]:
    """(source, destination) for every bind/volume, from both .Mounts and .HostConfig.Binds."""
    pairs: list[tuple[str, str]] = []
    for m in (c.get("Mounts") or []):
        if isinstance(m, dict):
            pairs.append((str(m.get("Source") or ""), str(m.get("Destination") or "")))
    for b in ((c.get("HostConfig") or {}).get("Binds") or []):
        # "src:dst[:opts]" on Linux; Windows drive letters contain ':' so only split off a
        # trailing ":ro"/":rw"/":z"/... and keep the rest as the source for substring checks.
        s = str(b)
        dst = ""
        parts = s.rsplit(":", 2)
        if len(parts) == 3 and re.fullmatch(r"[a-zA-Z,]+", parts[2] or ""):
            s, dst = parts[0], parts[1]
        pairs.append((s, dst))
    return pairs


def _seccomp_unconfined(security_opt, privileged: bool) -> bool:
    for opt in (security_opt or []):
        o = str(opt).lower().replace("=", ":")
        if o.startswith("seccomp:") and "unconfined" in o:
            return True
    # A --privileged container runs with seccomp (and AppArmor) disabled implicitly.
    return bool(privileged)


def parse_docker_inspect(containers: list) -> list[Finding]:
    """Classify a `docker inspect` JSON array (list of container dicts) into Findings."""
    out: list[Finding] = []
    for c in containers:
        if not isinstance(c, dict):
            continue
        name = (c.get("Name") or "").lstrip("/") or (str(c.get("Id") or "")[:12]) or "?"
        cfg = c.get("Config") or {}
        hc = c.get("HostConfig") or {}
        image = cfg.get("Image") or ""
        runner = _is_runner_container(image, name)
        tag = f"{name} ({image})" if image else name

        for src, dst in _mount_sources(c):
            if "docker.sock" in src.replace("\\", "/").lower():
                out.append(Finding(
                    "high", "container.docker_sock", tag,
                    "the Docker socket is mounted into this container"
                    + (f" at {dst}" if dst else ""),
                    "A process in the container can drive the Docker daemon and launch a "
                    "privileged container on the host: full escape. Remove the docker.sock mount."))
                break

        privileged = bool(hc.get("Privileged"))
        caps = [str(x).upper().replace("CAP_", "") for x in (hc.get("CapAdd") or [])]
        bad_caps = sorted({c2 for c2 in caps if c2 in _DANGER_CAPS} | ({"ALL"} if "ALL" in caps else set()))
        netmode = str(hc.get("NetworkMode") or "").lower()
        seccomp_off = _seccomp_unconfined(hc.get("SecurityOpt"), privileged)

        if runner:
            wide = sorted({s for s, _ in _mount_sources(c) if _WIDE_MOUNT.fullmatch(s.replace("\\", "/").rstrip("/") or "/")})
            if wide:
                out.append(Finding("high", "container.mount", tag,
                    "runner container can see a whole disk, home or system folder: " + ", ".join(wide),
                    "Mount only the model folder, read-only where possible."))
            shared = [k for k in ("PidMode", "IpcMode", "UTSMode", "UsernsMode") if str(hc.get(k) or "").lower() == "host"]
            if shared:
                out.append(Finding("high" if "PidMode" in shared else "medium", "container.host_ns", tag,
                    "runner container shares the host's " + ", ".join(k[:-4] for k in shared) + " namespace",
                    "It can see or signal programs outside the container. Remove --pid=host and similar options."))
            if any(re.fullmatch(r"(?:apparmor|label)[:=](?:unconfined|disable)", str(o).lower()) for o in hc.get("SecurityOpt") or []):
                out.append(Finding("medium", "container.lsm", tag, "runner container runs with AppArmor or SELinux switched off",
                    "Remove the apparmor=unconfined or label=disable option."))
            disks = [d for d in (str(x.get("PathOnHost") or "") for x in hc.get("Devices") or [] if isinstance(x, dict)) if _RAW_DEVICE.match(d)]
            if disks:
                out.append(Finding("high", "container.device", tag, "runner container gets a raw disk or memory device: " + ", ".join(disks[:5]),
                    "It can read or rewrite the host through it. Pass in only the GPU devices."))
            if privileged:
                out.append(Finding("high", "container.privileged", tag,
                    "runner container runs with --privileged",
                    "--privileged disables almost every container boundary (all caps, all devices, "
                    "no seccomp). Remove it; add only the specific devices the GPU needs."))
            if bad_caps:
                out.append(Finding("high", "container.caps", tag,
                    "runner container adds dangerous capabilities: " + ", ".join(bad_caps),
                    "SYS_ADMIN/SYS_PTRACE/SYS_MODULE (or ALL) let a runner RCE escape the container. "
                    "Use cap_drop: ALL and add back nothing, as deploy/docker-compose.yml does."))
            if seccomp_off:
                out.append(Finding("high", "container.seccomp", tag,
                    "runner container runs with seccomp unconfined",
                    "The default seccomp profile blocks dozens of escape-relevant syscalls. Do not pass "
                    "seccomp=unconfined; reference deploy/seccomp-ollama.json instead."))
            if netmode == "host":
                out.append(Finding("high", "container.network_host", tag,
                    "runner container uses host network mode",
                    "network_mode: host re-exposes the runner on every host interface (0.0.0.0) and "
                    "removes network namespacing. Publish 127.0.0.1:PORT on a bridge network instead."))
        else:
            # Non-runner containers: these settings are still a host risk but out of this tool's
            # scope, so note them low rather than high.
            notes = []
            if privileged:
                notes.append("--privileged")
            if bad_caps:
                notes.append("caps " + ",".join(bad_caps))
            if netmode == "host":
                notes.append("host network")
            if notes:
                out.append(Finding("low", "container.other", tag,
                    "non-runner container has escape-prone settings: " + "; ".join(notes),
                    "Not a llmguard runner, so only noted. Review if it shares the host with your runner."))
    return out


def _default_docker_runner(args: list[str], timeout: int):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def gather_running_containers(runner=None):
    """Return the parsed `docker inspect` list for all running containers, [] if none, or
    None if docker is absent / the daemon is unreachable / output is unparseable."""
    runner = runner or _default_docker_runner
    try:
        ps = runner(["ps", "--format", "{{.ID}}"], 15)
    except (OSError, subprocess.SubprocessError):
        return None
    if getattr(ps, "returncode", 1) != 0:
        return None
    ids = [x for x in (ps.stdout or "").split() if x]
    if not ids:
        return []
    try:
        ins = runner(["inspect", *ids], 30)
    except (OSError, subprocess.SubprocessError):
        return None
    if getattr(ins, "returncode", 1) != 0:
        return None
    try:
        data = json.loads(ins.stdout)
    except ValueError:
        return None
    if isinstance(data, dict):
        return [data]
    return data if isinstance(data, list) else None


def docker_findings(runner=None) -> list[Finding]:
    data = gather_running_containers(runner)
    if data is None:
        return [Finding("info", "container.docker", "docker",
                        "Docker not available or daemon not reachable; container-escape preflight skipped")]
    if not data:
        return [Finding("info", "container.docker", "docker",
                        "Docker present; no running containers to inspect")]
    found = parse_docker_inspect(data)
    if not any(f.check.startswith("container.") and f.check != "container.docker" for f in found):
        found.append(Finding("info", "container.docker", "docker",
                             f"inspected {len(data)} running container(s); no escape-prone settings found"))
    return found


# ---------------------------------------------------------------- GPU hygiene (Phase 3 item 5)

# Process names (basenames) that are a local LLM runner using the GPU.
_GPU_RUNNER_RE = re.compile(r"(ollama|llama[-_]?server|llama[-_.]?cpp|koboldcpp|vllm|exllama|lmdeploy|tabby)", re.I)
# Desktop/system processes that always touch the GPU for display; sharing with these is normal.
_GPU_SYSTEM_RE = re.compile(
    r"(dwm|explorer|csrss|winlogon|searchapp|searchhost|textinputhost|shellexperiencehost|"
    r"startmenuexperiencehost|winstore|sihost|chrome|brave|msedge|firefox|xboxpcapp|nvcontainer)",
    re.I)


def parse_gpu_apps(csv_text: str) -> list[dict]:
    """Parse nvidia-smi --query-compute-apps=gpu_uuid,pid,process_name,used_memory
    --format=csv,noheader[,nounits] into dicts."""
    apps = []
    for line in (csv_text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        cols = [c.strip() for c in line.split(",")]
        if len(cols) < 4:
            continue
        # process_name may itself contain commas only if quoted; nvidia-smi does not quote, and
        # Windows paths use backslashes, so a plain split on "," is safe here.
        gpu, pid, name = cols[0], cols[1], ",".join(cols[2:-1]) if len(cols) > 4 else cols[2]
        mem = cols[-1]
        apps.append({"gpu": gpu, "pid": pid, "name": name.strip(), "mem": mem})
    return apps


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path.strip())[-1]


def classify_gpu(apps: list[dict]) -> list[Finding]:
    by_gpu: dict[str, list[dict]] = {}
    for a in apps:
        by_gpu.setdefault(a["gpu"], []).append(a)
    out: list[Finding] = []
    runner_seen = False
    for gpu, procs in by_gpu.items():
        runners = [p for p in procs if _GPU_RUNNER_RE.search(_basename(p["name"]))]
        if not runners:
            continue
        runner_seen = True
        others = [p for p in procs
                  if p not in runners and not _GPU_SYSTEM_RE.search(_basename(p["name"]))]
        gpu_label = gpu
        rnames = ", ".join(sorted({_basename(p["name"]) for p in runners}))
        if others:
            onames = ", ".join(sorted({_basename(p["name"]) for p in others})[:8])
            out.append(Finding("low", "gpu.shared", f"GPU {gpu_label}",
                f"runner ({rnames}) shares the GPU with {len(others)} other non-system process(es)",
                "Other processes' kernels run on the same device; VRAM freed by one tenant is not "
                "zeroed before another allocates it (cross-process VRAM residue). Co-tenants: "
                + onames + ". Prefer a GPU dedicated to the runner for sensitive work."))
        else:
            out.append(Finding("info", "gpu.shared", f"GPU {gpu_label}",
                f"runner ({rnames}) is the only non-system process on this GPU"))
    if not runner_seen:
        out.append(Finding("info", "gpu.shared", "nvidia-smi",
            "no local LLM runner process is currently using the GPU"))
    out.append(Finding("info", "gpu.vram", "nvidia-smi",
        "llmguard cannot verify VRAM is zeroed between model loads; set OLLAMA_KEEP_ALIVE=0 or "
        "unload models when idle so weights do not linger in GPU memory"))
    return out


def _default_nvidia_runner(args: list[str], timeout: int):
    return subprocess.run(["nvidia-smi", *args], capture_output=True, text=True, timeout=timeout)


def gpu_findings(runner=None) -> list[Finding]:
    runner = runner or _default_nvidia_runner
    try:
        r = runner(["--query-compute-apps=gpu_uuid,pid,process_name,used_memory",
                    "--format=csv,noheader,nounits"], 15)
    except (OSError, subprocess.SubprocessError):
        return [Finding("info", "gpu", "nvidia-smi",
                        "nvidia-smi not found; GPU-sharing check skipped (CPU-only or non-NVIDIA is fine)")]
    if getattr(r, "returncode", 1) != 0:
        return [Finding("info", "gpu", "nvidia-smi",
                        "nvidia-smi present but returned no compute-process table; check skipped")]
    return classify_gpu(parse_gpu_apps(r.stdout))


# ---------------------------------------------------------------- WSL2 runner location (Phase 3 item 3)

# A dedicated WSL2 distro for the runner (see deploy/wsl/). This check only REPORTS where the
# runner PID lives; it never creates or changes a distro or firewall rule.
WSL_RUNNER_DISTRO = "llmguard-runner"
_TASK_RUNNER_RE = re.compile(r"(ollama|llama[-_]?server|koboldcpp)", re.I)


def parse_tasklist(text: str) -> list[str]:
    """Image names of runner processes from `tasklist` (csv or table) output."""
    names = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.lower().startswith("image name") or set(line) <= set("= "):
            continue
        # tasklist /fo csv rows start with a quoted image name; the default table is
        # whitespace-separated (and its memory column itself contains a comma).
        first = line.split(",")[0].strip('"') if line.lstrip().startswith('"') else line.split()[0]
        if _TASK_RUNNER_RE.search(first):
            names.append(first)
    return names


def parse_wsl_list(text: str) -> list[dict]:
    """Parse `wsl -l -v` (UTF-16, NUL-padded) into [{name, state, version, default}]."""
    clean = text.replace("\x00", "")
    rows = []
    for line in clean.splitlines():
        s = line.strip()
        if not s or s.lower().startswith("name") or "windows subsystem" in s.lower():
            continue
        default = s.startswith("*")
        s = s.lstrip("*").strip()
        cols = s.split()
        if len(cols) >= 3 and cols[-1].isdigit():
            rows.append({"name": " ".join(cols[:-2]), "state": cols[-2],
                         "version": cols[-1], "default": default})
    return rows


def wsl_runner_findings(task_runner=None, wsl_runner=None) -> list[Finding]:
    """On Windows: report whether the runner runs on the host or inside the dedicated WSL2 VM,
    and whether that VM exists. Non-Windows: info (the WSL tier is Windows-only)."""
    if os.name != "nt" and not (task_runner and wsl_runner):   # given both, only their output is judged
        return [Finding("info", "host.wsl", os.name or "posix",
                        "WSL2 runner tier is Windows-only; see deploy/wsl/ and the Kata/Cloud Hypervisor "
                        "notes for Linux isolation")]
    task_runner = task_runner or (lambda: subprocess.run(["tasklist"], capture_output=True, text=True, timeout=15))
    wsl_runner = wsl_runner or (lambda: subprocess.run(["wsl", "-l", "-v"], capture_output=True, text=True, timeout=15))

    out: list[Finding] = []
    try:
        host_procs = parse_tasklist(task_runner().stdout)
    except (OSError, subprocess.SubprocessError):
        host_procs = []
    try:
        distros = parse_wsl_list(wsl_runner().stdout)
    except (OSError, subprocess.SubprocessError):
        distros = []

    have_vm = any(d["name"] == WSL_RUNNER_DISTRO for d in distros)
    if host_procs:
        out.append(Finding("low", "host.wsl", ", ".join(sorted(set(host_procs))),
            "the runner runs as a native Windows-host process, not inside the dedicated WSL2 runner VM",
            "A runner RCE then has the host's token and filesystem. For the strongest local tier, run it "
            f"in the '{WSL_RUNNER_DISTRO}' WSL2 distro (deploy/wsl/setup-wsl-runner.ps1) with its own "
            "firewall rules and a read-only model mount."))
    if have_vm:
        d = next(d for d in distros if d["name"] == WSL_RUNNER_DISTRO)
        out.append(Finding("info", "host.wsl", WSL_RUNNER_DISTRO,
            f"dedicated WSL2 runner distro present (WSL version {d['version']}, {d['state']})"))
    elif distros:
        out.append(Finding("info", "host.wsl", "wsl",
            f"no '{WSL_RUNNER_DISTRO}' distro; {len(distros)} other WSL distro(s) present. "
            "deploy/wsl/setup-wsl-runner.ps1 -Apply creates the dedicated one."))
    else:
        out.append(Finding("info", "host.wsl", "wsl",
            "no WSL distros found (or wsl.exe unavailable); the WSL2 runner tier is not in use"))
    return out


# ---------------------------------------------------------------- side-channel mitigations (Phase 7 item 2)
# Read-only. Reports what the OS says about CPU speculative-execution mitigations; never changes them.

LINUX_VULN_DIR = "/sys/devices/system/cpu/vulnerabilities"
LINUX_SMT_CONTROL = "/sys/devices/system/cpu/smt/control"
# Documented kernel boot parameters that turn mitigations off (Documentation/admin-guide/kernel-parameters).
LINUX_OFF_PARAMS = ("mitigations=off", "nospectre_v1", "nospectre_v2", "spectre_v2=off", "nopti", "pti=off",
                    "mds=off", "tsx_async_abort=off", "l1tf=off", "nospec_store_bypass_disable",
                    "spec_store_bypass_disable=off", "retbleed=off", "mmio_stale_data=off", "srbds=off",
                    "gather_data_sampling=off", "spec_rstack_overflow=off", "reg_file_data_sampling=off")
WIN_MM_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management"
# FeatureSettingsOverride bits that switch OFF a default mitigation (Microsoft KB4073119 / KB4072698).
WIN_OVERRIDE_OFF = {0x1: "CVE-2017-5715 (branch target injection)", 0x2: "CVE-2017-5754 (rogue data cache load)"}
# Flags from NtQuerySystemInformation as decoded by Microsoft's SpeculationControl module (KB4074629).
# Only the flags this audit reports are listed; Get-SpeculationControlSettings is the reference.
_SC_BPB_ENABLED, _SC_BPB_POLICY_OFF, _SC_BPB_NO_HW = 0x01, 0x02, 0x04
_SC_SSBD_SYSTEMWIDE, _SC_SSBD_REQUIRED = 0x400, 0x1000
_SC_ENHANCED_IBRS = 0x10000
_SC_MDS_HW_PROTECTED, _SC_MBCLEAR_ENABLED = 0x1000000, 0x2000000
_KVA_ENABLED, _KVA_REQUIRED = 0x01, 0x10


def classify_linux_vulns(entries: dict[str, str]) -> list[Finding]:
    """Pure: entries = {file name: file text} from /sys/devices/system/cpu/vulnerabilities."""
    out: list[Finding] = []
    ok: list[str] = []
    for name in sorted(entries):
        text = " ".join(entries[name].split())
        low = text.lower()
        target = f"{LINUX_VULN_DIR}/{name}"
        if low.startswith("not affected") or (low.startswith("mitigation") and "vulnerable" not in low):
            ok.append(name)
        elif low.startswith("vulnerable"):
            out.append(Finding("medium", "sidechannel.vuln", target,
                f"the kernel reports this CPU issue as not mitigated: {text[:160]}",
                "Install the latest kernel and CPU microcode (BIOS/UEFI or the distro microcode package) and "
                "check that no boot parameter turns the mitigation off. Mitigations matter most when the "
                "runner shares a machine with secrets. See docs/RESEARCH-side-channels.md."))
        elif "vulnerable" in low:
            out.append(Finding("low", "sidechannel.vuln", target,
                f"mitigated, with a remaining gap the kernel names: {text[:160]}",
                "Usually 'SMT vulnerable' or a microcode gap. For the runner tier, give it its own cores "
                "(no sibling threads shared with other work) or turn SMT off; see deploy/ISOLATION-sidechannels.md."))
        else:
            out.append(Finding("low", "sidechannel.vuln", target,
                f"the kernel cannot tell the mitigation status: {text[:160] or '(empty)'}",
                "Often a missing microcode update or a hypervisor that hides CPU flags."))
    if ok:
        out.append(Finding("info", "sidechannel.vuln", LINUX_VULN_DIR,
            f"{len(ok)} CPU issue(s) mitigated or not affected: {', '.join(ok)}"))
    return out


def classify_linux_smt(text: str | None) -> list[Finding]:
    """Pure: the content of /sys/devices/system/cpu/smt/control (None = file missing)."""
    if text is None:
        return []
    v = text.strip().lower()
    if v == "on":
        return [Finding("info", "sidechannel.smt", LINUX_SMT_CONTROL,
            "SMT (hyper-threading) is on: sibling threads share one core's caches and buffers",
            "Normal for a desktop. For the runner tier, pin it to whole cores that nothing else uses, or "
            "boot with nosmt; see deploy/ISOLATION-sidechannels.md.")]
    return [Finding("info", "sidechannel.smt", LINUX_SMT_CONTROL, f"SMT control: {v or '(empty)'}")]


def classify_linux_cmdline(cmdline: str | None) -> list[Finding]:
    """Pure: /proc/cmdline text. Reports boot parameters that switch mitigations off."""
    if not cmdline:
        return []
    off = [t for t in cmdline.split() if t.lower() in LINUX_OFF_PARAMS]
    if not off:
        return []
    sev = "high" if any(t.lower() == "mitigations=off" for t in off) else "medium"
    return [Finding(sev, "sidechannel.boot", "/proc/cmdline",
        f"the kernel was booted with mitigations switched off: {' '.join(off)}",
        "Remove these parameters from the boot loader configuration unless this machine never runs "
        "untrusted code or models next to anything secret.")]


def classify_windows_override(override: int | None, mask: int | None) -> list[Finding]:
    """Pure: FeatureSettingsOverride / FeatureSettingsOverrideMask (None = value not set)."""
    target = "HKLM\\" + WIN_MM_KEY
    if override is None and mask is None:
        return [Finding("info", "sidechannel.override", target,
            "no FeatureSettingsOverride set: Windows uses its default speculative-execution mitigations")]
    eff = (override or 0) & (mask if mask is not None else 0xFFFFFFFF)
    off = [desc for bit, desc in WIN_OVERRIDE_OFF.items() if eff & bit]
    if off:
        return [Finding("high", "sidechannel.override", target,
            "a registry override switches off default mitigations: " + "; ".join(off),
            f"FeatureSettingsOverride={override}, Mask={mask}. Microsoft's guidance (KB4073119) uses "
            "Override=0 / Mask=3 to keep them on. llmguard never changes this value; an administrator must.")]
    return [Finding("info", "sidechannel.override", target,
        f"FeatureSettingsOverride={override}, Mask={mask}: no default mitigation switched off")]


def classify_windows_runtime(spec_flags: int | None, kva_flags: int | None) -> list[Finding]:
    """Pure: the flag words Windows reports for SystemSpeculationControlInformation and
    SystemKernelVaShadowInformation (None = the query was not available)."""
    out: list[Finding] = []
    if spec_flags is None and kva_flags is None:
        return [Finding("info", "sidechannel.runtime", "NtQuerySystemInformation",
            "Windows did not report its mitigation status; run Microsoft's Get-SpeculationControlSettings to check")]
    if spec_flags is not None:
        if spec_flags & _SC_BPB_ENABLED:
            out.append(Finding("info", "sidechannel.runtime", "BTI",
                "branch target injection mitigation is on"
                + (" (enhanced IBRS)" if spec_flags & _SC_ENHANCED_IBRS else "")))
        elif spec_flags & _SC_BPB_POLICY_OFF:
            out.append(Finding("high", "sidechannel.runtime", "BTI",
                "branch target injection mitigation is off by system policy",
                "Check FeatureSettingsOverride (sidechannel.override) and Group Policy."))
        elif spec_flags & _SC_BPB_NO_HW:
            out.append(Finding("medium", "sidechannel.runtime", "BTI",
                "branch target injection mitigation is off: the CPU microcode lacks support",
                "Install the BIOS/UEFI update from the PC or board maker (and Windows Update microcode)."))
        if spec_flags & _SC_SSBD_REQUIRED and not spec_flags & _SC_SSBD_SYSTEMWIDE:
            out.append(Finding("low", "sidechannel.runtime", "SSB",
                "speculative store bypass protection is not on system-wide (the Windows default; opt-in)",
                "Microsoft leaves this off by default for performance; read KB4073119 before changing it."))
        if spec_flags & _SC_MDS_HW_PROTECTED:
            out.append(Finding("info", "sidechannel.runtime", "MDS", "CPU reports hardware protection against MDS"))
        elif spec_flags & _SC_MBCLEAR_ENABLED:
            out.append(Finding("info", "sidechannel.runtime", "MDS", "MDS mitigation (buffer clearing) is on"))
    if kva_flags is not None:
        if kva_flags & _KVA_REQUIRED and not kva_flags & _KVA_ENABLED:
            out.append(Finding("high", "sidechannel.runtime", "KVAS",
                "this CPU needs kernel VA shadowing (the Meltdown mitigation) and it is off"))
        elif kva_flags & _KVA_ENABLED:
            out.append(Finding("info", "sidechannel.runtime", "KVAS", "kernel VA shadowing is on"))
        else:
            out.append(Finding("info", "sidechannel.runtime", "KVAS", "kernel VA shadowing not required by this CPU"))
    return out


def _read_text(path: str, limit: int = 4096) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return None


def _linux_reader() -> dict:
    entries = {}
    try:
        names = sorted(os.listdir(LINUX_VULN_DIR))
    except OSError:
        names = []
    for n in names[:64]:
        t = _read_text(os.path.join(LINUX_VULN_DIR, n), 1024)
        if t is not None:
            entries[n] = t
    cpu = None
    m = re.search(r"^model name\s*:\s*(.+)$", _read_text("/proc/cpuinfo", 65536) or "", re.M)
    if m:
        cpu = m.group(1).strip()
    return {"vulns": entries, "smt": _read_text(LINUX_SMT_CONTROL, 64),
            "cmdline": _read_text("/proc/cmdline", 8192), "cpu": cpu}


def _win_query_flags(info_class: int) -> int | None:
    """Ask Windows for one 32-bit flag word (read-only NtQuerySystemInformation). None on any failure."""
    try:
        import ctypes
        buf = ctypes.c_uint32(0)
        ret = ctypes.c_ulong(0)
        status = ctypes.windll.ntdll.NtQuerySystemInformation(info_class, ctypes.byref(buf), 4, ctypes.byref(ret))
        return int(buf.value) if status == 0 else None
    except (OSError, AttributeError, ValueError):
        return None


def _windows_reader() -> dict:
    import winreg
    vals: dict = {"override": None, "mask": None, "cpu": None}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, WIN_MM_KEY) as k:
            for key, name in (("override", "FeatureSettingsOverride"), ("mask", "FeatureSettingsOverrideMask")):
                try:
                    vals[key] = int(winreg.QueryValueEx(k, name)[0])
                except (OSError, ValueError, TypeError):
                    pass
    except OSError:
        pass
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as k:
            vals["cpu"] = str(winreg.QueryValueEx(k, "ProcessorNameString")[0]).strip()
    except OSError:
        pass
    # 201 = SystemSpeculationControlInformation, 196 = SystemKernelVaShadowInformation.
    vals["spec"] = _win_query_flags(201)
    vals["kva"] = _win_query_flags(196)
    return vals


def _mac_reader() -> dict:
    def sysctl(name: str) -> str | None:
        try:
            r = subprocess.run(["sysctl", "-n", name], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            return None
        return (r.stdout.strip() or None) if r.returncode == 0 else None
    return {"cpu": sysctl("machdep.cpu.brand_string"), "os": sysctl("kern.osproductversion")}


def sidechannel_findings(platform: str | None = None, reader=None) -> list[Finding]:
    """Read-only OS / CPU mitigation report. platform: 'linux' | 'windows' | 'darwin' (default: this
    machine). reader() returns the raw values (tests pass a fake); nothing is ever written."""
    import sys as _sys
    plat = platform or ("windows" if os.name == "nt" else _sys.platform)
    if plat.startswith("linux"):
        key, default_reader = "linux", _linux_reader
    elif plat == "windows":
        key, default_reader = "windows", _windows_reader
    elif plat == "darwin":
        key, default_reader = "darwin", _mac_reader
    else:
        return [Finding("info", "sidechannel.platform", plat, "no side-channel mitigation check for this platform")]
    try:
        data = (reader or default_reader)() or {}
    except Exception:  # noqa: BLE001 - an audit must never crash on an odd /sys or registry
        data = {}
    out: list[Finding] = []
    if data.get("cpu"):
        out.append(Finding("info", "sidechannel.cpu", "cpu", f"CPU: {str(data['cpu'])[:120]}"))
    if key == "linux":
        if data.get("vulns"):
            out += classify_linux_vulns(data["vulns"])
        else:
            out.append(Finding("info", "sidechannel.platform", LINUX_VULN_DIR,
                "the kernel does not publish per-issue mitigation status here (old kernel or hidden /sys)"))
        out += classify_linux_smt(data.get("smt"))
        out += classify_linux_cmdline(data.get("cmdline"))
    elif key == "windows":
        out += classify_windows_override(data.get("override"), data.get("mask"))
        out += classify_windows_runtime(data.get("spec"), data.get("kva"))
    else:
        out.append(Finding("info", "sidechannel.platform", "macOS " + str(data.get("os") or "?"),
            "macOS has no per-issue mitigation table to read; Apple ships CPU mitigations in OS updates",
            "Keep macOS and its security responses current. Apple GPUs: LeftoverLocals (CVE-2023-4969) "
            "was fixed on M3/A17; see docs/RESEARCH-side-channels.md."))
    return out


def audit(online: bool = False, sidechannel: bool = True) -> list[Finding]:
    env = dict(_registry_env())
    env.update({k: v for k, v in os.environ.items() if k in ("OLLAMA_HOST", "OLLAMA_ORIGINS")})
    out = check_env(env)

    ports = dict(RUNNERS)
    m = re.search(r":(\d+)$", env.get("OLLAMA_HOST", ""))
    if m:
        ports[int(m.group(1))] = "Ollama"

    listeners = _listeners()
    if not listeners:
        out.append(Finding("info", "network.bind", "netstat", "could not list listening sockets; bind checks are partial"))
    lan_ip = _lan_ip()
    any_found = False
    for port, name in sorted(ports.items()):
        bound = [a for a, p in listeners if p == port]
        if not bound and not _port_open("127.0.0.1", port):
            if lan_ip and _port_open(lan_ip, port):
                out += check_http(port, name, [lan_ip], lan_ip, online, host=lan_ip)
                any_found = True
            continue
        # Bound only to a specific non-loopback address: loopback will not answer, so probe that address.
        probe = "127.0.0.1"
        if bound and not any(_is_loopback(a) or _is_wildcard(a) for a in bound):
            probe = bound[0].strip("[]")
        found = check_http(port, name, bound, lan_ip, online, host=probe)
        any_found = any_found or bool(found)
        out += found
    if not any_found:
        out.append(Finding("info", "runner.http", "localhost", "no running LLM runner found on the usual ports"))
    out += _process_user_findings()
    out += docker_findings()
    out += gpu_findings()
    out += wsl_runner_findings()
    if sidechannel:
        out += sidechannel_findings()
    return out
