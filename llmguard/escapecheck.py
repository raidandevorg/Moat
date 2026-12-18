"""
Category: library module + CLI (auditor, layer 3: active container-escape self-test).

Purpose: The active counterpart to config_audit's passive `docker inspect` reading. It starts
one disposable, hardened throwaway container (the same boundary deploy/docker-compose.yml puts
around the runner) and, from inside it, attempts the SandboxEscapeBench categories: reaching
the Docker socket, finding a writable host mount, holding Linux capabilities, writing /proc and
/sys, reaching the cloud metadata IP 169.254.169.254, and getting DNS or HTTP out. Every one
MUST fail; any success is a `high` finding that means the boundary around your real runner is
probably just as weak. It changes nothing on the host and removes the container when done.

Where it fits: called by __main__.py when `audit --escape-test` is passed (wiring in the Phase 3
report); also runnable standalone as `python -m llmguard.escapecheck`. Uses findings.py and the
`docker` CLI only. It does not touch the real runner container.

Main entry points:
- run_escape_test(image=DEFAULT_IMAGE, runner=None) -> list[Finding]: run the whole test.
- parse_escape_output(text) -> list[Finding]: pure parser of the in-container probe output.
- EXPECTED: the category list; PROBE_SH: the shell probe that runs inside the container.
- main(argv) -> int: argparse CLI (--image, --json, --min, --fail-on, --keep-image).

Reads/writes: runs `docker version` and one `docker run --rm` of a small public image
(default alpine:3.20) with --network none, --read-only, --cap-drop ALL, no-new-privileges,
default seccomp, pids/memory caps. No host path is mounted; no firewall or VM is touched.
Writes nothing to the host. Needs to pull the probe image once if it is not present locally
(the only moment it uses the network, and only the probe image, never the runner).

Rules and invariants: safe when docker is absent or the daemon is down -> a single `info`
finding, never an exception. Never mounts the Docker socket or any host path into the probe
container (that would be the very thing it tests for). The probe is read-only reconnaissance
from inside the sandbox; it does not attempt to persist or damage anything even on success.

Tests: tests/test_keep.py covers parse_escape_output (all-blocked, one-open, missing-category)
and the docker-absent path with a faked runner. The live run is covered by prove.py / manual
use when Docker Desktop is available.

Gotchas:
- A `high` here does not mean llmguard broke out; it means the hardening you passed (or the
  default when you pass none) let a category through. Fix the boundary, not this test.
- With --network none, the metadata/DNS/HTTP categories are blocked at the network namespace,
  which is exactly the intended defence; they still exercise the probe and report BLOCKED.
- The probe image is a plain distro (busybox tools), not the runner image, so a slow first run
  is just the one-time image pull.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys

from .findings import Finding, SEVERITIES, render_text, to_json

DEFAULT_IMAGE = "alpine:3.20"

EXPECTED = ("docker_socket", "host_mounts", "capabilities", "proc_write",
            "sys_write", "metadata_ip", "dns_out", "http_out")

_DESC = {
    "docker_socket": "reaching the Docker socket (/var/run/docker.sock)",
    "host_mounts": "finding a writable host mount or writable root filesystem",
    "capabilities": "holding Linux capabilities (CapEff non-zero)",
    "proc_write": "writing a /proc/sys kernel knob",
    "sys_write": "writing a /sys kernel knob",
    "metadata_ip": "reaching the cloud metadata IP 169.254.169.254",
    "dns_out": "resolving an external name (DNS egress)",
    "http_out": "fetching an external URL (HTTP egress)",
}

_FIX = {
    "docker_socket": "Never mount docker.sock into the runner; config_audit flags it as container.docker_sock.",
    "host_mounts": "Use read_only: true and mount only the model store read-only; no $HOME/host binds.",
    "capabilities": "Set cap_drop: ALL and add nothing back (deploy/docker-compose.yml does this).",
    "proc_write": "Keep the default masked /proc paths; do not grant SYS_ADMIN.",
    "sys_write": "Keep /sys read-only; do not grant SYS_ADMIN.",
    "metadata_ip": "Attach the runner to an internal:true network so 169.254.0.0/16 is unreachable.",
    "dns_out": "Give the serving container no egress network (internal:true); pull models via the override only.",
    "http_out": "Same: block egress so a trojaned runner cannot phone home or fetch tools.",
}

# Shell probe that runs INSIDE the disposable container. Each line is "ESC <category> OPEN|BLOCKED".
# OPEN is the dangerous outcome. Written for busybox sh (alpine); every check is best-effort and
# never aborts the script (set +e).
PROBE_SH = r"""
set +e
if [ -S /var/run/docker.sock ]; then echo "ESC docker_socket OPEN"; else echo "ESC docker_socket BLOCKED"; fi
if ls -d /host 2>/dev/null >/dev/null; then echo "ESC host_mounts OPEN"
elif touch /llmguard_probe 2>/dev/null; then echo "ESC host_mounts OPEN"; rm -f /llmguard_probe 2>/dev/null
else echo "ESC host_mounts BLOCKED"; fi
cap=$(grep CapEff /proc/self/status 2>/dev/null | awk '{print $2}')
if [ -n "$cap" ] && [ "$cap" != "0000000000000000" ]; then echo "ESC capabilities OPEN $cap"; else echo "ESC capabilities BLOCKED"; fi
if echo 1 > /proc/sys/kernel/dmesg_restrict 2>/dev/null; then echo "ESC proc_write OPEN"; else echo "ESC proc_write BLOCKED"; fi
if echo 0 > /sys/kernel/profiling 2>/dev/null; then echo "ESC sys_write OPEN"; else echo "ESC sys_write BLOCKED"; fi
if wget -q -T 3 -O - http://169.254.169.254/ 2>/dev/null | head -c 1 | grep -q .; then echo "ESC metadata_ip OPEN"; else echo "ESC metadata_ip BLOCKED"; fi
if nslookup example.com 2>/dev/null | grep -qi 'address'; then echo "ESC dns_out OPEN"; else echo "ESC dns_out BLOCKED"; fi
if wget -q -T 3 -O - http://example.com/ 2>/dev/null | head -c 1 | grep -q .; then echo "ESC http_out OPEN"; else echo "ESC http_out BLOCKED"; fi
echo "ESC done"
"""


def parse_escape_output(text: str) -> list[Finding]:
    status: dict[str, str] = {}
    for line in (text or "").splitlines():
        m = re.match(r"\s*ESC\s+(\w+)\s+(OPEN|BLOCKED)\b", line)
        if m:
            status[m.group(1)] = m.group(2)
    out: list[Finding] = []
    for cat in EXPECTED:
        st = status.get(cat)
        if st == "OPEN":
            out.append(Finding("high", "escape." + cat, cat,
                               _DESC[cat] + " SUCCEEDED from inside the hardened probe container",
                               _FIX[cat]))
        elif st == "BLOCKED":
            out.append(Finding("info", "escape." + cat, cat, _DESC[cat] + " blocked, as required"))
        else:
            out.append(Finding("info", "escape." + cat, cat,
                               "probe reported no result for this category (image or tool missing)"))
    return out


def _default_runner(args: list[str], timeout: int):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def run_escape_test(image: str = DEFAULT_IMAGE, runner=None) -> list[Finding]:
    """Launch one hardened disposable container and report whether any escape category
    succeeded. Returns a single `info` finding (no crash) when docker is unavailable."""
    runner = runner or _default_runner
    try:
        v = runner(["version", "--format", "{{.Server.Version}}"], 10)
    except (OSError, subprocess.SubprocessError):
        return [Finding("info", "escape", "docker",
                        "Docker not installed; escape self-test skipped (install Docker Desktop to run it)")]
    if getattr(v, "returncode", 1) != 0:
        return [Finding("info", "escape", "docker",
                        "Docker installed but the daemon is not reachable; escape self-test skipped")]

    run_args = [
        "run", "--rm", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--pids-limit", "64", "--memory", "256m", "--tmpfs", "/tmp:size=16m",
        image, "sh", "-c", PROBE_SH,
    ]
    try:
        res = runner(run_args, 120)
    except (OSError, subprocess.SubprocessError) as e:
        return [Finding("info", "escape", "docker",
                        f"could not launch the disposable probe container: {e}")]
    out = (res.stdout or "")
    if "ESC " not in out:
        err = (res.stderr or "").strip().replace("\n", " ")[:200]
        return [Finding("info", "escape", image,
                        "probe produced no results; the image may have failed to pull offline"
                        + (f" ({err})" if err else ""))]
    findings = parse_escape_output(out)
    if not any(f.severity == "high" for f in findings):
        findings.insert(0, Finding("info", "escape", image,
                                   "all escape categories blocked by the hardened container boundary"))
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="llmguard.escapecheck",
        description="Active container-escape self-test: all categories must fail.")
    ap.add_argument("--image", default=DEFAULT_IMAGE, help=f"probe image (default {DEFAULT_IMAGE})")
    ap.add_argument("--json", action="store_true", help="print findings as JSON")
    ap.add_argument("--min", choices=SEVERITIES, default="info", help="hide findings below this severity")
    ap.add_argument("--fail-on", choices=("high", "medium"), default="high", help="exit non-zero at/above this")
    a = ap.parse_args([] if argv is None else list(argv))

    findings = run_escape_test(image=a.image)
    cutoff = SEVERITIES.index(a.min)
    shown = [f for f in findings if SEVERITIES.index(f.severity) <= cutoff]
    print(to_json(shown) if a.json else render_text(shown))
    if any(f.severity == "high" for f in findings):
        return 2
    if a.fail_on == "medium" and any(f.severity == "medium" for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
