#!/usr/bin/env sh
# Category: deployment script (layer 3 preflight, Linux / macOS).
#
# Purpose: Start-time host inspection that refuses (exit 1) if the host has any escape-prone
# container setting: the Docker socket mounted into a container, a runner container running
# --privileged or with SYS_ADMIN/SYS_PTRACE/SYS_MODULE, seccomp unconfined, or host network mode
# (config_audit's container.* high findings). READ-ONLY: it inspects, it never starts, stops or
# changes a container, VM or firewall rule.
#
# Where it fits: called at the top of run-llama-server.sh, and documented as the thing to run
# before `docker compose -f deploy/docker-compose.yml up`. Pairs with preflight.ps1 on Windows.
#
# Main entry points:
#   sh deploy/preflight.sh            # exit 0 if safe, 1 if an escape-prone setting is present
#   sh deploy/preflight.sh -q         # quiet (only prints on refusal)
#   PYTHON=python3.11 sh deploy/preflight.sh   # override the interpreter
#
# Reads/writes: runs `$PYTHON -m llmguard audit --json`; writes nothing. Exit code only.
#
# Rules and invariants: never changes anything; a non-zero exit must stop the caller. Fails
# closed (exit 1) if llmguard or python is missing.
#
# Tests: none automated; config_audit's container checks are unit-tested in tests/test_keep.py.
#
# Gotchas: keys off findings whose check starts "container." with severity "high"; keep in sync
# with config_audit. gpu.*/host.wsl findings are advisory and do NOT block startup. Uses only
# POSIX tools plus python for the JSON filter (no jq dependency).

set -eu
PYTHON="${PYTHON:-python3}"
QUIET=0
[ "${1:-}" = "-q" ] && QUIET=1
command -v "$PYTHON" >/dev/null 2>&1 || PYTHON=python

fail() { echo "[preflight] REFUSING TO START: $*" >&2; exit 1; }

OUT="$("$PYTHON" -m llmguard audit --json 2>/dev/null)" || fail "could not run '$PYTHON -m llmguard audit'. Fix llmguard first."
[ -n "$OUT" ] || fail "'$PYTHON -m llmguard audit' produced no output. Fix llmguard first."

# Filter to high container.* findings with python (stdlib json), print them, set exit status.
# The audit JSON is piped in on stdin; the filter is passed with -c so stdin stays the JSON.
printf '%s' "$OUT" | "$PYTHON" -c '
import json, sys
quiet = len(sys.argv) > 1 and sys.argv[1] == "1"
try:
    findings = json.load(sys.stdin)
except Exception:
    print("[preflight] REFUSING TO START: could not parse audit output as JSON.", file=sys.stderr)
    sys.exit(1)
blockers = [f for f in findings
            if f.get("severity") == "high" and str(f.get("check", "")).startswith("container.")]
if blockers:
    print("[preflight] host has escape-prone container settings:", file=sys.stderr)
    for b in blockers:
        print("  - [%s] %s: %s" % (b.get("check"), b.get("target"), b.get("message")), file=sys.stderr)
    print("[preflight] REFUSING TO START: %d blocker(s). Remove them (deploy/README.md) and re-run."
          % len(blockers), file=sys.stderr)
    sys.exit(1)
if not quiet:
    print("[preflight] OK: no escape-prone container settings found.")
sys.exit(0)
' "$QUIET"
