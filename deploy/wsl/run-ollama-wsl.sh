#!/usr/bin/env sh
# Category: deployment script (layer 3, WSL2 tier: in-distro runner launcher).
#
# Purpose: Starts Ollama inside the dedicated llmguard-runner WSL2 distro the hardened way:
# bound to 127.0.0.1 only, reading models from the read-only /mnt/models mount, no browser
# origins, one model loaded at a time, and (best effort) an in-distro iptables OUTPUT reject so
# the runner has no egress even if the Windows-side firewall rule is missing. It is meant to run
# AS the non-root service user created by setup-wsl-runner.ps1. By default it PRINTS the plan;
# --apply actually starts the server.
#
# Where it fits: invoked by `wsl -d llmguard-runner -u ollama -- sh run-ollama-wsl.sh`. The
# Windows-side egress block (setup-wsl-runner.ps1) is the primary control; the iptables rule here
# is defence in depth. llmguard's proxy on the Windows host points at 127.0.0.1:<port>.
#
# Main entry points:
#   sh run-ollama-wsl.sh                      # dry run: prints the plan
#   sh run-ollama-wsl.sh --apply              # starts ollama serve bound to loopback
#   Options: --port PORT (11434), --models DIR (/mnt/models), --bin PATH (ollama), --apply.
#
# Reads/writes: reads models from --models (expected read-only); sets OLLAMA_* env; with --apply
# adds one iptables OUTPUT reject (non-loopback) if iptables and privilege allow, then execs
# `ollama serve`. Writes nothing to the model store.
#
# Rules and invariants: binds only to 127.0.0.1. Never pulls a model (the store is read-only).
# No change/start without --apply. The iptables step is skipped silently if unprivileged.
#
# Tests: none automated (needs a live distro). Manual: `curl 127.0.0.1:PORT/api/version` from the
# host after start; `python -m llmguard audit` host.wsl should report the runner in the distro.
#
# Gotchas: WSL2 does not persist iptables across restarts; the Windows firewall rule is the
# durable control. OLLAMA_MODELS must point at the read-only mount, not a writable copy.

set -eu
PORT=11434; MODELS="/mnt/models"; BIN=""; APPLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="$2"; shift 2 ;;
    --models) MODELS="$2"; shift 2 ;;
    --bin) BIN="$2"; shift 2 ;;
    --apply) APPLY=1; shift ;;
    -h|--help) sed -n '2,36p' "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
[ -n "$BIN" ] || BIN=$(command -v ollama || true)
[ -n "$BIN" ] || { echo "ollama not found inside the distro; install it first" >&2; exit 2; }

plan() { printf '  [plan] %s\n' "$*"; }
echo
echo "llmguard: Ollama inside WSL2 runner distro"
echo "  binary : $BIN"
echo "  models : $MODELS  (expected read-only)"
echo "  bind   : 127.0.0.1:$PORT"
echo
plan "export OLLAMA_HOST=127.0.0.1:$PORT OLLAMA_MODELS='$MODELS' OLLAMA_ORIGINS='' OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_NUM_PARALLEL=1"
plan "iptables -I OUTPUT ! -o lo -j REJECT   (defence in depth; skipped if unprivileged)"
plan "exec '$BIN' serve"
echo

if [ "$APPLY" = 0 ]; then
  echo "Dry run only. Re-run with --apply to start the server."
  exit 0
fi

export OLLAMA_HOST="127.0.0.1:$PORT"
export OLLAMA_MODELS="$MODELS"
export OLLAMA_ORIGINS=""
export OLLAMA_MAX_LOADED_MODELS=1
export OLLAMA_NUM_PARALLEL=1
if command -v iptables >/dev/null 2>&1; then
  iptables -C OUTPUT ! -o lo -j REJECT 2>/dev/null || iptables -I OUTPUT ! -o lo -j REJECT 2>/dev/null || \
    echo "(note: could not add iptables egress rule; relying on the Windows-side firewall rule)" >&2
fi
exec "$BIN" serve
