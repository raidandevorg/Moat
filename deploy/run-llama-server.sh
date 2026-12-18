#!/usr/bin/env sh
# Category: deployment script (layer 3, native llama.cpp on Linux / macOS).
#
# Purpose: Starts llama-server hardened without Docker: bound to 127.0.0.1 on a non-default
# port, with an API key file so the runner port itself needs a token, with the model directory
# made read-only (chmod), and with outbound traffic from the server blocked. Linux blocks by
# process owner (iptables/nft "owner" match) because ufw cannot filter per program; the script
# therefore prefers to run llama-server as a dedicated user (default: llama). By default it
# only PRINTS the plan; --apply plus typing YES makes the changes (sudo is required for the
# chown/firewall parts; the server start itself is not privileged).
#
# Where it fits: the runner behind llmguard/authproxy.py. Start the proxy with
#   LLMGUARD_UPSTREAM_TOKEN="$(cat ~/.llmguard/llama-server.key)" \
#   python -m llmguard proxy serve --upstream http://127.0.0.1:8081
# See deploy/README.md.
#
# Main entry points:
#   sh deploy/run-llama-server.sh -m /models/x.gguf                 # dry run
#   sh deploy/run-llama-server.sh -m /models/x.gguf --apply         # prompts YES
#   Options: -m MODEL (required), -p PORT (8081), -b LLAMA_SERVER, -k KEYFILE, -u RUNUSER
#            (llama; "" = current user, no egress block), --no-acl, --no-firewall,
#            --no-preflight, --apply, -- EXTRA ARGS passed to llama-server. It runs
#            deploy/preflight.sh first (read-only host inspection) and refuses to start on an
#            escape-prone container host; --no-preflight skips that gate.
#
# Reads/writes: reads the model; creates the key file 0600 if missing; with --apply: chmod
# -R a-w on the model DIRECTORY (and chown to RUNUSER if set), adds an iptables + ip6tables
# OUTPUT rule rejecting packets owned by RUNUSER except to loopback (idempotent: deleted
# first if present). macOS: prints the equivalent pf anchor lines instead of applying them.
#
# Rules and invariants: no change without --apply AND an interactive "YES". Every change is
# printed first. Never binds to anything but 127.0.0.1. The key is never echoed.
#
# Tests: none automated. Manual: `sudo iptables -S OUTPUT | grep llmguard`,
# `ls -ld <modeldir>` shows no w bits, `curl 127.0.0.1:8081/health` answers 401 without the key.
#
# Gotchas:
# - iptables rules are not persistent across reboot; use iptables-persistent / your distro's
#   mechanism, or re-run with --apply after boot.
# - Revert the chmod with `chmod -R u+w <modeldir>` (as the owner) before adding models.
# - The dedicated user must exist (`sudo useradd -r -s /usr/sbin/nologin llama`); the script
#   never creates users.
# - --api-key makes llama-server answer 401 to llmguard's own audit probes on this port; that
#   is intended. Audit the proxy port (README step 5).

set -eu

MODEL=""; PORT=8081; BIN=""; KEYFILE="${HOME}/.llmguard/llama-server.key"; RUNUSER="llama"
APPLY=0; NOACL=0; NOFW=0; NOPREFLIGHT=0
while [ $# -gt 0 ]; do
  case "$1" in
    -m) MODEL="$2"; shift 2 ;;
    -p) PORT="$2"; shift 2 ;;
    -b) BIN="$2"; shift 2 ;;
    -k) KEYFILE="$2"; shift 2 ;;
    -u) RUNUSER="$2"; shift 2 ;;
    --apply) APPLY=1; shift ;;
    --no-acl) NOACL=1; shift ;;
    --no-firewall) NOFW=1; shift ;;
    --no-preflight) NOPREFLIGHT=1; shift ;;
    --) shift; break ;;
    -h|--help) sed -n '2,46p' "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
[ -n "$MODEL" ] || { echo "usage: $0 -m MODEL.gguf [-p PORT] [-u USER|''] [--apply] [--no-preflight] [-- extra llama-server args]" >&2; exit 2; }

# Host preflight (read-only): refuse to start on an escape-prone container host. Runs even in
# dry-run mode so you see the refusal first. --no-preflight skips it.
if [ "$NOPREFLIGHT" = 0 ]; then
  sh "$(dirname "$0")/preflight.sh" -q || {
    echo "host preflight failed (see above); not starting. Pass --no-preflight only if you accept the risk." >&2
    exit 1
  }
fi

[ -f "$MODEL" ] || { echo "model not found: $MODEL" >&2; exit 2; }
MODELDIR=$(cd "$(dirname "$MODEL")" && pwd)
MODEL="$MODELDIR/$(basename "$MODEL")"
[ -n "$BIN" ] || BIN=$(command -v llama-server || true)
[ -n "$BIN" ] || { echo "llama-server not on PATH; pass -b" >&2; exit 2; }
OS=$(uname -s)

plan() { printf '  [plan] %s\n' "$*"; }
echo
echo "llmguard: hardened llama-server launch"
echo "  binary : $BIN"
echo "  model  : $MODEL"
echo "  bind   : 127.0.0.1:$PORT  (api key required; file: $KEYFILE)"
[ -n "$RUNUSER" ] && echo "  user   : $RUNUSER" || echo "  user   : $(id -un)  (no dedicated user: egress block NOT possible)"
echo
[ -f "$KEYFILE" ] || plan "create key file $KEYFILE (mode 0600)"
if [ "$NOACL" = 0 ]; then
  [ -n "$RUNUSER" ] && plan "sudo chown -R root:$RUNUSER '$MODELDIR'"
  plan "chmod -R a-w '$MODELDIR'   (revert: chmod -R u+w '$MODELDIR')"
fi
if [ "$NOFW" = 0 ] && [ -n "$RUNUSER" ]; then
  if [ "$OS" = "Linux" ]; then
    plan "sudo iptables  -I OUTPUT -m owner --uid-owner $RUNUSER ! -o lo -j REJECT -m comment --comment llmguard-llama-egress"
    plan "sudo ip6tables -I OUTPUT -m owner --uid-owner $RUNUSER ! -o lo -j REJECT -m comment --comment llmguard-llama-egress"
  else
    plan "pf (macOS): add to /etc/pf.anchors/llmguard: 'block out quick user $RUNUSER to !127.0.0.0/8' then pfctl -f /etc/pf.conf (printed only; not applied)"
  fi
fi
SERVER_ARGS="--host 127.0.0.1 --port $PORT -m '$MODEL' --api-key-file '$KEYFILE' --no-webui --log-disable $*"
if [ -n "$RUNUSER" ]; then plan "sudo -u $RUNUSER '$BIN' $SERVER_ARGS"; else plan "'$BIN' $SERVER_ARGS"; fi
echo

if [ "$APPLY" = 0 ]; then
  echo "Dry run only. Re-run with --apply to make the changes above (you will be asked to confirm)."
  exit 0
fi
printf 'Type YES to apply the changes and start the server: '
read -r ANSWER
[ "$ANSWER" = "YES" ] || { echo "Aborted; nothing changed."; exit 1; }

if [ ! -f "$KEYFILE" ]; then
  mkdir -p "$(dirname "$KEYFILE")"
  umask 077
  if command -v openssl >/dev/null 2>&1; then openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > "$KEYFILE"
  else head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$KEYFILE"; fi
  chmod 600 "$KEYFILE"
  echo "created $KEYFILE"
fi
if [ -n "$RUNUSER" ]; then
  id "$RUNUSER" >/dev/null 2>&1 || { echo "user $RUNUSER does not exist (sudo useradd -r -s /usr/sbin/nologin $RUNUSER)" >&2; exit 2; }
  sudo install -m 0640 -o root -g "$RUNUSER" "$KEYFILE" "$KEYFILE.$RUNUSER"   # readable copy for the service user
  KEYFILE="$KEYFILE.$RUNUSER"
fi

if [ "$NOACL" = 0 ]; then
  [ -n "$RUNUSER" ] && sudo chown -R "root:$RUNUSER" "$MODELDIR"
  if [ -n "$RUNUSER" ]; then sudo chmod -R a-w "$MODELDIR"; else chmod -R a-w "$MODELDIR"; fi
  echo "model directory is read-only"
fi

if [ "$NOFW" = 0 ] && [ -n "$RUNUSER" ] && [ "$OS" = "Linux" ]; then
  for IPT in iptables ip6tables; do
    command -v "$IPT" >/dev/null 2>&1 || { echo "$IPT not found; skipping"; continue; }
    sudo "$IPT" -D OUTPUT -m owner --uid-owner "$RUNUSER" ! -o lo -j REJECT -m comment --comment llmguard-llama-egress 2>/dev/null || true
    sudo "$IPT" -I OUTPUT -m owner --uid-owner "$RUNUSER" ! -o lo -j REJECT -m comment --comment llmguard-llama-egress
  done
  echo "outbound traffic from user $RUNUSER is now rejected (except loopback)"
elif [ "$NOFW" = 0 ] && [ -n "$RUNUSER" ]; then
  echo "NOTE: egress block printed above was not applied on $OS; add it to pf by hand."
fi

echo
echo "Starting llama-server. Point the proxy at it:"
echo "  LLMGUARD_UPSTREAM_TOKEN=\"\$(cat '$KEYFILE')\" python -m llmguard proxy serve --upstream http://127.0.0.1:$PORT"
echo
if [ -n "$RUNUSER" ]; then
  exec sudo -u "$RUNUSER" "$BIN" --host 127.0.0.1 --port "$PORT" -m "$MODEL" --api-key-file "$KEYFILE" --no-webui --log-disable "$@"
else
  exec "$BIN" --host 127.0.0.1 --port "$PORT" -m "$MODEL" --api-key-file "$KEYFILE" --no-webui --log-disable "$@"
fi
