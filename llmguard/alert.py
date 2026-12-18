"""
Category: library module + CLI (layer 5 alerting, self-owned).

Purpose: Delivers canary / DNS / gate alerts to an endpoint you own instead of a third-party
canary service (a compromised vendor would otherwise learn when and where decoys fire, and
could silence them). Alerter posts one JSON object per Finding with a bearer token and an HMAC
signature over the body; failures are spooled to disk and replayed on the next send so a
receiver that is down loses nothing. Receiver is the matching stdlib HTTP server: it verifies
token and signature, appends the alert as a JSON line to a log, and can hand it to a local
command (a toast, a pager script) on stdin.

Where it fits: canary.watch (file decoys + honeypot), dnsguard (DNS canary queries) and
toolgate (honey tools) create Findings; this module ships them. Imports findings and httputil only.
Run as `python -m llmguard alert ...` (dispatched by __main__.DELEGATED).

Main entry points:
- Alerter(url, token, timeout=5.0, spool_path=DEFAULT_SPOOL, allow_insecure=False, source="llmguard"):
  send(finding) -> bool, flush() -> int (replay the spool), as_payload(finding) -> dict.
- Receiver(port, token, bind="127.0.0.1", log_path=DEFAULT_LOG, run=None): start()/stop(), .port,
  .received (list of dicts, for tests). POST /alert only.
- sign(token, body: bytes) -> str, check_url(url, allow_insecure) -> None | raises ValueError.
- load_or_create_token(path) -> str (owner-only file, 43 chars), DEFAULT_TOKEN_FILE.
- main(argv) -> int: `alert receive [--port 18792] [--bind IP] [--token-file P] [--log P] [--run CMD]`,
  `alert send --url U [--token-file P] [--severity S] --message M [--allow-insecure]`,
  `alert flush --url U [--token-file P]`.

Reads/writes: ~/.llmguard/alert.token (created, private), ~/.llmguard/alerts.spool.jsonl
(undelivered alerts), ~/.llmguard/alerts.log (receiver side). Network: only the URL you give.

Rules and invariants: an http:// URL is accepted only for loopback / RFC1918 / link-local hosts
unless allow_insecure; https anywhere. The token never appears in payloads, logs or findings.
Receiver binds loopback unless --bind says otherwise, drops bodies over 64 KiB, answers 401 with
no detail on any auth failure, and compares signatures with hmac.compare_digest. send() never
raises: a failed delivery returns False and is spooled. The --run command receives the alert on
stdin only (nothing from the network reaches a command line).

Tests: tests/test_alert.py (round trip, bad token, bad signature, spool and replay, URL policy,
payload shape, --run hook, oversize body).

Gotchas: the receiver has no TLS; put it on loopback or behind your own reverse proxy / VPN.
Spooled alerts carry their original timestamp so a late delivery is not mistaken for a new hit.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from . import httputil
from .findings import SEVERITIES, Finding

HOME = os.path.join(os.path.expanduser("~"), ".llmguard")
DEFAULT_TOKEN_FILE = os.path.join(HOME, "alert.token")
DEFAULT_SPOOL = os.path.join(HOME, "alerts.spool.jsonl")
DEFAULT_LOG = os.path.join(HOME, "alerts.log")
DEFAULT_PORT = 18792
MAX_BODY = 64 * 1024
SIG_HEADER = "X-LLMGuard-Signature"


# ------------------------------------------------------------------ shared helpers

def _restrict_perms(path: str) -> None:
    try:
        if os.name == "nt":
            user = os.environ.get("USERNAME", "")
            if user:
                subprocess.run(["icacls", path, "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
                               capture_output=True, timeout=15, check=False)
        else:
            os.chmod(path, 0o600)
    except (OSError, subprocess.SubprocessError):
        pass


def load_or_create_token(path: str = DEFAULT_TOKEN_FILE) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            tok = fh.read().strip()
        if len(tok) >= 32:
            return tok
    except OSError:
        pass
    tok = secrets.token_urlsafe(32)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(tok + "\n")
    _restrict_perms(path)
    return tok


def sign(token: str, body: bytes) -> str:
    return "sha256=" + hmac.new(token.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _is_private_host(host: str) -> bool:
    if host in ("localhost",) or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


def check_url(url: str, allow_insecure: bool = False) -> None:
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("alert URL must be http(s)://host[:port]/path")
    if u.scheme == "http" and not allow_insecure and not _is_private_host(u.hostname):
        raise ValueError("plain http to a public host would leak alerts; use https or --allow-insecure")


# ------------------------------------------------------------------ sender

class Alerter:
    def __init__(self, url: str, token: str, timeout: float = 5.0, spool_path: str = DEFAULT_SPOOL,
                 allow_insecure: bool = False, source: str = "llmguard"):
        check_url(url, allow_insecure)
        self.url = url
        self.token = token
        self.timeout = timeout
        self.spool_path = spool_path
        self.source = source
        self._lock = threading.Lock()

    def as_payload(self, f: Finding) -> dict:
        return {
            "source": self.source,
            "host": socket.gethostname(),
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "severity": f.severity, "check": f.check, "target": f.target,
            "message": f.message, "detail": f.detail,
        }

    def _post(self, payload: dict) -> bool:
        body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
        req = urllib.request.Request(self.url, data=body, method="POST", headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.token}",
            SIG_HEADER: sign(self.token, body),
            "User-Agent": "llmguard-alert/1",
        })
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return 200 <= resp.status < 300
        except (urllib.error.URLError, OSError, ValueError):
            return False

    def _spool(self, payload: dict) -> None:
        try:
            os.makedirs(os.path.dirname(self.spool_path) or ".", exist_ok=True)
            with open(self.spool_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, ensure_ascii=True) + "\n")
        except OSError:
            pass

    def flush(self) -> int:
        """Replay spooled alerts in order; stop at the first failure. Returns how many were delivered."""
        with self._lock:
            try:
                with open(self.spool_path, encoding="utf-8") as fh:
                    lines = [ln for ln in fh.read().splitlines() if ln.strip()]
            except OSError:
                return 0
            sent = 0
            for ln in lines:
                try:
                    payload = json.loads(ln)
                except ValueError:
                    sent += 1  # unreadable line: drop it rather than wedge the queue
                    continue
                if not self._post(payload):
                    break
                sent += 1
            rest = lines[sent:]
            try:
                if rest:
                    with open(self.spool_path, "w", encoding="utf-8") as fh:
                        fh.write("\n".join(rest) + "\n")
                else:
                    os.remove(self.spool_path)
            except OSError:
                pass
            return sent

    def send(self, f: Finding) -> bool:
        payload = self.as_payload(f)
        if os.path.exists(self.spool_path):
            self.flush()
        if self._post(payload):
            return True
        self._spool(payload)
        return False


# ------------------------------------------------------------------ receiver

class Receiver:
    def __init__(self, port: int = DEFAULT_PORT, token: str | None = None, bind: str = "127.0.0.1",
                 log_path: str = DEFAULT_LOG, run: str | None = None):
        self.token = token or load_or_create_token()
        self.log_path = log_path
        self.run = run
        self.received: list[dict] = []
        self._lock = threading.Lock()
        rx = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self, code: int, payload: bytes = b"") -> None:
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if payload:
                    self.wfile.write(payload)
                if code >= 400:
                    self.close_connection = True

            def do_POST(self):
                if self.path != "/alert":
                    self._reply(404, b'{"ok":false,"error":"not found"}')
                    return httputil.drain(self)
                length = int(self.headers.get("Content-Length") or 0)
                if length <= 0 or length > MAX_BODY:
                    self._reply(413, b'{"ok":false,"error":"body size"}')
                    return httputil.drain(self)
                body = self.rfile.read(length)
                auth = self.headers.get("Authorization", "")
                good_tok = auth.startswith("Bearer ") and hmac.compare_digest(auth[7:].strip(), rx.token)
                good_sig = hmac.compare_digest(self.headers.get(SIG_HEADER, ""), sign(rx.token, body))
                if not (good_tok and good_sig):
                    return self._reply(401, b'{"ok":false,"error":"unauthorized"}')
                try:
                    alert = json.loads(body.decode("utf-8"))
                    if not isinstance(alert, dict):
                        raise ValueError
                except ValueError:
                    return self._reply(400, b'{"ok":false,"error":"bad json"}')
                alert["received"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
                alert["from"] = self.client_address[0]
                rx._store(alert)
                self._reply(200, b'{"ok":true}')

            def do_GET(self):
                self._reply(404, b'{"ok":false,"error":"POST /alert only"}')

        self._server = ThreadingHTTPServer((bind, port), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def _store(self, alert: dict) -> None:
        line = json.dumps(alert, ensure_ascii=True)
        with self._lock:
            self.received.append(alert)
            try:
                os.makedirs(os.path.dirname(self.log_path) or ".", exist_ok=True)
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except OSError:
                pass
        if self.run:
            try:
                subprocess.run(self.run, input=line.encode("utf-8"), shell=True, timeout=30,
                               capture_output=True, check=False)
            except (OSError, subprocess.SubprocessError):
                pass

    def start(self) -> "Receiver":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


# ------------------------------------------------------------------ CLI

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="llmguard alert", description="Self-owned alert delivery for llmguard.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pr = sub.add_parser("receive", help="run the alert receiver (POST /alert)")
    pr.add_argument("--port", type=int, default=DEFAULT_PORT)
    pr.add_argument("--bind", default="127.0.0.1", help="use a LAN address only behind your own VPN/proxy")
    pr.add_argument("--token-file", default=DEFAULT_TOKEN_FILE)
    pr.add_argument("--log", default=DEFAULT_LOG)
    pr.add_argument("--run", help="command to run per alert; the alert JSON arrives on its stdin")
    pr.add_argument("--duration", type=float, help="seconds to run (tests); default: until Ctrl-C")
    for name, hlp in (("send", "send one alert (use it to test the path)"), ("flush", "replay spooled alerts")):
        p = sub.add_parser(name, help=hlp)
        p.add_argument("--url", required=True)
        p.add_argument("--token-file", default=DEFAULT_TOKEN_FILE)
        p.add_argument("--spool", default=DEFAULT_SPOOL)
        p.add_argument("--allow-insecure", action="store_true")
        if name == "send":
            p.add_argument("--severity", choices=SEVERITIES, default="info")
            p.add_argument("--message", required=True)
            p.add_argument("--target", default="manual")
    a = ap.parse_args(argv)

    if a.cmd == "receive":
        if not _is_private_host(a.bind) and a.bind not in ("0.0.0.0",):
            print("refusing to bind a public address", file=sys.stderr)
            return 2
        rx = Receiver(a.port, load_or_create_token(a.token_file), a.bind, a.log, a.run).start()
        print(f"alert receiver on {a.bind}:{rx.port}; token file {a.token_file}; log {a.log}", flush=True)
        try:
            import time
            if a.duration:
                time.sleep(a.duration)
            else:
                while True:
                    time.sleep(3600)
        except KeyboardInterrupt:
            pass
        finally:
            rx.stop()
        return 0
    try:
        al = Alerter(a.url, load_or_create_token(a.token_file), spool_path=a.spool, allow_insecure=a.allow_insecure)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 2
    if a.cmd == "flush":
        n = al.flush()
        print(f"delivered {n} spooled alert(s)")
        return 0
    ok = al.send(Finding(a.severity, "alert.test", a.target, a.message))
    print("delivered" if ok else f"not delivered; spooled to {a.spool}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
