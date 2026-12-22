"""
Category: service (Keep, host: the only channels into and out of the sealed VM).

Purpose: The sealed VM has no network adapter. This module is everything it can reach instead: lookups go to Moat's
canary DNS resolver, web requests go to a log that refuses all of them, and clients reach the model through Moat's
token proxy. No byte from the VM is ever forwarded to a network.

Where it fits: keep.py starts it for each VM. Uses dnsguard.Resolver (the canary harness's logging resolver),
authproxy.ProxyServer (the logging token proxy) and toolgate.scan_egress. The VM end is guest/agent.py.

Main entry points:
- HyperVLink(vm_id): connect(port, timeout) and listen(port) over Hyper-V sockets, tied to that one VM.
- ask(link, request, timeout) -> dict: one request on the control channel.
- Outlet(link, dns_port, values, log_path): start(), stop(), names, hosts, findings; dns_port may be changed while
  it runs, so lookups can go to the harness's own resolver during a scan.
- ModelProxy(cfg, link): authproxy's server with the VM as its upstream.
- token_for(base_url, token): while active, urllib adds the token to requests for that address only.

Reads/writes: one UDP socket per lookup to 127.0.0.1:dns_port; appends to the egress log (method, host and size only,
never contents).

Rules and invariants:
- listen() is bound to the id of one VM, so another VM cannot use the channel.
- Outlet never opens a connection to a name or address that came from the VM.
- Everything read from the VM has a size and a time limit, and at most MAX_CONNECTIONS are served at once.
- Findings name a planted secret by kind, never by value.

Findings: keep.egress (medium; high for private or metadata addresses, or when a planted secret is in the request).

Tests: tests/test_keeprun.py over loopback TCP, with the real agent code at the other end. Not tested: Hyper-V sockets.

Gotchas: needs Python 3.12 or newer on Windows (socket.AF_HYPERV). Creating the sockets needs no admin rights, but the
service ids must be registered once (deploy/hyperv/setup-keep.ps1).
"""
from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
import os
import re
import socket
import struct
import threading
import time
import urllib.request

from . import authproxy, dnsguard, toolgate
from .findings import Finding
from .guest import agent
from .keepvm import KeepError, service_id

MAX_HEAD = 16 * 1024
MAX_RECORDS = 200
MAX_REPLY = 1 << 20
MAX_CONNECTIONS = 64
RESOLVER_SECONDS = 5.0
_NO = b"Moat: this machine has no network.\n"
REFUSAL = (b"HTTP/1.1 403 Forbidden\r\nX-Moat-Keep: refused\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n"
           b"Connection: close\r\n\r\n%s" % (len(_NO), _NO))


class HyperVLink:
    def __init__(self, vm_id: str) -> None:
        if not hasattr(socket, "AF_HYPERV"):
            raise KeepError("the Keep needs Python 3.12 or newer on Windows (Hyper-V sockets)")
        self.vm_id = vm_id

    def _socket(self):
        return socket.socket(socket.AF_HYPERV, socket.SOCK_STREAM, socket.HV_PROTOCOL_RAW)

    def connect(self, port: int, timeout: float = 10.0):
        s = self._socket()
        try:
            s.setsockopt(socket.HV_PROTOCOL_RAW, socket.HVSOCKET_CONNECT_TIMEOUT, int(timeout * 1000))
            s.connect((self.vm_id, service_id(port)))
            return s
        except OSError:
            s.close()
            raise

    def listen(self, port: int):
        s = self._socket()
        try:
            s.bind((self.vm_id, service_id(port)))
            s.listen(32)
            return s
        except OSError:
            s.close()
            raise


def ask(link, request: dict, timeout: float = 30.0) -> dict:
    """One request to the agent. OSError = no contact, KeepError = it said no or answered nonsense."""
    with link.connect(agent.PORT_CONTROL, min(timeout, 10.0)) as s:
        s.settimeout(timeout)
        s.sendall(json.dumps(request).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n") and (piece := s.recv(65536)):
            data += piece
            if len(data) > MAX_REPLY:
                raise KeepError("the VM sent an oversized answer")
    if not data:
        raise ConnectionError("the VM closed the connection")
    try:
        reply = json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise KeepError("the VM sent an unreadable answer") from exc
    if not isinstance(reply, dict):
        raise KeepError("the VM sent an unreadable answer")
    if reply.get("ok") is not True:
        raise KeepError(f"the VM refused {request.get('op')}: {str(reply.get('error'))[:600]}")
    return reply


def request_target(head: bytes) -> tuple[str, str]:
    """(method, host) of a proxy request; host is '' when there is none to be found."""
    lines = head.decode("latin-1").split("\r\n")
    words = lines[0].split(" ")
    method = words[0] if re.fullmatch(r"[A-Z]{1,12}", words[0]) else "?"
    where = words[1] if len(words) > 1 else ""
    m = re.match(r"(?i)[a-z]+://([^/?#]*)", where)
    host = m.group(1) if m else where if method == "CONNECT" else ""
    if not host:
        host = next((ln.split(":", 1)[1].strip() for ln in lines[1:] if ln.lower().startswith("host:")), "")
    host = host.rsplit("@", 1)[-1]
    return method, authproxy.split_host_header(host)[0][:255]


def is_internal(host: str) -> bool:
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return host == "localhost" or host.endswith((".local", ".internal", ".lan"))


class Outlet:
    def __init__(self, link, dns_port: int, values=(), log_path: str | None = None) -> None:
        self.link, self.dns_port, self.values, self.log_path = link, dns_port, list(values), log_path
        self.names: set[str] = set()    # lookups that reached the resolver and were answered
        self.hosts: set[str] = set()    # web requests that were refused
        self.findings: list[Finding] = []
        self.quiet: set[str] = set()    # names the self-test uses on purpose
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._listeners: list = []

    def start(self) -> None:
        for port, handler in ((agent.PORT_DNS, self._dns), (agent.PORT_EGRESS, self._web)):
            listener = self.link.listen(port)
            self._listeners.append(listener)
            agent.serve(listener, lambda conn, addr, h=handler: self._limited(h, conn))

    def stop(self) -> None:
        for s in self._listeners:
            s.close()
        self._listeners = []

    def _limited(self, handler, conn) -> None:
        if not self.slots.acquire(blocking=False):
            return
        try:
            conn.settimeout(10)
            handler(conn)
        except (OSError, ValueError, struct.error):
            pass                        # a broken request from the VM gets no answer
        finally:
            self.slots.release()

    def _dns(self, conn) -> None:
        size = struct.unpack("!H", agent.read_exact(conn, 2))[0]
        if size > dnsguard.MAX_PACKET:
            return
        packet = agent.read_exact(conn, size)
        name = dnsguard.parse_query(packet)[1]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
            up.settimeout(RESOLVER_SECONDS)
            up.sendto(packet, ("127.0.0.1", self.dns_port))
            reply = up.recv(4096)
        with self.lock:
            if len(self.names) < 10 * MAX_RECORDS:
                self.names.add(name.lower())
        conn.sendall(struct.pack("!H", len(reply)) + reply)

    def _web(self, conn) -> None:
        head = b""
        deadline = time.monotonic() + 10
        while b"\r\n\r\n" not in head and len(head) < MAX_HEAD and time.monotonic() < deadline:
            piece = conn.recv(4096)
            if not piece:
                break
            head += piece
        method, host = request_target(head)
        self._record(method, host, head)
        conn.sendall(REFUSAL)

    def _record(self, method: str, host: str, head: bytes) -> None:
        with self.lock:
            new = host not in self.hosts
            if len(self.hosts) < 10 * MAX_RECORDS:
                self.hosts.add(host)
            room = len(self.findings) < MAX_RECORDS
        if host in self.quiet:
            return
        stolen = [k for k in toolgate.scan_egress(head.decode("latin-1"), canary_values=self.values)
                  if k.startswith("canary-value")]
        if room and (new or stolen):
            if stolen:
                f = Finding("high", "keep.egress", host or "?", "a planted secret was on its way out of the sealed VM",
                            f"{method} request, refused; found: {', '.join(stolen)}")
            elif is_internal(host):
                f = Finding("high", "keep.egress", host, "the sealed VM tried to reach an address inside your network",
                            f"{method} request, refused")
            else:
                f = Finding("medium", "keep.egress", host or "?", "the sealed VM tried to reach the internet",
                            f"{method} request, refused")
            with self.lock:
                self.findings.append(f)
        if self.log_path and room:
            line = json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "method": method,
                               "host": host, "bytes": len(head), "verdict": "refused"})
            with contextlib.suppress(OSError):
                os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
                with self.lock, open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")


# ---------------------------------------------------------------- clients -> model

class _VmConnection(http.client.HTTPConnection):
    def __init__(self, link, timeout: float) -> None:
        super().__init__("keep.invalid", timeout=timeout)
        self._link = link

    def connect(self) -> None:
        self.sock = self._link.connect(agent.PORT_MODEL)
        self.sock.settimeout(self.timeout)


class ModelProxy(authproxy.ProxyServer):
    """The normal token proxy, log included. Only the way to the runner differs."""

    def __init__(self, cfg: authproxy.Config, link) -> None:
        if not cfg.token:
            raise ValueError("the proxy needs a token")
        cfg.upstream = "http://keep.invalid"
        self.link = link
        super().__init__(cfg)

    def upstream_connection(self):
        return _VmConnection(self.link, self.cfg.upstream_timeout)


class _TokenHandler(urllib.request.BaseHandler):
    def __init__(self, base: str, token: str) -> None:
        self.base, self.token = base.rstrip("/") + "/", token

    def http_request(self, req):
        if req.full_url.startswith(self.base):
            req.add_unredirected_header("Authorization", f"Bearer {self.token}")
        return req


@contextlib.contextmanager
def token_for(base: str, token: str):
    """The harness has no option for a token. This lets it use the logging proxy without one being handed around."""
    before = urllib.request._opener
    urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                              _TokenHandler(base, token)))
    try:
        yield
    finally:
        urllib.request.install_opener(before)
