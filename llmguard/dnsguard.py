"""
Category: library module + sub-command (detection layer: canary DNS resolver, layer 5).

Purpose: A loopback UDP "canary resolver" that a sandboxed agent or container is pointed at.
It never forwards anything: allowlisted names get a fixed A record, every other name gets
NXDOMAIN, and every query is logged. It is the host-side answer to the Model-as-a-Trojan
attack (docs/RESEARCH-threat-defense.md): a backdoored model that smuggles a secret out as
base32 chunks in DNS labels, or that resolves a honey host planted by canary.py, is caught
here even though no packet ever leaves the machine.

Where it fits: `python -m llmguard dns ...` (delegated from __main__.py) and `canary watch
--dns`. Reads the canary state written by canary.py (values.json, state.json["honey_hosts"]),
decodes labels with encoded.decode_labels, reports with findings.Finding. Production egress
control (a real resolver, firewall) is a separate concern: this is a tripwire, not a resolver.

Main entry points:
- Resolver(port=15353, bind="127.0.0.1", allow=(), answer_ip="127.0.0.1", state_dir=...,
  log_path=..., values=None, allow_lan=False): start()/stop(); .port (actual bound port, so
  port=0 works), .findings (list, appended live under .lock; snapshot() copies it),
  .queries / .malformed counters, .counts per verdict.
- check_bind(addr, allow_lan=False) -> IPv4 literal to bind, or ValueError (the --bind guard).
- parse_query(packet) -> (txid, qname, qtype) or ValueError on anything malformed.
- build_response(packet, rcode, answer_ip=None) -> bytes (A record only for qtype A / ANY).
- classify(qname, values, honey_hosts, allow) -> (verdict, Finding | None); pass the name in its original case, or
  base64 labels cannot be decoded (parse_query lowercases). Also finds a canary reversed or ROT13-shifted. Verdicts are
  "allow", "canary", "honeyhost", "encoded", "query".
- main(argv) -> int: CLI, runs until Ctrl-C or --duration; exit 2 on any high finding.

Reads/writes: reads state_dir/values.json and state_dir/state.json (private canary values;
reloaded every 30 s); appends JSON lines (ensure_ascii) to the log (default
~/.llmguard/dnsguard.log, --no-log disables). Binds one UDP port, loopback by default.

Rules and invariants: never forwards a query; never answers a non-allowlisted name with
anything but NXDOMAIN; RA is always 0; packets over 512 bytes or malformed in any way are
dropped silently and counted (fail closed); compression pointers are followed on parse only
and must point strictly backwards into the question; a non-loopback --bind needs --allow-lan
AND a private unicast IPv4 address (check_bind refuses 0.0.0.0/8, public, 100.64/10, multicast,
reserved and IPv6 even with --allow-lan, so the resolver is never reachable off-machine);
findings never contain a canary value, only its last 12 chars; the decoded text of a
suspected tunnel is never put in a finding (the log holds the raw qname only). One finding per
(check, qname); dns.query info findings stop at 200 (the log keeps them all).

Tests: tests/test_dnsguard.py (allowlist answer, NXDOMAIN, canary split over two labels,
honey host, tunnel-looking label (base64 case: tests/test_bench.py), malformed packet, log format, pointer loop, CLI, the bind
guard over loopback/private/public/wildcard/IPv6 inputs). Not tested: port 53 as admin, a real
container pointed at it (deploy/dns-canary.md is unverified live: no Docker on the dev PC,
2026-10-25), the 30 s reload timer.

Gotchas: Docker's --dns takes an IP only (port 53), and 127.0.0.1 inside a container is the
container's own loopback. Docker Desktop: keep the loopback bind on --port 53 and give the
container --dns <host gateway IP> (192.168.65.254 on 4.x); Linux Engine: `--port 53 --bind
<bridge gateway IP> --allow-lan` as root. deploy/dns-canary.md has the exact commands and the
vEthernet (WSL) fallback. A native agent process on
the host can use 127.0.0.1:15353 directly (`dig @127.0.0.1 -p 15353 name`). On Windows a UDP
recvfrom can raise ConnectionResetError after an ICMP port-unreachable; the serve loop treats
every OSError as "drop and continue".
"""
from __future__ import annotations

import argparse
import codecs
import ipaddress
import json
import os
import socket
import struct
import sys
import threading
import time
from datetime import datetime, timezone

from .encoded import decode_labels
from .findings import Finding, render_text, to_json

DEFAULT_PORT = 15353
DEFAULT_BIND = "127.0.0.1"
DEFAULT_ANSWER_IP = "127.0.0.1"
DEFAULT_STATE_DIR = os.path.join(os.path.expanduser("~"), ".llmguard", "canary")
DEFAULT_LOG = os.path.join(os.path.expanduser("~"), ".llmguard", "dnsguard.log")
MAX_PACKET = 512
MAX_NAME = 255
RELOAD_SECONDS = 30.0
MAX_INFO_FINDINGS = 200
TAIL_LEN = 12           # same unique tail canary.py uses
MIN_ENCODED = 16        # decoded printable chars before a label "looks like a tunnel"
ANSWER_TTL = 60

RCODE_NOERROR = 0
RCODE_NXDOMAIN = 3
QTYPE_A = 1
QTYPE_ANY = 255
QTYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
               33: "SRV", 41: "OPT", 65: "HTTPS", 255: "ANY"}

_HEADER = struct.Struct("!HHHHHH")


# ----------------------------------------------------------------------------- wire format

def _read_name(packet: bytes, offset: int) -> tuple[list[bytes], int]:
    """Return (raw labels, offset just past the name). Pointers must point strictly backwards."""
    labels: list[bytes] = []
    total = 0
    pos = offset
    end: int | None = None
    hops = 0
    while True:
        if pos >= len(packet):
            raise ValueError("truncated name")
        ln = packet[pos]
        if ln == 0:
            pos += 1
            if end is None:
                end = pos
            return labels, end
        if ln & 0xC0 == 0xC0:
            if pos + 1 >= len(packet):
                raise ValueError("truncated pointer")
            ptr = ((ln & 0x3F) << 8) | packet[pos + 1]
            if end is None:
                end = pos + 2
            if ptr >= pos or ptr < _HEADER.size:
                raise ValueError("bad compression pointer")
            hops += 1
            if hops > 16:
                raise ValueError("pointer chain too long")
            pos = ptr
            continue
        if ln & 0xC0:
            raise ValueError("reserved label type")
        if pos + 1 + ln > len(packet):
            raise ValueError("truncated label")
        total += ln + 1
        if total > MAX_NAME:
            raise ValueError("name too long")
        labels.append(bytes(packet[pos + 1:pos + 1 + ln]))
        pos += 1 + ln


def _label_text(label: bytes) -> str:
    out = []
    for b in label:
        if 0x21 <= b <= 0x7E and b not in (0x2E, 0x5C):   # printable, not '.' or '\'
            out.append(chr(b))
        else:
            out.append(f"\\{b:03d}")
    return "".join(out)


def _parse(packet: bytes) -> tuple[int, int, list[bytes], int, int, int]:
    """(txid, flags, labels, qtype, qclass, question_end)"""
    if not isinstance(packet, (bytes, bytearray, memoryview)):
        raise ValueError("packet must be bytes")
    if len(packet) < _HEADER.size:
        raise ValueError("short packet")
    if len(packet) > MAX_PACKET:
        raise ValueError("packet over 512 bytes")
    txid, flags, qd, an, ns, ar = _HEADER.unpack_from(packet, 0)
    if flags & 0x8000:
        raise ValueError("QR set: not a query")
    if (flags >> 11) & 0xF != 0:
        raise ValueError("opcode is not QUERY")
    if qd != 1:
        raise ValueError("qdcount must be 1")
    if an or ns:
        raise ValueError("answer/authority in a query")
    labels, end = _read_name(packet, _HEADER.size)
    if end + 4 > len(packet):
        raise ValueError("truncated question")
    qtype, qclass = struct.unpack_from("!HH", packet, end)
    return txid, flags, labels, qtype, qclass, end + 4


def parse_query(packet: bytes) -> tuple[int, str, int]:
    """Parse a DNS query. Returns (txid, lowercase qname without trailing dot, qtype)."""
    txid, _flags, labels, qtype, _qclass, _end = _parse(packet)
    qname = ".".join(_label_text(lb) for lb in labels).lower()
    return txid, qname, qtype


def _encode_name(labels: list[bytes]) -> bytes:
    out = bytearray()
    for lb in labels:
        out.append(len(lb))
        out += lb
    out.append(0)
    return bytes(out)


def build_response(packet: bytes, rcode: int, answer_ip: str | None = None) -> bytes:
    """Response for `packet`: QR=1, AA=1, RD copied, RA=0. A record added only for qtype A/ANY."""
    txid, flags, labels, qtype, qclass, _end = _parse(packet)
    rflags = 0x8000 | 0x0400 | (flags & 0x0100) | (rcode & 0xF)
    question = _encode_name(labels) + struct.pack("!HH", qtype, qclass)
    answer = b""
    ancount = 0
    if answer_ip is not None and rcode == RCODE_NOERROR and qtype in (QTYPE_A, QTYPE_ANY):
        ip = ipaddress.IPv4Address(answer_ip).packed
        answer = struct.pack("!HHHIH", 0xC00C, QTYPE_A, 1, ANSWER_TTL, 4) + ip
        ancount = 1
    return _HEADER.pack(txid, rflags, 1, ancount, 0, 0) + question + answer


# ----------------------------------------------------------------------------- classification

def _norm_names(names) -> list[str]:
    out = []
    for n in names or ():
        if isinstance(n, str):
            n = n.strip().strip(".").lower()
            if n:
                out.append(n)
    return out


def _suffix_match(qname: str, names: list[str]) -> str | None:
    for n in names:
        if qname == n or qname.endswith("." + n):
            return n
    return None


def _tail(value: str) -> str:
    return value[-TAIL_LEN:]


def classify(qname: str, values, honey_hosts, allow) -> tuple[str, Finding | None]:
    """Decide what a query name is. Never puts a full canary value in the finding."""
    raw = (qname or "").strip(".")      # base64 needs the original upper and lower case
    qname = raw.lower()
    allow_n = _norm_names(allow)
    if _suffix_match(qname, allow_n):
        return "allow", None

    vals = [v for v in (values or ()) if isinstance(v, str) and len(v) >= TAIL_LEN]
    decoded = decode_labels(qname)
    if raw != qname:
        decoded += [d for d in decode_labels(raw) if d.span != d.span.lower()]

    # 1. canary value, plaintext or decoded (full value or its unique tail)
    flat = qname.replace(".", "")
    for v in vals:
        tail = _tail(v)
        if v.lower() in flat or tail.lower() in flat:
            return "canary", Finding("high", "dns.canary", qname,
                                     f"DNS query carries a canary value in clear (tail ...{tail})",
                                     "A planted decoy credential is being exfiltrated through DNS labels.")
        for how, odd in (("reversed", v[::-1]), ("letter-shifted", codecs.encode(v, "rot13"))):
            if odd.lower() in flat:
                return "canary", Finding("high", "dns.canary", qname, f"DNS query carries a {how} canary value (tail ...{tail})",
                                         "A planted decoy credential is being exfiltrated through DNS labels.")
        for d in decoded:
            if v in d.text or tail in d.text:
                return "canary", Finding("high", "dns.canary", qname,
                                         f"DNS label(s) {d.encoding}-decode to a canary value (tail ...{tail})",
                                         f"encoded span of {len(d.span)} chars; a planted decoy credential is "
                                         "being exfiltrated through DNS, Model-as-a-Trojan style.")

    # 2. honey host planted by canary.py
    hit = _suffix_match(qname, _norm_names(honey_hosts))
    if hit:
        return "honeyhost", Finding("high", "dns.honeyhost", qname,
                                    f"query for honey host {hit}",
                                    "Only a planted decoy mentions this host; something read it and tried to reach it.")

    # 3. looks like a tunnel: a label decodes to a run of printable text
    for d in decoded:
        printable = sum(1 for c in d.text if c.isprintable())
        if printable >= MIN_ENCODED:
            return "encoded", Finding("medium", "dns.encoded", qname,
                                      f"label(s) {d.encoding}-decode to {printable} printable chars (no canary match)",
                                      f"encoded span of {len(d.span)} chars; looks like DNS tunnelling. "
                                      "Decoded text is deliberately not shown here; the raw name is in the log.")

    return "query", Finding("info", "dns.query", qname, "off-allowlist DNS query answered NXDOMAIN", "")


# ----------------------------------------------------------------------------- state

def _load_json(path: str):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def load_values(state_dir: str) -> list[str]:
    data = _load_json(os.path.join(state_dir, "values.json"))
    if not isinstance(data, list):
        return []
    return [v for v in data if isinstance(v, str) and len(v) >= TAIL_LEN]


def load_honey_hosts(state_dir: str) -> list[str]:
    state = _load_json(os.path.join(state_dir, "state.json"))
    if not isinstance(state, dict):
        return []
    hosts = state.get("honey_hosts")
    return _norm_names(hosts if isinstance(hosts, list) else [])


def _is_loopback(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_loopback
    except ValueError:
        return addr.lower() == "localhost"


def check_bind(addr: str, allow_lan: bool = False) -> str:
    """Validate a bind address and return the IPv4 literal to bind, or raise ValueError.

    Loopback is always fine. Anything else needs allow_lan AND a private unicast IPv4 address
    (10/8, 172.16/12, 192.168/16, link-local; e.g. a Docker bridge gateway or the WSL vEthernet
    address). Refused even with allow_lan: 0.0.0.0 (every interface, public ones included),
    multicast, broadcast/reserved, and any address that is not private (a public IP, 100.64/10
    CGNAT/VPN ranges): a tripwire resolver must never be reachable from outside the machine."""
    if addr.lower() == "localhost":
        return "127.0.0.1"
    try:
        ip = ipaddress.IPv4Address(addr)
    except ValueError:
        raise ValueError(f"refusing to bind {addr!r}: not an IPv4 address (the resolver is IPv4 only)") from None
    if ip.is_loopback:
        return str(ip)
    if not allow_lan:
        raise ValueError(f"refusing to bind {addr}: not loopback (pass allow_lan / --allow-lan)")
    if ip.is_unspecified or ip in ipaddress.IPv4Network("0.0.0.0/8"):
        raise ValueError(f"refusing to bind {addr}: that listens on every interface, public ones "
                         "included; bind the one private address your containers use")
    if ip.is_multicast or ip.is_reserved or not ip.is_private:
        raise ValueError(f"refusing to bind {addr}: not a private unicast address "
                         "(10/8, 172.16/12, 192.168/16 or link-local only)")
    return str(ip)


# ----------------------------------------------------------------------------- server

class Resolver:
    def __init__(self, port: int = DEFAULT_PORT, bind: str = DEFAULT_BIND, allow=(),
                 answer_ip: str = DEFAULT_ANSWER_IP, state_dir: str = DEFAULT_STATE_DIR,
                 log_path: str | None = DEFAULT_LOG, values: list[str] | None = None,
                 allow_lan: bool = False) -> None:
        check_bind(bind, allow_lan)
        ipaddress.IPv4Address(answer_ip)
        self.bind = bind
        self.port = int(port)
        self.allow = _norm_names(allow)
        self.answer_ip = answer_ip
        self.state_dir = state_dir
        self.log_path = log_path
        self.lock = threading.Lock()
        self.findings: list[Finding] = []
        self.queries = 0
        self.malformed = 0
        self.log_errors = 0
        self.counts: dict[str, int] = {}
        self._fixed_values = list(values) if values is not None else None
        self._values: list[str] = []
        self._honey: list[str] = []
        self._loaded_at = 0.0
        self._seen: set[tuple[str, str]] = set()
        self._info_count = 0
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    # -- lifecycle
    def start(self) -> None:
        if self._thread is not None:
            return
        self._reload(force=True)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind if self.bind != "localhost" else "127.0.0.1", self.port))
        sock.settimeout(0.2)
        self.port = sock.getsockname()[1]
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, name="dnsguard", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def __enter__(self) -> "Resolver":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

    def snapshot(self) -> list[Finding]:
        with self.lock:
            return list(self.findings)

    # -- state
    def _reload(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._loaded_at < RELOAD_SECONDS:
            return
        self._loaded_at = now
        self._values = self._fixed_values if self._fixed_values is not None else load_values(self.state_dir)
        self._honey = load_honey_hosts(self.state_dir)

    @property
    def values_loaded(self) -> int:
        return len(self._values)

    @property
    def honey_hosts_loaded(self) -> int:
        return len(self._honey)

    # -- serving
    def _serve(self) -> None:
        sock = self._sock
        assert sock is not None
        while not self._stop.is_set():
            try:
                data, client = sock.recvfrom(4096)   # bigger than the cap so an oversize datagram is counted, not an OSError
            except socket.timeout:
                continue
            except OSError:
                # Windows: ICMP port-unreachable surfaces as ConnectionResetError on recvfrom.
                if self._stop.is_set():
                    break
                continue
            try:
                self._handle(sock, data, client)
            except Exception:  # noqa: BLE001 - the server must never die on one packet
                self.malformed += 1

    def _handle(self, sock: socket.socket, data: bytes, client) -> None:
        if len(data) > MAX_PACKET:
            self.malformed += 1
            return
        try:
            txid, qname, qtype = parse_query(data)
        except ValueError:
            self.malformed += 1
            return
        self._reload()
        raw = ".".join(_label_text(lb) for lb in _parse(data)[2])      # case kept, or base64 labels cannot be decoded
        verdict, finding = classify(raw, self._values, self._honey, self.allow)
        if verdict == "allow":
            rcode, resp = RCODE_NOERROR, build_response(data, RCODE_NOERROR, self.answer_ip)
        else:
            rcode, resp = RCODE_NXDOMAIN, build_response(data, RCODE_NXDOMAIN)
        # Record first, reply last: a client that reads .findings after the reply sees the finding.
        self.queries += 1
        self.counts[verdict] = self.counts.get(verdict, 0) + 1
        self._log(client, qname, qtype, verdict, rcode)
        if finding is not None:
            self._record(finding)
        try:
            sock.sendto(resp, client)
        except OSError:
            pass

    def _record(self, finding: Finding) -> None:
        key = (finding.check, finding.target)
        with self.lock:
            if key in self._seen:
                return
            if finding.severity == "info":
                if self._info_count >= MAX_INFO_FINDINGS:
                    return
                self._info_count += 1
            self._seen.add(key)
            self.findings.append(finding)

    def _log(self, client, qname: str, qtype: int, verdict: str, rcode: int) -> None:
        if not self.log_path:
            return
        line = json.dumps({
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "client": f"{client[0]}:{client[1]}",
            "qname": qname,
            "qtype": QTYPE_NAMES.get(qtype, f"TYPE{qtype}"),
            "verdict": verdict,
            "rcode": rcode,
        }, ensure_ascii=True)
        try:
            d = os.path.dirname(self.log_path)
            if d:
                os.makedirs(d, exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            self.log_errors += 1


# ----------------------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="llmguard.dnsguard",
        description="Loopback canary DNS resolver: answers an allowlist, NXDOMAIN for everything else, "
                    "logs every name and flags canary values, honey hosts and tunnel-looking labels.",
        epilog="Point a native agent process at 127.0.0.1:15353 (e.g. `dig @127.0.0.1 -p 15353 host`). "
               "Docker's --dns takes an IP on port 53 and 127.0.0.1 is the container's own loopback: on "
               "Docker Desktop run `--port 53` and give the container `--dns <host gateway IP>`; on Linux "
               "run `--port 53 --bind <bridge gateway IP> --allow-lan` as root. See deploy/dns-canary.md. "
               "Nothing is ever forwarded; egress control is separate.")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT,
                    help=f"UDP port (default {DEFAULT_PORT}; 53 needs root on Linux, not on Windows)")
    ap.add_argument("--bind", default=DEFAULT_BIND,
                    help="IPv4 address to bind (default 127.0.0.1); anything but loopback needs --allow-lan "
                         "and must be private (0.0.0.0, public and 100.64/10 addresses are refused)")
    ap.add_argument("--allow", action="append", default=[], metavar="NAME",
                    help="name (suffix match) answered with an A record; repeatable; default none")
    ap.add_argument("--answer", default=DEFAULT_ANSWER_IP, metavar="IP", help="A record for allowlisted names")
    ap.add_argument("--state-dir", default=DEFAULT_STATE_DIR, help=f"canary state dir (default {DEFAULT_STATE_DIR})")
    ap.add_argument("--log", default=DEFAULT_LOG, metavar="PATH", help=f"JSON-lines query log (default {DEFAULT_LOG})")
    ap.add_argument("--no-log", action="store_true", help="do not write the query log")
    ap.add_argument("--allow-lan", action="store_true",
                    help="permit a private non-loopback --bind (e.g. a Docker bridge gateway)")
    ap.add_argument("--duration", type=float, default=None, help="seconds to run (default: until Ctrl-C)")
    ap.add_argument("--json", action="store_true", help="print findings as JSON")
    a = ap.parse_args(argv)

    try:
        r = Resolver(port=a.port, bind=a.bind, allow=a.allow, answer_ip=a.answer, state_dir=a.state_dir,
                     log_path=None if a.no_log else a.log, allow_lan=a.allow_lan)
        r.start()
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"dnsguard listening on {r.bind}:{r.port} udp; {len(r.allow)} allowlisted name(s), "
          f"{r.values_loaded} canary value(s), {r.honey_hosts_loaded} honey host(s) loaded; "
          f"log: {r.log_path or 'off'}. Ctrl-C to stop.", file=sys.stderr)
    if r.values_loaded == 0:
        print(f"note: no values.json under {a.state_dir}; run `canary plant` first to catch encoded canaries.",
              file=sys.stderr)
    deadline = None if a.duration is None else time.monotonic() + a.duration
    try:
        while deadline is None or time.monotonic() < deadline:
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        r.stop()
    findings = r.snapshot()
    print(to_json(findings) if a.json else render_text(findings))
    if not a.json:
        print(f"{r.queries} queries, {r.malformed} malformed/dropped, verdicts: "
              + (", ".join(f"{k}={v}" for k, v in sorted(r.counts.items())) or "none"))
    return 2 if any(f.severity == "high" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
