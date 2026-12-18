"""
Category: library module + sub-command (detection layer: per-process network monitor, layer 5).

Purpose: Watches the network sockets of local model runners (Ollama, llama.cpp / llama-server,
LM Studio, vLLM, koboldcpp, ... plus any PID or process name the user names), like Little
Snitch / LuLu / `tcpdump -i pktap` but read-only and aimed at AI runners. It lists each
runner's sockets (snapshot), polls them into a JSONL timeline of opens and closes (watch),
turns what it sees into Findings (egress, wide listeners, hosts off the allow-list, IPs with no
DNS lookup behind them, churn and beacon-like cadence), and can optionally run tcpdump/tshark
for a headers-only packet capture of the runner's traffic.

Where it fits: `python -m llmguard.netwatch ...` today; the parent session adds a DELEGATED
entry ("netwatch") in __main__.py and a UI "Network" tab. Imports
findings.Finding, config_audit.RUNNERS (runner ports) and dnsguard.DEFAULT_LOG (path only).
Calls OS tools at runtime, each detected first: Windows netstat/tasklist (+ PowerShell for
python command lines), Linux /proc (+ `ss -tinH` for byte counters), macOS ps/lsof (+ nettop).

Main entry points:
- snapshot(pids=(), names=(), by_port=False, ...) -> Snapshot (.runners {pid: label},
  .conns [Conn], .notes, .source, .bytes_source; .to_dict()).
- watch(interval=2.0, count=None, duration=None, log_path=DEFAULT_TIMELINE, snap_fn=None, ...)
  -> generator of event dicts ("open" / "close" / "state"), each also appended to the JSONL.
- findings_from(snap=None, events=(), allow=None, dns_names=None, dns_cache=None,
  interval=2.0) -> [Finding]; ids netwatch.egress / .listen / .inbound / .unlisted / .nodns /
  .churn / .beacon / .partial.
- load_allow(path) -> Allow | None, load_dns_names(path) -> set | None, read_timeline(path).
- capture(snap, duration=30, payload=False, ...) -> dict (pcap path, summary path, notes);
  summarize_pcap(path) -> dict; strip_payload(src, dst) -> dict (pcap/pcapng in, pcap out).
- Pure parsers (unit-tested on fixtures): parse_netstat_windows, parse_tasklist_csv,
  parse_proc_net, parse_lsof, parse_nettop, parse_ss_bytes, parse_ps, parse_displaydns.
- main(argv) -> int: `netwatch snapshot|check|watch|capture|summary` (see --help).

Reads/writes: reads OS socket tables and process lists (process command lines are PRIVATE:
used only to recognise vLLM-style runners, never stored, printed or logged). Reads the allow
list (~/.llmguard/netwatch_allow.txt or --allow) and the dnsguard query log
(~/.llmguard/dnsguard.log; PRIVATE: may hold canary-derived names, so only membership tests are
done and no log line is ever copied into a finding). Appends events to ~/.llmguard/netwatch.jsonl
(remote addresses of your machine: private). Capture writes ~/.llmguard/captures/
netwatch-<time>.pcap and .summary.json: PRIVATE network data; headers only unless --payload.

Rules and invariants:
- Read-only: never changes firewall rules, never kills or signals a process (except stopping
  the capture tool it started itself), never opens a connection to a remote host, never does a
  DNS lookup (the OS DNS cache is read with `ipconfig /displaydns`, which sends nothing).
- Stdlib only; every external tool is optional and its absence becomes a note, not a crash.
- Without --payload a capture is cut to the end of the L4 header of every packet (strip_payload)
  before it is kept; the untrimmed temp file is deleted. Unknown link types keep 0 data bytes.
- A capture needs admin/root (or BPF/cap_net_raw rights); missing rights give a clear error.

Tests: tests/test_netwatch.py (fixtures in tests/fixtures/netwatch/: netstat -ano, tasklist,
/proc/net/tcp{,6}/udp, lsof, nettop, ss -tinH, ps, ipconfig /displaydns; a fake procfs; event
diffing and the JSONL; every finding id; the cadence heuristics; allow-list parsing; pcap and
pcapng payload stripping and summary on synthetic files; the CLI; a live loopback socket test
on this OS). Not tested: a real tcpdump/tshark run (none on the dev PC, 2026-10-27), pktap on a
real Mac, lsof/nettop live (macOS), `ss` live (Linux), non-English netstat state words.

Gotchas:
- Polling misses connections shorter than the interval; durations and cadence are only as
  precise as the interval. Beacon detection needs >= 6 opens to the same host and a mean gap
  of >= 3 intervals; jittered beacons and long sleeps evade it, keep-alives and update checks
  trigger it. Treat churn/beacon as "look closer", never as proof.
- Windows netstat has no per-socket byte counters (bytes are null there); Linux bytes come from
  `ss -ti` (TCP only); macOS nettop -P gives per-process totals, not per connection.
- Non-root on Linux/macOS sees only your own user's processes (a note says so).
- Windows netstat state words are localised; unknown words with remote port 0 count as LISTEN.
- "ollama app.exe" (the tray app) matches the runner pattern too; that is intended.
- tshark writes pcapng by default; strip_payload reads pcapng and writes classic pcap.
- "lan" scope is RFC 1918 + 100.64/10 + fc00::/7 only (LAN_NETS). Python's is_private also covers
  the documentation ranges, which the tests use as "public" hosts.
- watch() ignores TIME_WAIT rows (they belong to no live process; netstat shows pid 0).
- macOS ps is called twice (comm, then args) because comm is a path that may contain spaces.
"""
from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import os
import re
import shutil
import statistics
import struct
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

try:
    from .config_audit import RUNNERS
    from .dnsguard import DEFAULT_LOG as DNS_LOG
    from .findings import Finding, render_text, to_json, worst
except ImportError:  # run as a plain script
    from llmguard.config_audit import RUNNERS
    from llmguard.dnsguard import DEFAULT_LOG as DNS_LOG
    from llmguard.findings import Finding, render_text, to_json, worst

HOME = os.path.join(os.path.expanduser("~"), ".llmguard")
DEFAULT_TIMELINE = os.path.join(HOME, "netwatch.jsonl")
DEFAULT_ALLOW = os.path.join(HOME, "netwatch_allow.txt")
DEFAULT_CAPTURES = os.path.join(HOME, "captures")

# Process basenames that are a local LLM runner. Matched case-insensitively against the
# executable name, and (for interpreters like python/node) against the command line.
RUNNER_RE = re.compile(
    r"(ollama|llama[-_. ]?server|llama[-_. ]?cpp|llama-cli|llamafile|lm[ -_]?studio|lmstudio|"
    r"^lms(\.exe)?$|vllm|koboldcpp|text-generation|tabby|lmdeploy|exllama|local-?ai|sglang)", re.I)
INTERPRETER_RE = re.compile(r"^(python[\d.]*|pythonw|py|node|uv|conda)(\.exe)?$", re.I)
CMDLINE_RE = re.compile(r"(vllm|sglang|llama_cpp\.server|text-generation|lmdeploy|exllama|tabbyapi|koboldcpp)", re.I)

TCP_STATES = {  # /proc/net/tcp hex state -> name
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
    "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
    "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING", "0C": "NEW_SYN_RECV",
}
STATE_ALIASES = {
    "LISTENING": "LISTEN", "LISTEN": "LISTEN", "ESTABLISHED": "ESTABLISHED", "ESTAB": "ESTABLISHED",
    "SYN_SENT": "SYN_SENT", "SYN-SENT": "SYN_SENT", "SYN_RECEIVED": "SYN_RECV", "SYN_RECV": "SYN_RECV",
    "SYN-RECV": "SYN_RECV", "FIN_WAIT_1": "FIN_WAIT1", "FIN_WAIT1": "FIN_WAIT1", "FIN-WAIT-1": "FIN_WAIT1",
    "FIN_WAIT_2": "FIN_WAIT2", "FIN_WAIT2": "FIN_WAIT2", "FIN-WAIT-2": "FIN_WAIT2",
    "TIME_WAIT": "TIME_WAIT", "TIME-WAIT": "TIME_WAIT", "CLOSE_WAIT": "CLOSE_WAIT",
    "CLOSE-WAIT": "CLOSE_WAIT", "LAST_ACK": "LAST_ACK", "LAST-ACK": "LAST_ACK", "CLOSING": "CLOSING",
    "CLOSED": "CLOSE", "CLOSE": "CLOSE", "UNCONN": "BOUND", "BOUND": "BOUND", "IDLE": "BOUND",
}
ACTIVE_STATES = {"ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT",
                 "LAST_ACK", "CLOSING"}

# "LAN" means these only (Python's is_private also covers documentation ranges, which are not a LAN).
LAN_NETS = tuple(ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"))

# Cadence heuristic knobs (see findings_from and the header's Gotchas).
CHURN_SHORT_S = 5.0       # a connection that lived less than this is "short"
CHURN_MIN = 20            # this many short connections to one host = churn
BEACON_MIN_OPENS = 6      # need this many opens to one host before judging regularity
BEACON_MAX_CV = 0.15      # stdev / mean of the gaps below this = regular
BEACON_MIN_GAP_INTERVALS = 3.0  # mean gap must be >= this many poll intervals


# ---------------------------------------------------------------- data model

@dataclass
class Conn:
    proto: str                 # "tcp" | "udp"
    laddr: str
    lport: int
    raddr: str = ""
    rport: int = 0
    state: str = ""            # normalised: LISTEN, ESTABLISHED, BOUND (udp), TIME_WAIT, ...
    pid: int | None = None
    process: str = ""
    bytes_in: int | None = None
    bytes_out: int | None = None
    inode: int | None = field(default=None, repr=False)

    @property
    def kind(self) -> str:
        if self.state == "LISTEN" or (self.proto == "udp" and not self.rport):
            return "listen"
        if self.state in ACTIVE_STATES:
            return "established" if self.state == "ESTABLISHED" else "active"
        return "other"

    def key(self) -> tuple:
        return (self.pid, self.proto, self.laddr, self.lport, self.raddr, self.rport)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("inode", None)
        d["kind"] = self.kind
        return d


@dataclass
class Snapshot:
    time: str
    platform: str
    source: str
    runners: dict = field(default_factory=dict)    # pid -> label
    conns: list = field(default_factory=list)       # [Conn] of runner pids only
    notes: list = field(default_factory=list)
    bytes_source: str | None = None
    proc_bytes: dict = field(default_factory=dict)  # pid -> (in, out) when only totals exist

    def to_dict(self) -> dict:
        return {"time": self.time, "platform": self.platform, "source": self.source,
                "bytes_source": self.bytes_source,
                "runners": [{"pid": p, "name": n,
                             "bytes": list(self.proc_bytes[p]) if p in self.proc_bytes else None,
                             "conns": [c.to_dict() for c in self.conns if c.pid == p]}
                            for p, n in sorted(self.runners.items())],
                "notes": list(self.notes)}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


# ---------------------------------------------------------------- address helpers

def norm_addr(a: str) -> str:
    a = (a or "").strip().strip("[]").lower()
    if "%" in a:
        a = a.split("%", 1)[0]
    if a in ("*", ""):
        return "*"
    if a.startswith("::ffff:") and "." in a:
        a = a[7:]
    return a


def split_hostport(tok: str) -> tuple[str, int]:
    """'127.0.0.1:11434', '[::1]:80', '[fe80::1%5]:443', '*:*' -> (addr, port); '*' port -> 0."""
    tok = tok.strip()
    if tok.startswith("["):
        host, _, port = tok[1:].partition("]")
        port = port.lstrip(":.")
    else:
        sep = tok.rfind(":")
        if sep < 0:
            return norm_addr(tok), 0
        host, port = tok[:sep], tok[sep + 1:]
    try:
        p = int(port)
    except ValueError:
        p = 0
    return norm_addr(host), p


def _ip(a: str):
    try:
        return ipaddress.ip_address(norm_addr(a))
    except ValueError:
        return None


def is_loopback(a: str) -> bool:
    a = norm_addr(a)
    if a == "localhost":
        return True
    ip = _ip(a)
    return bool(ip and ip.is_loopback)


def is_wildcard(a: str) -> bool:
    a = norm_addr(a)
    ip = _ip(a)
    return a == "*" or bool(ip and ip.is_unspecified)


def scope(a: str) -> str:
    """loopback / wildcard / lan / linklocal / multicast / public / unknown."""
    if is_wildcard(a):
        return "wildcard"
    if is_loopback(a):
        return "loopback"
    ip = _ip(a)
    if ip is None:
        return "unknown"
    if ip.is_multicast:
        return "multicast"
    if ip.is_link_local:
        return "linklocal"
    if any(ip.version == n.version and ip in n for n in LAN_NETS):
        return "lan"
    return "public"   # everything else, including documentation and reserved ranges


# ---------------------------------------------------------------- parsers (pure)

def parse_netstat_windows(text: str) -> list[Conn]:
    """`netstat -ano` (Windows). TCP rows: proto local foreign state pid; UDP: proto local *:* pid."""
    out = []
    for line in (text or "").splitlines():
        t = line.split()
        if len(t) < 4 or t[0].upper() not in ("TCP", "UDP"):
            continue
        proto = t[0].lower()
        try:
            pid = int(t[-1])
        except ValueError:
            continue
        la, lp = split_hostport(t[1])
        ra, rp = split_hostport(t[2])
        if proto == "tcp":
            word = t[3].upper() if len(t) >= 5 else ""
            state = STATE_ALIASES.get(word, "")
            if not state:   # localised state word
                state = "LISTEN" if rp == 0 else word
        else:
            state = "BOUND"
        if ra == "*" or (rp == 0 and is_wildcard(ra)):
            ra, rp = "", 0
        out.append(Conn(proto, la, lp, ra, rp, state, pid))
    return out


def parse_tasklist_csv(text: str) -> dict[int, str]:
    """`tasklist /fo csv /nh` -> {pid: image name}."""
    procs = {}
    for row in csv.reader(io.StringIO(text or "")):
        if len(row) >= 2:
            try:
                procs[int(row[1])] = row[0]
            except ValueError:
                continue
    return procs


def _hex_addr(h: str) -> str:
    b = bytes.fromhex(h)
    if len(b) == 4:
        return str(ipaddress.IPv4Address(b[::-1]))
    # IPv6: four 32-bit words, each little-endian
    words = b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4))
    return norm_addr(str(ipaddress.IPv6Address(words)))


def parse_proc_net(text: str, proto: str) -> list[Conn]:
    """/proc/net/tcp, tcp6, udp, udp6 -> Conn with inode (pid filled in later)."""
    out = []
    for line in (text or "").splitlines()[1:]:
        t = line.split()
        if len(t) < 10 or ":" not in t[1]:
            continue
        try:
            lh, lp = t[1].split(":")
            rh, rp = t[2].split(":")
            la, ra = _hex_addr(lh), _hex_addr(rh)
            lport, rport = int(lp, 16), int(rp, 16)
            inode = int(t[9])
        except ValueError:
            continue
        st = t[3].upper()
        if proto == "tcp":
            state = TCP_STATES.get(st, st)
        else:
            state = "ESTABLISHED" if st == "01" else "BOUND"
        if is_wildcard(ra) and rport == 0:
            ra = ""
        out.append(Conn(proto, la, lport, ra, rport, state, inode=inode))
    return out


_LSOF_NAME = re.compile(r"^(?P<l>\S+?)(?:->(?P<r>\S+))?(?:\s+\((?P<s>[A-Z_]+)\))?$")


def _unescape_lsof(s: str) -> str:
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s)


def parse_lsof(text: str) -> list[Conn]:
    """`lsof -nP +c 0 -i` (macOS/Linux). NAME column: 'L->R (STATE)' or 'L (LISTEN)' or '*:5353'."""
    out = []
    lines = (text or "").splitlines()
    for line in lines:
        if line.startswith("COMMAND") or not line.strip():
            continue
        m = re.match(r"^(?P<cmd>\S+)\s+(?P<pid>\d+)\s+.*?\s(?P<proto>TCP|UDP)\s+(?P<name>.+)$", line)
        if not m:
            continue
        nm = _LSOF_NAME.match(m.group("name").strip())
        if not nm:
            continue
        la, lp = split_hostport(nm.group("l"))
        ra, rp = split_hostport(nm.group("r")) if nm.group("r") else ("", 0)
        proto = m.group("proto").lower()
        st = nm.group("s") or ""
        state = STATE_ALIASES.get(st, st) if st else ("ESTABLISHED" if ra else "BOUND")
        out.append(Conn(proto, la, lp, ra, rp, state, int(m.group("pid")), _unescape_lsof(m.group("cmd"))))
    return out


_NETTOP_PROC = re.compile(r"^(?P<name>.+)\.(?P<pid>\d+)$")
_NETTOP_CONN = re.compile(r"^(?P<proto>tcp|udp)[46]?\s+(?P<l>\S+?)<->(?P<r>\S+)$")


def parse_nettop(text: str) -> tuple[dict, dict]:
    """`nettop -L 1 -n [-P] -x` CSV -> ({pid: (bytes_in, bytes_out)}, {(pid, laddr, lport, raddr, rport): (in, out)}).
    Process rows look like 'ollama.812'; connection rows (without -P) follow their process row."""
    procs, conns = {}, {}
    cur = None
    rows = list(csv.reader(io.StringIO(text or "")))
    if not rows:
        return procs, conns
    hdr = [h.strip().lower() for h in rows[0]]
    try:
        bi, bo = hdr.index("bytes_in"), hdr.index("bytes_out")
    except ValueError:
        bi, bo = 4, 5
    for row in rows[1:]:
        if len(row) <= max(bi, bo):
            continue
        name = row[1].strip()
        try:
            vin, vout = int(row[bi] or 0), int(row[bo] or 0)
        except ValueError:
            continue
        pm, cm = _NETTOP_PROC.match(name), _NETTOP_CONN.match(name)
        if cm and cur is not None:
            la, lp = split_hostport(cm.group("l"))
            ra, rp = split_hostport(cm.group("r"))
            conns[(cur, la, lp, ra, rp)] = (vin, vout)
        elif pm:
            cur = int(pm.group("pid"))
            procs[cur] = (vin, vout)
    return procs, conns


def parse_ss_bytes(text: str) -> dict:
    """`ss -tinH` -> {(laddr, lport, raddr, rport): (bytes_in, bytes_out)}. The info line
    (indented) follows the address line."""
    out, cur = {}, None
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            t = line.split()
            if len(t) >= 5:
                la, lp = split_hostport(t[3])
                ra, rp = split_hostport(t[4])
                cur = (la, lp, ra, rp)
            continue
        if cur is None:
            continue
        rx = re.search(r"\bbytes_received:(\d+)", line)
        tx = re.search(r"\bbytes_acked:(\d+)", line) or re.search(r"\bbytes_sent:(\d+)", line)
        if rx or tx:
            out[cur] = (int(rx.group(1)) if rx else 0, int(tx.group(1)) if tx else 0)
        cur = None
    return out


def parse_ps(text: str, basename: bool = False) -> dict[int, str]:
    """`ps -axww -o pid=,comm=` or `-o pid=,args=` -> {pid: rest of line}. One column per call,
    because a macOS comm is a full path that may contain spaces ("LM Studio")."""
    out = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(\d+)\s+(.*?)\s*$", line)
        if m:
            v = m.group(2)
            out[int(m.group(1))] = re.split(r"[\\/]", v)[-1] if basename else v
    return out


def parse_displaydns(text: str) -> dict[str, set]:
    """`ipconfig /displaydns` -> {ip: {names}}. Locale-agnostic: a value that is not an IP is a
    name; the next IP-valued line belongs to the most recent name."""
    out: dict[str, set] = {}
    name = None
    for line in (text or "").splitlines():
        if ":" not in line or ". ." not in line and " : " not in line:
            continue
        val = line.split(" : ", 1)[-1].strip() if " : " in line else line.rsplit(":", 1)[-1].strip()
        if not val:
            continue
        ip = _ip(val)
        if ip is not None:
            if name:
                out.setdefault(norm_addr(val), set()).add(name)
        elif re.match(r"^[A-Za-z0-9_.-]+\.[A-Za-z0-9_-]+\.?$", val):
            name = val.rstrip(".").lower()
    return out


# ---------------------------------------------------------------- OS access (injectable)

def _run(cmd: list[str], timeout: float = 20.0) -> str | None:
    if not shutil.which(cmd[0]):
        return None
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                             encoding="utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError):
        return None
    return res.stdout


class ProcFS:
    """Thin /proc reader so tests can feed a fake tree."""

    def __init__(self, root: str = "/proc"):
        self.root = root

    def listdir(self, *parts) -> list[str]:
        return os.listdir(os.path.join(self.root, *parts))

    def read(self, *parts) -> str:
        with open(os.path.join(self.root, *parts), "rb") as fh:
            return fh.read().decode("utf-8", "replace")

    def readlink(self, *parts) -> str:
        return os.readlink(os.path.join(self.root, *parts))


def _platform(p: str | None) -> str:
    p = p or sys.platform
    if p.startswith("win"):
        return "windows"
    if p.startswith("darwin"):
        return "macos"
    return "linux"


def _match_runner(pid: int, name: str, cmd: str | None, pids, names) -> str | None:
    """Return a label if this process is a runner (or user-named), else None."""
    base = re.split(r"[\\/]", name or "")[-1]
    if pid in pids:
        return base or f"pid {pid}"
    low = base.lower()
    for n in names:
        if n.lower() in low or (cmd and n.lower() in cmd.lower()):
            return base
    if RUNNER_RE.search(base):
        return base
    if cmd and INTERPRETER_RE.match(base):
        m = CMDLINE_RE.search(cmd)
        if m:
            return f"{base} ({m.group(1).lower()})"   # never the full command line (private)
    return None


def _win_cmdlines(run, procs: dict) -> dict:
    if not any(INTERPRETER_RE.match(n or "") for n in procs.values()):
        return {}
    ps = ("Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^(python|pythonw|py|node|uv)' } | "
          "ForEach-Object { \"$($_.ProcessId)`t$($_.CommandLine)\" }")
    text = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])
    out = {}
    for line in (text or "").splitlines():
        pid, _, cmd = line.partition("\t")
        if pid.strip().isdigit():
            out[int(pid)] = cmd
    return out


def snapshot(pids=(), names=(), by_port: bool = False, platform: str | None = None,
             run=None, procfs: ProcFS | None = None, with_bytes: bool = True) -> Snapshot:
    """One look at the runners' sockets. pids / names add user-named processes; by_port also
    counts any process listening on a known runner port (config_audit.RUNNERS) as a runner."""
    plat = _platform(platform)
    run = run or _run
    pids = {int(p) for p in pids}
    names = [n for n in names if n]
    snap = Snapshot(time=_now(), platform=plat, source="")
    if plat == "windows":
        _snap_windows(snap, run, pids, names, by_port)
    elif plat == "linux":
        _snap_linux(snap, run, procfs or ProcFS(), pids, names, by_port, with_bytes)
    else:
        _snap_macos(snap, run, pids, names, by_port, with_bytes)
    if not snap.runners:
        snap.notes.append("no runner process found (looked for Ollama, llama.cpp, LM Studio, vLLM, ...; "
                          "use --pid or --name for others)")
    snap.conns.sort(key=lambda c: (c.pid or 0, c.kind != "listen", c.proto, c.lport, c.raddr, c.rport))
    return snap


def _by_port_runners(conns: list[Conn], procs: dict, runners: dict) -> None:
    for c in conns:
        if c.kind == "listen" and c.proto == "tcp" and c.lport in RUNNERS and c.pid and c.pid not in runners:
            runners[c.pid] = f"{procs.get(c.pid, 'pid ' + str(c.pid))} (port {c.lport})"


def _snap_windows(snap, run, pids, names, by_port):
    snap.source = "netstat -ano + tasklist"
    text = run(["netstat", "-ano"])
    if text is None:
        snap.notes.append("netstat not available; no socket data")
        return
    conns = parse_netstat_windows(text)
    procs = parse_tasklist_csv(run(["tasklist", "/fo", "csv", "/nh"]) or "")
    cmds = _win_cmdlines(run, procs)
    for pid, name in procs.items():
        lab = _match_runner(pid, name, cmds.get(pid), pids, names)
        if lab:
            snap.runners[pid] = lab
    for p in pids:
        snap.runners.setdefault(p, procs.get(p, f"pid {p}"))
    if by_port:
        _by_port_runners(conns, procs, snap.runners)
    for c in conns:
        if c.pid in snap.runners:
            c.process = snap.runners[c.pid]
            snap.conns.append(c)
    snap.notes.append("Windows netstat gives no per-connection byte counters (bytes are null)")


def _snap_linux(snap, run, fs, pids, names, by_port, with_bytes):
    snap.source = "/proc"
    procs, cmds, denied = {}, {}, 0
    try:
        entries = [e for e in fs.listdir() if e.isdigit()]
    except OSError:
        snap.notes.append("/proc not readable; no socket data")
        return
    for e in entries:
        pid = int(e)
        try:
            procs[pid] = fs.read(e, "comm").strip()
            cmds[pid] = fs.read(e, "cmdline").replace("\x00", " ").strip()
        except OSError:
            continue
    for pid, name in procs.items():
        lab = _match_runner(pid, name, cmds.get(pid), pids, names)
        if lab:
            snap.runners[pid] = lab
    for p in pids:
        snap.runners.setdefault(p, procs.get(p, f"pid {p}"))
    allc = []
    for f, proto in (("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp")):
        try:
            allc += parse_proc_net(fs.read("net", f), proto)
        except OSError:
            continue
    inode_pid = {}
    want = set(snap.runners) | (set(procs) if by_port else set())
    for pid in want:
        try:
            fds = fs.listdir(str(pid), "fd")
        except OSError:
            if pid in snap.runners:
                denied += 1
            continue
        for fd in fds:
            try:
                link = fs.readlink(str(pid), "fd", fd)
            except OSError:
                continue
            m = re.match(r"socket:\[(\d+)\]", link)
            if m:
                inode_pid.setdefault(int(m.group(1)), pid)
    for c in allc:
        c.pid = inode_pid.get(c.inode)
    if by_port:
        _by_port_runners(allc, procs, snap.runners)
    for c in allc:
        if c.pid in snap.runners:
            c.process = snap.runners[c.pid]
            snap.conns.append(c)
    if denied:
        snap.notes.append(f"{denied} runner process(es) not readable (run as root to see other users' sockets)")
    if with_bytes:
        ss = run(["ss", "-tinH"])
        if ss is not None:
            b = parse_ss_bytes(ss)
            for c in snap.conns:
                v = b.get((c.laddr, c.lport, c.raddr, c.rport))
                if v:
                    c.bytes_in, c.bytes_out = v
            snap.bytes_source = "ss -ti"
        else:
            snap.notes.append("ss not found: no byte counters")


def _snap_macos(snap, run, pids, names, by_port, with_bytes):
    snap.source = "ps + lsof"
    procs = parse_ps(run(["ps", "-axww", "-o", "pid=,comm="]) or "", basename=True)
    cmds = parse_ps(run(["ps", "-axww", "-o", "pid=,args="]) or "")   # private: matching only
    for pid, name in procs.items():
        lab = _match_runner(pid, name, cmds.get(pid), pids, names)
        if lab:
            snap.runners[pid] = lab
    for p in pids:
        snap.runners.setdefault(p, procs.get(p, f"pid {p}"))
    cmd = ["lsof", "-nP", "+c", "0", "-i"]
    if snap.runners and not by_port:
        cmd += ["-a", "-p", ",".join(str(p) for p in sorted(snap.runners))]
    if not snap.runners and not by_port:
        return
    text = run(cmd)
    if text is None:
        snap.notes.append("lsof not available; no socket data")
        return
    conns = parse_lsof(text)
    if by_port:
        _by_port_runners(conns, procs, snap.runners)
    for c in conns:
        if c.pid in snap.runners:
            c.process = snap.runners[c.pid]
            snap.conns.append(c)
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        snap.notes.append("not root: lsof shows only your own user's processes")
    if with_bytes and snap.runners:
        nt = run(["nettop", "-L", "1", "-n", "-x", "-P"], timeout=15)
        if nt is not None:
            procb, _ = parse_nettop(nt)
            snap.proc_bytes = {p: v for p, v in procb.items() if p in snap.runners}
            snap.bytes_source = "nettop (per process)"


# ---------------------------------------------------------------- watch

def _ev(kind: str, c: Conn, t: float, **extra) -> dict:
    d = {"time": datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="milliseconds"),
         "ts": round(t, 3), "event": kind}
    d.update(c.to_dict())
    d.update(extra)
    return d


def diff_events(prev: dict, cur: dict, first_seen: dict, t: float, initial: bool = False) -> list[dict]:
    """prev/cur: {key: Conn}. first_seen: {key: ts}, updated in place."""
    evs = []
    for k, c in cur.items():
        if k not in prev:
            first_seen[k] = t
            evs.append(_ev("open", c, t, **({"initial": True} if initial else {})))
        elif prev[k].state != c.state:
            evs.append(_ev("state", c, t, previous=prev[k].state))
    for k, c in prev.items():
        if k not in cur:
            start = first_seen.pop(k, None)
            evs.append(_ev("close", c, t, duration=None if start is None else round(t - start, 3)))
    return evs


def watch(interval: float = 2.0, count: int | None = None, duration: float | None = None,
          log_path: str | None = DEFAULT_TIMELINE, snap_fn=None, clock=time.time, sleep=time.sleep,
          **snap_kwargs):
    """Poll snapshot() and yield open/close/state events (dicts). Each event is also appended
    to log_path as one JSON line. Stops after count polls or duration seconds (None = forever)."""
    snap_fn = snap_fn or (lambda: snapshot(**snap_kwargs))
    prev: dict = {}
    first_seen: dict = {}
    start = clock()
    n = 0
    fh = None
    if log_path:
        os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
        fh = open(log_path, "a", encoding="utf-8")
    try:
        while True:
            t = clock()
            snap = snap_fn()
            cur = {c.key(): c for c in snap.conns if c.state != "TIME_WAIT"}
            for e in diff_events(prev, cur, first_seen, t, initial=(n == 0)):
                if fh:
                    fh.write(json.dumps(e, ensure_ascii=True) + "\n")
                    fh.flush()
                yield e
            prev = cur
            n += 1
            if count is not None and n >= count:
                break
            if duration is not None and clock() - start >= duration:
                break
            sleep(interval)
    finally:
        if fh:
            fh.close()


def read_timeline(path: str = DEFAULT_TIMELINE, since: float | None = None) -> list[dict]:
    out = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if isinstance(e, dict) and (since is None or e.get("ts", 0) >= since):
                    out.append(e)
    except OSError:
        pass
    return out


# ---------------------------------------------------------------- allow list / DNS evidence

class Allow:
    """Allow-list: one entry per line: IP, CIDR, hostname (matches itself and subdomains, only
    via the OS DNS cache / dnsguard names) and optional ':port' / '[v6]:port'. '#' comments."""

    def __init__(self, entries: list[tuple]):
        self.entries = entries   # (kind, value, port|None); kind = "net" | "name"

    @classmethod
    def parse(cls, text: str) -> "Allow":
        ents = []
        for raw in (text or "").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            port = None
            m = re.match(r"^\[(.+)\]:(\d+)$", line) or (re.match(r"^([^:]+):(\d+)$", line))
            if m:
                line, port = m.group(1), int(m.group(2))
            try:
                ents.append(("net", ipaddress.ip_network(line.strip("[]"), strict=False), port))
            except ValueError:
                ents.append(("name", line.lower().rstrip("."), port))
        return cls(ents)

    def allows(self, ip: str, port: int = 0, names=()) -> bool:
        a = _ip(ip)
        for kind, val, p in self.entries:
            if p is not None and p != port:
                continue
            if kind == "net" and a is not None and a.version == val.version and a in val:
                return True
            if kind == "name" and any(n == val or n.endswith("." + val) for n in names):
                return True
        return False


def load_allow(path: str | None = DEFAULT_ALLOW) -> Allow | None:
    if not path:
        return None
    try:
        with open(path, encoding="utf-8-sig") as fh:
            return Allow.parse(fh.read())
    except OSError:
        return None


def load_dns_names(path: str | None = DNS_LOG) -> set | None:
    """qnames from the dnsguard JSONL log, lowercased. None if no log. PRIVATE input: only
    membership tests are done on it."""
    if not path or not os.path.exists(path):
        return None
    out = set()
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    q = json.loads(line).get("qname")
                except (ValueError, AttributeError):
                    continue
                if isinstance(q, str):
                    out.add(q.lower().rstrip("."))
    except OSError:
        return None
    return out


def os_dns_cache(platform: str | None = None, run=None) -> dict | None:
    """{ip: {names}} from the OS resolver cache, where readable without network (Windows only)."""
    if _platform(platform) != "windows":
        return None
    text = (run or _run)(["ipconfig", "/displaydns"])
    return parse_displaydns(text) if text is not None else None


def _ptr(ip: str) -> str:
    a = _ip(ip)
    return a.reverse_pointer if a else ""


# ---------------------------------------------------------------- findings

def _target(c) -> str:
    if isinstance(c, dict):
        return f"{c.get('process') or 'pid ' + str(c.get('pid'))} (pid {c.get('pid')})"
    return f"{c.process or 'pid ' + str(c.pid)} (pid {c.pid})"


def findings_from(snap: Snapshot | None = None, events=(), allow: Allow | None = None,
                  dns_names: set | None = None, dns_cache: dict | None = None,
                  interval: float = 2.0) -> list[Finding]:
    """Findings from one snapshot and/or a list of watch events (dicts)."""
    out: list[Finding] = []
    seen = set()

    def add(f: Finding, key):
        if key not in seen:
            seen.add(key)
            out.append(f)

    conns = list(snap.conns) if snap else []
    # Remote sockets observed in events but closed by now still count for egress.
    ev_conns = [Conn(e.get("proto", "tcp"), e.get("laddr", ""), int(e.get("lport") or 0),
                     e.get("raddr", ""), int(e.get("rport") or 0), e.get("state", ""),
                     e.get("pid"), e.get("process", ""))
                for e in events if e.get("event") in ("open", "state")]
    listen_ports = {}
    for c in conns + ev_conns:
        if c.kind == "listen":
            listen_ports.setdefault(c.pid, set()).add((c.proto, c.lport))

    for c in conns:
        if c.kind != "listen":
            continue
        sc = scope(c.laddr)
        if sc in ("loopback",):
            continue
        sev = "high" if c.proto == "tcp" else "medium"
        what = "every interface (0.0.0.0 / ::)" if sc == "wildcard" else f"{sc} address {c.laddr}"
        add(Finding(sev, "netwatch.listen", _target(c),
                    f"{c.proto.upper()} port {c.lport} listens on {what}: not loopback-only",
                    "Other devices on your network may reach it. Bind the runner to 127.0.0.1 "
                    "(OLLAMA_HOST=127.0.0.1:11434, llama-server --host 127.0.0.1) and put the "
                    "token proxy (llmguard proxy) in front if you need remote access."),
            ("listen", c.pid, c.proto, c.laddr, c.lport))

    for c in conns + ev_conns:
        if c.kind == "listen" or not c.raddr or is_wildcard(c.raddr) or is_loopback(c.raddr):
            continue
        sc = scope(c.raddr)
        if sc == "multicast":
            continue
        inbound = (c.proto, c.lport) in listen_ports.get(c.pid, set())
        names = set(dns_cache.get(norm_addr(c.raddr), ())) if dns_cache else set()
        tgt = _target(c)
        hostdesc = c.raddr + (f" ({', '.join(sorted(names)[:3])})" if names else "")
        if inbound:
            add(Finding("medium", "netwatch.inbound", tgt,
                        f"remote client {c.raddr}:{c.rport} connected to port {c.lport} ({sc})",
                        "Something off this machine is using the runner. If that is not you, "
                        "bind it to 127.0.0.1 and check your firewall."),
                ("inbound", c.pid, c.raddr, c.lport))
            continue
        allowed = bool(allow and allow.allows(c.raddr, c.rport, names))
        if allowed:
            add(Finding("info", "netwatch.egress", tgt,
                        f"{c.proto.upper()} to allow-listed {hostdesc}:{c.rport}"),
                ("egress", c.pid, c.raddr, c.rport))
        else:
            add(Finding("high", "netwatch.egress", tgt,
                        f"{c.proto.upper()} {c.state.lower() or 'connection'} to {sc} host {hostdesc}:{c.rport}",
                        "A local model runner talking to another machine. Expected only while you "
                        "pull a model; otherwise find out what it sends (netwatch capture) and block "
                        "it in your firewall. Add the host to the allow list if it is expected."),
                ("egress", c.pid, c.raddr, c.rport))
            if allow is not None:
                add(Finding("medium", "netwatch.unlisted", tgt,
                            f"{hostdesc}:{c.rport} is not on the netwatch allow list"),
                    ("unlisted", c.pid, c.raddr, c.rport))
        # DNS evidence: was there a lookup that could have produced this address?
        if dns_names is not None:
            looked = ({n for n in names if n in dns_names} or
                      ({c.raddr, _ptr(c.raddr)} & dns_names))
            if not looked:
                add(Finding("medium", "netwatch.nodns", tgt,
                            f"{c.raddr} was never looked up through dnsguard: possibly a hard-coded IP",
                            "A process that reaches an address without a DNS lookup may carry the "
                            "address baked in (a backdoor's drop point). Only meaningful when the "
                            "runner's DNS goes through dnsguard."),
                    ("nodns", c.pid, c.raddr))
        elif dns_cache is not None and not names and not allowed:
            add(Finding("low", "netwatch.nodns", tgt,
                        f"{c.raddr} is not in the OS DNS cache: possibly a hard-coded IP",
                        "No cached lookup maps a name to this address. Cache entries expire, so this "
                        "is a hint only; route the runner's DNS through dnsguard for real evidence."),
                ("nodns", c.pid, c.raddr))

    out += cadence_findings(events, interval, listen_ports)
    if snap:
        for n in snap.notes:
            if "not readable" in n or "not root" in n or "no socket data" in n:
                out.append(Finding("info", "netwatch.partial", snap.source, n))
    return out


def cadence_findings(events, interval: float = 2.0, listen_ports: dict | None = None) -> list[Finding]:
    """Churn and beacon heuristics over watch events. Outbound, non-loopback only.

    churn: >= CHURN_MIN connections to one host that each lived < CHURN_SHORT_S.
    beacon: >= BEACON_MIN_OPENS opens to one host whose gaps have a coefficient of variation
    (stdev/mean) <= BEACON_MAX_CV and a mean >= BEACON_MIN_GAP_INTERVALS * interval.
    Limits: the poll interval bounds the timing precision (gaps are quantised to it, which
    is why short means are ignored); connections shorter than one interval are invisible;
    random jitter or long sleeps defeat it; periodic keep-alives and update checks trigger it."""
    listen_ports = listen_ports or {}
    opens: dict = {}
    short: dict = {}
    label = {}
    for e in events:
        ra = e.get("raddr") or ""
        if not ra or is_loopback(ra) or is_wildcard(ra) or e.get("initial"):
            continue
        if (e.get("proto"), e.get("lport")) in listen_ports.get(e.get("pid"), set()):
            continue  # inbound clients are not the runner's own cadence
        k = (e.get("pid"), norm_addr(ra))
        label[k] = e
        if e.get("event") == "open":
            opens.setdefault(k, []).append(float(e.get("ts") or 0))
        elif e.get("event") == "close" and e.get("duration") is not None and e["duration"] < CHURN_SHORT_S:
            short[k] = short.get(k, 0) + 1
    out = []
    for k, n in short.items():
        if n >= CHURN_MIN:
            out.append(Finding("medium", "netwatch.churn", _target(label[k]),
                               f"{n} short-lived connections (< {CHURN_SHORT_S:g} s) to {k[1]}",
                               "Many quick connections can be data leaving in small pieces. Heuristic: "
                               "polling misses connections shorter than the interval, so the real count "
                               "may be higher."))
    for k, ts in opens.items():
        if len(ts) < BEACON_MIN_OPENS:
            continue
        ts = sorted(ts)
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        mean = statistics.fmean(gaps)
        if mean < BEACON_MIN_GAP_INTERVALS * interval or mean <= 0:
            continue
        cv = statistics.pstdev(gaps) / mean
        if cv <= BEACON_MAX_CV:
            out.append(Finding("medium", "netwatch.beacon", _target(label[k]),
                               f"{len(ts)} connections to {k[1]} about every {mean:.1f} s "
                               f"(variation {cv:.0%})",
                               "Regular check-ins look like a beacon to a control server. Heuristic: "
                               "update checks and keep-alives look the same, and jitter hides real beacons."))
    return out


# ---------------------------------------------------------------- packet capture

DLT_NULL, DLT_EN10MB, DLT_RAW, DLT_LOOP, DLT_LINUX_SLL, DLT_RAW2, DLT_PKTAP, DLT_LINUX_SLL2, DLT_PKTAP2 = \
    0, 1, 12, 108, 113, 101, 258, 276, 149
SNAPLEN_HEADERS = 128   # enough for Ethernet + IPv6 + TCP with options; trimmed afterwards
PCAP_MAGIC = 0xA1B2C3D4


def is_admin() -> bool:
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _l3_offset(dlt: int, data: bytes) -> tuple[int, int] | None:
    """(offset of the IP header, ethertype-ish family 4/6) for a link type, or None."""
    if dlt == DLT_EN10MB:
        if len(data) < 14:
            return None
        off, et = 14, struct.unpack("!H", data[12:14])[0]
        while et in (0x8100, 0x88A8) and len(data) >= off + 4:
            et = struct.unpack("!H", data[off + 2:off + 4])[0]
            off += 4
        return (off, 4) if et == 0x0800 else ((off, 6) if et == 0x86DD else None)
    if dlt in (DLT_NULL, DLT_LOOP):
        if len(data) < 4:
            return None
        fam = struct.unpack("<I" if dlt == DLT_NULL else "!I", data[:4])[0]
        if fam not in (2, 24, 28, 30) and dlt == DLT_NULL:
            fam = struct.unpack("!I", data[:4])[0]
        return (4, 4) if fam == 2 else ((4, 6) if fam in (24, 28, 30) else None)
    if dlt in (DLT_RAW, DLT_RAW2):
        if not data:
            return None
        v = data[0] >> 4
        return (0, v) if v in (4, 6) else None
    if dlt == DLT_LINUX_SLL:
        if len(data) < 16:
            return None
        et = struct.unpack("!H", data[14:16])[0]
        return (16, 4) if et == 0x0800 else ((16, 6) if et == 0x86DD else None)
    if dlt == DLT_LINUX_SLL2:
        if len(data) < 20:
            return None
        et = struct.unpack("!H", data[0:2])[0]
        return (20, 4) if et == 0x0800 else ((20, 6) if et == 0x86DD else None)
    if dlt in (DLT_PKTAP, DLT_PKTAP2):
        if len(data) < 12:
            return None
        hlen, inner = struct.unpack("<I", data[:4])[0], struct.unpack("<I", data[8:12])[0]
        if hlen < 12 or hlen > len(data):
            return None
        sub = _l3_offset(inner, data[hlen:])
        return (hlen + sub[0], sub[1]) if sub else None
    return None


def parse_packet(dlt: int, data: bytes) -> dict | None:
    """Header fields of one captured frame: src, dst, proto, sport, dport, header_end (bytes to
    keep for a headers-only copy), and comm/pid for pktap frames."""
    l3 = _l3_offset(dlt, data)
    if not l3:
        return None
    off, fam = l3
    d = {}
    if dlt in (DLT_PKTAP, DLT_PKTAP2) and len(data) >= 73:
        d["pid"] = struct.unpack("<i", data[52:56])[0]
        d["comm"] = data[56:73].split(b"\0", 1)[0].decode("ascii", "replace")
    try:
        if fam == 4:
            ihl = (data[off] & 0x0F) * 4
            proto = data[off + 9]
            src = str(ipaddress.IPv4Address(data[off + 12:off + 16]))
            dst = str(ipaddress.IPv4Address(data[off + 16:off + 20]))
            l4 = off + ihl
        else:
            proto = data[off + 6]
            src = norm_addr(str(ipaddress.IPv6Address(data[off + 8:off + 24])))
            dst = norm_addr(str(ipaddress.IPv6Address(data[off + 24:off + 40])))
            l4 = off + 40
    except (IndexError, ValueError):
        return None
    d.update(src=src, dst=dst, sport=0, dport=0)
    if proto == 6 and len(data) >= l4 + 13:
        d["proto"] = "tcp"
        d["sport"], d["dport"] = struct.unpack("!HH", data[l4:l4 + 4])
        d["header_end"] = l4 + (data[l4 + 12] >> 4) * 4
    elif proto == 17 and len(data) >= l4 + 4:
        d["proto"] = "udp"
        d["sport"], d["dport"] = struct.unpack("!HH", data[l4:l4 + 4])
        d["header_end"] = l4 + 8
    else:
        d["proto"] = {1: "icmp", 58: "icmp6"}.get(proto, str(proto))
        d["header_end"] = l4 + (8 if proto in (1, 58) else 0)
    d["header_end"] = min(d["header_end"], len(data))
    return d


def iter_capture(path: str):
    """Yield (dlt, ts_sec, ts_frac, orig_len, data) from a classic pcap or pcapng file."""
    with open(path, "rb") as fh:
        buf = fh.read()
    if len(buf) < 24:
        return
    magic = buf[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = "<" if magic[0] in (0xD4, 0x4D) else ">"
        dlt = struct.unpack(e + "I", buf[20:24])[0] & 0x0FFFFFFF
        pos = 24
        while pos + 16 <= len(buf):
            s, f, incl, orig = struct.unpack(e + "IIII", buf[pos:pos + 16])
            pos += 16
            yield dlt, s, f, orig, buf[pos:pos + incl]
            pos += incl
        return
    if magic != b"\x0a\x0d\x0d\x0a":
        raise ValueError("not a pcap or pcapng file")
    pos, e, ifaces = 0, "<", []
    while pos + 12 <= len(buf):
        btype = struct.unpack(e + "I", buf[pos:pos + 4])[0]
        if btype == 0x0A0D0D0A:
            e = "<" if buf[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            ifaces = []
        blen = struct.unpack(e + "I", buf[pos + 4:pos + 8])[0]
        if blen < 12:
            break
        body = buf[pos + 8:pos + blen - 4]
        if btype == 1 and len(body) >= 2:
            ifaces.append(struct.unpack(e + "H", body[:2])[0])
        elif btype == 6 and len(body) >= 20:
            iid, hi, lo, incl, orig = struct.unpack(e + "IIIII", body[:20])
            dlt = ifaces[iid] if iid < len(ifaces) else -1
            ts = (hi << 32) | lo          # default resolution: microseconds
            yield dlt, ts // 1_000_000, ts % 1_000_000, orig, body[20:20 + incl]
        elif btype == 3 and len(body) >= 4:
            orig = struct.unpack(e + "I", body[:4])[0]
            yield (ifaces[0] if ifaces else -1), 0, 0, orig, body[4:4 + orig]
        pos += blen


def strip_payload(src: str, dst: str) -> dict:
    """Copy src (pcap/pcapng) to dst (classic pcap), keeping only link + IP + L4 headers of each
    packet. Packets of an unknown or second link type keep no data bytes."""
    kept = trimmed = dropped = 0
    out_dlt = None
    recs = []
    for dlt, s, f, orig, data in iter_capture(src):
        if out_dlt is None:
            out_dlt = dlt if dlt >= 0 else DLT_RAW2
        p = parse_packet(dlt, data) if dlt == out_dlt else None
        keep = data[:p["header_end"]] if p else b""
        if not p:
            dropped += 1
        elif len(keep) < len(data):
            trimmed += 1
        kept += 1
        recs.append(struct.pack("<IIII", s, f, len(keep), orig) + keep)
    with open(dst, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, out_dlt if out_dlt is not None else DLT_EN10MB))
        for r in recs:
            fh.write(r)
    return {"packets": kept, "trimmed": trimmed, "no_header": dropped}


def summarize_pcap(path: str, top: int = 50) -> dict:
    """Flow summary of a capture: packets and wire bytes per (proto, src, sport, dst, dport)."""
    flows: dict = {}
    total = nbytes = unknown = 0
    first = last = None
    for dlt, s, f, orig, data in iter_capture(path):
        total += 1
        nbytes += orig
        if s:
            first = s if first is None else min(first, s)
            last = s if last is None else max(last, s)
        p = parse_packet(dlt, data)
        if not p:
            unknown += 1
            continue
        k = (p["proto"], p["src"], p["sport"], p["dst"], p["dport"], p.get("comm", ""))
        v = flows.setdefault(k, [0, 0])
        v[0] += 1
        v[1] += orig
    rows = sorted(flows.items(), key=lambda kv: -kv[1][1])[:top]
    return {"private": True, "file": os.path.basename(path), "packets": total, "bytes": nbytes,
            "unparsed": unknown, "seconds": (last - first) if first is not None else 0,
            "flows": [{"proto": k[0], "src": k[1], "sport": k[2], "dst": k[3], "dport": k[4],
                       **({"process": k[5]} if k[5] else {}), "packets": v[0], "bytes": v[1]}
                      for k, v in rows]}


def capture_tool(prefer: str | None = None) -> str | None:
    for t in ([prefer] if prefer else ["tcpdump", "tshark"]):
        if t and shutil.which(t):
            return t
    return None


def bpf_filter(snap: Snapshot) -> str:
    ports = sorted({(c.proto, c.lport) for c in snap.conns if c.lport})
    if not ports:
        return ""
    return " or ".join(f"({p} port {n})" for p, n in ports)


def capture_command(tool: str, path: str, snap: Snapshot, duration: float, payload: bool,
                    iface: str | None, platform: str | None = None) -> list[str]:
    plat = _platform(platform)
    snaplen = "0" if payload else str(SNAPLEN_HEADERS)
    flt = bpf_filter(snap)
    if tool == "tcpdump":
        if plat == "macos":
            cmd = ["tcpdump", "-i", iface or "pktap,all", "-k", "-n", "-s", snaplen, "-w", path]
            if snap.runners:
                cmd += ["-Q", " or ".join(f"pid={p}" for p in sorted(snap.runners))]
                flt = ""   # the pid metadata filter also catches new ephemeral ports
        else:
            cmd = ["tcpdump", "-i", iface or "any", "-n", "-s", snaplen, "-w", path]
        return cmd + ([flt] if flt else [])
    cmd = ["tshark", "-q", "-n", "-F", "pcap", "-s", snaplen, "-a", f"duration:{max(1, int(duration))}", "-w", path]
    if iface:
        cmd += ["-i", iface]
    return cmd + (["-f", flt] if flt else [])


_PERM_RE = re.compile(r"(permission denied|operation not permitted|you don't have permission|"
                      r"no such device exists|cannot open bpf|access is denied|socket: operation)", re.I)


def capture(snap: Snapshot, duration: float = 30.0, payload: bool = False, tool: str | None = None,
            iface: str | None = None, out_dir: str = DEFAULT_CAPTURES, summary: bool = True,
            popen=subprocess.Popen, sleep=time.sleep, platform: str | None = None) -> dict:
    """Run tcpdump/tshark for duration seconds on the runners' traffic. Returns {"ok", "pcap",
    "summary", "error", "notes", "command"}. Headers only unless payload=True."""
    res = {"ok": False, "pcap": None, "summary": None, "error": None, "notes": [], "payload": payload}
    t = capture_tool(tool)
    if not t:
        res["error"] = ("no packet capture tool found: install tcpdump (Linux/macOS) or Wireshark's "
                        "tshark (Windows also needs Npcap, with loopback support for 127.0.0.1)")
        return res
    if not snap.conns and _platform(platform) != "macos":
        res["error"] = "the runners have no sockets to capture (start the runner first, or name it with --pid)"
        return res
    if not is_admin():
        res["notes"].append("not running as admin/root: the capture will probably fail "
                            "(macOS: sudo; Linux: sudo or cap_net_raw on tcpdump; Windows: admin shell)")
    os.makedirs(out_dir, exist_ok=True)
    try:
        os.chmod(out_dir, 0o700)
    except OSError:
        pass
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    final = os.path.join(out_dir, f"netwatch-{stamp}.pcap")
    raw = final if payload else os.path.join(out_dir, f".raw-{stamp}.pcap")
    cmd = capture_command(t, raw, snap, duration, payload, iface, platform)
    res["command"] = cmd
    try:
        proc = popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    except OSError as exc:
        res["error"] = f"could not start {t}: {exc}"
        return res
    try:
        if t == "tcpdump":
            sleep(duration)
            proc.terminate()   # the only process this module ever stops: the one it started
        _, err = proc.communicate(timeout=duration + 30)
    except subprocess.TimeoutExpired:
        proc.kill()
        _, err = proc.communicate()
    err = (err or b"").decode("utf-8", "replace") if isinstance(err, bytes) else (err or "")
    if not os.path.exists(raw) or os.path.getsize(raw) < 24:
        if _PERM_RE.search(err):
            res["error"] = (f"{t} was refused access to the network interface: run it from an admin "
                            f"shell / with sudo. ({err.strip().splitlines()[-1][:200] if err.strip() else ''})")
        else:
            res["error"] = f"{t} wrote no capture. {err.strip()[-300:]}"
        try:
            if raw != final and os.path.exists(raw):
                os.remove(raw)
        except OSError:
            pass
        return res
    if not payload:
        st = strip_payload(raw, final)
        os.remove(raw)
        res["notes"].append(f"headers only: {st['trimmed']} packet(s) trimmed, {st['no_header']} kept without data")
    try:
        os.chmod(final, 0o600)
    except OSError:
        pass
    res["ok"], res["pcap"] = True, final
    if summary:
        s = summarize_pcap(final)
        s["payload"] = payload
        sp = final[:-5] + ".summary.json"
        with open(sp, "w", encoding="utf-8") as fh:
            json.dump(s, fh, indent=1)
        res["summary"] = sp
        res["packets"] = s["packets"]
    return res


# ---------------------------------------------------------------- CLI

def _fmt_bytes(n) -> str:
    if n is None:
        return "-"
    for unit in ("B", "K", "M", "G"):
        if n < 1024:
            return f"{n:.0f}{unit}"
        n /= 1024
    return f"{n:.0f}T"


def render_snapshot(snap: Snapshot) -> str:
    lines = [f"netwatch {snap.time} ({snap.platform}, {snap.source})"]
    for pid, name in sorted(snap.runners.items()):
        cs = [c for c in snap.conns if c.pid == pid]
        tot = snap.proc_bytes.get(pid)
        lines.append(f"\n{name}  pid {pid}  {len(cs)} socket(s)"
                     + (f"  in {_fmt_bytes(tot[0])} out {_fmt_bytes(tot[1])}" if tot else ""))
        for c in cs:
            remote = f"{c.raddr}:{c.rport}" if c.raddr else "-"
            local = f"[{c.laddr}]:{c.lport}" if ":" in c.laddr else f"{c.laddr}:{c.lport}"
            wide = (c.kind == "listen" and not is_loopback(c.laddr)) or (c.raddr and not is_loopback(c.raddr))
            flag = "  <- not loopback" if wide else ""
            b = "" if c.bytes_in is None else f"  in {_fmt_bytes(c.bytes_in)} out {_fmt_bytes(c.bytes_out)}"
            lines.append(f"  {c.proto:3} {c.kind:11} {local:28} {remote:28} {c.state}{b}{flag}")
    for n in snap.notes:
        lines.append(f"note: {n}")
    return "\n".join(lines)


def _add_select(ap):
    ap.add_argument("--pid", type=int, action="append", default=[], help="also watch this PID (repeatable)")
    ap.add_argument("--name", action="append", default=[], help="also watch processes whose name contains this (repeatable)")
    ap.add_argument("--by-port", action="store_true",
                    help="count any process listening on a known runner port (11434, 1234, 8080, 8000, ...) as a runner")


def _add_evidence(ap):
    ap.add_argument("--allow", default=DEFAULT_ALLOW, help=f"allow-list file (default {DEFAULT_ALLOW})")
    ap.add_argument("--dns-log", default=DNS_LOG, help=f"dnsguard query log (default {DNS_LOG})")
    ap.add_argument("--no-dns-cache", action="store_true", help="do not read the OS DNS cache (Windows)")


def _evidence(a):
    return (load_allow(a.allow), load_dns_names(a.dns_log),
            None if a.no_dns_cache else os_dns_cache())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="llmguard netwatch",
        description="Read-only per-process network monitor for local model runners.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("snapshot", help="list each runner's sockets now")
    _add_select(p)
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("check", help="snapshot (+ the saved timeline) -> findings; exit 2 on high")
    _add_select(p)
    _add_evidence(p)
    p.add_argument("--timeline", default=DEFAULT_TIMELINE, help="also analyse this watch timeline")
    p.add_argument("--since", type=float, default=3600.0, help="timeline seconds to look back (default 3600)")
    p.add_argument("--interval", type=float, default=2.0, help="the watch interval used for the timeline")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("watch", help="poll and log opens/closes to the JSONL timeline")
    _add_select(p)
    _add_evidence(p)
    p.add_argument("--interval", type=float, default=2.0)
    p.add_argument("--duration", type=float, help="stop after this many seconds (default: Ctrl-C)")
    p.add_argument("--count", type=int, help="stop after this many polls")
    p.add_argument("--log", default=DEFAULT_TIMELINE, help=f"timeline (default {DEFAULT_TIMELINE})")
    p.add_argument("--no-log", action="store_true")
    p.add_argument("--json", action="store_true", help="print events as JSON lines")
    p = sub.add_parser("capture", help="headers-only packet capture of the runners' traffic (needs admin)")
    _add_select(p)
    p.add_argument("--duration", type=float, default=30.0)
    p.add_argument("--tool", choices=("tcpdump", "tshark"))
    p.add_argument("--iface", help="interface (default: pktap,all on macOS, any on Linux, tshark's default on Windows)")
    p.add_argument("--out", default=DEFAULT_CAPTURES, help=f"directory (default {DEFAULT_CAPTURES})")
    p.add_argument("--payload", action="store_true", help="ALSO keep packet contents (private; off by default)")
    p.add_argument("--no-summary", action="store_true")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("summary", help="flow summary of a pcap/pcapng file")
    p.add_argument("pcap")
    a = ap.parse_args(argv)

    if a.cmd == "summary":
        try:
            print(json.dumps(summarize_pcap(a.pcap), indent=1))
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        return 0

    sel = dict(pids=a.pid, names=a.name, by_port=a.by_port)
    if a.cmd == "snapshot":
        snap = snapshot(**sel)
        print(json.dumps(snap.to_dict(), indent=1) if a.json else render_snapshot(snap))
        return 0

    if a.cmd == "check":
        snap = snapshot(**sel)
        allow, dns, cache = _evidence(a)
        evs = read_timeline(a.timeline, since=time.time() - a.since) if a.timeline else []
        fs = findings_from(snap, evs, allow, dns, cache, a.interval)
        print(to_json(fs) if a.json else render_text(fs))
        w = worst(fs)
        return 2 if w == "high" else (1 if w == "medium" else 0)

    if a.cmd == "watch":
        allow, dns, cache = _evidence(a)
        evs = []
        print(f"netwatch: polling every {a.interval:g} s; timeline {'off' if a.no_log else a.log}. Ctrl-C to stop.",
              file=sys.stderr)
        try:
            for e in watch(a.interval, a.count, a.duration, None if a.no_log else a.log, **sel):
                evs.append(e)
                if a.json:
                    print(json.dumps(e, ensure_ascii=True), flush=True)
                else:
                    rem = f"{e['raddr']}:{e['rport']}" if e.get("raddr") else "-"
                    extra = f" {e['duration']:.1f}s" if e.get("duration") is not None else ""
                    print(f"{e['time'][11:23]} {e['event']:5} {e.get('process', '')}[{e.get('pid')}] "
                          f"{e['proto']} {e['laddr']}:{e['lport']} -> {rem} {e['state']}{extra}", flush=True)
        except KeyboardInterrupt:
            pass
        fs = findings_from(None, evs, allow, dns, cache, a.interval)
        print(to_json(fs) if a.json else render_text(fs), file=sys.stderr)
        w = worst(fs)
        return 2 if w == "high" else (1 if w == "medium" else 0)

    if a.cmd == "capture":
        snap = snapshot(**sel)
        if a.payload:
            print("warning: --payload keeps packet contents: prompts, replies and anything the runner "
                  "sends. Treat the file as private.", file=sys.stderr)
        res = capture(snap, a.duration, a.payload, a.tool, a.iface, a.out, not a.no_summary)
        if a.json:
            print(json.dumps(res, indent=1))
        else:
            for n in res["notes"]:
                print(f"note: {n}", file=sys.stderr)
            if res["ok"]:
                print(f"capture: {res['pcap']} ({res.get('packets', '?')} packets)"
                      + (f"\nsummary: {res['summary']}" if res["summary"] else ""))
            else:
                print(f"error: {res['error']}", file=sys.stderr)
        return 0 if res["ok"] else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
