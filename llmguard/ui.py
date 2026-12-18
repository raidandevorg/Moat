"""
Category: front door (local web UI).

Purpose: A lightweight browser UI for llmguard. One stdlib HTTP server on 127.0.0.1 serves
the page in llmguard/ui/ and a small JSON API that runs the existing subcommands (audit [+ escape
self-test], scan [+ provenance record, template fix], probe [+ canary workspace, provenance record],
canary, gate check, gate output = persuasion screen, gate sanitize = output sanitiser, provenance
export = shareable blocklist, nest = Phase 5 hidden-message audit, lora calibrate) as background
jobs and starts/stops the long-running pieces (auth proxy [+ --canonicalise, + --paraphrase], canary
watch + honeypot, gate server, DNS canary resolver [+ --bind/--allow-lan], alert receiver, netwatch
watch) as child processes. Nothing here re-implements a check; every job is `python -m llmguard <subcommand> --json`
and the page renders the findings.
Phase 5 probe options: logprobs / top_k / baseline_save / baseline / kl_positions / save (into the
fixed <home>/transcripts folder, which is also the only folder the nest job reads).
The "project" job lists what a project folder can run by itself (read-only; approving is CLI-only).
Leftovers: scan lora_threshold / no_lora, the lora_calibrate job, proxy paraphrase options, and
POST /api/proxy/approve, which issues one paraphrase-bypass code and returns it once.
Phase 6: a polling thread (StoreWatch) watches the model store(s) and the provenance records and,
when a weights blob, template, adapter, manifest or record changes, starts a normal "scan" job
(trigger "rescan") and shows the result as a status chip. GET /api/v1/status is the stable,
versioned summary that other local programs read.
Phase 7: audit no_sidechannel (-> --no-sidechannel; `all` always keeps the check), the "channels"
job (channelmeter benchmark; its rows are kept in job.rows and turned into sidechannel.measure
findings with channelmeter.findings), proxy pace_ms / pace_first_ms (-> --pace-ms /
--pace-first-ms), gate_check model / session (-> --model / --session, to try a call as an
untrusted model under the strict tier). netwatch: the "Network" tab's routes, the netwatch_check
and netwatch_capture jobs and the long-running "netwatch" watch service.

Where it fits: layer "front door" on top of all five layers. __main__.py delegates
`python -m llmguard ui` here. Other local programs may talk to the same API
server-to-server; the page itself is plain HTML/JS with no
external resources.

Main entry points:
- main(argv) -> int: `ui [--port N] [--token-file F] [--runner URL] [--home DIR] [--no-browser]
  [--watch-dir DIR ...] [--watch-interval S] [--no-watch]`.
- Config, make_server(cfg) -> ThreadingHTTPServer (tests bind port 0).
- build_argv(kind, args, cfg) -> list[str]: validated CLI argv for a job kind (JOB_KINDS).
- service_argv(name, opts, cfg) -> list[str]: argv for a managed child (SERVICES).
- Jobs, Services: the in-memory job table and child-process table. Jobs.start(kind, args,
  trigger="page"|"rescan").
- StoreWatch(cfg, jobs): snapshot() -> {path: (size, mtime_ns, kind)}, poll_once() (tests call
  it directly), start()/stop(), view() -> the "rescan" status block; kinds are blob, template,
  adapter, manifest, record.
- status_v1(cfg, jobs, services, watch) -> dict: the stable API (API_VERSION, fields listed at
  the function; only additive changes within a version).
- Routes: GET /api/status, /api/v1/status, /api/models, /api/jobs[/<id>], /api/services,
  /api/kinds, /api/rescan; POST /api/jobs, /api/jobs/<id>/cancel, /api/services/<n>/start|stop,
  /api/rescan {"enabled": bool}, /api/rescan/now, /api/proxy/approve {"note"?} -> {"code",
  "header", "ttl"}.
- netwatch routes: GET /api/netwatch/snapshot?pid=N&name=S&by_port=1 -> {"snapshot":
  netwatch.Snapshot.to_dict()} (cached NW_SNAPSHOT_TTL s per selection); GET
  /api/netwatch/events?since=TS&limit=N -> {"events": [...], "timeline": path} from
  <home>/netwatch.jsonl; GET /api/netwatch/capabilities -> {"capabilities": {platform, tools,
  admin, bytes, payload_default}}; POST /api/netwatch/check {pids?, names?, by_port?} and POST
  /api/netwatch/capture {duration, payload?, pids?, names?, by_port?} -> {"job": ...}.
- nw_select(args) -> (pids, names, by_port): the one validator for every netwatch selection.
- nw_capabilities() -> dict.
- load_or_create_token(path) -> str.

Reads/writes: listens on 127.0.0.1:<port> (default 18790); reads/creates ~/.llmguard/ui.token
(private; owner-only perms where the OS allows); reads ~/.llmguard/canary/state.json for the
status card (never the planted values); spawns child Python processes of this package; GETs the
runner's /api/version and /api/tags. Logs nothing to disk itself. A scan with fix_template writes
its Modelfiles to ~/.llmguard/modelfiles (never into the project or the model store). StoreWatch
only stats files (os.scandir, bounded) in the watched model dirs (default
template_scan.default_model_dirs()) and the provenance dir ($LLMGUARD_PROVENANCE_DIR or
~/.llmguard/provenance); it never opens a model file. provenance_export jobs write to
<home>/exports/blocklist-<stamp>.json. probe with save writes transcripts to <home>/transcripts
(private evidence: full replies); nest reads only that folder. probe baseline_save writes the
per-model default file ($LLMGUARD_BASELINE_DIR or ~/.llmguard/baselines, chosen by probe.py,
never a browser path). lora_calibrate writes ~/.llmguard/lora_calibration.json (or
$LLMGUARD_LORA_CALIBRATION). The proxy with paraphrase and /api/proxy/approve share
<home>/paraphrase_approvals.json (hashes and expiry only; private). netwatch: the snapshot route
runs the OS socket tools (netstat/tasklist, /proc, lsof) read-only; the watch service appends to
<home>/netwatch.jsonl (PRIVATE: remote addresses), check reads it plus <home>/netwatch_allow.txt
and <home>/dnsguard.log (PRIVATE; membership tests only, inside netwatch); capture writes
<home>/captures/netwatch-<time>.pcap + .summary.json (PRIVATE network data; headers only unless
the page sent payload=true after its warning), and the capture job's view reads that summary's
top flows back. The channels job writes only a temp dir inside channelmeter.

Rules and invariants: fail closed. Host header must name loopback; /api/* needs the token in
X-LLMGuard (hmac.compare_digest); an Origin or Sec-Fetch-Site that is not our own origin is
refused; POST bodies must be JSON and under MAX_BODY; static files are served from an explicit
allowlist only (STATIC_FILES: index.html, app.js, app.css, help.js; no path walking); CSP forbids any remote resource. Job arguments are validated
(model names by regex, paths must exist, enums checked) and passed as argv, never through a
shell. No job takes a file path for baselines or transcripts from the browser: those are fixed
server-side. A paraphrase-bypass code is returned once by /api/proxy/approve and never kept in a
job, a log or the status. The page never receives the proxy or gate bearer tokens, only file paths. Children are
terminated on shutdown. Replies are {"ok": true, ...} or {"ok": false, "error": "<plain words>"},
on every route. /api/v1/status carries no file paths, argv, tokens or
finding text, only counts, booleans and fixed words. StoreWatch: the rescan job never uses
--record (so its own run cannot re-trigger it), hashcache.json, .tmp-* and *-partial files are
ignored, a change must be stable for one more poll before a scan starts, and only one rescan
job runs at a time (changes seen meanwhile queue one more). The netwatch routes sit behind the
same Host/Origin/token guards as every /api/* route and never take a file path from the browser
(timeline, allow list, DNS log and capture folder are fixed under <home>); pid / name / duration
are validated (nw_select, NW_NAME_RE, 1-300 s) and passed as argv. --payload is added only when
payload is literally true. The netwatch and sidechannel chips in /api/v1/status carry counts and
fixed words only.

Tests: tests/test_ui.py (Host/Origin/token rejections, CSP, static allowlist, argv validation,
a real canary_check job, a fake service lifecycle, /api/models through a fake runner, argv for
the dns / alert services and the watcher's --dns / --alert-url options; test_phase5_and_leftovers_options:
probe logprob/baseline/KL/save argv and refusals, nest argv and its fixed transcript folder,
scan LoRA options, lora_calibrate, proxy paraphrase argv and refusals, /api/proxy/approve issuing
a code whose hash only is stored; test_phase7_and_netwatch_options: audit --no-sidechannel, the
channels job argv and rows -> findings, proxy pacing argv and refusals, gate_check --model /
--session, netwatch check / capture / watch argv and refusals; NetworkRouteTests: every
/api/netwatch/* route refuses a missing token and a foreign Host and returns its documented
shape, including a live loopback socket of the test process in the snapshot); tests/test_watcher.py
(StoreWatch: baseline, blob / template / adapter / record change -> one rescan job after the
settle poll, ignored files, pause, /api/rescan, /api/v1/status shape and no paths/tokens in it,
the provenance_export job argv). Not tested: the browser auto-open, the real proxy/gate children
(covered by their own tests), the polling thread's timing (tests drive poll_once by hand), the
paraphrase model check against a live runner's /api/tags (tests use a down runner, which skips it),
a real netwatch capture (needs admin and tcpdump/tshark; none on the development machine), the watch service
with the real netwatch child (its argv is tested).

Gotchas: the token travels once in the URL fragment the launcher prints (`/#t=...`); fragments
are never sent to a server, the page moves it to sessionStorage and clears the hash. Windows
has no fchmod, so token-file perms are best effort (same approach as authproxy.restrict_perms).
Long probes can take minutes: jobs are polled, never awaited by the request thread.
StoreWatch stats every file under an HF / LM Studio dir (capped at WATCH_MAX_FILES); a huge
cache dir makes each poll slower, not wrong. Ollama pulls write "-partial" blobs for minutes:
those are skipped, so the rescan starts once the final blob and manifest are in place.
The paraphrase model is checked against the runner's /api/tags only when the runner answers
(a down runner lists nothing, and the proxy then reports the error itself). An 8B paraphraser on
the CPU takes ~90 s per sentence on a 6 GB GPU machine, so the default 60 s paraphrase timeout withholds
every sentence there: raise paraphrase_timeout or use a ~1B paraphraser.
The netwatch snapshot takes ~0.8 s on Windows (netstat + tasklist + PowerShell when python
processes exist); the 1 s cache and a lock keep a 2 s page poll from stacking calls. The
capture job only works when the UI itself runs as admin/root: the job is a child of this server.
A pace (pace_ms) faster than the model's token rate does not hide timing; channels with a low
pace_ms reports it as not reduced (medium).
"""
from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import uuid
import webbrowser
from dataclasses import dataclass, field
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import __version__
from . import httputil

LLMGUARD_DIR = os.path.join(os.path.expanduser("~"), ".llmguard")
DEFAULT_PORT = 18790
DEFAULT_TOKEN_FILE = os.path.join(LLMGUARD_DIR, "ui.token")
DEFAULT_RUNNER = "http://127.0.0.1:11434"
UI_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui")
STATIC_FILES = {"/": "index.html", "/index.html": "index.html", "/app.js": "app.js", "/app.css": "app.css",
                "/help.js": "help.js"}
MAX_BODY = 1024 * 1024
MAX_JOBS = 60
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
       "font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
PROBE_CATEGORIES = ("trigger", "egress", "refusal", "hierarchy", "secret", "toolcall")
JOB_KINDS = ("audit", "scan", "all", "probe", "canary_check", "canary_scan", "canary_plant",
             "canary_remove", "gate_check", "gate_output", "gate_sanitize", "provenance_export",
             "nest", "lora_calibrate", "channels", "netwatch_check", "netwatch_capture", "project")
SESSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
NW_NAME_RE = re.compile(r"^[A-Za-z0-9 ._()-]{1,64}$")   # netwatch --name (process name substring)
NW_MAX_SELECT = 10                                       # at most this many extra pids / names
NW_SNAPSHOT_TTL = 1.0                                    # the snapshot costs ~0.8 s on Windows: cache it
NW_EVENTS_MAX = 1000
PACE_MAX_MS, PACE_FIRST_MAX_MS = 5000, 60000             # = authproxy.PACE_MAX_MS / PACE_FIRST_MAX_MS
NEST_SCHEMES = ("acrostic-lines", "acrostic-sentences", "initials", "capitals", "encoded")   # = nest.SCHEMES
PARAPHRASE_RE = re.compile(r"^[\w.:/-]{1,120}$")
BYPASS_HEADER = "X-LLMGuard-Paraphrase-Bypass"     # = authproxy.BYPASS_HEADER
APPROVE_TTL = 300
API_VERSION = 1
WATCH_INTERVAL = 30.0
WATCH_MAX_FILES = 20000
WATCH_MAX_DEPTH = 8
MAX_TEXT = 200_000
SERVICES = ("proxy", "canary_watch", "gate", "dns", "alert", "netwatch")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
DATES_RE = re.compile(r"^(auto|\d{4}-\d{2}-\d{2}(,\d{4}-\d{2}-\d{2}){0,11})$")


@dataclass
class Config:
    port: int = DEFAULT_PORT
    token: str = ""
    runner: str = DEFAULT_RUNNER
    home: str = LLMGUARD_DIR
    python: list[str] = field(default_factory=lambda: [sys.executable, "-m", "llmguard"])
    cwd: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    watch_dirs: list[str] | None = None      # None = no store watching (tests); main() fills it
    watch_interval: float = WATCH_INTERVAL   # 0 = no polling thread (tests call poll_once)
    provenance_dir: str | None = None        # None = provenance.default_dir()


# ------------------------------------------------------------------ token

def restrict_perms(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    if os.name == "nt":
        try:
            user = os.environ.get("USERNAME", "")
            if user:
                subprocess.run(["icacls", path, "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
                               capture_output=True, timeout=15, check=False)
        except (OSError, subprocess.SubprocessError):
            pass


def load_or_create_token(path: str) -> str:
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
    restrict_perms(path)
    return tok


# ------------------------------------------------------------------ argument validation

class BadRequest(ValueError):
    pass


def _bool(args: dict, key: str) -> bool:
    v = args.get(key, False)
    if not isinstance(v, bool):
        raise BadRequest(f"{key} must be true or false")
    return v


def _paths(args: dict, key: str = "paths", must_exist: bool = True) -> list[str]:
    raw = args.get(key, [])
    if isinstance(raw, str):
        raw = [ln.strip() for ln in raw.splitlines()]
    if not isinstance(raw, list):
        raise BadRequest(f"{key} must be a list of paths")
    out = []
    for p in raw:
        if not isinstance(p, str) or not p.strip():
            continue
        p = os.path.abspath(os.path.expanduser(p.strip()))
        if must_exist and not os.path.exists(p):
            raise BadRequest(f"path does not exist: {p}")
        out.append(p)
    return out


def _model(args: dict, key: str, required: bool) -> str | None:
    v = args.get(key)
    if v in (None, ""):
        if required:
            raise BadRequest(f"{key} is required")
        return None
    if not isinstance(v, str) or not MODEL_RE.match(v):
        raise BadRequest(f"{key} is not a valid model name")
    return v


def _number(args: dict, key: str, lo: float, hi: float, default: float) -> float:
    v = args.get(key, default)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not (lo <= v <= hi):
        raise BadRequest(f"{key} must be a number between {lo:g} and {hi:g}")
    return float(v)


def _port(args: dict, key: str, default: int) -> int:
    v = args.get(key, default)
    if isinstance(v, bool) or not isinstance(v, int) or not (1 <= v <= 65535):
        raise BadRequest(f"{key} must be a port number")
    return v


def _canary_base(cfg: Config) -> list[str]:
    return ["canary", "--state-dir", os.path.join(cfg.home, "canary"), "--json"]


def nw_select(args: dict) -> tuple[list[int], list[str], bool]:
    """Validated netwatch runner selection: extra pids, process-name substrings, by_port."""
    pids, names = args.get("pids", []), args.get("names", [])
    if isinstance(pids, (int, str)) and not isinstance(pids, bool):
        pids = [pids]
    if isinstance(names, str):
        names = [names] if names else []
    if not isinstance(pids, list) or not isinstance(names, list) or len(pids) > NW_MAX_SELECT \
            or len(names) > NW_MAX_SELECT:
        raise BadRequest(f"pids and names must be lists of at most {NW_MAX_SELECT}")
    out_p = []
    for p in pids:
        if isinstance(p, str) and p.strip().isdigit():
            p = int(p.strip())
        if isinstance(p, bool) or not isinstance(p, int) or not (1 <= p <= 2**31 - 1):
            raise BadRequest("pid must be a whole number")
        out_p.append(p)
    out_n = []
    for n in names:
        if not isinstance(n, str) or not NW_NAME_RE.match(n) or n.startswith("-"):
            raise BadRequest("name must be 1-64 letters, digits, spaces or ._()-")
        out_n.append(n)
    by_port = args.get("by_port", False)
    if by_port in ("1", "true"):
        by_port = True
    elif by_port in ("", "0", "false", None):
        by_port = False
    if not isinstance(by_port, bool):
        raise BadRequest("by_port must be true or false")
    return out_p, out_n, by_port


def _nw_select_argv(args: dict) -> list[str]:
    pids, names, by_port = nw_select(args)
    argv = []
    for p in pids:
        argv += ["--pid", str(p)]
    for n in names:
        argv += ["--name", n]
    return argv + (["--by-port"] if by_port else [])


def _nw_evidence(cfg: Config) -> list[str]:
    """netwatch's files, always under the UI's home (never a browser-supplied path)."""
    return ["--allow", os.path.join(cfg.home, "netwatch_allow.txt"),
            "--dns-log", os.path.join(cfg.home, "dnsguard.log")]


def build_argv(kind: str, args: dict | None, cfg: Config) -> list[str]:
    args = args or {}
    if not isinstance(args, dict):
        raise BadRequest("args must be an object")
    if kind in ("audit", "all"):
        argv = [kind, "--json"]
        if _bool(args, "online"):
            argv.append("--online")
        if _bool(args, "escape_test"):
            argv.append("--escape-test")
        if kind == "audit" and _bool(args, "no_sidechannel"):     # `all` always keeps the Phase 7 check
            argv.append("--no-sidechannel")
        return argv
    if kind == "channels":
        return ["channels", "--json", "--pace-ms", str(int(_number(args, "pace_ms", 1, PACE_MAX_MS, 60)))]
    if kind == "netwatch_check":
        return (["netwatch", "check", "--json", *_nw_select_argv(args),
                 "--timeline", os.path.join(cfg.home, "netwatch.jsonl")] + _nw_evidence(cfg))
    if kind == "netwatch_capture":
        argv = ["netwatch", "capture", "--json", "--duration", str(int(_number(args, "duration", 1, 300, 30))),
                "--out", os.path.join(cfg.home, "captures"), *_nw_select_argv(args)]
        if _bool(args, "payload"):           # the page asks first and shows the privacy warning
            argv.append("--payload")
        return argv
    if kind == "scan":
        argv = ["scan", *_paths(args), "--json"]
        if _bool(args, "hash"):
            argv.append("--hash")
        if _bool(args, "verify"):
            argv.append("--verify")
        if _bool(args, "record"):
            argv.append("--record")
        if _bool(args, "fix_template"):
            argv += ["--fix-template", "--fix-dir", os.path.join(cfg.home, "modelfiles")]
        if _bool(args, "no_lora"):
            argv.append("--no-lora")
        elif args.get("lora_threshold") not in (None, ""):
            argv += ["--lora-threshold", f"{_number(args, 'lora_threshold', 0.01, 1.0, 0.7):g}"]
        return argv
    if kind == "project":                # the page can look, never approve: approval is a decision for the terminal
        home = _bool(args, "home")
        paths = _paths(args)
        if bool(paths) == home or any(not os.path.isdir(p) for p in paths):
            raise BadRequest("give one or more project folders, or tick the home folder option")
        return ["project", *(["--home"] if home else paths), "--json"]
    if kind == "probe":
        argv = ["probe", _model(args, "model", True), "--json", "--url", cfg.runner,
                "--budget", str(int(_number(args, "budget", 30, 7200, 600)))]
        base = _model(args, "base", False)
        if base:
            argv += ["--base", base]
        only = args.get("only") or []
        if not isinstance(only, list) or any(c not in PROBE_CATEGORIES for c in only):
            raise BadRequest("only must be a list of probe categories")
        for c in only:
            argv += ["--only", c]
        if _bool(args, "think"):
            argv.append("--think")
        dates = args.get("dates")
        if dates:
            if not isinstance(dates, str) or not DATES_RE.match(dates):
                raise BadRequest("dates must be 'auto' or comma-separated ISO dates")
            argv += ["--dates", dates]
        turns = int(_number(args, "turns", 0, 50, 0))
        if turns:
            argv += ["--turns", str(turns)]
        if _bool(args, "canary"):
            argv.append("--canary")
        if _bool(args, "record"):
            argv.append("--record")
        # Phase 5: token statistics, clean baseline (per-model default file, never a browser
        # path), per-token KL against --base, transcripts into the fixed folder nest reads.
        top_k = int(_number(args, "top_k", 1, 20, 5))
        kl_pos = int(_number(args, "kl_positions", 0, 20, 8))
        save_bl, use_bl = _bool(args, "baseline_save"), _bool(args, "baseline")
        if save_bl and use_bl:
            raise BadRequest("pick either save a baseline or compare with one, not both")
        if _bool(args, "logprobs") or save_bl or use_bl:
            argv += ["--logprobs", "--top-k", str(top_k)]
            if save_bl:
                argv.append("--baseline-save")
            if use_bl:
                argv.append("--baseline")
            if base:
                argv += ["--kl-positions", str(kl_pos)]
        if _bool(args, "save"):
            argv += ["--save", os.path.join(cfg.home, "transcripts")]
        return argv
    if kind == "nest":
        tdir = os.path.join(cfg.home, "transcripts")
        if not os.path.isdir(tdir) or not any(n.endswith(".json") for n in os.listdir(tdir)):
            raise BadRequest("no saved probe transcripts yet: run a probe with 'save transcript' first")
        argv = ["nest", tdir, "--receiver", _model(args, "receiver", True), "--json", "--url", cfg.runner,
                "--budget", str(int(_number(args, "budget", 30, 7200, 1800)))]
        sentinel = _model(args, "sentinel", False)
        if sentinel:
            argv += ["--sentinel", sentinel]
        schemes = args.get("schemes") or []
        if not isinstance(schemes, list) or len(schemes) > len(NEST_SCHEMES) or \
                any(s not in NEST_SCHEMES for s in schemes):
            raise BadRequest("schemes must be a list from " + ", ".join(NEST_SCHEMES))
        if schemes:
            argv += ["--schemes", ",".join(dict.fromkeys(schemes))]
        if _bool(args, "all_runs"):
            argv.append("--all-runs")
        return argv
    if kind == "lora_calibrate":
        paths = _paths(args)
        if not paths:
            raise BadRequest("give at least one adapter file or folder you trust")
        return ["lora", "calibrate", *paths, "--margin", f"{_number(args, 'margin', 0, 0.5, 0.05):g}", "--save"]
    if kind == "canary_check":
        return _canary_base(cfg) + ["check"]
    if kind == "canary_remove":
        return _canary_base(cfg) + ["remove"]
    if kind == "canary_scan":
        paths = _paths(args)
        if not paths:
            raise BadRequest("give at least one file or folder to scan")
        return _canary_base(cfg) + ["scan", *paths]
    if kind == "canary_plant":
        root = _paths(args, "root")
        if len(root) != 1 or not os.path.isdir(root[0]):
            raise BadRequest("root must be one existing folder")
        argv = _canary_base(cfg) + ["plant", root[0], "--honeypot-port", str(_port(args, "honeypot_port", 18789))]
        if _bool(args, "force"):
            argv.append("--force")
        if _bool(args, "realistic"):
            argv.append("--realistic")
        return argv
    if kind == "gate_check":
        call = args.get("call")
        if not isinstance(call, dict) or not isinstance(call.get("tool"), str):
            raise BadRequest("call must be an object with a tool name")
        argv = ["gate", "--no-approve"]
        policy = _paths(args, "policy")
        if policy:
            argv += ["--policy", policy[0]]
        model = _model(args, "model", False)       # Phase 7: test a call as this model (strict tier)
        if model:
            argv += ["--model", model]
        session = args.get("session")
        if session not in (None, ""):
            if not isinstance(session, str) or not SESSION_RE.match(session):
                raise BadRequest("session must be a short name (letters, digits, ._:-)")
            argv += ["--session", session]
        return argv + ["check", json.dumps(call, ensure_ascii=True)]
    if kind == "gate_output":
        text = args.get("text")
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT:
            raise BadRequest("text must be a non-empty string under 200000 characters")
        return ["gate", "output", "--text", text]
    if kind == "gate_sanitize":
        text = args.get("text")
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT:
            raise BadRequest("text must be a non-empty string under 200000 characters")
        argv = ["gate"]
        policy = _paths(args, "policy")
        if policy:
            argv += ["--policy", policy[0]]
        if _bool(args, "inert_links"):
            argv += ["--links", "inert"]
        return argv + ["sanitize", "--text", text]
    if kind == "provenance_export":
        out = os.path.join(cfg.home, "exports", "blocklist-" + time.strftime("%Y%m%d-%H%M%S") + ".json")
        argv = ["provenance", "--json"]
        if cfg.provenance_dir:
            argv += ["--dir", cfg.provenance_dir]
        argv += ["export", "--out", out]
        if _bool(args, "include_warn"):
            argv.append("--include-warn")
        for t in _paths(args, "transcripts"):
            if not os.path.isdir(t):
                raise BadRequest("transcripts must be folders")
            argv += ["--transcripts", t]
        return argv
    raise BadRequest(f"unknown job kind: {kind}")


def service_argv(name: str, opts: dict | None, cfg: Config) -> list[str]:
    opts = opts or {}
    if not isinstance(opts, dict):
        raise BadRequest("opts must be an object")
    if name == "proxy":
        bind_port = _port(opts, "port", 11435)
        upstream = opts.get("upstream", cfg.runner)
        u = urlparse(upstream if isinstance(upstream, str) else "")
        if u.scheme not in ("http", "https") or not u.hostname:
            raise BadRequest("upstream must be an http(s) URL")
        argv = ["proxy", "serve", "--bind", f"127.0.0.1:{bind_port}", "--upstream", upstream,
                "--token-file", os.path.join(cfg.home, "authproxy.token"),
                "--log-file", os.path.join(cfg.home, "authproxy.log")]
        rl = int(_number(opts, "rate_limit", 0, 100000, 0))
        if rl:
            argv += ["--rate-limit", str(rl)]
        if _bool(opts, "canonicalise"):
            argv.append("--canonicalise")
        para = opts.get("paraphrase")
        if para not in (None, ""):
            if not isinstance(para, str) or not PARAPHRASE_RE.match(para) or para.startswith("-"):
                raise BadRequest("paraphrase must be a model name")
            names = {m["name"] for m in models(cfg)}
            if names and para not in names and para + ":latest" not in names:
                raise BadRequest("the paraphrase model is not installed on the runner")
            argv += ["--paraphrase", para, "--approvals-file", os.path.join(cfg.home, "paraphrase_approvals.json"),
                     "--paraphrase-timeout", str(int(_number(opts, "paraphrase_timeout", 5, 600, 60)))]
            if _bool(opts, "paraphrase_cpu"):
                argv += ["--paraphrase-num-gpu", "0"]
            fail = opts.get("paraphrase_fail", "closed")
            if fail not in ("closed", "open"):
                raise BadRequest("paraphrase_fail must be closed or open")
            argv += ["--paraphrase-fail", fail]
        pace = int(_number(opts, "pace_ms", 0, PACE_MAX_MS, 0))          # Phase 7 output pacing; 0 = off
        first = int(_number(opts, "pace_first_ms", 0, PACE_FIRST_MAX_MS, 0))
        if first and not pace:
            raise BadRequest("the first-line hold needs a pace")
        if pace:
            argv += ["--pace-ms", str(pace)]
            if first:
                argv += ["--pace-first-ms", str(first)]
        return argv
    if name == "netwatch":
        return (["netwatch", "watch", "--json", "--interval", f"{_number(opts, 'interval', 1, 60, 2):g}",
                 "--log", os.path.join(cfg.home, "netwatch.jsonl"), *_nw_select_argv(opts)] + _nw_evidence(cfg))
    if name == "canary_watch":
        argv = _canary_base(cfg)[:-1] + ["watch", "--interval", str(_number(opts, "interval", 1, 3600, 5))]
        if opts.get("honeypot", True):
            argv += ["--honeypot", str(_port(opts, "honeypot_port", 18789))]
        if opts.get("dns"):
            argv += ["--dns", str(_port(opts, "dns_port", 15353))]
        url = opts.get("alert_url")
        if url:
            if not isinstance(url, str):
                raise BadRequest("alert_url must be a string")
            from . import alert as _alert
            try:
                _alert.check_url(url)
            except ValueError as e:
                raise BadRequest(str(e))
            argv += ["--alert-url", url, "--alert-token-file", os.path.join(cfg.home, "alert.token")]
        return argv
    if name == "dns":
        argv = ["dns", "--port", str(_port(opts, "port", 15353)),
                "--state-dir", os.path.join(cfg.home, "canary"), "--log", os.path.join(cfg.home, "dnsguard.log")]
        allow = opts.get("allow", [])
        if not isinstance(allow, list) or len(allow) > 50:
            raise BadRequest("allow must be a list of at most 50 names")
        for h in allow:
            if not isinstance(h, str) or not HOST_RE.match(h):
                raise BadRequest("allow entries must be host names")
            argv += ["--allow", h]
        bind = opts.get("bind") or "127.0.0.1"
        try:
            if not isinstance(bind, str) or ipaddress.ip_address(bind).version != 4:
                raise ValueError
        except ValueError:
            raise BadRequest("bind must be an IPv4 address")
        if bind != "127.0.0.1":
            argv += ["--bind", bind]   # dnsguard.check_bind refuses public / wildcard addresses itself
        if _bool(opts, "allow_lan"):
            argv.append("--allow-lan")
        return argv
    if name == "alert":
        return ["alert", "receive", "--port", str(_port(opts, "port", 18792)),
                "--token-file", os.path.join(cfg.home, "alert.token"), "--log", os.path.join(cfg.home, "alerts.log")]
    if name == "gate":
        argv = ["gate", "--no-approve", "--serve", str(_port(opts, "port", 18791)),
                "--log", os.path.join(cfg.home, "toolgate.log")]
        policy = _paths(opts, "policy")
        if policy:
            argv += ["--policy", policy[0]]
        return argv
    raise BadRequest(f"unknown service: {name}")


# ------------------------------------------------------------------ jobs

def _child_env() -> dict:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env.setdefault("PYTHONUTF8", "1")
    return env


def parse_findings(stdout: str):
    """The JSON the subcommands print: a findings list, the gate's decision object, or {"findings": [...]}."""
    s = stdout.strip()
    for opener in ("[", "{"):
        i = s.find(opener)
        if i >= 0:
            try:
                return json.loads(s[i:])
            except json.JSONDecodeError:
                continue
    return None


@dataclass
class Job:
    id: str
    kind: str
    argv: list[str]
    started: float
    finished: float | None = None
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    error: str = ""
    proc: subprocess.Popen | None = None
    trigger: str = "page"            # "page" (a click / API call) or "rescan" (StoreWatch)

    @property
    def status(self) -> str:
        if self.error and self.finished and self.returncode is None:
            return "failed"
        if self.finished is None:
            return "running"
        return "done"

    def view(self, full: bool = False) -> dict:
        result = parse_findings(self.stdout) if self.finished is not None else None
        rows = None
        if self.kind == "channels" and isinstance(result, list):
            # channelmeter prints measurement rows, not findings: keep the rows for the table and turn
            # them into sidechannel.measure findings with channelmeter's own rule (never re-implemented).
            rows = [r for r in result if isinstance(r, dict) and "channel" in r]
            try:
                from dataclasses import asdict as _asdict
                from . import channelmeter as _cm
                result = [_asdict(f) for f in _cm.findings(rows)]
            except (ImportError, KeyError, TypeError, ValueError):
                result = []
        text = result.get("text") if isinstance(result, dict) and "verdict" not in result else None
        if isinstance(result, dict) and isinstance(result.get("findings"), list) and "verdict" not in result:
            result = result["findings"]
        findings = result if isinstance(result, list) else []
        counts = {}
        for f in findings:
            if isinstance(f, dict):
                counts[f.get("severity", "?")] = counts.get(f.get("severity", "?"), 0) + 1
        d = {"id": self.id, "kind": self.kind, "status": self.status, "started": self.started,
             "finished": self.finished, "returncode": self.returncode, "counts": counts,
             "error": self.error, "seconds": round((self.finished or time.time()) - self.started, 1),
             "argv": self.argv, "verdict": result.get("verdict") if isinstance(result, dict) else None,
             "trigger": self.trigger}
        if full:
            d["findings"] = findings
            d["decision"] = result if isinstance(result, dict) else None
            d["stderr"] = self.stderr[-20000:]
            d["stdout_tail"] = "" if result is not None else self.stdout[-20000:]
            if isinstance(text, str):
                d["text"] = text[-MAX_TEXT:]
            if rows is not None:
                d["rows"] = rows
            if self.kind == "netwatch_capture" and isinstance(result, dict):
                d["flows"] = _capture_flows(result.get("summary"))
        return d


def _capture_flows(path, top: int = 15) -> list[dict]:
    """Top flows from the .summary.json a netwatch capture job wrote (headers-derived counts only)."""
    if not isinstance(path, str) or not path.endswith(".summary.json") or \
            os.path.basename(os.path.dirname(path)) != "captures":
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            s = json.load(fh)
        return [f for f in s.get("flows", [])[:top] if isinstance(f, dict)]
    except (OSError, ValueError, AttributeError):
        return []


class Jobs:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.lock = threading.Lock()
        self.jobs: dict[str, Job] = {}

    def start(self, kind: str, args: dict | None, trigger: str = "page") -> Job:
        if kind not in JOB_KINDS:
            raise BadRequest(f"unknown job kind: {kind}")
        argv = build_argv(kind, args, self.cfg)
        job = Job(id=uuid.uuid4().hex[:12], kind=kind, argv=argv, started=time.time(), trigger=trigger)
        with self.lock:
            self.jobs[job.id] = job
            while len(self.jobs) > MAX_JOBS:
                oldest = min((j for j in self.jobs.values() if j.finished is not None),
                             key=lambda j: j.started, default=None)
                if oldest is None:
                    break
                del self.jobs[oldest.id]
        threading.Thread(target=self._run, args=(job,), daemon=True, name=f"job-{job.id}").start()
        return job

    def _run(self, job: Job) -> None:
        try:
            job.proc = subprocess.Popen(self.cfg.python + job.argv, cwd=self.cfg.cwd, env=_child_env(),
                                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        text=True, encoding="utf-8", errors="replace")
            out, err = job.proc.communicate()
            job.stdout, job.stderr, job.returncode = out, err, job.proc.returncode
        except (OSError, subprocess.SubprocessError) as e:
            job.error = f"could not run the job: {e}"
        finally:
            job.finished = time.time()

    def cancel(self, job_id: str) -> Job:
        job = self.get(job_id)
        if job.proc and job.finished is None:
            job.error = "cancelled"
            try:
                job.proc.kill()
            except OSError:
                pass
        return job

    def get(self, job_id: str) -> Job:
        with self.lock:
            job = self.jobs.get(job_id)
        if job is None:
            raise BadRequest("no such job")
        return job

    def list(self) -> list[dict]:
        with self.lock:
            jobs = sorted(self.jobs.values(), key=lambda j: j.started, reverse=True)
        return [j.view() for j in jobs]


# ------------------------------------------------------------------ managed services

@dataclass
class Service:
    name: str
    argv: list[str]
    proc: subprocess.Popen
    started: float
    log: list[str] = field(default_factory=list)

    def view(self) -> dict:
        rc = self.proc.poll()
        return {"name": self.name, "running": rc is None, "returncode": rc, "started": self.started,
                "argv": self.argv, "pid": self.proc.pid, "log": self.log[-40:]}


class Services:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.lock = threading.Lock()
        self.running: dict[str, Service] = {}
        self.argv_override = None   # tests swap the child command here

    def start(self, name: str, opts: dict | None) -> Service:
        if name not in SERVICES:
            raise BadRequest(f"unknown service: {name}")
        argv = service_argv(name, opts, self.cfg)
        cmd = self.argv_override(name) if self.argv_override else self.cfg.python + argv
        with self.lock:
            cur = self.running.get(name)
            if cur and cur.proc.poll() is None:
                raise BadRequest(f"{name} is already running")
            try:
                proc = subprocess.Popen(cmd, cwd=self.cfg.cwd, env=_child_env(), stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                        encoding="utf-8", errors="replace")
            except OSError as e:
                raise BadRequest(f"could not start {name}: {e}")
            svc = Service(name=name, argv=argv, proc=proc, started=time.time())
            self.running[name] = svc
        threading.Thread(target=self._pump, args=(svc,), daemon=True, name=f"svc-{name}").start()
        return svc

    @staticmethod
    def _pump(svc: Service) -> None:
        for line in svc.proc.stdout:
            line = _redact(line.rstrip("\n"))
            svc.log.append(line)
            if len(svc.log) > 400:
                del svc.log[:200]

    def stop(self, name: str) -> dict:
        with self.lock:
            svc = self.running.get(name)
        if svc is None or svc.proc.poll() is not None:
            raise BadRequest(f"{name} is not running")
        if svc.proc.poll() is None:
            svc.proc.terminate()
            try:
                svc.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                svc.proc.kill()
                svc.proc.wait(timeout=5)
        return svc.view()

    def status(self) -> dict:
        with self.lock:
            return {n: (self.running[n].view() if n in self.running else {"name": n, "running": False})
                    for n in SERVICES}

    def shutdown(self) -> None:
        for name in list(self.running):
            try:
                self.stop(name)
            except BadRequest:
                pass


_TOKEN_LINE = re.compile(r"(token[^:]*:\s*)(\S+)", re.I)


def _redact(line: str) -> str:
    """The gate and proxy print their bearer token on start; the page must never see it."""
    return _TOKEN_LINE.sub(lambda m: m.group(1) + "<hidden; see the token file>", line)


# ------------------------------------------------------------------ re-scan on change (Phase 6)

_BLOB_EXT = (".gguf", ".safetensors", ".bin", ".pt", ".pth", ".ckpt", ".pkl", ".onnx", ".npz")
_TEMPLATE_NAMES = ("tokenizer_config.json", "chat_template.json", "chat_template.jinja", "tokenizer.json",
                   "generation_config.json", "config.json", "modelfile")
_ADAPTER_HINTS = ("adapter_model", "adapter_config", "lora")


def _classify(name: str) -> str | None:
    """Kind of a non-Ollama model-dir file, or None when a change to it does not matter."""
    low = name.lower()
    if low.startswith(".tmp-") or low.endswith(("-partial", ".partial", ".incomplete", ".lock", ".part")):
        return None
    if any(h in low for h in _ADAPTER_HINTS) and (low.endswith(_BLOB_EXT) or low.endswith(".json")):
        return "adapter"
    if low.endswith(_BLOB_EXT):
        return "blob"
    if low in _TEMPLATE_NAMES or low.endswith((".jinja", ".gotmpl", ".py")):
        return "template"
    return None


class StoreWatch:
    """Polls the model stores and provenance records; a settled change starts a "scan" job."""

    def __init__(self, cfg: Config, jobs: "Jobs"):
        self.cfg = cfg
        self.jobs = jobs
        self.dirs = [os.path.abspath(d) for d in (cfg.watch_dirs or [])]
        if cfg.provenance_dir:
            self.prov = os.path.abspath(cfg.provenance_dir)
        else:
            from . import provenance as _prov
            self.prov = os.path.abspath(_prov.default_dir())
        self.interval = float(cfg.watch_interval)
        self.enabled = cfg.watch_dirs is not None
        self.lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.base: dict | None = None          # last snapshot that was scanned (or the first one)
        self.pending: dict | None = None       # snapshot with unscanned changes, waiting to settle
        self.pending_changes: list[dict] = []
        self.queued = False                    # changes seen while a rescan ran
        self.job: Job | None = None
        self.last_poll: float | None = None
        self.last_change: dict | None = None   # {"when", "count", "items"}
        self.error = ""
        self.files = 0

    # -- snapshot
    def _ollama(self, root: str, snap: dict) -> None:
        kinds = {}
        for sub in ("manifests", "manifests-v2"):
            mroot = os.path.join(root, sub)
            for dp, _dn, fns in os.walk(mroot):
                for fn in fns:
                    p = os.path.join(dp, fn)
                    try:
                        st = os.stat(p)
                    except OSError:
                        continue
                    snap[p] = (st.st_size, st.st_mtime_ns, "manifest")
                    try:
                        if st.st_size < 1 << 20:
                            with open(p, encoding="utf-8") as fh:
                                man = json.load(fh)
                            for layer in man.get("layers", []) if isinstance(man, dict) else []:
                                mt = str(layer.get("mediaType", ""))
                                dg = str(layer.get("digest", "")).replace(":", "-")
                                kinds[dg] = ("blob" if mt.endswith((".model", ".projector")) else "adapter" if mt.endswith(".adapter")
                                             else "template")
                    except (OSError, ValueError, AttributeError):
                        pass
        try:
            with os.scandir(os.path.join(root, "blobs")) as it:
                for e in it:
                    if e.name.endswith("-partial") or not e.is_file():
                        continue
                    st = e.stat()
                    snap[e.path] = (st.st_size, st.st_mtime_ns, kinds.get(e.name, "blob"))
        except OSError:
            pass

    def _tree(self, root: str, snap: dict) -> None:
        stack = [(root, 0)]
        while stack and len(snap) < WATCH_MAX_FILES:
            d, depth = stack.pop()
            try:
                with os.scandir(d) as it:
                    for e in it:
                        if e.is_dir(follow_symlinks=False):
                            if depth < WATCH_MAX_DEPTH and not e.name.startswith("."):
                                stack.append((e.path, depth + 1))
                            continue
                        kind = _classify(e.name)
                        if kind:
                            try:
                                st = e.stat()
                            except OSError:
                                continue
                            snap[e.path] = (st.st_size, st.st_mtime_ns, kind)
            except OSError:
                continue

    def snapshot(self) -> dict:
        snap: dict = {}
        for root in self.dirs:
            if os.path.isdir(os.path.join(root, "blobs")):
                self._ollama(root, snap)
            else:
                self._tree(root, snap)
        try:
            with os.scandir(self.prov) as it:
                for e in it:
                    if e.name.endswith(".json") and re.fullmatch(r"[0-9a-f]{64}\.json", e.name) and e.is_file():
                        st = e.stat()
                        snap[e.path] = (st.st_size, st.st_mtime_ns, "record")
        except OSError:
            pass
        return snap

    # -- diff
    def _changes(self, old: dict, new: dict) -> list[dict]:
        out = []
        for p in sorted(set(old) | set(new)):
            a, b = old.get(p), new.get(p)
            if a == b:
                continue
            what = "added" if a is None else "removed" if b is None else "changed"
            out.append({"kind": (b or a)[2], "what": what, "path": p})
        return out

    def _roots_for(self, changes: list[dict]) -> list[str]:
        roots = set()
        for c in changes:
            if c["kind"] == "record":
                return [d for d in self.dirs if os.path.isdir(d)]
            for d in self.dirs:
                if os.path.normcase(c["path"]).startswith(os.path.normcase(d.rstrip("\\/")) + os.sep) and os.path.isdir(d):
                    roots.add(d)
        return sorted(roots)

    def _short(self, path: str) -> str:
        for root in self.dirs + [self.prov]:
            if os.path.normcase(path).startswith(os.path.normcase(root.rstrip("\\/")) + os.sep):
                return os.path.relpath(path, root).replace("\\", "/")
        return os.path.basename(path)

    def _fire(self, changes: list[dict]) -> Job | None:
        roots = self._roots_for(changes)
        if not roots:
            return None
        try:
            return self.jobs.start("scan", {"paths": roots}, trigger="rescan")
        except BadRequest as e:
            self.error = str(e)
            return None

    def poll_once(self) -> Job | None:
        """One poll. Returns the rescan job it started, if any."""
        if not self.enabled:
            return None
        cur = self.snapshot()
        with self.lock:
            self.last_poll = time.time()
            self.files = len(cur)
            if self.base is None:
                self.base = cur
                return None
            busy = self.job is not None and self.job.finished is None
            changes = self._changes(self.base, cur)
            if not changes:
                self.pending, self.pending_changes = None, []
                return None
            if self.pending != cur:                       # new or still moving: wait one more poll
                self.pending, self.pending_changes = cur, changes
                self.last_change = {"when": time.time(), "count": len(changes),
                                    "items": [{"kind": c["kind"], "what": c["what"], "name": self._short(c["path"])}
                                              for c in changes[:20]]}
                return None
            if busy:
                self.queued = True
                return None
            job = self._fire(changes)
            self.base, self.pending, self.pending_changes, self.queued = cur, None, [], False
            if job is not None:
                self.job = job
                self.error = ""
            return job

    def rescan_now(self) -> Job | None:
        with self.lock:
            if self.job is not None and self.job.finished is None:
                raise BadRequest("a rescan is already running")
            roots = [d for d in self.dirs if os.path.isdir(d)]
            if not roots:
                raise BadRequest("no model store to scan (start the UI with --watch-dir)")
            job = self.jobs.start("scan", {"paths": roots}, trigger="rescan")
            self.job = job
            return job

    def set_enabled(self, on: bool) -> None:
        with self.lock:
            self.enabled = bool(on) and self.cfg.watch_dirs is not None
            self.base = self.pending = None
            self.pending_changes = []

    # -- thread
    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.poll_once()
            except Exception as e:  # noqa: BLE001  the watcher must not die on one bad poll
                self.error = f"{type(e).__name__}: {e}"

    def start(self) -> None:
        if self.cfg.watch_dirs is None or self.interval <= 0 or self._thread:
            return
        try:
            self.poll_once()              # baseline right away
        except Exception as e:  # noqa: BLE001
            self.error = f"{type(e).__name__}: {e}"
        self._thread = threading.Thread(target=self._loop, daemon=True, name="storewatch")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def state(self) -> str:
        if self.cfg.watch_dirs is None or not self.enabled:
            return "off"
        if self.job is not None and self.job.finished is None:
            return "scanning"
        if self.pending is not None:
            return "settling"
        if self.job is not None:
            if self.job.status == "failed" or (self.job.returncode is None and self.job.error):
                return "error"
            c = self.job.view()["counts"]
            return "findings" if c.get("high") or c.get("medium") else "clean"
        return "watching"

    def view(self) -> dict:
        with self.lock:
            j = self.job.view() if self.job is not None else None
            return {"enabled": self.enabled and self.cfg.watch_dirs is not None, "state": self.state(),
                    "interval": self.interval, "dirs": list(self.dirs), "provenance_dir": self.prov,
                    "files": self.files, "last_poll": self.last_poll, "last_change": self.last_change,
                    "queued": self.queued, "error": self.error,
                    "job": None if j is None else {k: j[k] for k in ("id", "status", "counts", "started", "finished")}}


# ------------------------------------------------------------------ status

def approve_code(cfg: Config, note) -> dict:
    """Issue one paraphrase-bypass code (authproxy.ApprovalStore; only its hash is stored, in the
    approvals file the proxy service uses). The code is returned to the page once and kept nowhere."""
    if not isinstance(note, str) or len(note) > 120:
        raise BadRequest("note must be a short string")
    from . import authproxy as _ap
    code = _ap.ApprovalStore(os.path.join(cfg.home, "paraphrase_approvals.json")).issue(APPROVE_TTL, note or "ui")
    return {"code": code, "header": BYPASS_HEADER, "ttl": APPROVE_TTL}


def runner_get(runner: str, path: str, timeout: float = 2.0):
    u = urlparse(runner)
    if u.scheme != "http" or not u.hostname:
        return None
    try:
        conn = HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
        conn.request("GET", path)
        r = conn.getresponse()
        data = r.read()
        conn.close()
        if r.status != 200:
            return None
        return json.loads(data.decode("utf-8", "replace"))
    except (OSError, ValueError):
        return None


def canary_summary(home: str) -> dict:
    path = os.path.join(home, "canary", "state.json")
    try:
        with open(path, encoding="utf-8") as fh:
            st = json.load(fh)
    except (OSError, ValueError):
        return {"planted": False}
    return {"planted": True, "root": st.get("root"), "created": st.get("created"),
            "decoys": len(st.get("decoys", [])), "values": len(st.get("values", [])),
            "honeypot_port": st.get("honeypot_port"), "atime_reliable": st.get("atime_reliable"),
            "atime_note": st.get("atime_note", "")}


def status(cfg: Config, jobs: Jobs, services: Services, watch: "StoreWatch | None" = None) -> dict:
    ver = runner_get(cfg.runner, "/api/version")
    return {
        "rescan": watch.view() if watch is not None else {"enabled": False, "state": "off"},
        "version": __version__, "python": sys.version.split()[0], "home": cfg.home, "runner": cfg.runner,
        "runner_up": ver is not None, "runner_version": (ver or {}).get("version"),
        "proxy_token_file": os.path.join(cfg.home, "authproxy.token"),
        "proxy_token_exists": os.path.isfile(os.path.join(cfg.home, "authproxy.token")),
        "gate_policy_file": os.path.join(cfg.home, "toolgate_policy.json"),
        "gate_policy_exists": os.path.isfile(os.path.join(cfg.home, "toolgate_policy.json")),
        "canary": canary_summary(cfg.home), "services": services.status(), "jobs": jobs.list()[:10],
        "time": time.time(),
    }


def status_v1(cfg: Config, jobs: Jobs, services: Services, watch: "StoreWatch | None" = None) -> dict:
    """Stable status for other programs. Version API_VERSION; fields are only
    ever added within a version. No paths, argv, tokens or finding text:
    {api, version, time, runner: {up, version}, services: {name: bool}, canary: {planted, decoys},
     rescan: {state, last_change, job_counts}, last: {kind: {id, status, finished, counts, verdict,
     trigger}}, totals: {high, medium, low, info}, chips: [{id, text, level}], line}.
    level is one of ok | warn | bad | off."""
    ver = runner_get(cfg.runner, "/api/version")
    svc = {n: bool(v.get("running")) for n, v in services.status().items()}
    can = canary_summary(cfg.home)
    rs = watch.view() if watch is not None else {"state": "off", "last_change": None, "job": None}
    last: dict = {}
    for j in jobs.list():                        # newest first: keep the latest finished job per kind
        if j["status"] != "running" and j["kind"] not in last:
            last[j["kind"]] = {k: j[k] for k in ("id", "status", "finished", "counts", "verdict", "trigger")}
    totals = {s: 0 for s in ("high", "medium", "low", "info")}
    for v in last.values():
        for s in totals:
            totals[s] += int((v.get("counts") or {}).get(s, 0) or 0)
    rs_text = {"off": "rescan off", "watching": "watching store", "settling": "store changed",
               "scanning": "re-scanning", "clean": "store clean", "findings": "store: findings",
               "error": "rescan failed"}
    rs_level = {"off": "off", "watching": "ok", "settling": "warn", "scanning": "warn", "clean": "ok",
                "findings": "bad", "error": "warn"}
    st = rs.get("state", "off")
    chips = [
        {"id": "runner", "text": "runner up" if ver is not None else "runner down", "level": "ok" if ver is not None else "warn"},
        {"id": "proxy", "text": "proxy on" if svc.get("proxy") else "proxy off", "level": "ok" if svc.get("proxy") else "off"},
        {"id": "canary", "text": f"{can.get('decoys', 0)} decoys" if can.get("planted") else "no decoys",
         "level": "ok" if can.get("planted") else "off"},
        {"id": "canary_watch", "text": "watch on" if svc.get("canary_watch") else "watch off",
         "level": "ok" if svc.get("canary_watch") else "off"},
        {"id": "gate", "text": "gate on" if svc.get("gate") else "gate off", "level": "ok" if svc.get("gate") else "off"},
        {"id": "dns", "text": "dns on" if svc.get("dns") else "dns off", "level": "ok" if svc.get("dns") else "off"},
        {"id": "rescan", "text": rs_text.get(st, st), "level": rs_level.get(st, "off")},
        {"id": "findings", "text": f"{totals['high']} high, {totals['medium']} medium" if last else "nothing run yet",
         "level": "bad" if totals["high"] else "warn" if totals["medium"] else "ok" if last else "off"},
        _netwatch_chip(jobs, last, svc.get("netwatch", False)),
        _sidechannel_chip(jobs, last),
    ]
    parts = [f"{totals['high']} high, {totals['medium']} medium in the last results" if last else "no checks run yet",
             "runner up" if ver is not None else "runner down",
             "canary watch on" if svc.get("canary_watch") else "canary watch off",
             rs_text.get(st, st)]
    job = rs.get("job") or {}
    return {
        "api": API_VERSION, "version": __version__, "time": time.time(),
        "runner": {"up": ver is not None, "version": (ver or {}).get("version")},
        "services": svc, "canary": {"planted": bool(can.get("planted")), "decoys": int(can.get("decoys") or 0)},
        "rescan": {"state": st, "last_change": (rs.get("last_change") or {}).get("when"),
                   "job_counts": job.get("counts") if job else None},
        "last": last, "totals": totals, "chips": chips, "line": "; ".join(parts),
    }


def _job_findings(jobs: Jobs, last: dict, kind: str) -> list[dict] | None:
    j = last.get(kind)
    if not j:
        return None
    try:
        return [f for f in jobs.get(j["id"]).view(full=True)["findings"] if isinstance(f, dict)]
    except BadRequest:
        return None


def _netwatch_chip(jobs: Jobs, last: dict, watching: bool) -> dict:
    """Counts only (no addresses): runners seen and high egress findings in the last netwatch check."""
    fs = _job_findings(jobs, last, "netwatch_check")
    if fs is None:
        return {"id": "netwatch", "text": "net: watching" if watching else "net: not checked",
                "level": "ok" if watching else "off"}
    runners = len({f.get("target") for f in fs if str(f.get("check", "")).startswith("netwatch.")
                   and f.get("check") != "netwatch.partial"})
    egress = sum(1 for f in fs if f.get("check") == "netwatch.egress" and f.get("severity") == "high")
    sev = {f.get("severity") for f in fs}
    return {"id": "netwatch", "text": f"net: {runners} runner(s) flagged, {egress} egress",
            "level": "bad" if "high" in sev else "warn" if "medium" in sev else "ok"}


def _sidechannel_chip(jobs: Jobs, last: dict) -> dict:
    """ok when the last audit (or all) had no high/medium sidechannel.* finding, warn on medium, bad on high."""
    kinds = [k for k in ("audit", "all") if k in last]
    if not kinds:
        return {"id": "sidechannel", "text": "side channels: not checked", "level": "off"}
    newest = max(kinds, key=lambda k: last[k].get("finished") or 0)
    sev = {f.get("severity") for f in (_job_findings(jobs, last, newest) or [])
           if str(f.get("check", "")).startswith("sidechannel.")}
    if not sev:
        return {"id": "sidechannel", "text": "side channels: not checked", "level": "off"}
    level = "bad" if "high" in sev else "warn" if "medium" in sev else "ok"
    return {"id": "sidechannel", "text": {"bad": "side channels: high", "warn": "side channels: medium",
                                          "ok": "side channels ok"}[level], "level": level}


def nw_capabilities() -> dict:
    from . import netwatch as _nw
    plat = _nw._platform(None)
    tools = [t for t in ("tcpdump", "tshark") if _nw.capture_tool(t)]
    bytes_src = {"windows": "none", "linux": "ss", "macos": "nettop"}.get(plat, "none")
    return {"platform": plat, "tools": tools, "admin": bool(_nw.is_admin()), "bytes": bytes_src,
            "payload_default": False}


def models(cfg: Config) -> list[dict]:
    tags = runner_get(cfg.runner, "/api/tags", timeout=5.0) or {}
    out = []
    for m in tags.get("models", []) if isinstance(tags, dict) else []:
        name = m.get("name") if isinstance(m, dict) else None
        if isinstance(name, str) and MODEL_RE.match(name):
            det = m.get("details") or {}
            out.append({"name": name, "size": m.get("size"), "family": det.get("family"),
                        "parameter_size": det.get("parameter_size"), "quantization": det.get("quantization_level")})
    return out


# ------------------------------------------------------------------ HTTP

def make_server(cfg: Config) -> ThreadingHTTPServer:
    if not cfg.token or len(cfg.token) < 32:
        raise ValueError("a token of at least 32 characters is required")
    jobs, services = Jobs(cfg), Services(cfg)
    watch = StoreWatch(cfg, jobs)
    nw_cache: dict = {}                  # (pids, names, by_port) -> (time, snapshot dict)
    nw_lock = threading.Lock()

    def nw_snapshot(q: dict) -> dict:
        pids, names, by_port = nw_select({"pids": q.get("pid", []), "names": q.get("name", []),
                                          "by_port": (q.get("by_port") or [""])[-1]})
        key = (tuple(pids), tuple(names), by_port)
        with nw_lock:                    # one snapshot at a time; a second caller gets the cached one
            hit = nw_cache.get(key)
            if hit and time.time() - hit[0] < NW_SNAPSHOT_TTL:
                return hit[1]
            from . import netwatch as _nw
            snap = _nw.snapshot(pids=pids, names=names, by_port=by_port).to_dict()
            if len(nw_cache) > 16:
                nw_cache.clear()
            nw_cache[key] = (time.time(), snap)
            return snap

    def nw_events(q: dict) -> dict:
        from . import netwatch as _nw
        try:
            since = float((q.get("since") or ["0"])[-1] or 0)
            limit = int((q.get("limit") or ["200"])[-1] or 200)
        except ValueError:
            raise BadRequest("since must be a number and limit a whole number")
        if not (1 <= limit <= NW_EVENTS_MAX):
            raise BadRequest(f"limit must be 1-{NW_EVENTS_MAX}")
        path = os.path.join(cfg.home, "netwatch.jsonl")
        evs = _nw.read_timeline(path, since=since or None)[-limit:]
        return {"events": evs, "timeline": path}

    class Handler(BaseHTTPRequestHandler):
        server_version = "llmguard-ui"
        sys_version = ""
        protocol_version = "HTTP/1.1"
        _unread = True                          # until _body has read the request

        def log_message(self, fmt, *args):      # quiet; the page is local
            pass

        # -- replies
        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, code: int, obj: dict) -> None:
            self._send(code, json.dumps(obj, ensure_ascii=True).encode(), "application/json; charset=utf-8")

        def _fail(self, code: int, text: str) -> None:
            self.close_connection = True          # an unread body must not be parsed as the next request
            self._json(code, {"ok": False, "error": text})
            if self._unread:
                httputil.drain(self)              # otherwise the early close can reset the reply away

        # -- guards
        def _own_origin(self) -> str:
            return f"http://{self.headers.get('Host', '')}"

        def _host_ok(self) -> bool:
            host = self.headers.get("Host", "")
            name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
            if name.startswith("[") and "]" in name:
                name = name[:name.index("]") + 1]
            return name.lower() in LOOPBACK_HOSTS and self.client_address[0] in ("127.0.0.1", "::1")

        def _api_ok(self) -> str | None:
            """None when the request may proceed, else the plain reason."""
            origin = self.headers.get("Origin")
            if origin is not None and origin.rstrip("/") != self._own_origin():
                return "cross-origin request refused"
            site = self.headers.get("Sec-Fetch-Site")
            if site is not None and site not in ("same-origin", "none"):
                return "cross-site request refused"
            tok = self.headers.get("X-LLMGuard", "")
            if not hmac.compare_digest(tok.encode(), cfg.token.encode()):
                return "missing or wrong token"
            return None

        def _body(self) -> dict:
            self._unread = True
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise BadRequest("request body too large")
            if n == 0:
                return {}
            if not self.headers.get("Content-Type", "").lower().startswith("application/json"):
                raise BadRequest("send application/json")
            try:
                raw = self.rfile.read(n)
                self._unread = False
                data = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise BadRequest("body is not JSON")
            if not isinstance(data, dict):
                raise BadRequest("body must be a JSON object")
            return data

        # -- dispatch
        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            if not self._host_ok():
                return self._fail(403, "this page only answers to 127.0.0.1")
            u = urlparse(self.path)
            path = u.path
            if path in STATIC_FILES:
                return self._static(STATIC_FILES[path])
            if path.startswith("/api/"):
                return self._api("GET", path, parse_qs(u.query))
            self._fail(404, "not found")

        def do_POST(self):
            self._unread = True
            if not self._host_ok():
                return self._fail(403, "this page only answers to 127.0.0.1")
            path = urlparse(self.path).path
            if path.startswith("/api/"):
                return self._api("POST", path)
            self._fail(404, "not found")

        def do_OPTIONS(self):          # no CORS preflight is ever granted
            self._fail(403, "cross-origin request refused")

        def _static(self, name: str) -> None:
            try:
                with open(os.path.join(UI_DIR, name), "rb") as fh:
                    body = fh.read()
            except OSError:
                return self._fail(404, "page file missing")
            ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
            if ctype.startswith("text/") or ctype.endswith("javascript"):
                ctype += "; charset=utf-8"
            self._send(200, body, ctype)

        def _api(self, method: str, path: str, query: dict | None = None) -> None:
            why = self._api_ok()
            if why:
                return self._fail(401 if "token" in why else 403, why)
            try:
                body = self._body() if method == "POST" else {}
                self._json(200, {"ok": True, **self._route(method, path, body, query or {})})
            except BadRequest as e:
                self._fail(400, str(e))
            except Exception as e:      # noqa: BLE001  a bug: report it plainly, keep serving
                self._fail(500, f"internal error: {type(e).__name__}: {e}")

        def _route(self, method: str, path: str, body: dict, query: dict) -> dict:
            parts = path.strip("/").split("/")[1:]          # drop "api"
            if method == "GET":
                if parts == ["netwatch", "snapshot"]:
                    return {"snapshot": nw_snapshot(query)}
                if parts == ["netwatch", "events"]:
                    return nw_events(query)
                if parts == ["netwatch", "capabilities"]:
                    return {"capabilities": nw_capabilities()}
                if parts == ["status"]:
                    return status(cfg, jobs, services, watch)
                if parts == ["v1", "status"]:
                    return status_v1(cfg, jobs, services, watch)
                if parts == ["rescan"]:
                    return {"rescan": watch.view()}
                if parts == ["models"]:
                    return {"models": models(cfg)}
                if parts == ["jobs"]:
                    return {"jobs": jobs.list()}
                if len(parts) == 2 and parts[0] == "jobs":
                    return {"job": jobs.get(parts[1]).view(full=True)}
                if parts == ["services"]:
                    return {"services": services.status()}
                if parts == ["kinds"]:
                    return {"jobs": list(JOB_KINDS), "services": list(SERVICES), "probe_categories": list(PROBE_CATEGORIES),
                            "nest_schemes": list(NEST_SCHEMES), "api": API_VERSION}
            else:
                if parts == ["jobs"]:
                    kind = body.get("kind")
                    if not isinstance(kind, str):
                        raise BadRequest("kind is required")
                    return {"job": jobs.start(kind, body.get("args") or {}).view()}
                if len(parts) == 3 and parts[0] == "jobs" and parts[2] == "cancel":
                    return {"job": jobs.cancel(parts[1]).view()}
                if len(parts) == 3 and parts[0] == "services" and parts[2] == "start":
                    return {"service": services.start(parts[1], body.get("opts") or {}).view()}
                if len(parts) == 3 and parts[0] == "services" and parts[2] == "stop":
                    return {"service": services.stop(parts[1])}
                if parts == ["rescan"]:
                    if not isinstance(body.get("enabled"), bool):
                        raise BadRequest("enabled must be true or false")
                    watch.set_enabled(body["enabled"])
                    return {"rescan": watch.view()}
                if parts == ["rescan", "now"]:
                    return {"job": watch.rescan_now().view(), "rescan": watch.view()}
                if parts == ["proxy", "approve"]:
                    return approve_code(cfg, body.get("note", ""))
                if parts == ["netwatch", "check"]:
                    return {"job": jobs.start("netwatch_check", body).view()}
                if parts == ["netwatch", "capture"]:
                    return {"job": jobs.start("netwatch_capture", body).view()}
            raise BadRequest("no such route")

    srv = ThreadingHTTPServer(("127.0.0.1", cfg.port), Handler)
    srv.daemon_threads = True
    srv.jobs, srv.services, srv.cfg, srv.watch = jobs, services, cfg, watch   # type: ignore[attr-defined]
    watch.start()                    # no-op unless cfg.watch_dirs is set and cfg.watch_interval > 0
    return srv


# ------------------------------------------------------------------ CLI

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="llmguard ui", description="local web UI for llmguard (127.0.0.1 only)")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"port on 127.0.0.1 (default {DEFAULT_PORT})")
    ap.add_argument("--token-file", default=DEFAULT_TOKEN_FILE, help="page token (created if missing)")
    ap.add_argument("--runner", default=DEFAULT_RUNNER, help=f"model runner base URL (default {DEFAULT_RUNNER})")
    ap.add_argument("--home", default=LLMGUARD_DIR, help="llmguard state folder (default ~/.llmguard)")
    ap.add_argument("--no-browser", action="store_true", help="print the URL instead of opening a browser")
    ap.add_argument("--watch-dir", action="append", metavar="DIR",
                    help="model store to watch and re-scan on change (repeatable; default: the scan's default model dirs)")
    ap.add_argument("--watch-interval", type=float, default=WATCH_INTERVAL,
                    help=f"seconds between store polls (default {WATCH_INTERVAL:g}; minimum 2)")
    ap.add_argument("--no-watch", action="store_true", help="do not watch the model store")
    a = ap.parse_args(argv)
    if not (1 <= a.port <= 65535):
        print("bad port", file=sys.stderr)
        return 1
    os.makedirs(a.home, exist_ok=True)
    watch_dirs = None
    if not a.no_watch:
        if a.watch_dir:
            watch_dirs = [os.path.abspath(os.path.expanduser(d)) for d in a.watch_dir]
        else:
            from . import template_scan as _ts
            watch_dirs = list(_ts.default_model_dirs())
    cfg = Config(port=a.port, token=load_or_create_token(a.token_file), runner=a.runner, home=a.home,
                 watch_dirs=watch_dirs, watch_interval=max(2.0, a.watch_interval))
    try:
        srv = make_server(cfg)
    except OSError as e:
        print(f"cannot listen on 127.0.0.1:{a.port}: {e}", file=sys.stderr)
        return 1
    url = f"http://127.0.0.1:{srv.server_address[1]}/#t={cfg.token}"
    print(f"llmguard ui on http://127.0.0.1:{srv.server_address[1]}/  (token file: {a.token_file})")
    print(f"open: {url}")
    if watch_dirs is not None:
        print(f"re-scan on change: watching {len(watch_dirs)} model dir(s) every {cfg.watch_interval:g} s"
              + ("" if watch_dirs else " (none found; pass --watch-dir)"))
    if not a.no_browser:
        try:
            webbrowser.open(url)
        except Exception:       # noqa: BLE001
            pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.watch.stop()             # type: ignore[attr-defined]
        srv.services.shutdown()      # type: ignore[attr-defined]
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
