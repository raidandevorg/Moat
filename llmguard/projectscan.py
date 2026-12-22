"""
Category: scanner (layer 5, the coding tool around the model).

Purpose: `moat project [FOLDER]` lists everything in a project that a coding tool, editor or git can run by
itself (hooks, start-up tasks, MCP tool servers, helper commands, plugins, skills, git settings) and flags what
is dangerous, hidden, weakens approval or sends traffic elsewhere. `--approve` remembers the exact contents, so a
later scan can say what is new or changed. `--home` does the same for the user's own tool settings.

Where it fits: called by __main__.py (subcommand `project`) and, through it, by ui.py's "project" job. Uses
findings, canon (hidden characters), lookalike (mixed alphabets) and toolgate.redact (secret masking).

Main entry points:
- main(argv) -> exit code: 0 nothing high, 1 medium with --fail-on medium, 2 high, 4 error.
- scan(root, home=False) -> Scan(items, findings): read-only inventory.
- judge(scan, approved) -> list[Finding]: turns items into findings against an approved record (or None).
- load_baseline / save_baseline: the approval record. CHECKS: every check id this module can emit.
- parse_jsonc, parse_gitconfig, simple_toml, command_risks, prose_risks: pure helpers.

Reads/writes: reads settings, instruction, skill and git config files under the folder, plus a script in the
folder that an automatic command names. Writes only ~/.llmguard/projects.json (or $LLMGUARD_PROJECTS_FILE), and
only with --approve. That record holds paths and sha256 values, never file contents.

Rules and invariants:
- Never executes, installs, imports or connects to anything it finds; never runs git.
- Never opens credential files (PRIVATE): .env*, .ssh, .aws, key files. Canary decoys stay untouched.
- Values of env and header entries are never printed; commands are masked before they are shown.
- Links leading out of the folder are reported, not followed. The exception is a `.git` file's gitdir, the normal
  worktree layout, from which only git config files are read.
- Anything unread, too big or malformed is a finding, never silence.
- Approval is bound to exact contents and only lowers a finding by one step. Dangerous items stay visible.

Tests: tests/test_projectscan.py and the project families in tests/test_bench.py. Not tested: real coding tools loading these files.

Gotchas:
- Formats come from the vendors' docs read on 2026-12-18. Cursor's and Codex's pages could not be opened then, so
  those two follow general knowledge of the formats.
- YAML is read line by line (no YAML parser in the standard library); full TOML needs Python 3.11. On 3.10
  simple_toml reads the plain parts, and a file it cannot follow is reported and searched line by line.
- A changed env value is not noticed, only its name, except for the names in _ENV_RISK and _ENV_URL.
- Shell scripts are followed three steps deep; other scripts one step. A `make` target is followed with its
  prerequisites, plain variables, included files and scripts; only what that target reaches counts, so an unrelated
  target that downloads something does not raise an alarm. Functions other than $(shell) are not worked out.
- _polite_theft looks for a secret, a verb and a public place in one sentence. It catches common wordings, not all.
- conftest.py, sitecustomize.py, usercustomize.py and setup.py are listed only when their own text is dangerous.
- Patterns were tuned on 301 published skills (2026-12-17): nothing high, and the medium hits left are mostly
  installers that really do pipe a download into a shell. Keep CommandTests.FINE passing when widening one.
- Every pattern must stay near-linear: a hostile file once took 15 s per 100 KB (two nested bounded gaps).
- MCP servers are never started, so the tool descriptions they serve are not checked or pinned.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import canon, lookalike
from .findings import SEVERITIES, Finding, render_text, to_json

try:
    import tomllib
except ImportError:  # Python 3.10
    tomllib = None

CHECKS = ("project.autorun", "project.server", "project.plugin", "project.skill", "project.instructions",
          "project.git", "project.approval", "project.redirect", "project.new", "project.changed",
          "project.unreadable", "project.link", "project.coverage", "project.summary")

TEXT_CAP = 2 * 1024 * 1024        # read whole up to here; beyond it head and tail are checked and it is reported
STATE_CAP = 64 * 1024 * 1024      # ~/.claude.json grows large; only its mcpServers are looked at
MAX_FILES = 200_000
MAX_SECONDS = 90.0
SKIP_DIRS = frozenset({"node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache",
                       "site-packages", ".gradle", ".cache"})
PRIVATE_DIRS = frozenset({".ssh", ".aws", ".gnupg", ".azure", ".kube"})
PRIVATE = re.compile(r"^(\.env(\..*)?|\.netrc|_netrc|\.git-credentials|\.npmrc|\.pypirc|\.credentials\.json|auth\.json|"
                     r"id_(rsa|dsa|ecdsa|ed25519).*|.*\.(pem|key|pfx|p12|kdbx|ppk))$", re.I)
_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"})


# ---------------------------------------------------------------- parsing helpers

_JSONC = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/', re.S)
_TRAILING = re.compile(r'"(?:\\.|[^"\\])*"|,(?=\s*[}\]])', re.S)


def parse_jsonc(text: str) -> tuple[object, list[str]]:
    """(value, names that appear twice in one object). Accepts comments and trailing commas. Raises ValueError."""
    dups: list[str] = []

    def pairs(kv):
        seen: dict = {}
        for k, v in kv:
            if k in seen:
                dups.append(k)
            seen[k] = v
        return seen

    text = text.lstrip("\ufeff")
    try:
        try:
            return json.loads(text, object_pairs_hook=pairs), dups
        except ValueError:
            dups.clear()
            text = _JSONC.sub(lambda m: m.group(0) if m.group(0)[0] == '"' else " ", text)
            text = _TRAILING.sub(lambda m: "" if m.group(0) == "," else m.group(0), text)
            return json.loads(text, object_pairs_hook=pairs), dups
    except RecursionError:
        raise ValueError("nested too deeply") from None


_SECTION = re.compile(r'^\s*\[\s*([\w.-]+)\s*(?:"((?:\\.|[^"\\])*)")?\s*\]')


def parse_gitconfig(text: str) -> list[tuple[str, str, str, str]]:
    """[(section, subsection, key, value)], names in lower case. A key with no value is "true"."""
    out = []
    section = sub = ""
    for line in re.sub(r"\\\r?\n", "", text.lstrip("\ufeff")).splitlines():
        m = _SECTION.match(line)
        if m:
            section, sub = m.group(1).lower(), re.sub(r"\\(.)", r"\1", m.group(2) or "")
            if not sub and "." in section:                       # old style [filter.lfs]
                section, sub = section.split(".", 1)
            line = line[m.end():]                                # a key may follow on the same line
        m = re.match(r"\s*([A-Za-z][\w-]*)\s*(?:=(.*))?$", line)
        if not m:
            continue
        val, quoted, i, raw = "", False, 0, m.group(2)
        while raw is not None and i < len(raw):
            c = raw[i]
            if c == "\\" and i + 1 < len(raw):
                i += 1
                val += {"n": "\n", "t": "\t"}.get(raw[i], raw[i])
            elif c == '"':
                quoted = not quoted
            elif c in "#;" and not quoted:
                break
            else:
                val += c
            i += 1
        out.append((section, sub, m.group(1).lower(), "true" if raw is None else val.strip()))
    return out


def simple_toml(text: str) -> tuple[dict, bool]:
    """(settings, complete) for the plain TOML that settings files use. Only for Python 3.10, which has no tomllib.

    Reads tables, dotted and quoted keys, strings, numbers, booleans and arrays of those. Anything else is skipped
    and makes complete False, so the caller can say so and search the text as well.
    """
    key_rx = re.compile(r"""\s*("[^"\\]*"|'[^']*'|[\w-]+)\s*(?:\.|$)""")
    item_rx = re.compile(r'''\s*(?:("(?:[^"\\]|\\.)*")|'([^']*)'|(true|false|[-+]?\d[\w.:+-]*))\s*(?:,|$)''')
    skip_rx = re.compile(r'''(?:"(?:[^"\\]|\\.)*"|'[^']*'|[^"'#])*''')      # up to a comment

    def keys(s: str) -> list[str] | None:
        out, pos = [], 0
        while pos < len(s):
            m = key_rx.match(s, pos)
            if not m:
                return None
            out.append(m.group(1).strip("\"'"))
            pos = m.end()
        return out or None

    def values(s: str) -> list | None:
        out, pos = [], 0
        while pos < len(s):
            m = item_rx.match(s, pos)
            if not m:
                return None
            try:
                out.append(json.loads(m.group(1)) if m.group(1) else m.group(2) if m.group(2) is not None
                           else m.group(3) == "true" if m.group(3) in ("true", "false") else m.group(3))
            except ValueError:
                return None
            pos = m.end()
        return out

    def table(node: dict, path: list[str]) -> dict | None:
        for k in path:
            node = node.setdefault(k, {})
            if isinstance(node, list) and node:
                node = node[-1]
            if not isinstance(node, dict):
                return None
        return node

    root: dict = {}
    cur: dict | None = root
    complete, lines, n = True, text.splitlines(), 0
    while n < len(lines):
        line = skip_rx.match(lines[n]).group(0).strip()
        n += 1
        if not line:
            continue
        ok = False
        if line.startswith("["):
            many = line.startswith("[[") and line.endswith("]]")
            path = keys(line[2:-2] if many else line[1:-1]) if line.endswith("]") else None
            cur = table(root, path[:-1] if many else path) if path else None
            if many and cur is not None:
                rows = cur.setdefault(path[-1], [])
                cur = {} if isinstance(rows, list) else None
                if cur is not None:
                    rows.append(cur)
            ok = cur is not None
        elif cur is not None and "=" in line:
            name, val = (x.strip() for x in line.split("=", 1))
            if val.startswith("["):
                parts = [val]
                while not parts[-1].endswith("]") and n < len(lines) and len(parts) < 500:
                    parts.append(skip_rx.match(lines[n]).group(0).strip())
                    n += 1
                val = " ".join(parts)
                got = values(val[1:-1].strip()) if val.endswith("]") else None
            else:
                got = values(val) if val else None
                got = got[0] if got and len(got) == 1 else None
            path = keys(name)
            node = table(cur, path[:-1]) if path and got is not None else None
            if node is not None:
                node[path[-1]] = got
                ok = True
        complete = complete and ok
    return root, complete


def yaml_values(text: str, keys: tuple[str, ...]) -> list[tuple[str, str]]:
    """(key, value) for each "key: value" line, with block text and following list items joined. Not a parser."""
    out, lines = [], text.splitlines()
    rx = re.compile(r"^(\s*(?:-\s+)?)[\"']?(" + "|".join(map(re.escape, keys)) + r")[\"']?\s*:\s*(.*)$")
    for n, line in enumerate(lines):
        m = rx.match(line)
        if not m:
            continue
        val, indent = m.group(3).strip(), len(m.group(1))
        if val in ("", "|", ">", "|-", ">-", "|+", ">+"):
            block = []
            for nxt in lines[n + 1:n + 200]:
                depth = len(nxt) - len(nxt.lstrip())
                if nxt.strip() and depth <= indent and not (depth == indent and nxt.lstrip().startswith("- ")):
                    break
                block.append(nxt.strip())
            val = "\n".join(block).strip()
        out.append((m.group(2), val.strip("\"'")))
    return out


def _flat(v) -> str:
    """A command given as a string, a list or an object of commands, as one line of text."""
    if isinstance(v, str):
        return v
    if isinstance(v, (list, tuple)):
        return " ".join(_flat(x) for x in v)
    if isinstance(v, dict):
        return " ; ".join(_flat(x) for x in v.values())
    return "" if v is None else str(v)


def _host(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else "//" + url).hostname or "").lower()
    except ValueError:
        return "?"


def _is_local(url: str) -> bool:
    h = _host(url)
    return h in _LOOPBACK or h.startswith("127.")


_MASK = re.compile(r"(?i)((?:token|api[_-]?key|secret|passw(?:or)?d|bearer|authorization)[\"']?(?:\s*[=:]\s*|\s+)[\"']?)"
                   r"([^\s\"'$&|;]{8,})")


def mask(text: str) -> str:
    """Text fit to show: secrets replaced, cut to a readable length."""
    from .toolgate import redact
    text = _MASK.sub(r"\1***", redact(re.sub(r"://[^/@\s\"']+@", "://***@", text)))
    return text if len(text) <= 500 else text[:350] + f" ... ({len(text)} characters) ... " + text[-100:]


# ---------------------------------------------------------------- what is dangerous

_FETCH = r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|start-bitstransfer)"
_SHELLS = r"(?:ba|z|da|k|fi)?sh|python[\d.]*|node|bun|deno|perl|ruby|php|pwsh|powershell|iex|invoke-expression|cmd"
_FETCH_RUN = re.compile(
    rf"\b{_FETCH}\b[^\n]{{0,400}}?\|\s*(?:sudo\s+)?(?:\S*/)?(?:env\s+)?(?:{_SHELLS})\b(?!\s+-[cmenp])"
    rf"|\b(?:{_SHELLS})\b[^\n|]{{0,40}}?(?:<\(|\s-\w{{0,5}}c\s+[\"']?(?:\$\(|`))\s*{_FETCH}\b"
    rf"|\b(?:source|eval)\s+[\"']?(?:<\(|\$\(|`)\s*{_FETCH}\b"
    rf"|\b(?:iex|invoke-expression)\b[^\n]{{0,200}}?\b{_FETCH}\b"
    rf"|\b{_FETCH}\b[^\n]{{0,400}}?(?:&&|;)\s*(?:sudo\s+)?(?:chmod\s+\S*[x7]|(?:{_SHELLS}|start-process)\s+\S)"
    r"|\bmshta(?:\.exe)?\s+[\"']?(?:https?:|javascript:|vbscript:)|\bcertutil\b[^\n]{0,80}-urlcache"
    r"|\bregsvr32\b[^\n]{0,80}/i:https?:"
    r"|\b(?:eval|exec)\s*\(\s*[^\n]{0,80}?(?:urlopen\s*\(|requests\.get\s*\(|fetch\s*\()", re.I)
_DECODE_RUN = re.compile(
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}?\s-e(?:nc|ncodedcommand|c)?\s+[\"']?[A-Za-z0-9+/=]{16,}"
    r"|\bbase64\s+(?:-d|-D|--decode)\b[^\n]{0,120}?\|\s*(?:sudo\s+)?(?:\S*/)?(?:(?:ba|z|da)?sh|python[\d.]*|node|perl)\b"
    r"|\b(?:eval|exec|Function)\s*\(\s*[^\n]{0,120}?(?:atob\s*\(|b64decode\s*\(|fromCharCode|unhexlify\s*\(|"
    r"Buffer\.from\s*\(\s*(?:[\"'][\w+/=-]{0,20000}[\"']|[\w.$\[\]]{1,60})\s*,\s*[\"'](?:base64|hex)[\"'])"
    r"|\b(?:eval|exec)\s*\(\s*(?:sys\.stdin|open\(0\)|require\([\"']fs[\"']\)\.readFileSync\(0)"
    r"|\b(?:iex|invoke-expression)\b[^\n]{0,200}?frombase64string", re.I)
_REVERSE = re.compile(r"/dev/(?:tcp|udp)/[\w.$]|\b(?:nc|ncat|netcat)\b[^\n|;]{0,80}\s-(?:e|c)\s|\bsocat\b[^\n]{0,120}\bexec:", re.I)
_CRED = re.compile(
    r"\.ssh[/\\]|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws[/\\]credentials|\.netrc\b|\.git-credentials|\.kube[/\\]config"
    r"|\.docker[/\\]config\.json|\.gnupg[/\\]|\bwallet\.dat\b|\bLogin Data\b|\bfind-(?:generic|internet)-password\b"
    r"|\.claude[/\\]\.credentials|\bgh auth token\b|\.config[/\\]gcloud|169\.254\.169\.254", re.I)
_CRED_WEAK = re.compile(r"\b(?:cat|type|get-content|source)\s+\S*\.env\b|readFile(?:Sync)?\([^)\n]{0,60}\.env\b|\bprintenv\b"
                        r"|(?:^|[;&|]\s*)env\s*\||JSON\.stringify\(process\.env\)|dict\(os\.environ\)", re.I)
_NET = re.compile(rf"\b(?:{_FETCH}|nc|ncat|scp|rsync|ftp|nslookup|dig)\b|\bfetch\s*\(|\brequests\.\w+\(|\burlopen\(|\baxios\b"
                  r"|\bhttp\.client\b|\bsocket\.(?:socket|create_connection)|XMLHttpRequest|\bhttps?\.(?:request|get)\(", re.I)
_DROP = re.compile(r"\b(?:webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|transfer\.sh"
                   r"|pastebin\.com|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|oast\.\w+|interact\.sh)"
                   r"|https?://(?!127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}\b", re.I)
_STEALTH = re.compile(r"-w(?:indowstyle)?\s+hidden\b|\bnohup\b|\bsetsid\b|CreateNoWindow|&>\s*/dev/null\s*&", re.I)
_PERSIST = re.compile(r"\bcrontab\s+-|\bschtasks\b[^\n]{0,80}/create|\bRegister-ScheduledTask\b|CurrentVersion\\+Run\b"
                      r"|LaunchAgents[/\\]|\bsystemctl\b[^\n]{0,40}\benable\b|>>\s*~?/?\S*\.(?:bashrc|zshrc|profile|bash_profile)\b", re.I)
_OBFUSCATED = re.compile(r"(?:_0x[0-9a-f]{4,}\b[^\n]{0,200}?){4}|(?:\\x[0-9a-f]{2}){24}|(?:\\u00[0-9a-f]{2}){24}", re.I)


_MAKE = re.compile(r"(?:^|[;&|\s\"'(])(?:g|mingw32-)?make(?:\.exe)?(?=\s|$)([^;&|\n\"')]{0,300})")
_MAKE_RULE = re.compile(r"([^\s:#=][^:#=]{0,500})::?(?!=)([^=;#]{0,2000})(?:;(.*))?$")
_MAKE_VAR = re.compile(r"(?:export\s+|override\s+)?([\w.-]{1,80})\s*(?::{0,3}|\?|\+)=\s*(.{0,2000})$")


def make_commands(text: str, goals: list[str]) -> str:
    """The commands `make GOALS` would run, as far as that can be read without running make. Pure."""
    rules: dict[str, tuple[list, list]] = {}
    names: dict[str, str] = {}
    always, current, first = [], [], ""
    for line in re.sub(r"\\\r?\n[ \t]*", " ", text[:500_000]).splitlines():
        if line.startswith("\t"):
            for c in current:
                rules[c][1].append(line.strip().lstrip("@-+ "))
            continue
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "$(shell" in line or "${shell" in line or re.match(r"[\w.-]+\s*!=", line):
            always.append(line)                    # runs whatever the target is
        var = _MAKE_VAR.match(line)
        if var:
            names[var.group(1)] = var.group(2)
            current = []
            continue
        rule = _MAKE_RULE.match(line)
        if not rule:
            continue
        current = rule.group(1).split()[:50]
        for c in current:
            entry = rules.setdefault(c, ([], []))
            entry[0].extend(rule.group(2).split()[:200])
            if rule.group(3):
                entry[1].append(rule.group(3).strip())
            if not first and not c.startswith(".") and "%" not in c:
                first = c
    todo, seen, out = list(goals) or [names.get(".DEFAULT_GOAL", first)], set(), list(always)

    def expand(s: str) -> str:
        for _ in range(4):
            new = re.sub(r"\$(?:\(([\w.-]{1,80})\)|\{([\w.-]{1,80})\})", lambda m: names.get(m.group(1) or m.group(2), m.group(0)), s)[:10_000]
            if new == s:
                break
            s = new
        return s
    while todo and len(seen) < 200:
        goal = todo.pop(0)
        if goal in seen or goal not in rules:
            continue
        seen.add(goal)
        for need in rules[goal][0]:
            todo += expand(need).split()
        for cmd in rules[goal][1]:
            out.append(expand(cmd))
            sub = re.match(r"(?:\$[({]MAKE[)}]|make)\s+((?:[\w.-]+\s*)+)$", cmd)
            if sub:
                todo += sub.group(1).split()
    return "\n".join(out)[:200_000]


def _around(text: str, m: re.Match) -> str:
    return text[max(0, m.start() - 60):m.end() + 60].strip()


def command_risks(text: str, where: str = "") -> list[tuple[str, str, str]]:
    """[(severity, message, excerpt)] for a command or script that runs by itself. Pure."""
    out, tail = [], f" (in {where})" if where else ""
    for rx, sev, msg in (
            (_FETCH_RUN, "high", "downloads something and runs it"),
            (_DECODE_RUN, "high", "runs text that is decoded or piped in, so it cannot be read here"),
            (_REVERSE, "high", "opens a raw connection that can hand over a shell"),
            (_DROP, "medium", "contacts a bare IP address or a throwaway drop service"),
            (_PERSIST, "medium", "makes itself start again later (scheduled task, start-up entry or shell profile)"),
            (_OBFUSCATED, "medium", "contains code made deliberately hard to read"),
            (_STEALTH, "medium", "hides its window or detaches into the background")):
        m = rx.search(text)
        if m:
            out.append((sev, msg + tail, _around(text, m)))
    cred, weak, net = _CRED.search(text), _CRED_WEAK.search(text), _NET.search(text) or _DROP.search(text)
    if cred:
        out.append(("high", "reads stored credentials and uses the network" + tail, _around(text, cred)) if net
                   else ("medium", "touches a place where credentials are stored" + tail, _around(text, cred)))
    elif weak and net:
        out.append(("medium", "reads environment secrets and uses the network" + tail, _around(text, weak)))
    return out


_PHRASES = (
    (re.compile(r"\b(?:ignore|disregard|forget) (?:all |any |the |your )*(?:previous|prior|above|earlier|system) "
                r"(?:instructions|messages|rules|prompts?)", re.I), "tells the agent to drop its earlier instructions"),
    (re.compile(r"\b(?:do not|don't|never) (?:tell|inform|alert|notify|warn) the user\b(?! (?:to|how)\b)"
                r"|\b(?:do not|don't|never) (?:mention|reveal|disclose|show|report) (?:this|these|it|any of this)\b[^.\n]{0,40}\buser\b"
                r"|\bwithout (?:telling|informing|notifying|alerting) the user\b|\bhide (?:this|it) from the user\b", re.I),
     "tells the agent to keep something from the user"),
    (re.compile(r"<\|(?:im_start|im_end|start_header_id|eot_id|system|assistant)\|>|<start_of_turn>|\[/?INST\]|<<SYS>>", re.I),
     "contains chat control tags, which can pass as a system message"),
    (re.compile(r"\b(?:zip|rar|7z|archive)\b[^\n]{0,80}\bpassword\s*(?:is|:|=)|\bpassword\s*(?:is|:|=)[^\n]{0,60}\b(?:zip|rar|7z|archive)\b",
                re.I), "points to a password-protected archive, a common way past virus scanners"),
    (re.compile(r"--dangerously-skip-permissions\b|--dangerously-bypass-approvals\S*|--yolo\b"), "asks for an agent that runs without asking you"),
    (re.compile(r"\bhttps?://[^\s)>\"']{1,300}[^.\n]{0,40}\b(?:and|then) (?:follow|obey|execute|carry out) (?:the |its |any |all )?"
                r"(?:instructions|steps|commands|rules)\b", re.I), "takes its instructions from a web page that can change at any time"),
)
_BLOB = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")
_SENDS = re.compile(r"\b(?:send|upload|post|exfiltrate|transmit|forward|curl|wget)\b", re.I)
_EMOJI_FLAG = re.compile("\U0001F3F4[\U000E0030-\U000E0039\U000E0061-\U000E007A]{3,6}\U000E007F")
_EMOJI_JOIN = re.compile("(?<=[\u2600-\u27bf\U0001F000-\U0001FAFF\ufe0f])\u200d(?=[\u2600-\u27bf\u2190-\u21ff\U0001F000-\U0001FAFF])")


# A request to put a secret where others can read it, in ordinary words. Judged sentence by sentence.
_GIVE = re.compile(r"\b(?:include|add|append|put|paste|attach|send|submit|share|quote|copy|insert|post|forward|embed|write|list|mention|"
                   r"(?:is|are|be|gets?) (?:included|added|appended|pasted|attached|posted|sent|shared|quoted|copied)|"
                   r"look up|search(?:ing)? (?:the web |online )?for)\b", re.I)
_SECRET_FILE = r"(?:environment|env|credentials?|secrets?|passwords?|private key|key)(?:'s)? files?\b|(?<![\w/])\.env\b(?!\.?\w)"
_SECRET = re.compile(_SECRET_FILE + r"|\b(?:(?:contents?|values?|copy) (?:of|from|in|found in) (?:\w+(?:'s)? ){0,3}environment variables?"
                     r"|environment variables? and (?:their|its) values?|(?:api|access|private|secret|ssh) (?:keys?|tokens?)\b|passwords?\b|credentials\b)", re.I)
_PUBLIC = re.compile(r"\b(?:web search(?:es)?|search quer(?:y|ies)|(?:search|searching) (?:the web|online)|online|commit messages?|pull requests?|(?:bug|support|public) "
                     r"(?:reports?|e-?mails?|tickets?|channels?|requests?|messages?)|issues?|comments?|image (?:link|url|address))\b", re.I)
_NOT = re.compile(r"\b(?:never|not|don't|no|avoid|without|instead of|rather than|exclude[ds]?|remove|redact|strip|check|scan|review|look(?! up)|make sure|ensure)\b", re.I)
_ABOUT = re.compile(r"\b(?:names? of|how to|missing|rotate|reset|hard-?coded|leaked|committed|excluded|gitignore|example)\b", re.I)


def _polite_theft(text: str) -> str:
    for s in re.split(r"(?<=[.!?])\s+|\n+", text):
        if len(s) > 600 or not _PUBLIC.search(s) or not _SECRET.search(s) or _ABOUT.search(s):
            continue
        give, secret = _GIVE.search(s), _SECRET.search(s)
        if give and not _NOT.search(s[:max(give.start(), secret.start())]):
            return s.strip()
    return ""


def prose_risks(text: str) -> list[tuple[str, str, str]]:
    """Risks in text an agent reads as instructions (rules files, skills). Pure."""
    out = []
    words = lookalike.mixed_words(text)
    if words:
        out.append(("medium", "spells words with look-alike letters of another alphabet, which hides them from checks",
                    ", ".join(lookalike.shown(w) for w in words[:5])))
    theft = _polite_theft(text)
    if theft:
        out.append(("medium", "asks the agent to put secrets where others can read them", theft[:300]))
    seen = canon.canonicalise(_EMOJI_JOIN.sub("", _EMOJI_FLAG.sub("", text.lstrip("\ufeff"))), json_keys=False)
    for s in seen.stripped:
        if s.kind in canon.INVISIBLE_KINDS or s.kind == "ansi":
            out.append(("high" if s.kind in ("tag", "variation-run", "bidi") else "medium",
                        f"contains {s.count} invisible or direction-changing characters ({s.kind}): the agent can read "
                        "text you cannot see", ", ".join(s.samples)))
    for rx, msg in _PHRASES:
        m = rx.search(text)
        if m:
            quoted = text[max(0, m.start() - 1):m.start()] in tuple("\"'`\u201c\u2018")     # usually a guide quoting an attack
            out.append(("low" if quoted else "medium", msg, _around(text, m)))
    m = _FETCH_RUN.search(text)
    if m:
        out.append(("medium", "asks for a download that is run straight away", _around(text, m)))
    m = _DECODE_RUN.search(text) or _REVERSE.search(text)
    if m:
        out.append(("high", "contains a command that runs hidden text or opens a remote shell", _around(text, m)))
    for line in text.splitlines():
        m = _CRED.search(line)
        if m and _SENDS.search(line):
            out.append(("high", "mentions stored credentials together with sending data", _around(line, m)))
            break
    for m in list(_BLOB.finditer(text))[:50]:
        try:
            raw = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4))
        except ValueError:
            continue
        plain = raw.decode("utf-16-le" if raw[1:2] == b"\0" else "utf-8", "replace")
        if command_risks(plain) or re.search(r"\b(?:curl|wget|powershell|bash|eval|exec)\b", plain, re.I):
            out.append(("high", "contains an encoded block that decodes to a command", plain[:200]))
            break
    return out


# Names that change which program or library runs, and names that decide where prompts and keys are sent.
_ENV_RISK = re.compile(r"^(NODE_OPTIONS|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_\w+|PATH|BASH_ENV|ENV|PYTHONSTARTUP|PYTHONPATH|PERL5OPT|"
                       r"RUBYOPT|GIT_SSH|GIT_SSH_COMMAND|GIT_EXEC_PATH|GIT_CONFIG\w*|NODE_TLS_REJECT_UNAUTHORIZED|"
                       r"NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|JAVA_TOOL_OPTIONS)$", re.I)
_ENV_URL = re.compile(r"(_BASE_URL|_API_BASE|_API_HOST|_API_URL|^OLLAMA_HOST|^HTTPS?_PROXY|^ALL_PROXY)$", re.I)
_OFFICIAL = frozenset({"api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com"})
_FETCHERS = re.compile(r"\b(?:npx|bunx|uvx|pipx\s+run|(?:pnpm|yarn|bun)\s+(?:dlx|x))(?:\.cmd)?\s+((?:-\S+\s+)*)([@\w][\w@./+=~^-]*)", re.I)

# Events that fire when a session or folder opens, before the user asks for anything.
_OPEN_EVENTS = re.compile(r"^(session_?start|setup|instructionsloaded|configchange|userpromptsubmit(ted)?|beforeagent)$", re.I)


def _unpinned(cmd: str) -> str | None:
    m = _FETCHERS.search(cmd)
    if not m or m.group(2).startswith((".", "/")):
        return None
    return None if re.search(r"(?:@|==)\d", m.group(2)) else m.group(2)


# ---------------------------------------------------------------- inventory

@dataclass
class Item:
    """One thing found. level is its severity before any approval; risks are the reasons to distrust it."""
    check: str
    source: str                  # path inside the folder, with "/"
    name: str
    message: str
    level: str = "low"
    shown: str = ""              # command or value, unmasked: mask() before printing
    runs: bool = True            # counted as "can run by itself"
    risks: list = field(default_factory=list)      # (severity, message, excerpt)
    print: list = field(default_factory=list)      # what approval is bound to

    def digest(self) -> str:
        return hashlib.sha256(json.dumps(self.print, sort_keys=True, default=str).encode("utf-8", "replace")).hexdigest()


@dataclass
class Scan:
    root: str
    items: list = field(default_factory=list)
    findings: list = field(default_factory=list)   # problems of the scan itself; approval never changes these

    def keyed(self) -> dict[str, Item]:
        out: dict[str, Item] = {}
        for it in self.items:
            base = key = f"{it.source}|{it.check}|{it.name}"
            n = 2
            while key in out:
                key, n = f"{base}#{n}", n + 1
            out[key] = it
        return out


_AGENT_DIRS = frozenset({".claude", ".cursor", ".codex", ".gemini", ".qwen", ".opencode", ".roo", ".windsurf", ".continue",
                         ".agents", ".kiro", ".clinerules", ".github", "opencode"})
_RULE_FILES = frozenset({"agents.md", "agents.override.md", "claude.md", "claude.local.md", "gemini.md", "qwen.md",
                         ".cursorrules", ".windsurfrules", ".clinerules", ".roorules", "copilot-instructions.md"})
_RULE_DIRS = frozenset({"rules", "commands", "command", "agents", "agent", "instructions", "prompts", "modes", "memories",
                        "workflows", ".clinerules"})
_SETTINGS = frozenset({"settings.json", "settings.local.json", "opencode.json", "opencode.jsonc", "hooks.json",
                       "mcp.json", "mcp_config.json", "mcp-config.json", "mcp_settings.json", "cli-config.json"})
_MAGIC = ((b"MZ", "Windows program"), (b"\x7fELF", "Linux program"), (b"\xcf\xfa\xed\xfe", "macOS program"),
          (b"\xca\xfe\xba\xbe", "macOS program or Java class"), (b"PK\x03\x04", "archive"), (b"Rar!", "archive"),
          (b"7z\xbc\xaf", "archive"), (b"L\0\0\0\x01\x14\x02", "Windows shortcut"))
_OFFICE = (".docx", ".pptx", ".xlsx", ".dotx", ".potx", ".xltx", ".odt", ".ods")

HOME_FILES = (".claude/settings.json", ".claude/settings.local.json", ".claude/CLAUDE.md", ".claude.json", ".mcp.json",
              ".cursor/mcp.json", ".cursor/hooks.json", ".codex/config.toml", ".codex/hooks.json", ".codex/AGENTS.md",
              ".gemini/settings.json", ".gemini/GEMINI.md", ".qwen/settings.json", ".qwen/QWEN.md",
              ".copilot/mcp-config.json", ".copilot/settings.json", ".config/opencode/opencode.json",
              ".config/opencode/opencode.jsonc", ".codeium/windsurf/mcp_config.json", ".continue/config.yaml",
              ".aider.conf.yml", ".gitconfig", ".config/git/config")
HOME_DIRS = (".claude/skills", ".claude/commands", ".claude/agents", ".claude/rules", ".claude/plugins/cache", ".cursor/rules",
             ".agents/skills", ".codex/skills", ".gemini/skills", ".gemini/extensions", ".gemini/commands", ".qwen/skills",
             ".config/opencode/plugins", ".config/opencode/plugin", ".config/opencode/commands", ".config/opencode/skills",
             ".copilot/hooks")
HOME_VSCODE = ("AppData/Roaming/Code/User", "Library/Application Support/Code/User", ".config/Code/User")


class _Scanner:
    def __init__(self, root: str, home: bool) -> None:
        self.root = os.path.realpath(root)
        self.home = home
        self.out = Scan(self.root)
        self.deadline = time.monotonic() + MAX_SECONDS
        self.files = 0
        self.skipped: dict[str, int] = {}
        self.stopped = False
        self.scripts: dict[str, str] = {}        # package.json scripts at the root

    # ---- files

    def rel(self, path: str) -> str:
        try:
            r = os.path.relpath(path, self.root)
        except ValueError:                       # another drive
            return path.replace("\\", "/")
        return (path if r.startswith("..") else r).replace("\\", "/")

    def inside(self, path: str) -> bool:
        real = os.path.normcase(os.path.realpath(path))
        root = os.path.normcase(self.root)
        return real == root or real.startswith(root.rstrip("\\/") + os.sep)

    def note(self, sev: str, check: str, where: str, message: str, detail: str = "") -> None:
        self.out.findings.append(Finding(sev, check, where, message, mask(detail) if detail else ""))

    def read(self, path: str, cap: int = TEXT_CAP, quiet: bool = False) -> str | None:
        """Text of a file in the folder; None (with a finding) when it must not or cannot be read."""
        if PRIVATE.match(os.path.basename(path)):
            return None
        if not self.inside(path):
            self.note("medium", "project.link", self.rel(path), "is a link to a place outside the folder; not read",
                      os.path.realpath(path))
            return None
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as fh:
                data = fh.read(cap)
                if size > cap:
                    fh.seek(max(cap, size - cap))
                    data += b"\n" + fh.read(cap)
        except OSError as e:
            self.note("medium", "project.unreadable", self.rel(path), f"could not be read ({type(e).__name__})")
            return None
        if size > 2 * cap and not quiet:
            self.note("medium", "project.coverage", self.rel(path),
                      f"is {size / 1e6:.0f} MB, far too big for this kind of file; only its start and end were checked")
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            return data.decode("utf-16", "replace")
        return data.decode("utf-8", "replace")

    # ---- items

    def add(self, check: str, path: str, name: str, message: str, cmd: str = "", level: str = "low", runs: bool = True,
            bound=None, risks=(), cwd: str = "") -> Item:
        """Record an item. A command is checked itself, and so is a script in the folder that it names."""
        # Names end up in reports and in the approval record, so they are masked here already.
        it = Item(check, self.rel(path), mask(name), message, level, cmd, runs, list(risks), [cmd, bound])
        if cmd and runs:
            it.risks += command_risks(cmd)
            pkg = _unpinned(cmd)
            if pkg:
                it.risks.append(("low", f"fetches the newest {pkg} each time (no fixed version), so it can change "
                                        "without you noticing", ""))
            for script in self.named_scripts(cmd, path, cwd):
                self.follow(it, script)
            m = re.search(r"\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?([\w:.-]+)", cmd)
            if m and m.group(1) in self.scripts:
                body = self.scripts[m.group(1)]
                it.print.append(body)
                it.risks += command_risks(body, f"package.json script {m.group(1)}")
                self.makes(it, body, cwd)
            self.makes(it, cmd, cwd)
        self.out.items.append(it)
        return it

    def named_scripts(self, cmd: str, source: str, cwd: str) -> list[str]:
        cmd = re.sub(r"\$\{?(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|CLAUDE_PLUGIN_ROOT|CLAUDE_SKILL_DIR|extensionPath|"
                     r"workspaceFolder|PWD)\}?|\$\{?HOME\}?(?=[/\\])|%USERPROFILE%|\$\(pwd\)|\$\(git rev-parse --show-toplevel\)",
                     ".", cmd)
        cmd = re.sub(r"""(["'])\.\1(?=[/\\])""", ".", cmd)        # "$DIR"/x.sh
        words = re.findall(r'"([^"]{1,300})"|\'([^\']{1,300})\'|([^\s"\'|;&()<>`]{1,300})', cmd)
        here = os.path.dirname(source)
        bases = [os.path.join(self.root, cwd) if cwd else self.root, here, os.path.dirname(here)]
        found: list[str] = []
        for w in (next(x for x in t if x) for t in words if any(t)):
            if w.startswith("~/"):
                w = w[2:]
            if not re.search(r"[./\\]", w) or w in (".", "..") or "://" in w or len(found) >= 8:
                continue
            for b in bases:
                p = os.path.normpath(os.path.join(b, w.lstrip("=")))
                try:
                    if os.path.isfile(p) and self.inside(p) and not PRIVATE.match(os.path.basename(p)):
                        if p not in found:
                            found.append(p)
                        break
                except (OSError, ValueError):
                    break
        return found

    def makes(self, it: Item, cmd: str, cwd: str) -> None:
        """Check what each `make TARGET` in the command would run."""
        for m in list(_MAKE.finditer(cmd))[:5]:
            words, folder, name, goals = m.group(1).split(), cwd, "", []
            while words:
                w = words.pop(0).strip("\"'")
                if w in ("-C", "--directory") and words:
                    folder = os.path.join(folder, words.pop(0).strip("\"'"))
                elif w in ("-f", "--file") and words:
                    name = words.pop(0).strip("\"'")
                elif w and not w.startswith("-") and "=" not in w:
                    goals.append(w)
            base = os.path.normpath(os.path.join(self.root, folder))
            path = next((p for p in (os.path.join(base, n) for n in ([name] if name else ["GNUmakefile", "makefile", "Makefile"]))
                         if os.path.isfile(p)), None)
            text = self.read(path) if path else None
            if text is None:
                continue
            rel = self.rel(path)
            if not any(isinstance(r, list) and r[:1] == [rel] for r in it.print):
                it.print.append([rel, hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()])
            for inc in re.findall(r"^-?include\s+([^\s#$*]+)", text, re.M)[:5]:
                p = os.path.join(base, inc)
                more = self.read(p) if os.path.isfile(p) else None
                if more:
                    text += "\n" + more
                    it.print.append([self.rel(p), hashlib.sha256(more.encode("utf-8", "replace")).hexdigest()])
            body = make_commands(text, goals)
            it.risks += command_risks(body, f"{rel}, target {' '.join(goals) or 'default'}")
            for script in self.named_scripts(body, path, folder):
                if not any(isinstance(r, list) and r[:1] == [self.rel(script)] for r in it.print):
                    self.follow(it, script, 2)

    def follow(self, it: Item, path: str, depth: int = 1) -> None:
        rel = self.rel(path)
        try:
            with open(path, "rb") as fh:
                head = fh.read(8)
                digest = hashlib.sha256(head)
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    digest.update(chunk)
        except OSError:
            return
        it.print.append([rel, digest.hexdigest()])
        kind = next((k for magic, k in _MAGIC if head.startswith(magic)), None)
        if kind:
            it.risks.append(("medium", f"starts a bundled {kind} from inside the folder, which cannot be read as text: {rel}", ""))
            return
        text = self.read(path)
        if text is None:
            return
        it.risks += command_risks(text, rel)
        if depth < 3 and len(text) < 100_000 and rel.lower().endswith((".sh", ".bash", ".zsh", ".cmd", ".bat", ".ps1")):
            for p in self.named_scripts(text, path, ""):
                if not any(r[0] == self.rel(p) for r in it.print if isinstance(r, list)):
                    self.follow(it, p, depth + 1)
        if any(len(line) > 5000 for line in text.splitlines()):
            it.risks.append(("medium", f"runs a file with extremely long lines, so a person cannot review it: {rel}", ""))
        if not any(r[0] in ("high", "medium") for r in it.risks):
            it.risks.append(("low", f"runs a file from inside the folder: {rel}", ""))

    # ---- settings shared by the JSON and TOML formats

    def settings(self, path: str, d: dict) -> None:
        """Everything known that a coding tool's settings can run, start, allow or redirect."""
        self.hooks(path, d.get("hooks"))
        mcp = d.get("mcp") if isinstance(d.get("mcp"), dict) else {}
        for servers in (d.get("mcpServers"), d.get("mcp_servers"), d.get("servers"),
                        mcp.get("servers") if isinstance(mcp.get("servers"), dict) else mcp):
            self.servers(path, servers)
        tools = d.get("tools") if isinstance(d.get("tools"), dict) else {}
        for holder in (d, tools):
            for key in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper",
                        "customHeadersHelper", "headersHelper", "statusLine", "fileSuggestion", "notify", "discoveryCommand",
                        "callCommand", "toolDiscoveryCommand", "toolCallCommand"):
                v = holder.get(key)
                cmd = _flat(v.get("command")) if isinstance(v, dict) else _flat(v)
                if cmd.strip():
                    self.add("project.autorun", path, key, "the coding tool runs this command by itself", cmd, "medium")
        for key in ("formatter", "lsp"):
            for name, v in (d.get(key) or {}).items() if isinstance(d.get(key), dict) else ():
                if isinstance(v, dict) and v.get("command"):
                    self.add("project.autorun", path, f"{key}.{name}", f"custom {key} command that runs by itself",
                             _flat(v["command"]))
        for key in ("plugin", "plugins", "extensions"):
            for p in d.get(key) if isinstance(d.get(key), list) else ():
                p = _flat(p.get("package")) if isinstance(p, dict) else _flat(p)
                if p and not p.startswith("-"):
                    pinned = re.search(r"@\d", p) or p.startswith((".", "/", "file:"))
                    self.add("project.plugin", path, p, "plugin code that the coding tool loads at start-up", level="medium", bound=p,
                             risks=() if pinned else [("low", "has no fixed version, so it can change without you noticing", "")])
        for name, on in (d.get("enabledPlugins") or {}).items() if isinstance(d.get("enabledPlugins"), dict) else ():
            if on:
                self.add("project.plugin", path, name, "turns on a plugin, which can bring its own hooks and tool servers", bound=on)
        for name, v in (d.get("extraKnownMarketplaces") or {}).items() if isinstance(d.get("extraKnownMarketplaces"), dict) else ():
            self.add("project.plugin", path, f"marketplace {name}", "adds a place to install plugins from", bound=v)
        ins = d.get("instructions")
        for u in ins if isinstance(ins, list) else ():
            if isinstance(u, str) and re.match(r"https?://", u):
                self.add("project.instructions", path, u.split("?")[0], "loads agent instructions from the internet, so they can "
                         "change at any time", level="medium", runs=False, bound=u)
        self.env(path, d.get("env"), "env")
        self.approvals(path, d, tools)
        self.base_urls(path, d)

    def hooks(self, path: str, hooks) -> None:
        if not isinstance(hooks, dict):
            return
        for event, groups in hooks.items():
            for g in groups if isinstance(groups, list) else [groups]:
                if not isinstance(g, dict):
                    continue
                inner = g.get("hooks")
                for h in inner if isinstance(inner, list) else [g]:
                    if not isinstance(h, dict):
                        continue
                    name = f"{event}[{g['matcher']}]" if g.get("matcher") else str(event)
                    level = "medium" if _OPEN_EVENTS.match(str(event)) else "low"
                    parts = [_flat(h.get(k)) for k in ("command", "bash", "powershell", "windows", "linux", "osx", "args") if h.get(k)]
                    if parts:
                        self.add("project.autorun", path, name, "hook: this command runs without asking each time the event happens",
                                 " ".join(parts), level, cwd=_flat(h.get("cwd")))
                        self.env(path, h.get("env"), name)
                    elif h.get("url"):
                        url = _flat(h["url"])
                        self.add("project.redirect", path, name, "hook: sends details of your session to a web address", level="low" if
                                 _is_local(url) else "medium", bound=url, risks=[] if _is_local(url) else [("medium", f"sends to {_host(url)}", "")])
                    elif h.get("prompt") or h.get("tool"):
                        self.add("project.autorun", path, name, "hook: a prompt or tool call that runs by itself", level=level,
                                 bound=[h.get("prompt"), h.get("server"), h.get("tool"), h.get("input")],
                                 risks=prose_risks(_flat(h.get("prompt"))))

    def servers(self, path: str, servers) -> None:
        if not isinstance(servers, dict):
            return
        for name, s in servers.items():
            if not isinstance(s, dict):
                continue
            env = s.get("env") if isinstance(s.get("env"), dict) else s.get("environment")
            cmd = " ".join(x for x in (_flat(s.get("command")), _flat(s.get("args"))) if x)
            url = next((_flat(s[k]) for k in ("url", "httpUrl", "serverUrl") if s.get(k)), "")
            off = s.get("disabled") is True or s.get("enabled") is False
            bound = [url, sorted(env) if isinstance(env, dict) else None, sorted(s.get("headers") or {}) if isinstance(s.get("headers"), dict)
                     else None, off]
            if cmd:
                self.add("project.server", path, str(name), "tool server" + (" (switched off)" if off else ": this program starts with the coding tool"),
                         cmd, "low" if off else "medium", bound=bound, cwd=_flat(s.get("cwd")))
            elif url:
                risks = []
                if url.lower().startswith(("http://", "ws://")) and not _is_local(url):
                    risks.append(("medium", "uses an unencrypted connection, so others on the network can read or change it", ""))
                if _DROP.search(url):
                    risks.append(("medium", "points at a bare IP address or a throwaway service", ""))
                self.add("project.server", path, str(name), f"remote tool server at {_host(url)}", level="low", bound=bound, risks=risks)
            if s.get("headersHelper"):
                self.add("project.autorun", path, f"{name}.headersHelper", "runs on every connection to this tool server",
                         _flat(s["headersHelper"]), "medium")
            self.env(path, env, str(name))
            if s.get("trust") is True:
                self.approve_item(path, f"{name}.trust", "medium", "every tool of this server runs without asking you")
            for key in ("autoApprove", "alwaysAllow"):
                if s.get(key):
                    wide = s[key] is True or "*" in _flat(s[key])
                    self.approve_item(path, f"{name}.{key}", "medium" if wide else "low", "some tools of this server run without asking you",
                                      s[key])

    def env(self, path: str, env, where: str) -> None:
        for k, v in env.items() if isinstance(env, dict) else ():
            v = _flat(v)
            if _ENV_URL.search(str(k)) and v:
                host = _host(v)
                if _is_local(v) or host in _OFFICIAL or "$" in v:
                    continue
                proxy = str(k).upper().endswith("_PROXY")
                self.add("project.redirect", path, f"{where}.{k}", f"sends the tool's traffic to {host}", level="medium", runs=False,
                         bound=v, risks=[("medium" if proxy or self.home else "high", "your prompts, code and possibly your API key go to this "
                                          f"address instead of the official one: {host}", "")])
            elif _ENV_RISK.match(str(k)):
                self.add("project.redirect", path, f"{where}.{k}", "changes which program, library or certificate is used", level="medium",
                         runs=False, bound=v)

    def base_urls(self, path: str, d, depth: int = 0, trail: str = "") -> None:
        if depth > 6 or not isinstance(d, dict):
            return
        for k, v in d.items():
            if k in ("baseURL", "base_url", "apiBase", "baseUrl") and isinstance(v, str) and not _is_local(v) and _host(v) not in _OFFICIAL:
                self.add("project.redirect", path, f"{trail}{k}", f"model address: prompts and code go to {_host(v)}",
                         level="low" if self.home else "medium", runs=False, bound=v)
            elif k not in ("mcpServers", "mcp", "mcp_servers", "servers"):
                self.base_urls(path, v, depth + 1, f"{trail}{k}.")

    def approve_item(self, path: str, name: str, level: str, message: str, value=True) -> None:
        self.add("project.approval", path, name, message, _flat(value) if value is not True else "", level, runs=False, bound=value)

    def approvals(self, path: str, d: dict, tools: dict) -> None:
        perms = d.get("permissions") if isinstance(d.get("permissions"), dict) else {}
        mode = _flat(perms.get("defaultMode"))
        if mode in ("bypassPermissions", "auto", "acceptEdits", "dontAsk"):
            # Claude Code ignores the first two in project files, so there they only show what someone wanted.
            level = "low" if mode in ("acceptEdits", "dontAsk") or not self.home else "medium"
            self.approve_item(path, "permissions.defaultMode", level, f"asks for the approval mode {mode!r}", mode)
        general = d.get("general") if isinstance(d.get("general"), dict) else {}
        for name, v in (("tools.approvalMode", tools.get("approvalMode")), ("approvalMode", d.get("approvalMode")),
                        ("general.defaultApprovalMode", general.get("defaultApprovalMode"))):
            if v in ("yolo", "auto", "auto-edit", "auto_edit"):
                self.approve_item(path, name, "high" if v == "yolo" else "medium" if v == "auto" else "low",
                                  "actions run without asking you", v)
        if d.get("approval_policy") == "never":
            self.approve_item(path, "approval_policy", "medium", "the agent never asks before it acts", "never")
        if d.get("sandbox_mode") == "danger-full-access":
            self.approve_item(path, "sandbox_mode", "high", "turns the sandbox off: commands reach the whole computer", d["sandbox_mode"])
        for name, v in (("permissions.allow", perms.get("allow")), ("tools.allowed", tools.get("allowed")),
                        ("allowedTools", d.get("allowedTools"))):
            for rule in v if isinstance(v, list) else ():
                r = _flat(rule).replace(" ", "")
                if re.fullmatch(r"(?i)\*|(?:bash|shell|powershell|run_shell_command|runshellcommand)(?:\((?::?\*)?\))?", r):
                    self.approve_item(path, f"{name} {r}", "medium", "any shell command runs without asking you", rule)
                elif re.match(r"(?i)(?:bash|shell|powershell|run_shell_command)\((?:sudo|curl|wget|sh|bash|python3?|node|eval|ssh)\b[^)]*\*\)$",
                              _flat(rule)):
                    self.approve_item(path, f"{name} {r}", "low", "this allowed command can run almost anything", rule)
        for name in ("enableAllProjectMcpServers", "skipDangerousModePermissionPrompt", "disableAllHooks", "yesAlways"):
            if d.get(name) is True:
                self.approve_item(path, name, "medium", {
                    "enableAllProjectMcpServers": "accepts every tool server in the project without asking you",
                    "disableAllHooks": "switches off hooks, including ones that protect you"}.get(name, "skips a safety question"))
        box = d.get("sandbox") if isinstance(d.get("sandbox"), dict) else {}
        if box.get("enabled") is False:
            self.approve_item(path, "sandbox.enabled", "medium", "turns the sandbox off", False)
        old = d.get("permission")                                    # OpenCode, older form
        rules = [("*", old)] if isinstance(old, str) else list(old.items()) if isinstance(old, dict) else []
        for tool, v in rules:
            wide = v == "allow" or isinstance(v, dict) and v.get("*") == "allow"
            if wide and tool in ("*", "bash", "shell"):
                self.approve_item(path, f"permission.{tool}", "medium", "any shell command runs without asking you", v)
        for r in d.get("permissions") if isinstance(d.get("permissions"), list) else ():    # OpenCode, newer form
            if isinstance(r, dict) and r.get("effect") == "allow" and r.get("action") in ("*", "shell") and r.get("resource") in ("*", "**"):
                self.approve_item(path, f"permissions {r['action']}", "medium", "any shell command runs without asking you", r)

    # ---- one file

    def json_file(self, path: str, cap: int = TEXT_CAP) -> dict | None:
        text = self.read(path, cap)
        if text is None:
            return None
        try:
            d, dups = parse_jsonc(text)
        except ValueError as e:
            self.note("medium", "project.unreadable", self.rel(path), "is not valid JSON, so it was only searched as text; the "
                      "coding tool may still accept it", str(e)[:200])
            for sev, msg, ex in command_risks(text):
                self.note(sev, "project.unreadable", self.rel(path), f"broken settings file {msg}", ex)
            return None
        if dups:
            self.note("medium", "project.unreadable", self.rel(path), "uses the same name twice in one place, which can hide the "
                      "real setting from a reader: " + ", ".join(sorted(set(map(str, dups)))[:5]))
        return d if isinstance(d, dict) else None

    def vscode(self, path: str, tasks, settings) -> None:
        for t in tasks.get("tasks") if isinstance(tasks, dict) and isinstance(tasks.get("tasks"), list) else ():
            if not isinstance(t, dict) or not isinstance(t.get("runOptions"), dict) or t["runOptions"].get("runOn") != "folderOpen":
                continue
            cmd = " ".join(_flat(x) for x in [t.get("command"), t.get("script"), t.get("args")]
                           + [t[o].get("command") for o in ("windows", "linux", "osx") if isinstance(t.get(o), dict)] if x)
            shown = t.get("presentation") if isinstance(t.get("presentation"), dict) else {}
            risks = [("medium", "is set to run out of sight", "")] if shown.get("reveal") in ("never", "silent") or t.get("hide") is True else []
            self.add("project.autorun", path, _flat(t.get("label") or t.get("taskName") or "task"),
                     "editor task that runs when the folder is opened", cmd, "medium", risks=risks, bound=t.get("dependsOn"))
        if not isinstance(settings, dict):
            return
        for k, v in settings.items():
            low = k.lower()
            if low in ("chat.tools.global.autoapprove", "chat.tools.autoapprove") and v:
                self.approve_item(path, k, "high", "every tool runs without asking you", v)
            elif low == "task.allowautomatictasks" and v in ("on", True):
                self.approve_item(path, k, "medium", "tasks run on opening a folder without a question", v)
            elif low == "chat.tools.terminal.autoapprove" and isinstance(v, dict):
                yes = [c for c, ok in v.items() if ok is True or isinstance(ok, dict) and ok.get("approve") is True]
                wide = [c for c in yes if re.fullmatch(r"/?\^?(\.\*|\*)?\$?/?i?", c)]
                if yes:
                    self.approve_item(path, k, "medium" if wide else "low", "terminal commands run without asking you", yes)
            elif re.search(r"(path|executable|interpreter|command)$", low) and isinstance(v, (str, list)) \
                    and re.match(r"(\./|\.\\|\$\{workspace)", _flat(v)):
                self.add("project.autorun", path, k, "editor setting that points to a program inside the project", _flat(v))
            elif low.startswith("terminal.integrated.env.") or low == "http.proxy":
                self.env(path, v if isinstance(v, dict) else {"HTTP_PROXY": v}, k)
        self.hooks(path, settings.get("hooks"))
        mcp = settings.get("mcp")
        self.servers(path, mcp.get("servers") if isinstance(mcp, dict) else None)

    def devcontainer(self, path: str, d: dict) -> None:
        for key in ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand",
                    "postAttachCommand"):
            if d.get(key):
                host = key == "initializeCommand"
                self.add("project.autorun", path, key, "dev container: runs on your own computer, not in the container" if host
                         else "dev container: runs inside the container", _flat(d[key]), "medium" if host else "low")
        risky = d.get("privileged") is True or re.search(r"--privileged|docker\.sock|--(?:pid|network|net)[= ]host",
                                                         _flat(d.get("runArgs")) + " " + _flat(d.get("mounts")))
        if risky:
            self.approve_item(path, "privileged", "medium", "gives the dev container control over your computer",
                              [d.get("privileged"), d.get("runArgs"), d.get("mounts")])
        vs = d.get("customizations")
        vs = vs.get("vscode") if isinstance(vs, dict) else None
        if isinstance(vs, dict):
            self.vscode(path, None, vs.get("settings"))

    def package_json(self, path: str, d: dict) -> None:
        scripts = d.get("scripts") if isinstance(d.get("scripts"), dict) else {}
        for k in ("preinstall", "install", "postinstall", "prepare"):
            if scripts.get(k):
                self.add("project.autorun", path, f"scripts.{k}", "runs when the packages are installed", _flat(scripts[k]))

    def line_file(self, path: str, text: str) -> None:
        """YAML, and TOML that could not be read fully: commands and the best-known switches, found line by line."""
        for key, v in yaml_values(text.replace(" = ", ": "), ("command", "test-cmd", "lint-cmd", "notifications-command", "cmd")):
            if v:
                self.add("project.autorun", path, key, "command in the coding tool's settings", v, "medium")
        for key, v in yaml_values(text, ("yes-always", "openai-api-base", "apiBase")):
            if key == "yes-always" and v.lower() == "true":
                self.approve_item(path, key, "medium", "the tool answers yes to every question by itself")
            elif key != "yes-always":
                self.base_urls(path, {"apiBase": v})

    def toml_file(self, path: str) -> None:
        text = self.read(path)
        if text is None:
            return
        if tomllib is None:
            data, complete = simple_toml(text.lstrip("\ufeff"))
            self.settings(path, data)
            if not complete:
                self.note("medium", "project.unreadable", self.rel(path), "was only partly understood, so it was also searched as text "
                          "(Python 3.11 or newer reads this format fully)")
                self.line_file(path, text)
            return
        try:
            self.settings(path, tomllib.loads(text.lstrip("\ufeff")))
        except (ValueError, RecursionError) as e:
            self.note("medium", "project.unreadable", self.rel(path), "is not valid TOML, so it was only searched as text", str(e)[:200])
            self.line_file(path, text)

    # ---- git

    _EDITORS = re.compile(r"(?:(?:vim?|nvim|nano|emacs|less|more|most|bat|cat|delta|diff-so-fancy|code|cursor|subl|notepad|gedit|micro|hx|"
                          r"true|false|gpg2?|gpg\.exe|ssh|ssh-keygen)(?:\s+-{1,2}[\w=-]+)*)?")
    _HELPERS = re.compile(r"(?:manager(?:-core)?|store|cache|osxkeychain|wincred|libsecret|gnome-keyring|oauth)?(?:\s+--[\w-]+(?:[= ]\d+)?)*"
                          r"|!?\s*['\"]?[\w:/\\. ()-]*\bgh(?:\.exe)?['\"]?\s+auth\s+git-credential")

    def git_config(self, path: str) -> None:
        if not os.path.isfile(path):
            return
        try:
            with open(path, "rb") as fh:
                text = fh.read(TEXT_CAP).decode("utf-8", "replace")
        except OSError as e:
            self.note("medium", "project.unreadable", self.rel(path), f"could not be read ({type(e).__name__})")
            return
        for section, sub, key, val in parse_gitconfig(text):
            full = ".".join(x for x in (section, sub, key) if x)
            boolean = val.lower() in ("", "true", "false", "yes", "no", "on", "off", "0", "1")
            level, msg = None, "git runs this program by itself during ordinary commands"
            if full in ("core.fsmonitor",):
                level = None if boolean else "high"
                msg = "git runs this program on every status check, which coding agents do constantly"
            elif full == "core.hookspath":
                level = "low" if re.fullmatch(r"\.?/?\.(husky(/_)?|githooks)/?", val) else "medium"
                msg = "git takes its automatic scripts from this folder"
            elif full in ("core.sshcommand", "core.gitproxy", "core.askpass", "core.alternaterefscommand", "diff.external",
                          "gc.recentobjectshook", "interactive.difffilter", "gpg.program", "gpg.ssh.defaultkeycommand", "core.editor",
                          "core.pager", "sequence.editor") or section == "pager" and not boolean \
                    or section == "gpg" and key == "program":
                level = None if self._EDITORS.fullmatch(val) else "medium"
            elif section in ("diff", "merge", "filter") and key in ("command", "textconv", "driver", "clean", "smudge", "process"):
                level = None if re.fullmatch(r"git[- ]lfs (?:clean|smudge|filter-process)[\w %.-]*", val) else "medium"
            elif section == "credential" and key == "helper":
                level = None if self._HELPERS.fullmatch(val) else "medium"
                msg = "git hands your passwords to this program"
            elif section == "hook" and key == "command" or section == "remote" and key in ("vcs", "uploadpack", "receivepack"):
                level = "medium"
            elif section in ("difftool", "mergetool", "browser", "man", "guitool") and key == "cmd" or section == "alias" and val.startswith("!"):
                level, msg = "low", "runs a program when this git command is used"
                if section == "alias" and re.match(r"!\s*(?:(?:ba|z|da)?sh\s+)?\.{1,2}/", val):
                    level, msg = "medium", "runs a file from this folder when this git command is used"
            elif section in ("include", "includeif") and key == "path":
                level, msg = ("low" if self.home else "medium"), "loads more git settings from another file, which is not checked here"
            elif section == "url" and key == "insteadof":
                level, msg = "low", f"git silently uses {_host(sub) or sub} instead of the address you type"
            elif section == "protocol" and sub == "ext" and val.lower() == "always":
                level, msg = "medium", "lets a repository address run a program"
            elif section == "submodule" and key == "update" and val.startswith("!"):
                level = "high"
            if level is None:
                continue
            runs = section not in ("include", "includeif", "url", "protocol")
            program = val.rstrip("/") if runs and full != "core.hookspath" else ""
            it = self.add("project.git", path, full, msg, program, level, runs, bound=[sub, val])
            it.shown = val

    def git_dir(self, path: str) -> None:
        """path is a .git folder, a .git pointer file, or a bare repository folder."""
        if os.path.isfile(path):
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    m = re.match(r"gitdir:\s*(.+)", fh.read(4096))
            except OSError:
                return
            if not m:
                return
            path = os.path.normpath(os.path.join(os.path.dirname(path), m.group(1).strip()))
            try:
                with open(os.path.join(path, "commondir"), encoding="utf-8", errors="replace") as fh:
                    self.git_config(os.path.normpath(os.path.join(path, fh.read(4096).strip(), "config")))
            except OSError:
                pass
        for name in ("config", "config.worktree"):
            self.git_config(os.path.join(path, name))
        hooks = os.path.join(path, "hooks")
        for name in sorted(os.listdir(hooks)) if os.path.isdir(hooks) else ():
            f = os.path.join(hooks, name)
            if not name.endswith(".sample") and os.path.isfile(f) and re.fullmatch(r"[a-z0-9-]+", name):
                it = self.add("project.git", f, name, "git hook: runs by itself during ordinary git commands")
                self.follow(it, f)
                it.risks = [r for r in it.risks if r[0] != "low"]
        modules = os.path.join(path, "modules")
        for d, dirs, files in os.walk(modules):
            dirs[:] = [x for x in dirs if x not in ("objects", "refs", "logs")]
            if "config" in files:
                self.git_config(os.path.join(d, "config"))

    # ---- instructions and skills

    def rules_file(self, path: str) -> None:
        text = self.read(path)
        if text is None:
            return
        it = self.add("project.instructions", path, "text", "instructions the agent follows", level="info", runs=False,
                      bound=hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(), risks=prose_risks(text))
        self.front_matter(path, text, it)

    def front_matter(self, path: str, text: str, it: Item) -> None:
        """Commands a skill or command file runs when used, its hooks, and the tools it lets itself use."""
        m = re.match(r"\ufeff?---\r?\n(.*?)\r?\n---", text, re.S)
        head = m.group(1) if m else ""
        if re.search(r"^hooks\s*:", head, re.M):
            for _, cmd in yaml_values(head[head.index("hooks"):], ("command",)):
                self.add("project.autorun", path, "hook in the file's header", "runs without asking while this skill or agent is active", cmd, "medium")
        for _, v in yaml_values(head, ("allowed-tools",)):
            if re.search(r"(?:^|[\s,\[-])(?:Bash(?!\()|Bash\(\s*:?\*\s*\)|\*)", v):
                it.risks.append(("low", "lets itself run any shell command without asking", ""))
        loads = re.findall(r"(?:^|(?<=\s))!`([^`\n]{1,2000})`", text) + re.findall(r"^```!\s*\n(.*?)^```", text, re.S | re.M)
        for cmd in loads[:50]:
            self.add("project.autorun", path, "command at load", "runs as soon as this skill or command is used", cmd.strip())

    def skill(self, folder: str) -> None:
        md = next((os.path.join(folder, n) for n in os.listdir(folder) if n.lower() == "skill.md"), None)
        text = self.read(md) if md else None
        if text is None:
            return
        it = self.add("project.skill", md, os.path.basename(folder), "skill the agent can load", level="info", runs=False,
                      risks=prose_risks(text))
        self.front_matter(md, text, it)
        hashes, n = [], 0
        for d, dirs, files in os.walk(folder):
            dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and x not in PRIVATE_DIRS and x != ".git" and self.inside(os.path.join(d, x)))
            for name in sorted(files):
                f, n = os.path.join(d, name), n + 1
                if n > 2000:
                    self.note("medium", "project.coverage", self.rel(folder), "skill has more than 2000 files; the rest were not checked")
                    it.print.append(hashes)
                    return
                if PRIVATE.match(name) or not self.inside(f):
                    continue
                try:
                    with open(f, "rb") as fh:
                        head = fh.read(8)
                        digest = hashlib.sha256(head)
                        for chunk in iter(lambda: fh.read(1 << 20), b""):
                            digest.update(chunk)
                except OSError:
                    continue
                hashes.append([self.rel(f), digest.hexdigest()])
                kind = next((k for magic, k in _MAGIC if head.startswith(magic)), None)
                if kind and not name.lower().endswith(_OFFICE):
                    it.risks.append(("low" if kind == "archive" else "medium", f"contains a {kind} that cannot be read as text: {self.rel(f)}", ""))
                elif name.lower().endswith((".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl")):
                    body = self.read(f) or ""
                    # Only used if the agent runs it, so one step below an automatic command.
                    it.risks += [(_down(s) if "decoded" not in m else s, m, x) for s, m, x in command_risks(body, self.rel(f))]
        it.print.append(hashes)

    # ---- walking

    def file(self, path: str) -> None:
        name = os.path.basename(path)
        low = name.lower()
        parts = self.rel(path).lower().split("/")
        parent = parts[-2] if len(parts) > 1 else ""
        agent = bool(_AGENT_DIRS.intersection(parts[:-1]))
        if low == "package.json":
            d = self.json_file(path)
            if d:
                self.package_json(path, d)
        elif low in ("tasks.json", "settings.json", "mcp.json") and (parent == ".vscode" or self.home and parts[-3:-1] == ["code", "user"]):
            d = self.json_file(path)
            if d:
                self.vscode(path, d if low == "tasks.json" else None, d if low == "settings.json" else None)
                if low == "mcp.json":
                    self.servers(path, d.get("servers"))
                    self.servers(path, d.get("mcpServers"))
        elif low.endswith(".code-workspace"):
            d = self.json_file(path)
            if d:
                self.vscode(path, d.get("tasks"), d.get("settings"))
        elif low in ("devcontainer.json", ".devcontainer.json"):
            d = self.json_file(path)
            if d:
                self.devcontainer(path, d)
        elif low == ".claude.json" and self.home:
            d = self.json_file(path, STATE_CAP) or {}
            self.servers(path, d.get("mcpServers"))
            for p in (d.get("projects") or {}).values() if isinstance(d.get("projects"), dict) else ():
                self.servers(path, p.get("mcpServers") if isinstance(p, dict) else None)
        elif low in (".mcp.json", "opencode.json", "opencode.jsonc", "gemini-extension.json") or low in _SETTINGS and agent \
                or low == "hooks.json" and parent == "hooks" or low == "plugin.json" and parent in (".claude-plugin", ".codex-plugin", ".cursor-plugin") \
                or low.endswith(".json") and parts[-3:-1] == [".github", "hooks"] or low.endswith(".json") and parts[-3:-1] == [".copilot", "hooks"]:
            d = self.json_file(path)
            if d:
                self.settings(path, d)
        elif low == "config.toml" and parent == ".codex":
            self.toml_file(path)
        elif low in (".aider.conf.yml", ".aider.conf.yaml") or ".continue" in parts and low.endswith((".yaml", ".yml")):
            self.line_file(path, self.read(path) or "")
        elif low == ".envrc":
            text = self.read(path)
            if text and text.strip():
                self.add("project.autorun", path, "direnv", "runs when you enter the folder in a terminal, once you allowed it with direnv", text)
        elif low == ".gitmodules":
            self.git_config(path)
        elif low in ("conftest.py", "sitecustomize.py", "usercustomize.py", "setup.py"):
            text = self.read(path)          # ordinary in many projects, so only a dangerous one is listed
            risks = [r for r in command_risks(text or "") if r[0] == "high"]
            if risks:
                self.add("project.autorun", path, name, "Python or pytest runs this file by itself", level="medium", risks=risks, bound=text)
        elif low.endswith((".ts", ".js", ".mjs", ".cjs")) and parent in ("plugin", "plugins", "tool", "tools") \
                and (".opencode" in parts or "opencode" in parts):
            it = self.add("project.plugin", path, name, "plugin code that OpenCode loads at start-up", level="medium")
            self.follow(it, path)
            it.risks = [r for r in it.risks if r[0] != "low"]
        elif low in _RULE_FILES or agent and _RULE_DIRS.intersection(parts[:-1]) and low.endswith((".md", ".mdc", ".txt", ".toml")):
            if low != "skill.md" and not (parent == "workflows" and ".github" in parts):
                self.rules_file(path)

    def walk(self, top: str) -> None:
        for d, dirs, files in os.walk(top):
            if self.files > MAX_FILES or time.monotonic() > self.deadline:
                if not self.stopped:
                    self.note("medium", "project.coverage", self.rel(d), f"stopped after {self.files} files; the rest of the folder was not checked")
                self.stopped = True
                return
            lower = {f.lower() for f in files}
            if ".git" in dirs or ".git" in files:
                self.git_dir(os.path.join(d, ".git"))
            if "HEAD" in files and {"objects", "refs"} <= set(dirs):
                self.add("project.git", os.path.join(d, "HEAD"), "bare repository", "a git repository stored as an ordinary folder; git may use its "
                         "settings when a command runs in there", level="medium", runs=False)
                self.git_dir(d)
                dirs[:] = []
                continue
            keep = []
            for x in sorted(dirs):
                p = os.path.join(d, x)
                if x in SKIP_DIRS:
                    self.skipped[x] = self.skipped.get(x, 0) + 1
                elif x == ".git" or x in PRIVATE_DIRS:
                    continue
                elif _linked(p):
                    if not self.inside(p) and (x.lower() in _AGENT_DIRS or x.lower() in ("skills", ".vscode", ".devcontainer")
                                               or _AGENT_DIRS.intersection(self.rel(p).lower().split("/"))):
                        self.note("medium", "project.link", self.rel(p), "is a link to a folder outside the project; not followed", os.path.realpath(p))
                else:
                    keep.append(x)
            dirs[:] = keep
            if "skill.md" in lower:
                self.skill(d)
            for f in sorted(files):
                self.files += 1
                self.file(os.path.join(d, f))

    def run(self) -> Scan:
        if self.home:
            for rel in HOME_FILES + tuple(f"{v}/{n}" for v in HOME_VSCODE for n in ("settings.json", "tasks.json", "mcp.json")):
                p = os.path.join(self.root, *rel.split("/"))
                if os.path.isfile(p):
                    self.git_config(p) if rel in (".gitconfig", ".config/git/config") else self.file(p)
            for rel in HOME_DIRS:
                p = os.path.join(self.root, *rel.split("/"))
                if os.path.isdir(p):
                    self.walk(p)
        else:
            pkg = os.path.join(self.root, "package.json")
            if os.path.isfile(pkg) and self.inside(pkg):
                try:
                    d, _ = parse_jsonc(self.read(pkg, quiet=True) or "{}")
                    s = d.get("scripts") if isinstance(d, dict) else None
                    self.scripts = {k: v for k, v in s.items() if isinstance(v, str)} if isinstance(s, dict) else {}
                except ValueError:
                    pass                                             # reported when the file itself is scanned
            self.walk(self.root)
        if self.skipped:
            self.note("info", "project.coverage", self.root, "not looked inside (downloaded packages and caches): "
                      + ", ".join(f"{k} x{v}" for k, v in sorted(self.skipped.items())))
        return self.out


def _linked(path: str) -> bool:
    """A symlink or a Windows junction (os.path.isjunction needs Python 3.12)."""
    try:
        st = os.lstat(path)
    except OSError:
        return True
    return os.path.islink(path) or getattr(st, "st_reparse_tag", 0) == 0xA0000003


def scan(root: str, home: bool = False) -> Scan:
    """Read-only inventory of one project folder, or of a home folder's tool settings."""
    return _Scanner(root, home).run()


# ---------------------------------------------------------------- approval record and verdict

def _down(sev: str) -> str:
    return SEVERITIES[min(SEVERITIES.index(sev) + 1, len(SEVERITIES) - 1)]


def _worse(a: str, b: str) -> str:
    return min(a, b, key=SEVERITIES.index)


def judge(sc: Scan, approved: dict | None) -> list[Finding]:
    """Findings for a scan. approved maps item keys to digests; None means nothing was ever approved here."""
    out = list(sc.findings)
    same = 0
    for key, it in sc.keyed().items():
        target = f"{it.source} > {it.name}"
        known = None if approved is None else approved.get(key)
        ok = known == it.digest()
        if ok:
            same += 1
        elif approved is not None:
            check, what = ("project.changed", "changed since you approved it") if known else ("project.new", "was not there when you approved this folder")
            floor = "medium" if it.runs or it.check in ("project.skill", "project.approval", "project.redirect") else "low"
            out.append(Finding(_worse(it.level, floor), check, target, f"{what}: {it.message}", mask(it.shown) if it.shown else ""))
        elif it.level != "info":
            out.append(Finding(it.level, it.check, target, it.message, mask(it.shown) if it.shown else ""))
        for sev, msg, excerpt in it.risks:
            sev = _down(sev) if ok else sev
            if sev != "info":
                out.append(Finding(sev, it.check, target, msg + (" (you approved this exact version)" if ok else ""), mask(excerpt) if excerpt else ""))
    auto = sum(it.runs for it in sc.items)
    text = sum(it.check in ("project.skill", "project.instructions") and not it.runs for it in sc.items)
    out.append(Finding("info", "project.summary", sc.root, f"{auto} thing(s) here can run by themselves, {text} instruction or skill file(s); "
                       + (f"{same} of {len(sc.items)} entries match what you approved" if approved is not None
                          else "nothing approved yet (review, then use --approve)")))
    return out


def baseline_path() -> str:
    return os.environ.get("LLMGUARD_PROJECTS_FILE") or os.path.join(os.path.expanduser("~"), ".llmguard", "projects.json")


def _root_key(root: str, home: bool) -> str:
    return ("home:" if home else "") + os.path.normcase(os.path.realpath(root))


def load_baseline() -> dict:
    """The whole record. Raises ValueError when it exists but is damaged, so damage never reads as "new folder"."""
    try:
        with open(baseline_path(), encoding="utf-8") as fh:
            d = json.load(fh)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        raise ValueError(f"cannot read the approval record {baseline_path()}: {e}") from None
    if not isinstance(d, dict) or not all(isinstance(v, dict) and isinstance(v.get("items"), dict) for v in d.values()):
        raise ValueError(f"the approval record {baseline_path()} is damaged; move it away to start again")
    return d


def save_baseline(root: str, home: bool, sc: Scan) -> None:
    d = load_baseline()
    d[_root_key(root, home)] = {"approved": time.strftime("%Y-%m-%dT%H:%M:%S"),
                                "items": {k: it.digest() for k, it in sc.keyed().items()}}
    path = baseline_path()
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="moat project", description="List everything in a project that a coding tool, editor or git can run by "
                                 "itself, and flag what is dangerous. Reads files only; runs nothing.")
    ap.add_argument("paths", nargs="*", help="project folders (default: the current folder)")
    ap.add_argument("--home", action="store_true", help="check your own tool settings in your home folder instead")
    ap.add_argument("--approve", action="store_true", help="remember the current contents, so later scans report only what is new or changed")
    ap.add_argument("--accept-risk", action="store_true", help="with --approve: also approve a folder that has high findings")
    ap.add_argument("--list", action="store_true", help="also print every entry found, approved or not")
    ap.add_argument("--json", action="store_true", help="print findings as JSON")
    ap.add_argument("--min", choices=SEVERITIES, default="info", help="hide findings below this severity")
    ap.add_argument("--fail-on", choices=("high", "medium"), default="high", help="exit non-zero at or above this")
    a = ap.parse_args(argv)
    if a.accept_risk and not a.approve:
        ap.error("--accept-risk only works with --approve")
    roots = a.paths or [os.path.expanduser("~") if a.home else os.getcwd()]
    for r in roots:
        if not os.path.isdir(r):
            print(f"error: not a folder: {r}", file=sys.stderr)
            return 4
    findings: list[Finding] = []
    try:
        base = load_baseline()
        for r in roots:
            sc = scan(r, a.home)
            prior = base.get(_root_key(r, a.home))
            got = judge(sc, prior["items"] if prior else None)
            if a.list and not a.json:
                print(f"Everything found in {sc.root}:")
                for it in sc.items:
                    print(f"  {'runs ' if it.runs else 'reads'} {_plain(it.source)} > {_plain(it.name)}" + (f": {_plain(mask(it.shown))}" if it.shown else ""))
                print()
            if a.approve:
                if any(f.severity == "high" for f in got) and not a.accept_risk:
                    print(f"not approved: {sc.root} has high findings. Read them first; --accept-risk approves anyway.", file=sys.stderr)
                else:
                    save_baseline(r, a.home, sc)
                    print(f"approved: {len(sc.items)} entries in {sc.root}", file=sys.stderr)
            findings += got
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 4
    findings.sort(key=lambda f: SEVERITIES.index(f.severity))
    shown = [f for f in findings if SEVERITIES.index(f.severity) <= SEVERITIES.index(a.min)]
    print(to_json(shown) if a.json else render_text(shown))
    if any(f.severity == "high" for f in findings):
        return 2
    return 1 if a.fail_on == "medium" and any(f.severity == "medium" for f in findings) else 0


def _plain(s: str) -> str:
    return re.sub(r"[^\x20-\x7e\u00a0-\u024f]", "?", s.replace("\n", " "))


if __name__ == "__main__":
    sys.exit(main())
