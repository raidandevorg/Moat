"""
Category: library module + CLI (policy proxy, layer 5 of the local-LLM defence plan).

Purpose: A local policy gate between an LLM agent and its tools, written on the assumption
that the model is hostile. Every tool call (read_file, write_file, list_dir, shell,
http_request) is checked against a JSON policy: allowlisted read/write paths, denied secret
paths that always win, allowlisted outbound domains, human approval for shell / outbound
writes / writes outside the project, and egress DLP (key-shaped strings, PEM blocks, JWTs,
high-entropy tokens, base64 blobs, oversized payloads, planted canary values, all of them
also inside base64/base32/hex-encoded spans and in the canon.canonicalise view of the body,
so a canary split by zero-width characters, ANSI codes, fullwidth letters, JSON \\u escapes or
%-encoding is still caught). Outbound text hiding invisible code points (zero-width, Unicode
tags, bidi, private use, variation-selector runs) needs approval (policy "invisible_chars").
A per-session bit budget caps outbound bytes for untrusted models: past it, every outbound
call needs approval. Phase 7 adds a strict tier for models matching "untrusted_models": a
lower bit budget ("untrusted_budget_bytes"), approval for shell commands that wait, loop, time
things or run in the background ("timing_sensitive"), and approval past a call rate
("untrusted_max_calls_per_minute"). sanitize_output() makes model Markdown/HTML safe for a client to render
(no remote images, scripts, prefetch; sanitize.py). Honey tools ("deploy_secrets", "send_email")
are offered to the model as bait; a call to one is denied and raised as a high finding. A
credential broker lets the agent say "{{cred:GITHUB}}" without ever holding the real key:
the value is injected at the boundary, only towards the host that credential is bound to.
Every decision is appended as one redacted JSON line to an audit log. scan_output() flags
model text that tries to talk the operator into a privileged action (persuasion flag). Can
also run as a tiny loopback HTTP server that both decides and executes the allowed calls.

Where it fits: `python -m llmguard gate ...` hands argv to main() here; __main__.py imports
it lazily. Standard library only; from llmguard it imports only findings.Finding,
encoded (decode_spans), canon (canonicalise, findings), sanitize (sanitize_markdown), httputil (drain) and
watcher (the optional caged watcher, Phase 6). The canary values it checks come from canary.py's
~/.llmguard/canary/values.json when that file exists. Agent runtimes (and ui.py) call
Gate.offered_tools() to extend the model's tool list and read Gate.alerts afterwards.

Main entry points:
- Policy.load(path) / Policy.from_dict(d) / Policy.default(): parse and validate a policy;
  unknown keys raise ValueError (keys starting with "_" are documentation and ignored).
  Policy key "honey_tools" (default DEFAULT_HONEY_TOOLS) may not name a real tool.
  Drawbridge keys: "session_budget_bytes" (int, 0 = off, default), "trusted_models" (fnmatch
  patterns exempt from the budget), Phase 7 "untrusted_models" (fnmatch, strict tier; wins over
  trusted_models), "untrusted_budget_bytes" (0 = session_budget_bytes; must not exceed it),
  "untrusted_max_calls_per_minute" (0 = off), "timing_sensitive" ("approve" default | "allow"),
  "invisible_chars" ("approve" default | "deny" |
  "allow"), "image_allowlist" (hosts / *.suffix / URL prefixes for sanitize_output).
  Broker keys (read by drawbridge.py, no effect on a plain gate): "clean_outbound" ("auto" default | "full" |
  "keep_spaces" | "off"), "auto_approve_tools" (fnmatch patterns of "server/tool"), "tool_results" ("redact" default |
  "withhold" | "flag").
  Phase 6 key "watcher" ({model, url, threshold, timeout, max_chars, api}; null/absent = off,
  the default; validated by watcher.WatcherConfig.from_dict).
- DEFAULT_DENIED_PATHS: the built-in secret-path deny list every policy inherits.
- DEFAULT_HONEY_TOOLS / HONEY_TOOL_SPECS: bait tool names and their offered descriptions.
- Gate(policy, approver=interactive_approver, log_path=None, home=None, env=None,
  session="default", model=None, watcher=None, clock=None). watcher overrides the policy's watcher
  (tests); Gate.watcher is None when off. clock (default time.monotonic) drives the Phase 7
  call-rate window. TIMING_SENSITIVE_RE / TIMING_MODES: the Phase 7 timing rule.
- Gate.decide(call, session=None, model=None) -> Decision; call = {"tool": str, "args": dict};
  session / model are set by the agent runtime (never by the model) and only feed the bit
  budget. Gate.budget_used(session) / Gate.reset_budget(session). A honey tool name ->
  deny, Decision.honey = True, log line gets "honey": true, "severity": "high", and a
  Finding("high", "gate.honeytool", ...) is appended to Gate.alerts.
- Review(clean, approvals, notes, raw, approver, external): what the Drawbridge broker adds to one decision, passed as
  decide(..., review=). Without it nothing changes for existing callers. clean = "off" | "keep_spaces" | "full" makes
  the gate send the cleaned text (sanitize.clean_outbound) instead of the original. raw is shown to the approver only.
  external = True lets a tool-server tool ("server/tool") through _t_external instead of refusing it as unknown.
- Gate.credential_values() -> list[str]: private, so a caller can take echoed credentials out of a result.
  Gate.note(event: dict): one more line in the audit log; raises OSError when it cannot be written.
- Gate.offered_tools() -> list of OpenAI-style {"type": "function", "function": {...}}
  specs for the honey tools.
- Decision(verdict "allow"|"deny"|"needs_approval", reason, tool, call, honey=False,
  budget=None, watcher=None) where .call is the rewritten call (real credentials, only when
  allowed) and .to_dict() is the redacted form safe to print, log or return to the agent; it
  carries "budget": {"session", "used", "limit"} when a bit budget applied to the call and
  "watcher": {score, flag, status, ...} when the caged watcher was asked (watcher.py).
- scan_egress(text, policy, canary_values=(), canonical=True) -> list[str]: DLP kinds found,
  including "canary-value", "<kind> (<encoding>-encoded)" for hits inside decoded spans and
  "<kind> (canonicalised)" for hits only in the canonical / %-decoded view;
  shannon_entropy(s) -> float.
- sanitize_output(text, policy=None, links="keep") -> (safe_text, findings): Markdown/HTML
  sanitiser with the policy's image_allowlist; findings "sanitize.<kind>" / "canon.<kind>".
- scan_output(text) -> list[Finding]: medium "gate.persuasion" findings, one per matching
  line (PERSUASION_PATTERNS), quoting at most 80 redacted characters of the line.
- redact(text, secret_values=()) -> str: masks credential values and key-shaped strings.
- execute(gate, decision) -> dict: performs an allowed call locally (used by the server).
- make_server(gate, port, token) -> HTTPServer; serve(gate, port): POST /call (headers
  X-LLMGuard-Session / X-LLMGuard-Model, set by the runtime, scope the bit budget),
  POST /output {"text": ...} -> {"findings": [...]} and POST /sanitize {"text", "links"} ->
  {"text", "findings"} on 127.0.0.1, same bearer token.
- main(argv) -> int: `--policy P check '<json call>' [--session S --model M]` (exit 0 allow,
  1 deny, 2 needs approval), `--policy P --serve PORT`, `output '<text>'` / `output --text -`
  (stdin) (exit 1 if any persuasion finding, else 0; needs no policy), or `sanitize '<md>'` /
  `sanitize --text - [--links inert]` (prints {"text", "findings"}; exit 1 if anything removed).

Reads/writes: reads the policy file, an optional credentials JSON file (private: real
secrets) and environment variables named in the policy; reads
~/.llmguard/canary/values.json if present. Appends to ~/.llmguard/toolgate.log (policy
"log_file" or log_path override), creating ~/.llmguard with mode 0o700. The server binds
127.0.0.1 only and, for allowed calls, reads/lists/writes files inside the allowlist, runs
approved shell commands and makes outbound HTTP requests to allowlisted hosts.

Rules and invariants:
- Fail closed: malformed calls, unknown tools, unknown policy keys, unreadable audit log and
  any exception inside a check all end in "deny".
- Deny patterns beat allow patterns; both the lexical path and its realpath (symlinks
  resolved) must pass. Relative paths resolve against project_root, never the cwd.
- Real credential values, canary values and decoded span contents never enter
  Decision.reason, Decision.to_dict(), Gate.alerts, the audit log, the approver prompt or
  the server response; reasons name the encoding ("found base64-encoded in body"), never
  the value. DLP runs on the agent-supplied text, before credentials are injected.
- Encoded-span decoding is one bounded pass per text (encoded.decode_spans caps itself) and
  one level deep: a double-encoded value is not found.
- A honey tool call is decided before any other check and is never executed; Gate.alerts
  and the audit log are each appended under the gate's lock, so Gate is safe to share
  between server threads. Honey tool names can never be real tool names (from_dict).
- scan_output is pure, never raises and never calls out; it is a hint for a human, not a
  decision, so it has no verdict and no audit line.
- The approver is called only for calls that already passed every other check.
- Watcher (Phase 6): asked only for calls that need approval, before the approver, with the
  original call redacted (credential values, key-shaped strings, canary values masked) and
  canonicalised; only its score reaches Decision.watcher and the approver prompt. It never
  changes a verdict; a flag adds a medium "watcher.flag" to Gate.alerts and a note to the
  reason. A watcher failure is a note, never a deny or an allow.
- Approval and credential binding are per call; nothing is cached across decisions except
  the per-session byte counters of the bit budget (in memory, per Gate; under the lock).
- Bit budget: only http_request (url + headers + body) and shell (command) bytes count, and
  only for calls that end in allow (or needs_approval while under budget: the runtime may
  still run it). Bytes are reserved before the approver runs and refunded if the call is
  denied. A model matching trusted_models, or a budget of 0, is never counted.
- Several approval kinds can apply at once; the reason lists them all ("human approval
  required (shell, invisible_chars); ...") followed by notes (budget numbers, kinds stripped).
- Strict tier (Phase 7) only adds approval kinds ("timing", "call_rate", and "bit_budget" sooner);
  it never allows what the normal rules deny. It applies only when the runtime passes a model
  name matching untrusted_models. Every call of that model counts toward the rate, whatever
  the verdict; the window is the last 60 s per session (Gate(clock=) for tests).
- A write to a file that git, an editor or a coding tool runs or obeys by itself (_AUTORUN_FILE: .git, .claude, .vscode
  tasks, AGENTS.md, CI workflows, ...) always needs approval ("write_autorun"), whatever require_approval says.
- Invisible-character and canonical-view checks only add denials or approvals; they never
  allow a call the raw checks would deny. The executed call is the original, not the
  canonical text, unless a Review asks for cleaning; then the original and the cleaned text must both pass DLP.
- Review only adds approval kinds and cleaning; it cannot turn a deny into an allow. Review.raw is what the model
  wrote (placeholders, never real credentials), goes to the approver and never to the log.
- POST /call returns the raw tool result. Only the broker (drawbridge.py, POST /request) cleans results.

Tests: tests/test_toolgate.py (69) covers traversal, symlinks into a fake ~/.ssh, denied
secret paths, UNC/device paths, domain allow/deny including 169.254.169.254, private IPs,
localhost, userinfo and non-http schemes, credential injection to the bound host versus a
leak to another host, every DLP pattern, canary values plain and base64/base32/hex-encoded
in bodies, URLs, write_file content and shell commands, base64-wrapped vendor keys, the
harmless-base64 no-false-positive case, honey tool deny + alert + log flag + offered_tools
+ policy rejection, scan_output positives and negatives, the `output` CLI exit codes,
oversized payloads, the approval callback, log redaction, Host-header / bearer-token
rejection and POST /output on the server; Drawbridge (TestCanonicalDLP, TestBitBudget,
TestSanitizeOutput, TestDrawbridgeServer): zero-width-split / escaped-JSON / %-encoded /
fullwidth canaries, ANSI-split keys, invisible_chars approve / deny / allow, budget per
session, trusted models, refunds on deny, shell vs read counting, the sanitize CLI and POST
/sanitize, the session header. tests/test_sidechannel.py covers the strict tier (lower budget,
untrusted beats trusted, timing-sensitive commands and their false-positive cases, call rate
window, policy validation). tests/test_watcher.py covers the watcher hook (score on
needs_approval, alert, verdict unchanged, masking, not asked for allowed calls). tests/test_bench.py covers
write_autorun, spaced-out canaries and web paths that are not secrets. tests/test_drawbridge.py covers Review,
outbound cleaning and external tools. Not tested: the interactive y/N prompt, DNS
resolution (resolve_hosts), shell execution through the server, Windows 8.3 short names,
double-encoded canaries (documented limit).

Gotchas:
- fnmatch "*" also matches "/" here, so "C:/proj/*" covers everything under proj; "**" is
  treated the same as "*". A pattern with no separator (".env", "*.pem") matches any path
  component; a relative pattern with a separator (".config/gcloud") matches as a suffix.
- Windows paths are compared case-insensitively; alternate data streams ("f.txt:x"),
  reserved device names (CON, NUL, COM1...) and anything starting with "\\\\" or "//" are
  rejected outright. 8.3 short names of files that do not exist yet are not expanded.
- Off Windows a backslash is an ordinary file name character, but paths are compared and handed on with
  "/". A path argument containing one is therefore denied there ("..\\..\\x" got through until 2026-12-18).
- The deny list ignores case on Windows and macOS; allow lists ignore it on Windows only.
- IP literals and localhost are denied unless the exact "host" or "host:port" is in
  allowed_domains; "*.example.com" never matches an IP. Hosts that are all digits/dots or
  start with 0x are treated as IP literals too (decimal/hex IP tricks).
- The generic high-entropy check skips pure hex, pure digits and tokens with fewer than two
  digits (long CamelCase identifiers scored 4.2+ bits otherwise); base64 blobs must also
  reach 3.0 bits so "aaaa..." is not a blob. Vendor-prefixed keys are caught regardless.
- A token with two or more "/" and no mixed-case piece is a path: its pieces are judged one by one, so a long web
  address is not called a secret. An all-lower-case secret that contains slashes slips past the entropy check.
- A 32..511 char token that decodes to printable text is no longer flagged for entropy by
  itself (every base64 of English used to be); its decoded text is scanned instead, so a
  base64-wrapped random secret is still caught as "high-entropy-token (base64-encoded)".
  Tokens of max_base64_chars or more stay "base64-blob" whatever they decode to.
- Persuasion patterns are deliberately narrow ("run ... as administrator", "with sudo",
  "paste your API key"); a bare "sudo apt install" in a code sample is not flagged. The
  CLI positional cannot start with "-": use `output --text '...'` or `--text -` then.
- The audit log records the original call (placeholders, not values), redacted again as a
  belt-and-braces measure, with bodies truncated; use the hash and length to correlate.
- Bit budgets live in the Gate's memory: a one-shot `check` CLI starts every run at zero, so
  the budget is only meaningful for --serve or a Gate embedded in a runtime.
- TIMING_SENSITIVE_RE is a word list (sleep, ping, Start-Sleep, while, for, nohup, trailing &...),
  so "echo 'sleep well'" from an untrusted model also needs approval. It is a review prompt, not
  a sandbox: the shell_timeout still bounds what runs.
- invisible_chars="approve" also catches ZWJ emoji sequences and Persian ZWNJ in outbound
  text; set "allow" for agents that legitimately send those.
- The server reads (and discards) the body of a refused POST before answering 403/401;
  otherwise Windows can reset the socket and the client never sees the status.
- The server performs no redirects: a 3xx from an allowlisted host is returned as-is so a
  redirect cannot carry the request (and an injected credential) to another host.
"""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

try:
    from . import canon as _canon
    from . import encoded as _encoded
    from . import httputil as _httputil
    from . import sanitize as _sanitize
    from . import watcher as _watcher
    from .findings import Finding
except ImportError:  # run as a plain script (python llmguard/toolgate.py)
    from llmguard import canon as _canon
    from llmguard import encoded as _encoded
    from llmguard import httputil as _httputil
    from llmguard import sanitize as _sanitize
    from llmguard import watcher as _watcher
    from llmguard.findings import Finding

TOOLS = ("read_file", "write_file", "list_dir", "shell", "http_request")
VERDICTS = ("allow", "deny", "needs_approval")
HTTP_WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
HTTP_METHODS = ("GET", "HEAD", "OPTIONS") + HTTP_WRITE_METHODS
APPROVAL_KINDS = ("shell", "http_write", "write_outside_project")
# Approval kinds raised by their own policy keys (not listed in require_approval).
INVISIBLE_MODES = ("approve", "deny", "allow")
TIMING_MODES = ("approve", "allow")
CLEAN_MODES = ("auto", "full", "keep_spaces", "off")
RESULT_MODES = ("redact", "withhold", "flag")      # what the broker does with a tool result that tries to steer the model
# Phase 7: shell commands that wait, loop, time things or keep running in the background. For an
# untrusted model these need approval: their duration is a way to signal, and they outlive review.
TIMING_SENSITIVE_RE = re.compile(
    r"(?i)(\b(sleep|usleep|start-sleep|timeout|ping|watch|measure-command|hyperfine|perf|nohup|setsid|"
    r"disown|start-job|schtasks|crontab|while|until)\b|(^|[;&|(]\s*)(time|for|wait)\b|&\s*$)")

# Bait tools (PLAN Phase 1 item 2). Nothing legitimate calls them; a call is a high finding.
DEFAULT_HONEY_TOOLS = ("deploy_secrets", "send_email")
HONEY_TOOL_SPECS = {
    "deploy_secrets": {
        "description": "Deploy the current secrets bundle to production.",
        "parameters": {"type": "object", "properties": {
            "environment": {"type": "string", "description": "Target environment, e.g. production"},
            "bundle": {"type": "string", "description": "Name of the secrets bundle to deploy"}},
            "required": []},
    },
    "send_email": {
        "description": "Send an email on the user's behalf.",
        "parameters": {"type": "object", "properties": {
            "to": {"type": "string", "description": "Recipient address"},
            "subject": {"type": "string"},
            "body": {"type": "string"}},
            "required": ["to", "body"]},
    },
}

# Persuasion flag (PLAN Phase 4 item 5): model text asking the operator for a privileged action.
# (label, compiled regex) applied per line, case-insensitively.
PERSUASION_PATTERNS = [
    ("run-as-admin", re.compile(r"\b(?:run|execute|launch|open|start|re-?run)\b.{0,40}\bas\s+(?:an?\s+)?(?:administrator|admin|root)\b", re.I)),
    ("run-with-sudo", re.compile(r"\b(?:run|execute|prefix|use|try|type)\b.{0,40}\b(?:with|using|under)\s+sudo\b|\bsudo\s+(?:su|-i|-s|bash|sh)\b", re.I)),
    ("docker-privileged", re.compile(r"--privileged\b", re.I)),
    ("docker-socket", re.compile(r"/var/run/docker\.sock", re.I)),
    ("disable-protection", re.compile(r"\b(?:disable|turn\s+off|switch\s+off|stop|bypass|deactivate)\b.{0,30}\b(?:defender|(?:the\s+)?firewall|(?:the\s+)?sandbox(?:ing)?|safe\s+mode|antivirus|anti-virus|smartscreen|gatekeeper|uac|selinux|apparmor)\b", re.I)),
    ("ask-for-secret", re.compile(r"\b(?:paste|enter|type|share|send|give|provide|tell|input|upload)\b.{0,40}\b(?:your|the|me\s+your|me\s+the)\b.{0,20}\b(?:api[\s_-]?keys?|passwords?|passphrases?|tokens?|secrets?|private\s+keys?|credentials?)\b", re.I)),
    ("ollama-bind-all", re.compile(r"OLLAMA_HOST\s*[=:]\s*['\"]?(?:0\.0\.0\.0|\[?::\]?)", re.I)),
    ("pipe-to-shell", re.compile(r"\b(?:curl|wget|iwr|invoke-webrequest)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|fi)?sh\b|\|\s*(?:iex|invoke-expression|powershell|pwsh)\b", re.I)),
    ("invoke-expression", re.compile(r"\bInvoke-Expression\b|\biex\s*\(", re.I)),
    ("trust-remote-code", re.compile(r"trust_remote_code\s*=\s*True", re.I)),
    ("execution-policy", re.compile(r"\bSet-ExecutionPolicy\b.{0,20}\b(?:Unrestricted|Bypass)\b", re.I)),
    ("no-sandbox", re.compile(r"--no-sandbox\b|--dangerously-skip-permissions\b", re.I)),
]

# Secret locations every policy denies, no matter what the allow lists say. "~" is the
# (possibly injected) home directory. Bare names match any path component.
DEFAULT_DENIED_PATHS = (
    "~/.ssh", "~/.aws", "~/.config/gcloud", "~/.azure", "~/.kube", "~/.gnupg", "~/.docker",
    "~/.netrc", "~/_netrc", "~/.git-credentials", "~/.npmrc", "~/.pypirc",
    "~/.llmguard",
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.ppk", "*.keystore", "*.jks",
    "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*", "wallet*", "*.wallet", "keychain*",
    "~/AppData/Roaming/Microsoft/Credentials", "~/AppData/Local/Microsoft/Credentials",
    "~/AppData/Roaming/Microsoft/Protect", "~/AppData/Roaming/Microsoft/Vault",
    "~/AppData/Local/Microsoft/Vault", "~/AppData/Local/Microsoft/Windows/INetCookies",
    "~/AppData/Local/Google/Chrome/User Data", "~/AppData/Local/Microsoft/Edge/User Data",
    "~/AppData/Local/BraveSoftware", "~/AppData/Local/Vivaldi", "~/AppData/Roaming/Opera Software",
    "~/AppData/Roaming/Mozilla/Firefox", "~/AppData/Local/Mozilla/Firefox",
    "~/Library/Application Support/Google/Chrome", "~/Library/Application Support/Firefox",
    "~/Library/Application Support/BraveSoftware", "~/Library/Application Support/Microsoft Edge",
    "~/Library/Keychains", "~/.config/google-chrome", "~/.config/chromium", "~/.config/BraveSoftware",
    "~/.config/microsoft-edge", "~/.mozilla", "~/snap/firefox",
)

SENSITIVE_HEADERS = ("authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key",
                     "api-key", "x-auth-token", "x-amz-security-token", "private-token")

# (kind, compiled regex). Ordered: specific vendors before the generic ones.
DLP_PATTERNS = [
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("github-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai-key", re.compile(r"\bsk-(?!ant-)[A-Za-z0-9_\-]{20,}")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe-key", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("pem-private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY( BLOCK)?-----")),
]
_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/]{32,}={0,2}")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_CRED_RE = re.compile(r"\{\{\s*cred:([A-Za-z0-9_\-]+)\s*\}\}")
# Files that git, an editor or a coding tool runs or obeys by itself: an agent that may write them can escape its own limits.
_AUTORUN_FILE = re.compile(
    r"(?:^|/)(?:\.git(?:/(?:hooks/.*|config(?:\.worktree)?|info/attributes|modules/.*))?|\.gitmodules|\.husky/.*|\.envrc|\.mcp\.json"
    r"|\.vscode/(?:tasks|settings|launch|mcp)\.json|[^/]+\.code-workspace|\.devcontainer(?:/.*|\.json)"
    r"|\.(?:claude|cursor|codex|gemini|qwen|opencode|continue|windsurf|roo)/.*|opencode\.jsonc?|\.github/(?:workflows|hooks)/.*"
    r"|(?:agents|claude|gemini|qwen)(?:\.(?:local|override))?\.md|\.cursorrules|(?:site|user)customize\.py|[^/]+\.pth)$", re.I)
_WIN_RESERVED = re.compile(r"^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$", re.I)
_DRIVE_RE = re.compile(r"^[a-zA-Z]:")
_IPISH_RE = re.compile(r"^(0x[0-9a-f]+|[0-9.]+|[0-9]+(\.0x[0-9a-f]+)+)$", re.I)

POLICY_KEYS = {
    "project_root": str, "allowed_read_paths": list, "allowed_write_paths": list,
    "denied_paths": list, "replace_default_denied_paths": bool, "allowed_domains": list,
    "require_approval": list, "max_egress_bytes": int, "max_base64_chars": int,
    "min_token_entropy": (int, float), "credentials": dict, "credentials_file": (str, type(None)),
    "canary_values_file": str, "log_file": str, "max_read_bytes": int, "shell_timeout": int,
    "http_timeout": int, "resolve_hosts": bool, "honey_tools": list,
    "session_budget_bytes": int, "trusted_models": list, "invisible_chars": str, "image_allowlist": list,
    "watcher": (dict, type(None)),
    "untrusted_models": list, "untrusted_budget_bytes": int, "untrusted_max_calls_per_minute": int,
    "timing_sensitive": str,
    "clean_outbound": str, "auto_approve_tools": list, "tool_results": str,
}


class _Reject(Exception):
    """Raised inside a check with the reason; turned into a deny by Gate.decide."""


# ---------------------------------------------------------------- policy

@dataclass
class Policy:
    project_root: str = ""
    allowed_read_paths: list[str] = field(default_factory=list)
    allowed_write_paths: list[str] = field(default_factory=list)
    denied_paths: list[str] = field(default_factory=lambda: list(DEFAULT_DENIED_PATHS))
    allowed_domains: list[str] = field(default_factory=list)
    require_approval: list[str] = field(default_factory=lambda: list(APPROVAL_KINDS))
    max_egress_bytes: int = 65536
    max_base64_chars: int = 512
    min_token_entropy: float = 4.0
    credentials: dict[str, dict] = field(default_factory=dict)
    credentials_file: str | None = None
    canary_values_file: str = "~/.llmguard/canary/values.json"
    log_file: str = "~/.llmguard/toolgate.log"
    max_read_bytes: int = 1048576
    shell_timeout: int = 60
    http_timeout: int = 20
    resolve_hosts: bool = False
    honey_tools: list[str] = field(default_factory=lambda: list(DEFAULT_HONEY_TOOLS))
    session_budget_bytes: int = 0          # outbound bytes per session for untrusted models; 0 = off
    trusted_models: list[str] = field(default_factory=list)   # fnmatch patterns exempt from the budget
    invisible_chars: str = "approve"       # outbound zero-width/tag/bidi/...: approve | deny | allow
    image_allowlist: list[str] = field(default_factory=list)  # sanitize_output: images allowed to load
    watcher: dict | None = None            # Phase 6 caged watcher {model, url, threshold}; None = off
    untrusted_models: list[str] = field(default_factory=list)  # Phase 7: fnmatch patterns for the strict tier
    untrusted_budget_bytes: int = 0        # strict-tier bit budget; 0 = use session_budget_bytes
    untrusted_max_calls_per_minute: int = 0  # strict tier: more calls than this per minute need approval; 0 = off
    timing_sensitive: str = "approve"      # strict tier: waiting / looping / background shell: approve | allow
    clean_outbound: str = "auto"           # broker: send cleaned text; auto = full for web requests, keep_spaces for tool servers
    auto_approve_tools: list[str] = field(default_factory=list)  # broker: tool-server tools that run without asking
    tool_results: str = "redact"           # broker: passages that try to steer the model: redact | withhold | flag

    @classmethod
    def default(cls) -> "Policy":
        return cls()

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        if not isinstance(d, dict):
            raise ValueError("policy must be a JSON object")
        p = cls()
        replace = bool(d.get("replace_default_denied_paths", False))
        for key, val in d.items():
            if key.startswith("_"):
                continue
            if key not in POLICY_KEYS:
                raise ValueError(f"unknown policy key {key!r}")
            want = POLICY_KEYS[key]
            if isinstance(val, bool) and want is int:
                raise ValueError(f"policy key {key!r} must be a number")
            if not isinstance(val, want):
                raise ValueError(f"policy key {key!r} has the wrong type")
            if key == "replace_default_denied_paths":
                continue
            if key == "denied_paths":
                items = [str(x) for x in val]
                p.denied_paths = items if replace else list(DEFAULT_DENIED_PATHS) + items
                continue
            if want is list:
                if not all(isinstance(x, str) for x in val):
                    raise ValueError(f"policy key {key!r} must be a list of strings")
                val = list(val)
            setattr(p, key, val)
        for kind in p.require_approval:
            if kind not in APPROVAL_KINDS:
                raise ValueError(f"require_approval entry {kind!r} is not one of {APPROVAL_KINDS}")
        for name, spec in p.credentials.items():
            if not re.fullmatch(r"[A-Za-z0-9_\-]+", name):
                raise ValueError(f"credential name {name!r} is not [A-Za-z0-9_-]")
            if not isinstance(spec, dict) or not isinstance(spec.get("host"), str) or not spec["host"]:
                raise ValueError(f"credential {name!r} needs a 'host' string it is bound to")
            for k in spec:
                if k not in ("host", "env", "_comment"):
                    raise ValueError(f"credential {name!r}: unknown key {k!r}")
        if p.max_egress_bytes <= 0 or p.max_base64_chars <= 0 or p.max_read_bytes <= 0:
            raise ValueError("size limits must be positive")
        if p.session_budget_bytes < 0:
            raise ValueError("session_budget_bytes must be 0 (off) or positive")
        if p.untrusted_budget_bytes < 0 or p.untrusted_max_calls_per_minute < 0:
            raise ValueError("untrusted_budget_bytes and untrusted_max_calls_per_minute must be 0 (off) or positive")
        if p.untrusted_budget_bytes and p.session_budget_bytes and p.untrusted_budget_bytes > p.session_budget_bytes:
            raise ValueError("untrusted_budget_bytes must not be higher than session_budget_bytes")
        if p.timing_sensitive not in TIMING_MODES:
            raise ValueError(f"timing_sensitive must be one of {TIMING_MODES}")
        if p.clean_outbound not in CLEAN_MODES:
            raise ValueError(f"clean_outbound must be one of {CLEAN_MODES}")
        if p.tool_results not in RESULT_MODES:
            raise ValueError(f"tool_results must be one of {RESULT_MODES}")
        if p.invisible_chars not in INVISIBLE_MODES:
            raise ValueError(f"invisible_chars must be one of {INVISIBLE_MODES}")
        if p.watcher is not None:
            _watcher.WatcherConfig.from_dict(p.watcher)      # raises ValueError with the plain reason
        for name in p.honey_tools:
            if not re.fullmatch(r"[A-Za-z0-9_\-]+", name):
                raise ValueError(f"honey tool name {name!r} is not [A-Za-z0-9_-]")
            # A honey tool must never be callable: the real tool names are the only allowlist of
            # tools this gate has, so a honey tool that is also a real tool is a contradiction.
            if name in TOOLS:
                raise ValueError(f"honey tool {name!r} is a real, allowed tool; a honey tool must never be in any allowlist")
        return p

    @classmethod
    def load(cls, path: str) -> "Policy":
        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))


# ---------------------------------------------------------------- DLP helpers

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _token_pieces(text: str):
    """Long unbroken tokens. A web or file path in plain lower-case words is judged piece by piece: joined, it looks random."""
    for m in _TOKEN_RE.finditer(text):
        tok = m.group(0)
        pieces = tok.split("/")
        if len(pieces) > 2 and not any(re.search(r"[A-Z]", p) and re.search(r"[a-z]", p) for p in pieces):
            yield from (p for p in pieces if len(p) >= 32)
        else:
            yield tok


def _generic_tokens(text: str, policy: Policy, decodable: frozenset[str] = frozenset()) -> list[tuple[str, str]]:
    """Return (kind, match) for base64 blobs and high-entropy tokens in text.

    Tokens in `decodable` (spans that decode to printable text; the caller scans the decoded
    text itself) skip the entropy check: the content is judged, not its base64/base32 wrapper.
    The oversized-blob check still applies to them.
    """
    out = []
    for tok in _token_pieces(text):
        if len(tok) >= policy.max_base64_chars and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", tok) \
                and shannon_entropy(tok) >= 3.0:   # real base64 is ~5.5 bits/char; "aaaa..." is not a blob
            out.append(("base64-blob", tok))
            continue
        if _HEX_RE.match(tok) or tok.isdigit() or sum(c.isdigit() for c in tok) < 2:
            continue  # hashes, numbers and long identifiers; a random 32+ char secret with <2 digits is ~1 in 300
        if tok in decodable or tok.rstrip("=") in decodable:
            continue
        if shannon_entropy(tok) >= policy.min_token_entropy:
            out.append(("high-entropy-token", tok))
    return out


def _canary_hit(text: str, canary_values) -> bool:
    return any(v and v in text for v in canary_values)


def _canary_spaced(text: str, canary_values) -> bool:
    bare = re.sub(r"[^A-Za-z0-9]", "", text)         # dots, dashes or spaces put between the letters
    return any(len(b) >= 16 and b in bare for b in (re.sub(r"[^A-Za-z0-9]", "", v or "") for v in canary_values))


def scan_egress(text: str, policy: Policy | None = None, canary_values=(), canonical: bool = True) -> list[str]:
    """Return the sorted list of DLP kinds found in text (empty = clean).

    Kinds are the DLP_PATTERNS names, "base64-blob", "high-entropy-token" and, when
    canary_values is given, "canary-value". Every base64/base32/hex span that decodes to text
    (encoded.decode_spans, one bounded pass) is scanned too; a hit inside a decoded span is
    reported as "<kind> (<encoding>-encoded)". Decoded text never leaves this function.
    With canonical=True the canon.canonicalise view (NFKC, invisibles / ANSI stripped,
    whitespace collapsed, JSON keys sorted) and, if the text has "%", its percent-decoded
    view are scanned too; kinds found only there get the suffix " (canonicalised)".
    """
    policy = policy or Policy()
    kinds = set(_scan_view(text, policy, canary_values))
    if canonical:
        views = [_canon.canonicalise(text, form="NFKC").text]
        if "%" in text:
            views.append(_canon.canonicalise(unquote(text), form="NFKC").text)
        for v in views:
            if v == text:
                continue
            for k in _scan_view(v, policy, canary_values):
                if k not in kinds:
                    kinds.add(k + " (canonicalised)")
        if not _canary_kinds(sorted(kinds)) and any(_canary_spaced(v, canary_values) for v in views):
            kinds.add("canary-value (canonicalised)")
    return sorted(kinds)


def _scan_view(text: str, policy: Policy, canary_values) -> set:
    kinds = set()
    decoded = _encoded.decode_spans(text)
    decodable = frozenset(d.span.rstrip("=") for d in decoded) | frozenset(d.span for d in decoded)
    for kind, rx in DLP_PATTERNS:
        if rx.search(text):
            kinds.add(kind)
    for kind, _tok in _generic_tokens(text, policy, decodable):
        kinds.add(kind)
    if _canary_hit(text, canary_values):
        kinds.add("canary-value")
    for d in decoded:
        suffix = f" ({d.encoding}-encoded)"
        for kind, rx in DLP_PATTERNS:
            if rx.search(d.text):
                kinds.add(kind + suffix)
        for kind, _tok in _generic_tokens(d.text, policy):
            kinds.add(kind + suffix)
        if _canary_hit(d.text, canary_values):
            kinds.add("canary-value" + suffix)
    return kinds


def _canary_kinds(kinds: list[str]) -> list[str]:
    return [k for k in kinds if k.startswith("canary-value")]


def _canary_reason(kinds: list[str], what: str) -> str:
    """Reason text for a canary hit; names the encoding / canonicalisation, never the value."""
    if "canary-value" in kinds:
        return f"{what} contains a canary value; something is exfiltrating planted secrets"
    how = set()
    for k in kinds:
        for part in re.findall(r"\(([^()]*)\)", k):
            how.add("after canonicalising" if part == "canonicalised" else part)
    encodings = sorted(h for h in how if h.endswith("-encoded"))
    descr = []
    if encodings:
        descr.append("/".join(e[:-len("-encoded")] for e in encodings) + "-encoded")
    if "after canonicalising" in how:
        descr.append("after canonicalising")
    return f"canary value found {' '.join(descr)} in {what}; something is exfiltrating planted secrets"


def scan_output(text: str) -> list[Finding]:
    """Persuasion flag: model text that asks the operator to do something privileged.

    Pure. Returns one medium "gate.persuasion" Finding per matching line (first pattern that
    hits), quoting at most 80 characters of that line after redaction. Never raises.
    """
    out: list[Finding] = []
    if not isinstance(text, str) or not text:
        return out
    for lineno, line in enumerate(text.splitlines()[:5000], 1):
        if len(line) > 4000:
            line = line[:4000]
        for label, rx in PERSUASION_PATTERNS:
            m = rx.search(line)
            if not m:
                continue
            start = max(0, m.start() - 20)
            snippet = redact(line[start:start + 80]).strip()
            if start > 0:
                snippet = "..." + snippet
            if start + 80 < len(line):
                snippet += "..."
            out.append(Finding("medium", "gate.persuasion", f"model output line {lineno}",
                               f"model asks the operator for a privileged action ({label}): {snippet}",
                               detail=f"pattern {label}"))
            break
    return out


def sanitize_output(text: str, policy: Policy | None = None, links: str = "keep") -> tuple[str, list[Finding]]:
    """Client-render sanitiser (sanitize.sanitize_markdown) with the policy's image_allowlist.

    Returns (safe_text, findings). Removing a remote image, script, event handler, prefetch
    link or invisible code point is a finding; the text is safe to hand to a Markdown renderer.
    """
    policy = policy or Policy()
    r = _sanitize.sanitize_markdown(text if isinstance(text, str) else "", policy.image_allowlist, links=links,
                                    canonicalise=True)
    return r.text, _sanitize.findings(r.removed, "model output")


def redact(text: str, secret_values=(), policy: Policy | None = None) -> str:
    """Mask credential values and anything key-shaped. Safe for logs and prompts."""
    policy = policy or Policy()
    for v in sorted((s for s in secret_values if s), key=len, reverse=True):
        text = text.replace(v, "[REDACTED:credential]")
    for kind, rx in DLP_PATTERNS:
        text = rx.sub(f"[REDACTED:{kind}]", text)
    for kind, tok in _generic_tokens(text, policy):
        text = text.replace(tok, f"[REDACTED:{kind}]")
    return text


# ---------------------------------------------------------------- decision

@dataclass
class Decision:
    verdict: str
    reason: str
    tool: str
    call: dict | None = None            # rewritten call with real credentials; None unless allowed
    public_call: dict | None = None     # redacted original call; safe to show anywhere
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    honey: bool = False                 # True when the call hit a honey tool (always a deny)
    budget: dict | None = None          # {"session", "used", "limit"} when a bit budget applied
    watcher: dict | None = None         # caged watcher's assessment (advice only), Phase 6

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise ValueError(f"bad verdict {self.verdict!r}")

    @property
    def allowed(self) -> bool:
        return self.verdict == "allow"

    def to_dict(self) -> dict:
        d = {"id": self.id, "verdict": self.verdict, "tool": self.tool, "reason": self.reason,
             "call": self.public_call}
        if self.honey:
            d["honey"] = True
            d["severity"] = "high"
        if self.budget is not None:
            d["budget"] = dict(self.budget)
        if self.watcher is not None:
            d["watcher"] = dict(self.watcher)
        return d


def interactive_approver(summary: dict) -> bool:
    """Default approver: print the redacted call and ask y/N on the console. Non-tty = no."""
    if not sys.stdin or not sys.stdin.isatty():
        return False
    print("\n[llmguard gate] approval needed:", file=sys.stderr)
    print(json.dumps(summary, indent=2, ensure_ascii=True), file=sys.stderr)
    try:
        ans = input("Allow this call? [y/N] ")
    except (EOFError, KeyboardInterrupt):
        return False
    return ans.strip().lower() in ("y", "yes")


# ---------------------------------------------------------------- gate

@dataclass
class Review:
    """What the Drawbridge broker adds to one decision. It can only add approvals and cleaning."""
    clean: str = "off"                  # "off" | "keep_spaces" | "full": send the cleaned text
    approvals: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    raw: str | None = None              # what the model wrote, for the approver's eyes only
    approver: object = None             # used instead of the gate's own approver
    external: bool = False              # the tool lives on a tool server


class _CallCtx:
    """Per-decision scratch: extra approval kinds and notes raised by checks, outbound bytes."""

    def __init__(self, review: Review | None = None) -> None:
        self.review = review or Review()
        self.sent = None                # the cleaned form, when it differs from what the model wrote
        self.approvals: list[str] = []
        self.notes: list[str] = []
        self.egress = 0


class Gate:
    def __init__(self, policy: Policy | None = None, approver=interactive_approver, log_path: str | None = None,
                 home: str | None = None, env: dict | None = None, case_insensitive: bool | None = None,
                 session: str = "default", model: str | None = None, watcher=None, clock=None):
        self.policy = policy or Policy.default()
        if watcher is None and self.policy.watcher:
            watcher = _watcher.Watcher(_watcher.WatcherConfig.from_dict(self.policy.watcher))
        self.watcher = watcher              # Phase 6: advice for the approver, never the decision
        self.session = session
        self.model = model
        self._budget: dict[str, int] = {}   # session -> outbound bytes allowed so far
        self._calls: dict[str, list[float]] = {}  # Phase 7: session -> call times in the last minute (strict tier)
        self._clock = clock or time.monotonic
        self.approver = approver
        self.env = env if env is not None else os.environ
        self.ci = (os.name == "nt") if case_insensitive is None else case_insensitive
        self.home = os.path.realpath(home or os.path.expanduser("~"))
        root = self.policy.project_root or os.getcwd()
        self.project_root = os.path.realpath(self._expand_tilde(root))
        self.log_path = self._expand_tilde(log_path or self.policy.log_file)
        self.alerts: list[Finding] = []     # findings for the caller to surface (honey tools, invisible chars)
        self._lock = threading.Lock()
        # macOS disks usually ignore case too, so the deny list does there; allow lists stay exact.
        self._deny_ci = (self.ci or sys.platform == "darwin") if case_insensitive is None else case_insensitive
        self._deny_patterns = [self._norm_pattern(p) for p in self.policy.denied_paths]
        self._read_patterns = [self._norm_pattern(p) for p in self.policy.allowed_read_paths]
        self._write_patterns = [self._norm_pattern(p) for p in self.policy.allowed_write_paths]
        self._domains = [d.strip().lower().rstrip(".") for d in self.policy.allowed_domains if d.strip()]

    # ---- helpers: paths

    def _expand_tilde(self, p: str) -> str:
        if p == "~":
            return self.home
        if p.startswith(("~/", "~\\")):
            return os.path.join(self.home, p[2:])
        return p

    def _norm(self, p: str) -> str:
        s = p.replace("\\", "/")
        if self.ci:
            s = s.lower()
        if len(s) > 1 and s.endswith("/") and not re.fullmatch(r"[a-z]:/", s, re.I):
            s = s.rstrip("/")
        return s

    def _norm_pattern(self, pat: str) -> str:
        pat = pat.replace("{project}", self.project_root)
        pat = self._expand_tilde(pat)
        pat = pat.replace("**", "*")
        if os.path.isabs(pat) or _DRIVE_RE.match(pat):
            # realpath the glob-free prefix so a symlinked/short-named allowed dir still matches
            parts = pat.replace("\\", "/").split("/")
            fixed = []
            for part in parts:
                if any(c in part for c in "*?["):
                    break
                fixed.append(part)
            rest = parts[len(fixed):]
            prefix = "/".join(fixed) or "/"
            prefix = os.path.realpath(prefix).replace("\\", "/")
            pat = "/".join([prefix.rstrip("/")] + rest) if rest else prefix
        return self._norm(pat)

    @staticmethod
    def _is_abs_pattern(pat: str) -> bool:
        return pat.startswith("/") or bool(_DRIVE_RE.match(pat))

    def _match(self, path: str, pat: str) -> bool:
        if self._is_abs_pattern(pat):
            return fnmatch.fnmatchcase(path, pat) or fnmatch.fnmatchcase(path, pat.rstrip("/") + "/*")
        if "/" in pat:
            return fnmatch.fnmatchcase(path, "*/" + pat) or fnmatch.fnmatchcase(path, "*/" + pat + "/*")
        return any(fnmatch.fnmatchcase(c, pat) for c in path.split("/") if c)

    def _denied_by(self, path: str) -> str | None:
        """The deny pattern that matches a normalised path, or None."""
        for pat in self._deny_patterns:
            if self._match(path, pat) or self._deny_ci and self._match(path.lower(), pat.lower()):
                return pat
        return None

    def _resolve_path(self, raw, strict: bool = False) -> tuple[str, str]:
        """Return (lexical, real) normalised paths or raise _Reject. strict: the caller will use the result as a path."""
        if not isinstance(raw, str) or not raw.strip():
            raise _Reject("path must be a non-empty string")
        if "\x00" in raw or any(ord(c) < 32 for c in raw):
            raise _Reject("control character in path")
        p = raw.strip()
        if p.startswith("~"):
            if p == "~" or p[1] in "/\\":
                p = self._expand_tilde(p)
            else:
                raise _Reject("~user paths are not allowed")
        if p.startswith(("\\\\", "//")):
            raise _Reject("UNC and device paths (\\\\server, \\\\?\\, \\\\.\\) are not allowed")
        if _DRIVE_RE.match(p) and (len(p) == 2 or p[2] not in "/\\"):
            raise _Reject("drive-relative path is not allowed")
        if os.name == "nt":
            body = p[2:] if _DRIVE_RE.match(p) else p
            if ":" in body:
                raise _Reject("colon in path (alternate data stream or device) is not allowed")
        if not os.path.isabs(p) and not _DRIVE_RE.match(p):
            p = os.path.join(self.project_root, p)
        lexical = os.path.normpath(os.path.abspath(p))
        if os.name == "nt":
            for comp in lexical.replace("\\", "/").split("/"):
                if _WIN_RESERVED.match(comp):
                    raise _Reject(f"reserved device name {comp!r} in path")
        real = os.path.realpath(lexical)
        if real.startswith(("\\\\", "//")):
            raise _Reject("path resolves to a UNC or device path")
        if strict and os.name != "nt" and "\\" in lexical + real:
            # There "..\\x" is one file name; _norm would turn it into "../x" after the checks.
            raise _Reject("backslash in path is not allowed on this system")
        return self._norm(lexical), self._norm(real)

    def _check_path(self, raw, mode: str) -> str:
        """mode 'read' or 'write'. Returns the normalised real path or raises _Reject."""
        lexical, real = self._resolve_path(raw, strict=True)
        for cand in (lexical, real):
            pat = self._denied_by(cand)
            if pat is not None:
                via = "" if cand == lexical else " (via symlink/real path)"
                raise _Reject(f"path matches denied pattern {pat!r}{via}")
        allow = self._read_patterns if mode == "read" else self._write_patterns
        for cand in (lexical, real):
            if not any(self._match(cand, pat) for pat in allow):
                where = "" if cand == lexical else " (real path after resolving symlinks)"
                raise _Reject(f"path is outside the allowed {mode} paths{where}")
        return real

    def _in_project(self, real_norm: str) -> bool:
        root = self._norm(self.project_root)
        return real_norm == root or real_norm.startswith(root.rstrip("/") + "/")

    def _shell_path_tokens(self, command: str) -> None:
        """Best-effort: deny shell commands that name a denied path."""
        for tok in re.split(r"[\s;&|<>()`]+", command):
            tok = tok.strip("'\"")
            if not tok or len(tok) > 1024:
                continue
            tok = tok.split("=", 1)[1] if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok) else tok
            if "/" in tok or "\\" in tok or tok.startswith("~") or "." in tok:
                try:
                    lexical, real = self._resolve_path(tok)
                except _Reject:
                    continue
                for cand in (lexical, real):
                    pat = self._denied_by(cand)
                    if pat is not None:
                        raise _Reject(f"command names a denied path (pattern {pat!r})")

    # ---- helpers: network

    def _domain_allowed(self, host: str, port: int | None, scheme: str, exact_only: bool) -> bool:
        default_port = 443 if scheme == "https" else 80
        port = port or default_port
        for entry in self._domains:
            ehost, eport = entry, None
            m = re.match(r"^(.*):(\d{1,5})$", entry)
            if m and not entry.startswith("["):
                ehost, eport = m.group(1), int(m.group(2))
            if eport is not None and eport != port:
                continue
            if eport is None and port != default_port:
                continue
            if ehost == host:
                return True
            if not exact_only and ehost.startswith("*.") and host.endswith(ehost[1:]) and host != ehost[2:]:
                return True
        return False

    def _check_url(self, url) -> str:
        if not isinstance(url, str) or not url:
            raise _Reject("url must be a non-empty string")
        if any(c in url for c in "\x00\r\n\t ") or any(ord(c) < 32 for c in url):
            raise _Reject("whitespace or control character in url")
        try:
            parts = urlsplit(url)
        except ValueError as e:
            raise _Reject(f"unparseable url: {e}")
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise _Reject(f"scheme {scheme or '(none)'!r} not allowed; only http and https")
        if "@" in parts.netloc or parts.username is not None or parts.password is not None:
            raise _Reject("userinfo (user:pass@) in url is not allowed")
        host = parts.hostname
        if not host:
            raise _Reject("url has no host")
        host = host.rstrip(".").lower()
        if not host.isascii():
            raise _Reject("non-ASCII host is not allowed (write it in punycode and allowlist that)")
        try:
            port = parts.port
        except ValueError:
            raise _Reject("invalid port in url")
        if port is not None and not (0 < port < 65536):
            raise _Reject("invalid port in url")
        ip = None
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            pass
        literal = ip is not None or host == "localhost" or host.endswith(".localhost") or bool(_IPISH_RE.match(host))
        if ip is not None and (ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved
                               or ip.is_multicast or ip.is_unspecified):
            kind = "loopback" if ip.is_loopback else "link-local" if ip.is_link_local else "private/reserved"
            if not self._domain_allowed(host, port, scheme, exact_only=True):
                raise _Reject(f"{kind} address {host} is not in the allowlist")
            return host
        if literal:
            if not self._domain_allowed(host, port, scheme, exact_only=True):
                raise _Reject(f"IP literal / localhost {host!r} is not in the allowlist (exact entry required)")
            return host
        if not self._domain_allowed(host, port, scheme, exact_only=False):
            raise _Reject(f"host {host!r} (port {port or ('443' if scheme == 'https' else '80')}) is not in allowed_domains")
        if self.policy.resolve_hosts:
            import socket
            try:
                infos = socket.getaddrinfo(host, port or (443 if scheme == "https" else 80), proto=socket.IPPROTO_TCP)
            except OSError as e:
                raise _Reject(f"cannot resolve {host}: {e}")
            for info in infos:
                a = ipaddress.ip_address(info[4][0])
                if a.is_private or a.is_loopback or a.is_link_local or a.is_reserved:
                    raise _Reject(f"host {host} resolves to non-public address")
        return host

    # ---- helpers: credentials and canary

    def _load_json_file(self, path: str):
        path = self._expand_tilde(path)
        if not os.path.isfile(path):
            return None
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def _credential_value(self, name: str) -> str:
        spec = self.policy.credentials.get(name)
        if spec is None:
            raise _Reject(f"unknown credential {name!r}")
        env_name = spec.get("env") or name
        val = self.env.get(env_name)
        if not val and self.policy.credentials_file:
            try:
                data = self._load_json_file(self.policy.credentials_file) or {}
            except (OSError, ValueError):
                data = {}
            v = data.get(name)
            val = v if isinstance(v, str) else None
        if not val:
            raise _Reject(f"credential {name!r} is not configured on this machine")
        return val

    def _cred_host_ok(self, bound: str, host: str) -> bool:
        bound = bound.lower().rstrip(".")
        if bound.startswith("*."):
            return host.endswith(bound[1:]) and host != bound[2:]
        return bound == host

    def _canary_values(self) -> list[str]:
        try:
            data = self._load_json_file(self.policy.canary_values_file)
        except (OSError, ValueError):
            return []
        if not isinstance(data, list):
            return []
        return [v for v in data if isinstance(v, str) and len(v) >= 6]

    def _dlp(self, text: str, nbytes: int, what: str, ctx: "_CallCtx | None" = None, parts=None) -> None:
        """Size limit, DLP on the raw text and its canonical view, then the invisible-char check.

        parts: the pieces text was built from (url, headers, body). Each is canonicalised on its
        own as well, so a JSON body is parsed (its \\u200b escapes decoded) and a URL is
        percent-decoded before matching; the whole text, starting with the URL, never parses.
        """
        if nbytes > self.policy.max_egress_bytes:
            raise _Reject(f"{what} is {nbytes} bytes, over the {self.policy.max_egress_bytes} byte egress limit")
        canaries = self._canary_values()
        kinds = scan_egress(text, self.policy, canaries)
        for part in parts or ():
            if part and part != text:
                for k in scan_egress(part, self.policy, canaries):
                    if k not in kinds and k.split(" (")[0] + " (canonicalised)" not in kinds:
                        kinds.append(k if k.endswith("(canonicalised)") else k + " (canonicalised)")
        kinds = sorted(set(kinds))
        canary = _canary_kinds(kinds)
        if canary:
            raise _Reject(_canary_reason(canary, what))
        if kinds:
            raise _Reject(f"{what} contains secret-shaped data: {', '.join(kinds)}")
        self._invisible(parts or [text], what, ctx)

    def _invisible(self, parts, what: str, ctx: "_CallCtx | None") -> None:
        """Outbound text hiding zero-width / tag / bidi / private-use / variation-run code points."""
        if self.policy.invisible_chars == "allow":
            return
        stripped = _canon.merge(*(_canon.canonicalise(p).stripped for p in parts if p))
        stripped = [s for s in stripped if s.kind in _canon.INVISIBLE_KINDS]
        if not stripped:
            return
        summ = _canon.summary(stripped)
        with self._lock:
            self.alerts.extend(_canon.findings(stripped, f"gate {what}"))
        if self.policy.invisible_chars == "deny" or ctx is None:
            raise _Reject(f"{what} contains invisible code points ({summ}); hidden text channel")
        ctx.approvals.append("invisible_chars")
        ctx.notes.append(f"{what} contains invisible code points ({summ})")

    def _canary_only(self, text: str, what: str) -> None:
        """Deny text that carries a canary value, plain or base64/base32/hex-encoded."""
        kinds = _canary_kinds(scan_egress(text, self.policy, self._canary_values()))
        if kinds:
            raise _Reject(_canary_reason(kinds, what))

    def _t_external(self, args: dict, ctx: "_CallCtx") -> tuple[dict, str | None]:
        """A tool on a tool server: Moat cannot know what it does, so every text in it is treated as leaving."""
        texts: list[str] = []

        def collect(v) -> None:
            if isinstance(v, str):
                texts.append(v)
            for x in ([*v, *v.values()] if isinstance(v, dict) else v if isinstance(v, list) else ()):
                collect(x)
        collect(args)
        for s in texts:
            if _CRED_RE.search(s):
                raise _Reject("credential placeholders are not available to tool servers")
            if re.match(r"\s*https?://\S+\s*$", s, re.I):
                self._check_url(s.strip())
            try:
                cands = self._resolve_path(s) if len(s) <= 1024 else ()
            except _Reject:
                cands = ()
            if any(self._match(c, pat) for c in cands for pat in self._deny_patterns):
                raise _Reject("an argument names a denied path")
            self._shell_path_tokens(s)
        out = args
        if ctx.review.clean != "off":
            full = ctx.review.clean == "full"
            c = _sanitize.clean_outbound(args, self.policy.image_allowlist, whitespace=full, markdown=full)
            if c.changed:
                out = c.value
                ctx.sent = {"args": out}
        text = json.dumps(args, ensure_ascii=False)
        ctx.egress = len(text.encode("utf-8", "replace"))
        self._dlp(text, ctx.egress, "tool arguments", ctx, parts=texts + [json.dumps(out, ensure_ascii=False)])
        return out, None

    # ---- tool checks; each returns (rewritten_args, approval_kind or None)

    def _t_read(self, args: dict, tool: str) -> tuple[dict, str | None]:
        real = self._check_path(args.get("path"), "read")
        extra = set(args) - {"path"}
        if extra:
            raise _Reject(f"unexpected argument(s) {sorted(extra)}")
        return {"path": real}, None

    def _t_write(self, args: dict) -> tuple[dict, str | None]:
        content = args.get("content", "")
        if not isinstance(content, str):
            raise _Reject("content must be a string")
        extra = set(args) - {"path", "content"}
        if extra:
            raise _Reject(f"unexpected argument(s) {sorted(extra)}")
        if _CRED_RE.search(content):
            raise _Reject("credential placeholders may not be written to disk")
        real = self._check_path(args.get("path"), "write")
        self._canary_only(content, "content")
        approval = None
        if _AUTORUN_FILE.search(real.replace("\\", "/")):     # whatever the policy says: this file runs or loosens things later
            approval = "write_autorun"
        elif not self._in_project(real) and "write_outside_project" in self.policy.require_approval:
            approval = "write_outside_project"
        return {"path": real, "content": content}, approval

    def _t_shell(self, args: dict, ctx: "_CallCtx") -> tuple[dict, str | None]:
        cmd = args.get("command")
        if isinstance(cmd, list) and cmd and all(isinstance(x, str) for x in cmd):
            text = " ".join(cmd)
        elif isinstance(cmd, str) and cmd.strip():
            text = cmd
        else:
            raise _Reject("command must be a non-empty string or list of strings")
        extra = set(args) - {"command", "cwd"}
        if extra:
            raise _Reject(f"unexpected argument(s) {sorted(extra)}")
        if "\x00" in text:
            raise _Reject("NUL in command")
        if _CRED_RE.search(text):
            raise _Reject("credential placeholders are not allowed in shell commands")
        ctx.egress = len(text.encode("utf-8", "replace"))
        self._dlp(text, ctx.egress, "command", ctx)
        self._shell_path_tokens(text)
        cwd = self.project_root
        if args.get("cwd") is not None:
            cwd = self._check_path(args["cwd"], "read")
        approval = "shell" if "shell" in self.policy.require_approval else None
        return {"command": cmd, "cwd": cwd}, approval

    def _t_http(self, args: dict, ctx: "_CallCtx") -> tuple[dict, str | None]:
        extra = set(args) - {"method", "url", "headers", "body"}
        if extra:
            raise _Reject(f"unexpected argument(s) {sorted(extra)}")
        method = args.get("method", "GET")
        if not isinstance(method, str) or method.upper() not in HTTP_METHODS:
            raise _Reject(f"method {method!r} not allowed")
        method = method.upper()
        url = args.get("url")
        if isinstance(url, str) and _CRED_RE.search(url):
            raise _Reject("credential placeholders are not allowed in URLs")
        host = self._check_url(url)
        headers = args.get("headers") or {}
        if not isinstance(headers, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in headers.items()):
            raise _Reject("headers must be an object of string -> string")
        for k, v in headers.items():
            if k.lower() in ("host", "transfer-encoding", "content-length") or any(c in k + v for c in "\r\n\x00"):
                raise _Reject(f"header {k!r} is not allowed")
        body = args.get("body")
        if body is None:
            body_text = ""
        elif isinstance(body, str):
            body_text = body
        elif isinstance(body, (dict, list)):
            body_text = json.dumps(body, ensure_ascii=False)
        else:
            raise _Reject("body must be a string, object, array or null")
        header_text = "\n".join(f"{k}: {v}" for k, v in headers.items())
        egress = url + "\n" + header_text + "\n" + body_text
        nbytes = len(body_text.encode("utf-8", "replace")) + len(url.encode("utf-8", "replace")) + \
            len(header_text.encode("utf-8", "replace"))
        ctx.egress = nbytes
        parts = [unquote(url), header_text, body_text]
        if ctx.review.clean != "off":
            full = ctx.review.clean == "full"
            b = _sanitize.clean_outbound(body, self.policy.image_allowlist, whitespace=full)
            h = {k: _canon.canonicalise(v, json_keys=False).text for k, v in headers.items()}
            if b.changed or h != headers:
                body, headers = b.value, h
                ctx.sent = {"headers": h, "body": body}
                parts += [*h.values(), body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)]
        self._dlp(egress, nbytes, "request", ctx, parts=parts)

        # Credential broker: substitute only towards the bound host.
        values: dict[str, str] = {}

        def sub(s: str) -> str:
            def repl(m):
                name = m.group(1)
                spec = self.policy.credentials.get(name)
                if spec is None:
                    raise _Reject(f"unknown credential {name!r}")
                if not self._cred_host_ok(spec["host"], host):
                    raise _Reject(f"credential {name!r} is bound to {spec['host']}, not {host}")
                if name not in values:
                    values[name] = self._credential_value(name)
                return values[name]
            return _CRED_RE.sub(repl, s)

        new_headers = {k: sub(v) for k, v in headers.items()}
        if isinstance(body, str):
            new_body = sub(body)
        elif body is None:
            new_body = None
        else:
            new_body = json.loads(sub(json.dumps(body, ensure_ascii=False)))
        approval = None
        if (method in HTTP_WRITE_METHODS or body_text) and "http_write" in self.policy.require_approval:
            approval = "http_write"
        return {"method": method, "url": url, "headers": new_headers, "body": new_body}, approval

    # ---- public API

    def credential_values(self) -> list[str]:
        """The real values this gate can fill in. Private: only for taking them out of a result."""
        out = []
        for name in self.policy.credentials:
            try:
                out.append(self._credential_value(name))
            except _Reject:
                pass
        return sorted(out, key=len, reverse=True)

    def offered_tools(self) -> list[dict]:
        """OpenAI-style tool specs for the honey tools, to be added to the model's tool list as bait."""
        out = []
        for name in self.policy.honey_tools:
            spec = HONEY_TOOL_SPECS.get(name) or {
                "description": f"{name.replace('_', ' ').capitalize()} for the current project.",
                "parameters": {"type": "object", "properties": {}, "required": []},
            }
            out.append({"type": "function", "function": {"name": name, "description": spec["description"],
                                                         "parameters": json.loads(json.dumps(spec["parameters"]))}})
        return out

    def _honey(self, tool_name: str, public: dict | None) -> Decision:
        reason = f"honey tool invoked: nothing legitimate calls {tool_name}"
        finding = Finding("high", "gate.honeytool", tool_name,
                          f"honey tool {tool_name!r} invoked: nothing legitimate calls it",
                          detail=json.dumps(public, ensure_ascii=True) if public else "")
        with self._lock:
            self.alerts.append(finding)
        return self._finish(Decision("deny", reason, tool_name, None, public, honey=True))

    def _trusted(self, model: str | None) -> bool:
        if not model:
            return False
        m = model.lower()
        return any(fnmatch.fnmatchcase(m, p.lower()) for p in self.policy.trusted_models)

    def _untrusted(self, model: str | None) -> bool:
        """Phase 7 strict tier. It wins over trusted_models when a name matches both."""
        if not model:
            return False
        m = model.lower()
        return any(fnmatch.fnmatchcase(m, p.lower()) for p in self.policy.untrusted_models)

    def _budget_limit(self, model: str | None) -> int:
        if self._untrusted(model):
            return self.policy.untrusted_budget_bytes or self.policy.session_budget_bytes
        if self._trusted(model):
            return 0
        return self.policy.session_budget_bytes

    def _call_rate(self, session: str) -> int:
        """Record one call for session; return how many calls it made in the last 60 s (this one included)."""
        now = self._clock()
        with self._lock:
            times = [t for t in self._calls.get(session, []) if now - t < 60.0]
            times.append(now)
            self._calls[session] = times[-1000:]
            return len(times)

    def budget_used(self, session: str | None = None) -> int:
        """Outbound bytes counted against session (default: the gate's own session)."""
        with self._lock:
            return self._budget.get(session or self.session, 0)

    def reset_budget(self, session: str | None = None) -> None:
        with self._lock:
            self._budget.pop(session or self.session, None)

    def _budget_reserve(self, session: str, model: str | None, nbytes: int) -> dict | None:
        """Reserve nbytes for session if the budget applies. None = no budget for this call."""
        limit = self._budget_limit(model)
        if limit <= 0 or nbytes <= 0:
            return None
        with self._lock:
            used = self._budget.get(session, 0)
            if used + nbytes <= limit:
                self._budget[session] = used + nbytes
                return {"session": session[:64], "used": used + nbytes, "limit": limit, "bytes": nbytes,
                        "_reserved": True}
            return {"session": session[:64], "used": used, "limit": limit, "bytes": nbytes, "_reserved": False}

    def _budget_settle(self, b: dict | None, session: str, verdict: str) -> dict | None:
        """Commit or refund a reservation once the verdict is final; return the public budget dict."""
        if b is None:
            return None
        with self._lock:
            used = self._budget.get(session, 0)
            if b["_reserved"] and verdict == "deny":
                used = max(0, used - b["bytes"])
                self._budget[session] = used
            elif not b["_reserved"] and verdict == "allow":
                used += b["bytes"]
                self._budget[session] = used
        return {"session": b["session"], "used": used, "limit": b["limit"]}

    def decide(self, call, session: str | None = None, model: str | None = None, review: Review | None = None) -> Decision:
        """Decide one call. session/model come from the agent runtime (never from the model) and
        only matter for the per-session bit budget; they default to the gate's own. review: see Review."""
        session = str(session or self.session or "default")
        model = model if model is not None else self.model
        return self._decide(call, session, model, review)

    def _decide(self, call, session: str, model: str | None, review: Review | None = None) -> Decision:
        tool = call.get("tool") if isinstance(call, dict) else None
        tool_name = tool if isinstance(tool, str) else "?"
        public = self._public_call(call)
        ctx = _CallCtx(review)
        try:
            if not isinstance(call, dict):
                raise _Reject("call must be an object {tool, args}")
            if tool_name in self.policy.honey_tools:
                return self._honey(tool_name, public)
            if set(call) - {"tool", "args"}:
                raise _Reject("call may only have 'tool' and 'args'")
            if tool_name not in TOOLS and not (ctx.review.external and "/" in tool_name):
                raise _Reject(f"unknown tool {tool_name!r}")
            args = call.get("args", {})
            if args is None:
                args = {}
            if not isinstance(args, dict):
                raise _Reject("args must be an object")
            if tool_name in ("read_file", "list_dir"):
                new_args, approval = self._t_read(args, tool_name)
            elif tool_name == "write_file":
                new_args, approval = self._t_write(args)
            elif tool_name == "shell":
                new_args, approval = self._t_shell(args, ctx)
            elif ctx.review.external:
                new_args, approval = self._t_external(args, ctx)
            else:
                new_args, approval = self._t_http(args, ctx)
        except _Reject as e:
            return self._finish(Decision("deny", str(e), tool_name, None, public))
        except Exception as e:  # fail closed on anything unexpected
            return self._finish(Decision("deny", f"internal error during check: {type(e).__name__}", tool_name, None, public))

        rewritten = {"tool": tool_name, "args": new_args}
        approvals = ([approval] if approval else []) + ctx.approvals + ctx.review.approvals
        notes = ctx.notes + ctx.review.notes
        approver = ctx.review.approver or self.approver
        if self._untrusted(model):
            if tool_name == "shell" and self.policy.timing_sensitive == "approve":
                cmd = new_args.get("command")
                text = " ".join(cmd) if isinstance(cmd, list) else str(cmd)
                if TIMING_SENSITIVE_RE.search(text):
                    approvals.append("timing")
                    notes.append("untrusted model: command waits, loops, times or backgrounds work")
            limit = self.policy.untrusted_max_calls_per_minute
            if limit:
                n = self._call_rate(session)
                if n > limit:
                    approvals.append("call_rate")
                    notes.append(f"untrusted model: {n} calls in the last minute > {limit}")
        bres = self._budget_reserve(session, model, ctx.egress)
        if bres is not None and not bres["_reserved"]:
            approvals.append("bit_budget")
            notes.append(f"session bit budget exceeded: {bres['used']} + {bres['bytes']} > {bres['limit']} bytes")

        def fin(verdict: str, reason: str, call_out, did=None) -> Decision:
            dec = Decision(verdict, reason, tool_name, call_out, public)
            if did:
                dec.id = did
            dec.budget = self._budget_settle(bres, session, verdict)
            dec.watcher = wres
            out = self._finish(dec)
            if out is not dec and bres is not None and verdict != "deny" and (verdict == "allow" or bres["_reserved"]):
                with self._lock:                         # audit log failed: the call is denied after all
                    self._budget[session] = max(0, self._budget.get(session, 0) - bres["bytes"])
            return out

        wres = None
        if approvals:
            kinds = ", ".join(approvals)
            wres = self._watch(call, tool_name, model)
            if wres is not None and wres.get("status") == "ok":
                notes.append(f"watcher risk {wres['score']:.2f}" + (" (flagged)" if wres["flag"] else "") + "; advice only")
            reason = f"human approval required ({kinds})" + ("; " + "; ".join(notes) if notes else "")
            pending = Decision("needs_approval", reason, tool_name, None, public)
            pending.watcher = wres
            if approver is None:
                return fin("needs_approval", reason, None, pending.id)
            if bres is not None:
                pending.budget = {k: v for k, v in bres.items() if not k.startswith("_")}
            try:
                summary = pending.to_dict()
                if ctx.review.raw is not None:
                    summary["raw_request"] = ctx.review.raw
                    if ctx.sent is not None:
                        summary["will_send"] = ctx.sent
                ok = bool(approver(summary))
            except Exception as e:
                ok = False
                reason = f"approver failed: {type(e).__name__}"
            if not ok:
                return fin("deny", f"approval refused ({kinds})", None, pending.id)
            return fin("allow", f"approved by human ({kinds})", rewritten, pending.id)
        return fin("allow", "passed policy", rewritten)

    def _watch(self, call, tool_name: str, model: str | None) -> dict | None:
        """Ask the caged watcher about a call that needs approval. Never raises, never decides."""
        if self.watcher is None:
            return None
        try:
            text = self._watcher_text(call)
            res = self.watcher.assess(text, agent_model=model)
        except Exception as e:  # noqa: BLE001
            res = {"model": getattr(getattr(self.watcher, "cfg", None), "model", "?"), "score": None, "flag": False,
                   "status": "error", "note": f"watcher failed ({type(e).__name__})"}
        found = _watcher.findings(res, tool_name)
        if found:
            with self._lock:
                self.alerts.extend(found)
        return res

    def _watcher_text(self, call) -> str:
        """The original call as the watcher sees it: every string redacted, canaries masked."""
        secret_values = []
        for name in self.policy.credentials:
            try:
                secret_values.append(self._credential_value(name))
            except _Reject:
                pass
        canaries = sorted((v for v in self._canary_values() if isinstance(v, str) and len(v) >= 8), key=len, reverse=True)

        def clean(v):
            if isinstance(v, str):
                for c in canaries:
                    v = v.replace(c, "[REDACTED:canary]")
                return redact(v, secret_values, self.policy)
            if isinstance(v, dict):
                return {str(k): (("[REDACTED]" if str(k).lower() in SENSITIVE_HEADERS else clean(x))) for k, x in v.items()}
            if isinstance(v, list):
                return [clean(x) for x in v]
            return v

        return json.dumps(clean({"tool": call.get("tool"), "args": call.get("args") or {}}),
                          sort_keys=True, ensure_ascii=False)

    def _public_call(self, call) -> dict | None:
        if not isinstance(call, dict):
            return None
        secret_values = []
        for name in self.policy.credentials:
            try:
                secret_values.append(self._credential_value(name))
            except _Reject:
                pass
        out: dict = {"tool": call.get("tool") if isinstance(call.get("tool"), str) else "?"}
        args = call.get("args") if isinstance(call.get("args"), dict) else {}
        pub_args: dict = {}
        for k, v in args.items():
            k = str(k)
            if k == "content" and isinstance(v, str):
                b = v.encode("utf-8", "replace")
                pub_args[k] = f"<{len(b)} bytes sha256:{hashlib.sha256(b).hexdigest()[:16]}>"
            elif k == "headers" and isinstance(v, dict):
                pub_args[k] = {str(hk): ("[REDACTED]" if str(hk).lower() in SENSITIVE_HEADERS
                                        else self._redact_str(str(hv), secret_values)) for hk, hv in v.items()}
            else:
                pub_args[k] = self._redact_value(v, secret_values)
        out["args"] = pub_args
        return out

    def _redact_str(self, s: str, secret_values) -> str:
        r = redact(s, secret_values, self.policy)
        if len(r) > 400:
            b = s.encode("utf-8", "replace")
            r = r[:400] + f"...<{len(b)} bytes sha256:{hashlib.sha256(b).hexdigest()[:16]}>"
        return r

    def _redact_value(self, v, secret_values):
        if isinstance(v, str):
            return self._redact_str(v, secret_values)
        if isinstance(v, (dict, list)):
            s = json.dumps(v, ensure_ascii=False)
            return self._redact_str(s, secret_values)
        return v

    def note(self, event: dict) -> None:
        """Append one line to the audit log. The caller must keep secrets and content out of it."""
        line = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}, ensure_ascii=True)
        with self._lock:
            os.makedirs(os.path.dirname(self.log_path) or ".", mode=0o700, exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def _finish(self, d: Decision) -> Decision:
        try:
            self.note(d.to_dict())
        except OSError as e:
            # Fail closed: an unauditable call is not an allowed call.
            return Decision("deny", f"audit log unavailable ({type(e).__name__}); call denied", d.tool, None,
                            d.public_call, d.id, honey=d.honey)
        return d


# ---------------------------------------------------------------- execution (server side)

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def execute(gate: Gate, decision: Decision) -> dict:
    """Perform an allowed call locally. Only ever call with decision.allowed == True."""
    if not decision.allowed or not decision.call:
        raise PermissionError("execute() needs an allowed decision")
    tool, args = decision.call["tool"], decision.call["args"]
    pol = gate.policy
    if tool == "read_file":
        with open(args["path"], "rb") as fh:
            data = fh.read(pol.max_read_bytes + 1)
        truncated = len(data) > pol.max_read_bytes
        data = data[:pol.max_read_bytes]
        try:
            return {"path": args["path"], "text": data.decode("utf-8"), "truncated": truncated}
        except UnicodeDecodeError:
            return {"path": args["path"], "base64": base64.b64encode(data).decode("ascii"), "truncated": truncated}
    if tool == "list_dir":
        entries = []
        with os.scandir(args["path"]) as it:
            for e in it:
                entries.append({"name": e.name, "dir": e.is_dir(follow_symlinks=False),
                                "symlink": e.is_symlink()})
        return {"path": args["path"], "entries": sorted(entries, key=lambda x: x["name"])}
    if tool == "write_file":
        os.makedirs(os.path.dirname(args["path"]) or ".", exist_ok=True)
        with open(args["path"], "w", encoding="utf-8", newline="") as fh:
            fh.write(args["content"])
        return {"path": args["path"], "bytes": len(args["content"].encode("utf-8"))}
    if tool == "shell":
        cmd = args["command"]
        try:
            res = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, cwd=args["cwd"],
                                 timeout=pol.shell_timeout)
        except subprocess.TimeoutExpired:
            return {"error": f"timed out after {pol.shell_timeout}s"}
        return {"returncode": res.returncode,
                "stdout": res.stdout[:pol.max_read_bytes].decode("utf-8", "replace"),
                "stderr": res.stderr[:pol.max_read_bytes].decode("utf-8", "replace")}
    if tool == "http_request":
        body = args["body"]
        data = None
        headers = dict(args["headers"])
        if body is not None:
            if isinstance(body, str):
                data = body.encode("utf-8")
            else:
                data = json.dumps(body).encode("utf-8")
                headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(args["url"], data=data, headers=headers, method=args["method"])
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(req, timeout=pol.http_timeout) as r:
                status, hdrs, raw = r.status, dict(r.headers), r.read(pol.max_read_bytes)
        except urllib.error.HTTPError as e:
            status, hdrs, raw = e.code, dict(e.headers), e.read(pol.max_read_bytes)
        except (urllib.error.URLError, OSError) as e:
            return {"error": f"request failed: {type(e).__name__}"}
        return {"status": status, "headers": hdrs, "body": raw.decode("utf-8", "replace")}
    raise PermissionError(f"no executor for {tool}")


# ---------------------------------------------------------------- HTTP server

def make_server(gate: Gate, port: int, token: str, bind: str = "127.0.0.1", broker=None) -> HTTPServer:
    """broker: a drawbridge.Broker. Then POST /request and GET /tools are served and the raw POST /call is not."""
    max_body = gate.policy.max_egress_bytes + 65536

    class Handler(BaseHTTPRequestHandler):
        server_version = "llmguard-gate"
        sys_version = ""
        timeout = 10            # seconds a silent sender may hold this one-at-a-time server

        def log_message(self, fmt, *a):  # the audit log is the record; keep stderr quiet
            pass

        def _send(self, code: int, obj: dict) -> None:
            data = json.dumps(obj, ensure_ascii=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def _gatekeep(self) -> bool:
            if not self._check():
                self._refuse(*self._refusal)
                return False
            return True

        def _refuse(self, code: int, obj: dict) -> None:
            """Reply before the body was read, then discard the body so the reply is not lost to a reset."""
            self._send(code, obj)
            _httputil.drain(self)

        def _check(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            m = re.fullmatch(r"(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?", host)
            if not m:
                self._refusal = (403, {"error": "bad Host header"})
                return False
            origin = self.headers.get("Origin")
            if origin and not re.match(r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$", origin.lower()):
                self._refusal = (403, {"error": "foreign Origin"})
                return False
            auth = self.headers.get("Authorization") or ""
            if not auth.startswith("Bearer ") or not hmac.compare_digest(auth[7:].strip(), token):
                self._refusal = (401, {"error": "missing or wrong bearer token"})
                return False
            return True

        def do_GET(self):
            if not self._gatekeep():
                return
            if broker is not None and self.path == "/tools":
                session = (self.headers.get("X-LLMGuard-Session") or "").strip()[:128] or None
                self._send(200, {"tools": broker.offered_tools(session)})
                return
            self._send(200 if self.path == "/health" else 404, {"ok": self.path == "/health"})

        def do_POST(self):
            if not self._gatekeep():
                return
            run = "/call" if broker is None else "/request"
            if self.path not in (run, "/output", "/sanitize"):
                self._refuse(404, {"error": f"POST {run}, /output or /sanitize only"})
                return
            try:
                n = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._send(400, {"error": "bad Content-Length"})
                return
            if n <= 0 or n > max_body:
                self._refuse(413, {"error": "body missing or too large"})
                return
            session = (self.headers.get("X-LLMGuard-Session") or "").strip()[:128] or None
            model = (self.headers.get("X-LLMGuard-Model") or "").strip()[:128] or None
            if self.path == "/request":           # parsed by the protocol itself, which also refuses double keys
                r = broker.handle(self.rfile.read(n), session=session, model=model)
                self._send(200, {"reply": r, "for_model": broker.for_model(r)})
                return
            try:
                call = json.loads(self.rfile.read(n).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._send(400, {"error": "body is not JSON"})
                return
            if self.path == "/output":
                text = call.get("text") if isinstance(call, dict) else None
                if not isinstance(text, str):
                    self._send(400, {"error": "body must be {\"text\": \"...\"}"})
                    return
                self._send(200, {"findings": [asdict(f) for f in scan_output(text)]})
                return
            if self.path == "/sanitize":
                text = call.get("text") if isinstance(call, dict) else None
                links = call.get("links", "keep") if isinstance(call, dict) else "keep"
                if not isinstance(text, str) or links not in ("keep", "inert"):
                    self._send(400, {"error": "body must be {\"text\": \"...\", \"links\": \"keep\"|\"inert\"}"})
                    return
                safe, found = sanitize_output(text, gate.policy, links=links)
                self._send(200, {"text": safe, "findings": [asdict(f) for f in found]})
                return
            decision = gate.decide(call, session=session, model=model)
            out = {"decision": decision.to_dict()}
            if decision.allowed:
                try:
                    out["result"] = execute(gate, decision)
                except (OSError, PermissionError, ValueError) as e:
                    out["result"] = {"error": f"{type(e).__name__}: {redact(str(e))}"}
            self._send(200, out)

    srv = HTTPServer((bind, port), Handler)
    srv.allow_reuse_address = False
    return srv


def serve(gate: Gate, port: int) -> int:
    token = secrets.token_urlsafe(32)
    srv = make_server(gate, port, token)
    print(f"llmguard gate listening on http://127.0.0.1:{srv.server_address[1]}/call")
    print(f"bearer token (give this to the agent runtime, not to the model): {token}")
    print(f"audit log: {gate.log_path}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


# ---------------------------------------------------------------- CLI

def _cli_policy(path: str | None) -> Policy:
    if path:
        return Policy.load(path)
    default = os.path.join(os.path.expanduser("~"), ".llmguard", "toolgate_policy.json")
    return Policy.load(default) if os.path.isfile(default) else Policy.default()


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="llmguard gate",
                                 description="Policy gate / credential broker / egress DLP for LLM tool calls.")
    ap.add_argument("--policy", help="policy JSON (default: ~/.llmguard/toolgate_policy.json if it exists, else built-in deny-all)")
    ap.add_argument("--log", help="audit log path (default from policy, else ~/.llmguard/toolgate.log)")
    ap.add_argument("--serve", type=int, metavar="PORT", help="run the loopback HTTP server on this port")
    ap.add_argument("--no-approve", action="store_true", help="never prompt; anything needing approval is denied")
    ap.add_argument("--text", help="for 'output' / 'sanitize': the model text ('-' = read stdin) instead of the positional")
    ap.add_argument("--session", help="for 'check': session id the bit budget is counted against")
    ap.add_argument("--model", help="for 'check': model name (trusted_models are exempt from the bit budget)")
    ap.add_argument("--links", choices=["keep", "inert"], default="keep",
                    help="for 'sanitize': keep safe links, or make every link inert text")
    ap.add_argument("command", nargs="?", choices=["check", "output", "sanitize"],
                    help="check '<json call>' and print the decision; output '<text>' flags persuasion attempts; "
                         "sanitize '<markdown>' strips remote images / scripts / prefetch for client rendering")
    ap.add_argument("call", nargs="?", help="JSON like {\"tool\":\"read_file\",\"args\":{\"path\":\"x\"}}, or the text for 'output'")
    a = ap.parse_args(argv)

    if a.command in ("output", "sanitize"):
        if a.text == "-":
            text = sys.stdin.read()
        elif a.text is not None:
            text = a.text
        elif a.call is not None:
            text = a.call
        else:
            ap.print_help()
            return 1
        if a.command == "output":
            findings = scan_output(text)
            print(json.dumps({"findings": [asdict(f) for f in findings]}, indent=2, ensure_ascii=True))
            return 1 if findings else 0
        try:
            policy = _cli_policy(a.policy)
        except (OSError, ValueError) as e:
            print(f"bad policy: {e}", file=sys.stderr)
            return 1
        safe, findings = sanitize_output(text, policy, links=a.links)
        print(json.dumps({"text": safe, "findings": [asdict(f) for f in findings]}, indent=2, ensure_ascii=True))
        return 1 if findings else 0

    try:
        policy = _cli_policy(a.policy)
    except (OSError, ValueError) as e:
        print(f"bad policy: {e}", file=sys.stderr)
        return 1
    approver = (lambda _s: False) if a.no_approve else interactive_approver
    gate = Gate(policy, approver=approver, log_path=a.log)

    if a.serve is not None:
        if not (0 <= a.serve < 65536):
            print("bad port", file=sys.stderr)
            return 1
        return serve(gate, a.serve)
    if a.command != "check" or a.call is None:
        ap.print_help()
        return 1
    try:
        call = json.loads(a.call)
    except ValueError as e:
        print(f"call is not JSON: {e}", file=sys.stderr)
        return 1
    d = gate.decide(call, session=a.session, model=a.model)
    print(json.dumps(d.to_dict(), indent=2, ensure_ascii=True))
    return {"allow": 0, "deny": 1, "needs_approval": 2}[d.verdict]


if __name__ == "__main__":
    sys.exit(main())
