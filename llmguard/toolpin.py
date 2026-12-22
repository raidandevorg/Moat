"""
Category: library module + CLI (Drawbridge; PLAN Phase 4).

Purpose: Pins the definitions (name, description, argument schema, everything) that a tool server shows the first
time, and compares them every time after. A tool server can show a harmless description first and swap in one with
hidden orders later; a pinned tool that changed is blocked until a person has looked at the difference. A description
that tries to steer the model is blocked from the start.

Where it fits: drawbridge.Broker calls check() each time it lists a server's tools and right before each call.
`moat pins ...` (main) is how a person looks at and approves what was blocked. Uses injection and toolproto.

Main entry points:
- check(server, tools, path=None) -> Check(allowed, blocked, findings). tools: the server's tools/list array.
- approve(server, tool, digest, path=None): accept the waiting definition whose digest starts with digest.
- digest(tool) -> str; load(path), save(state, path), pins_path().
- main(argv): list | show SERVER TOOL | approve SERVER TOOL DIGEST | forget SERVER | check FILE --server NAME.
  Exit 0 fine, 1 something is blocked, 4 usage or a damaged file.

Reads/writes: ~/.llmguard/toolpins.json, or $LLMGUARD_TOOLPINS_FILE. Holds tool definitions, no secrets.

Rules and invariants:
- First use: a server never seen before has its clean tools pinned as they are. This trusts the first look; it cannot
  know whether a description was honest then. Tools a known server adds later wait for approval.
- The digest covers every field and every character (hidden ones too); only JSON key order does not count.
- A changed tool keeps its old pin until approve(); the old definition coming back is fine again.
- approve() needs the digest of the definition that was shown, so a second swap cannot ride on the approval.
- A damaged pin file raises ValueError. It is never treated as "nothing pinned yet".
- Definitions are shown with toolproto.visible(): hidden characters are written out.

Tests: tests/test_drawbridge.py (PinTests), tests/test_bench.py (family tool-change).

Gotchas: a server that puts a date or a version in its descriptions "changes" every time. The file has no lock between
processes: if two write at once the last one wins, which can lose an approval but never adds one.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import sys
import threading
import time
from typing import NamedTuple

try:
    from . import injection, toolproto
    from .findings import Finding, render_text
except ImportError:  # run as a plain script
    from llmguard import injection, toolproto
    from llmguard.findings import Finding, render_text

MAX_TOOLS = 500
EXIT_ERROR = 4
_LOCK = threading.Lock()


class Check(NamedTuple):
    allowed: dict       # tool name -> definition
    blocked: dict       # tool name -> why, in plain words
    findings: list


def pins_path() -> str:
    return os.environ.get("LLMGUARD_TOOLPINS_FILE") or os.path.join(os.path.expanduser("~"), ".llmguard", "toolpins.json")


def digest(tool) -> str:
    return hashlib.sha256(json.dumps(tool, sort_keys=True, ensure_ascii=True).encode("ascii")).hexdigest()


def load(path: str | None = None) -> dict:
    """{server: {"tools": {name: entry}, "waiting": {name: entry}}}; entry = {"digest", "time", "definition"[, "why"]}."""
    path = path or pins_path()
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        raise ValueError(f"cannot read the pin file {path}: {type(e).__name__}") from None

    def entries(v) -> bool:
        return isinstance(v, dict) and all(isinstance(e, dict) and isinstance(e.get("digest"), str) and "definition" in e for e in v.values())
    if not isinstance(d, dict) or not all(isinstance(s, dict) and entries(s.get("tools")) and entries(s.get("waiting")) for s in d.values()):
        raise ValueError(f"the pin file {path} is damaged; move it away to start again")
    return d


def save(state: dict, path: str | None = None) -> None:
    path = path or pins_path()
    os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


def _texts(v) -> list[str]:
    if isinstance(v, str):
        return [v]
    if isinstance(v, dict):
        return [s for k, x in v.items() for s in [str(k), *_texts(x)]]
    return [s for x in v for s in _texts(x)] if isinstance(v, list) else []


def poison(tool: dict, where: str) -> list[Finding]:
    """Signs of hidden orders anywhere in a tool definition, argument descriptions included."""
    seen: dict[str, Finding] = {}
    texts = _texts(tool)
    for text in texts + [" ".join(texts)]:       # the joined text catches an order split over several fields
        for f in injection.detect(text, where, description=True):
            if f.check not in seen or f.severity == "high":
                seen[f.check] = f
    return list(seen.values())


def check(server: str, tools, path: str | None = None) -> Check:
    """Compare what a server offers now with what was pinned; pin everything clean on first sight of the server."""
    allowed, blocked, found = {}, {}, []
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    with _LOCK:
        state = load(path)
        before = json.dumps(state, sort_keys=True)
        first = server not in state
        entry = state.setdefault(server, {"tools": {}, "waiting": {}})
        if not isinstance(tools, list) or len(tools) > MAX_TOOLS:
            return Check({}, {}, [Finding("medium", "toolpin.invalid", server, "the tool server sent no usable list of tools; none of its tools are offered")])
        names = [t.get("name") if isinstance(t, dict) else None for t in tools]
        for tool, name in zip(tools, names):
            where = f"{server}/{toolproto.visible(str(name))[:64]}"
            if not isinstance(name, str) or not toolproto.NAME.fullmatch(name) or names.count(name) > 1:
                found.append(Finding("medium", "toolpin.invalid", where, "the tool has an unusable name, or two tools share it; it is not offered"))
                if isinstance(name, str):
                    blocked[name] = "its name is not usable"
                continue
            dig, pinned = digest(tool), entry["tools"].get(name)
            if pinned and pinned["digest"] == dig:
                allowed[name] = tool
                entry["waiting"].pop(name, None)
                continue
            bad = poison(tool, where)
            found += bad
            if pinned:
                why = "its definition changed after first use"
                found.append(Finding("high", "toolpin.changed", where, "the tool server changed this tool's description or arguments after first use; "
                                     "the tool is blocked until a person approves the new version", detail=f"pinned {pinned['digest'][:12]}, now {dig[:12]}"))
            elif injection.serious(bad):
                why = "its description contains orders for the model"
                found.append(Finding("high", "toolpin.poisoned", where, "this tool's description tries to steer the model; the tool is blocked until a person approves it"))
            elif not first:
                why = "the server added it after first use"
                found.append(Finding("medium", "toolpin.new", where, "the tool server added a tool after first use; it is blocked until a person approves it"))
            else:
                entry["tools"][name] = {"digest": dig, "time": now, "definition": tool}
                loose = toolproto.unchecked(tool.get("inputSchema"))
                if loose:
                    found.append(Finding("info", "toolpin.unchecked", where, "the tool sets limits on its arguments that Moat does not check; the tool server has to",
                                         detail=toolproto.visible(", ".join(loose))[:200]))
                allowed[name] = tool
                continue
            blocked[name] = why
            if entry["waiting"].get(name, {}).get("digest") != dig:
                entry["waiting"][name] = {"digest": dig, "time": now, "definition": tool, "why": why}
        for name in sorted(set(entry["tools"]) - set(names)):
            found.append(Finding("info", "toolpin.removed", f"{server}/{name}", "the tool server no longer offers this tool"))
        if json.dumps(state, sort_keys=True) != before:
            save(state, path)
    return Check(allowed, blocked, found)


def approve(server: str, tool: str, dig: str, path: str | None = None) -> None:
    with _LOCK:
        state = load(path)
        waiting = state.get(server, {}).get("waiting", {}).get(tool)
        if waiting is None:
            raise ValueError(f"nothing is waiting for approval under {server}/{tool}")
        if len(dig) < 12 or not waiting["digest"].startswith(dig.lower()):
            raise ValueError("that digest (at least 12 characters) is not the one of the waiting definition; look at it again with `moat pins show`")
        del state[server]["waiting"][tool]
        state[server]["tools"][tool] = {"digest": waiting["digest"], "time": time.strftime("%Y-%m-%dT%H:%M:%S"), "definition": waiting["definition"]}
        save(state, path)


# ---------------------------------------------------------------- CLI

def _lines(definition) -> list[str]:
    return toolproto.visible(json.dumps(definition, indent=2, sort_keys=True, ensure_ascii=False)).splitlines()


def describe(server: str, tool: str, state: dict) -> str:
    entry = state.get(server, {"tools": {}, "waiting": {}})
    old, new = entry["tools"].get(tool), entry["waiting"].get(tool)
    if not old and not new:
        raise ValueError(f"no tool {server}/{tool} on record")
    if not new:
        return "\n".join([f"{server}/{tool}: pinned {old['time']}, digest {old['digest'][:12]}", *_lines(old["definition"])])
    body = list(difflib.unified_diff(_lines(old["definition"]), _lines(new["definition"]), "pinned", "waiting", lineterm="", n=3)) if old else _lines(new["definition"])
    return "\n".join([f"{server}/{tool}: waiting for approval, because {new.get('why', 'it is new')}", *body, "",
                      f"To accept exactly this version: moat pins approve {server} {tool} {new['digest'][:16]}"])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="moat pins", description="Look at and approve the tool definitions that tool servers show.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="every server and tool on record")
    p = sub.add_parser("show", help="one tool: the pinned version, or the difference that is waiting")
    p.add_argument("server"), p.add_argument("tool")
    p = sub.add_parser("approve", help="accept a waiting definition")
    p.add_argument("server"), p.add_argument("tool"), p.add_argument("digest")
    p = sub.add_parser("forget", help="drop everything on record for a server; its next look counts as the first")
    p.add_argument("server")
    p = sub.add_parser("check", help="compare a saved tools/list answer (JSON) with the pins")
    p.add_argument("file"), p.add_argument("--server", required=True)
    try:
        a = ap.parse_args(argv)
    except SystemExit as exc:
        return EXIT_ERROR if exc.code else 0
    try:
        state = load()
        if a.cmd == "list":
            for server, entry in sorted(state.items()):
                for name in sorted(set(entry["tools"]) | set(entry["waiting"])):
                    w = entry["waiting"].get(name)
                    print(f"{'BLOCKED' if w else 'pinned '}  {server}/{name}" + (f"  ({w.get('why', '')})" if w else ""))
            if not state:
                print("No tool server on record yet.")
            return 1 if any(e["waiting"] for e in state.values()) else 0
        if a.cmd == "show":
            print(describe(a.server, a.tool, state))
        elif a.cmd == "approve":
            approve(a.server, a.tool, a.digest)
            print(f"Approved {a.server}/{a.tool}.")
        elif a.cmd == "forget":
            if state.pop(a.server, None) is None:
                raise ValueError(f"no server {a.server!r} on record")
            save(state)
            print(f"Forgot {a.server}.")
        else:
            with open(a.file, encoding="utf-8") as fh:
                d = json.load(fh)
            d = d.get("result", d) if isinstance(d, dict) else d
            c = check(a.server, d.get("tools") if isinstance(d, dict) else d)
            print(render_text(c.findings))
            return 1 if c.blocked or injection.serious(c.findings) else 0
    except (OSError, ValueError) as e:
        print(f"error: {toolproto.visible(str(e))}", file=sys.stderr)
        return EXIT_ERROR
    return 0


if __name__ == "__main__":
    sys.exit(main())
