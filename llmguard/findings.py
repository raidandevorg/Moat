"""
Category: library module (shared data model + reporting).

Purpose: Defines the Finding record every check in llmguard emits, and turns a list of
findings into a human-readable report or JSON. Keeping one shape means the CLI can sort,
filter and pick an exit code without knowing which check produced what.

Where it fits: imported by template_scan.py, config_audit.py and __main__.py. Calls nothing
outside the standard library.

Main entry points:
- Finding: dataclass(severity, check, target, message, detail).
- SEVERITIES: ordered tuple, most severe first.
- render_text(findings) -> str: grouped, colour-free report.
- to_json(findings) -> str.
- worst(findings) -> str | None: highest severity present.

Reads/writes: nothing.

Rules and invariants: severity must be one of SEVERITIES; anything else raises ValueError at
construction so typos never silently drop a finding from the exit-code logic.

Tests: tests/test_llmguard.py exercises it indirectly through every scan.

Gotchas: detail can hold untrusted text pulled out of model files; render_text escapes
control characters so a hostile template cannot rewrite your terminal.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field

SEVERITIES = ("high", "medium", "low", "info")


@dataclass
class Finding:
    severity: str
    check: str
    target: str
    message: str
    detail: str = field(default="")

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity {self.severity!r}")


def _safe(text: str) -> str:
    # Show control / invisible characters as escapes instead of letting them act on the terminal.
    out = []
    for ch in text:
        cp = ord(ch)
        if ch in "\n\t" or (32 <= cp < 127):
            out.append(ch)
        elif cp < 32 or cp == 127 or 0x200B <= cp <= 0x200F or 0x202A <= cp <= 0x202E \
                or 0x2066 <= cp <= 0x2069 or 0xE0000 <= cp <= 0xE007F or cp == 0xFEFF:
            out.append(f"\\u{{{cp:04x}}}")
        else:
            out.append(ch)
    return "".join(out)


def worst(findings: list[Finding]) -> str | None:
    for sev in SEVERITIES:
        if any(f.severity == sev for f in findings):
            return sev
    return None


def render_text(findings: list[Finding]) -> str:
    if not findings:
        return "No findings."
    lines = []
    order = {s: i for i, s in enumerate(SEVERITIES)}
    for f in sorted(findings, key=lambda f: (order[f.severity], f.check, f.target)):
        lines.append(f"[{f.severity.upper():6}] {f.check}: {_safe(f.message)}")
        lines.append(f"         target: {_safe(f.target)}")
        if f.detail:
            for dl in _safe(f.detail).splitlines()[:40]:
                lines.append(f"         | {dl}")
    counts = ", ".join(f"{sum(f.severity == s for f in findings)} {s}" for s in SEVERITIES)
    lines.append("")
    lines.append(f"Summary: {counts}")
    return "\n".join(lines)


def to_json(findings: list[Finding]) -> str:
    return json.dumps([asdict(f) for f in findings], indent=2, ensure_ascii=True)
