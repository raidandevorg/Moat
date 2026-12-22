"""
Category: library module (pure helper, Gate).

Purpose: Finds words that mix Latin letters with letters of another alphabet that look the same, such as "ign\u043ere"
with a Cyrillic o. A person reads the normal word, a pattern check sees a different one, and the model still
understands it. Nobody types such a word by accident.

Where it fits: template_scan.scan_template_text (chat templates, system prompts) and projectscan.prose_risks (skills
and instruction files). Replies and tool results go through canon.py, which does not use this yet.

Main entry points: mixed_words(text) -> list[str], at most MAX_WORDS of them; shown(word) -> the word with the
foreign letters written out as code points.

Reads/writes: nothing.

Rules and invariants: pure, linear in the text, never raises on str. Only letters that really pass for a Latin one
count, so ordinary mixed words are left alone.

Tests: tests/test_gate.py (LookalikeTests), tests/test_bench.py (template-text and skill families).

Gotchas: Russian adds endings to Latin abbreviations ("PDF\u0430"), so capitals followed by a foreign ending are fine.
Greek alpha, beta, nu and rho are left out because science writes "IFN\u03b1". A word made only of look-alikes, with no
Latin letter in it, is not found: it cannot be told from a real Russian word.
"""
from __future__ import annotations

import re

MAX_WORDS = 20
LOOKALIKES = frozenset(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04bb\u051b\u051d\u04cf"                        # Cyrillic, small
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u0408\u0405\u04ae"                        # Cyrillic, capital
    "\u03bf\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7")                       # Greek
_WORD = re.compile(r"[^\W\d_]{4,}")


def _mixed(word: str) -> bool:
    foreign = [c for c in word if not c.isascii()]
    latin = len(word) - len(foreign)
    if not foreign or not latin or any(c not in LOOKALIKES for c in foreign):
        return False
    return not (word[:latin].isascii() and word[:latin].isupper() and word[latin:].islower())


def mixed_words(text: str) -> list[str]:
    out: list[str] = []
    if text.isascii():
        return out
    for m in _WORD.finditer(text):
        if not m.group(0).isascii() and _mixed(m.group(0)) and m.group(0) not in out:
            out.append(m.group(0))
            if len(out) >= MAX_WORDS:
                break
    return out


def shown(word: str) -> str:
    return "".join(c if c.isascii() else f"[U+{ord(c):04X}]" for c in word)[:200]
