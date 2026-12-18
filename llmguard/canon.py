"""
Category: library module (pure helper, Drawbridge / egress layer; PLAN Phase 4 item 1).

Purpose: Egress canonicaliser. Turns text into one canonical form so a covert channel cannot
hide in how the text is spelled rather than in what it says: strips ANSI / terminal control
sequences, C0/C1 controls, zero-width, Unicode tag, bidi-override, private-use, variation
selector and other format code points; applies NFC (or NFKC); collapses whitespace; sorts JSON
keys and normalises tool-argument order. Returns the canonical text plus a list of what was
stripped, because stripping invisible characters is itself a finding. Also offers a chunk-by-
chunk canonicaliser for NDJSON / SSE / plain-text HTTP streams.

Where it fits: imported by toolgate (every outbound body is canonicalised before DLP; the
canonical view is scanned beside the raw one) and by authproxy (`serve --canonicalise` runs
StreamCanonicaliser over replies). Usable alone. Imports only findings.Finding.

Main entry points:
- canonicalise(text, whitespace=True, json_keys=True, form="NFC") -> Canon(text, stripped).
- canonical_json(obj, whitespace=True, form="NFC") -> Canon: strings canonicalised, keys
  sorted, compact separators, an OpenAI-style "arguments" JSON string re-sorted too.
- canonical_call(call, ...) -> (dict, stripped): a {"tool", "args"} call with sorted args.
- Stripped(kind, count, samples) namedtuple; Canon(text, stripped) namedtuple (.changed).
- KINDS / SUSPICIOUS_KINDS; summary(stripped) -> "zero-width:3, tag:12";
  counts(stripped) -> {kind: count}; merge(*lists) -> list[Stripped].
- findings(stripped, where) -> list[Finding] ("canon.<kind>", one per suspicious kind).
- StreamCanonicaliser(whitespace=False): feed(bytes) -> bytes, flush() -> bytes, .counts.

Reads/writes: nothing.

Rules and invariants:
- Pure and never raises on str input (non-str is coerced with str()). Bounded work: linear in
  the input; JSON is parsed only when the text starts with "{" or "[".
- Content never leaves in `stripped`: samples are code point names ("U+200B"), never text.
- Kinds: ansi, control, zero-width, bidi, tag, private-use, variation-selector (a lone one
  after a character, as in emoji), variation-run (2+ in a row: the emoji-smuggling channel),
  format (other Cf), surrogate, joiner (one ZWJ / ZWNJ where Arabic or Indic writing or an emoji needs it, and real
  flag emoji tags: stripped too, but only a low finding), unicode-space (exotic spaces folded to " "), compatibility
  (NFKC changed a character), whitespace (runs collapsed). The last three are not suspicious.
- Stream mode only rewrites a line when something was stripped; untouched lines are passed
  through byte for byte, and JSON lines keep their key order (no sorting in stream mode).

Tests: tests/test_canon.py (every kind, NFC/NFKC, whitespace, JSON key sort and nested
"arguments", canonical_call, findings severities, never-raises fuzz, stream mode across chunk
boundaries for NDJSON, SSE, escaped \\u200b in JSON, plain text and split UTF-8).
Joiners: tests/test_bench.py. Not tested: Unicode versions newer than the running Python's unicodedata.

Gotchas:
- Whitespace collapsing destroys code indentation: authproxy uses whitespace=False; only DLP
  views (toolgate) collapse.
- In stream mode an ANSI sequence split across two JSON tokens loses its ESC (stripped as a
  control) but the tail ("[31m") stays as visible text. Harmless, but not pretty.
- JSON duplicate keys collapse to the last one in the canonical view; toolgate therefore
  scans the raw text as well as the canonical one.
"""
from __future__ import annotations

import json
import re
import unicodedata
from typing import NamedTuple

try:
    from .findings import Finding
except ImportError:  # run as a plain script
    from llmguard.findings import Finding

KINDS = ("ansi", "control", "zero-width", "bidi", "tag", "private-use", "variation-selector",
         "variation-run", "format", "surrogate", "joiner", "unicode-space", "compatibility", "whitespace")
SUSPICIOUS_KINDS = frozenset({"joiner", "ansi", "control", "zero-width", "bidi", "tag", "private-use",
                              "variation-run", "format", "surrogate"})
# The kinds that are invisible code points hidden inside otherwise normal text.
INVISIBLE_KINDS = frozenset({"zero-width", "joiner", "bidi", "tag", "private-use", "variation-run", "format"})

_SEVERITY = {"tag": "high", "variation-run": "high", "zero-width": "medium", "bidi": "medium",
             "private-use": "medium", "format": "medium", "ansi": "medium", "control": "low", "joiner": "low",
             "surrogate": "low"}

_ZERO_WIDTH = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF,
                         0x180E, 0x00AD, 0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x17B4, 0x17B5})
_BIDI = frozenset({0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
                   0x2066, 0x2067, 0x2068, 0x2069})

# ESC-introduced and 8-bit C1 terminal sequences. OSC covers hyperlinks (OSC 8) and clipboard
# writes (OSC 52); an unterminated OSC/DCS runs to the end of the text.
_ANSI = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\)?"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[ -/]*[0-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c)?"
)
_FAST_OK = re.compile(r"[\x20-\x7e\t\n\r]*")


class Stripped(NamedTuple):
    kind: str
    count: int
    samples: tuple = ()        # up to 5 code point names ("U+200B"), never content


class Canon(NamedTuple):
    text: str
    stripped: list

    @property
    def changed(self) -> bool:
        return bool(self.stripped)


class _Acc:
    def __init__(self) -> None:
        self.d: dict[str, list] = {}

    def add(self, kind: str, n: int = 1, cp: int | None = None) -> None:
        e = self.d.setdefault(kind, [0, []])
        e[0] += n
        if cp is not None and len(e[1]) < 5:
            name = f"U+{cp:04X}"
            if name not in e[1]:
                e[1].append(name)

    def extend(self, stripped) -> None:
        for s in stripped:
            e = self.d.setdefault(s.kind, [0, []])
            e[0] += s.count
            for name in s.samples:
                if len(e[1]) < 5 and name not in e[1]:
                    e[1].append(name)

    def result(self) -> list:
        return [Stripped(k, v[0], tuple(v[1])) for k, v in sorted(self.d.items())]


def merge(*lists) -> list:
    acc = _Acc()
    for lst in lists:
        acc.extend(lst or ())
    return acc.result()


def counts(stripped) -> dict:
    return {s.kind: s.count for s in stripped}


def summary(stripped, kinds=None) -> str:
    return ", ".join(f"{s.kind}:{s.count}" for s in stripped if kinds is None or s.kind in kinds)


def _is_vs(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


_FLAG = re.compile("\U0001F3F4[\U000E0030-\U000E0039\U000E0061-\U000E007A]{3,6}\U000E007F")


def _joins(text: str, at: int) -> bool:
    """True for one joiner where a script or an emoji needs it: between letters of Arabic or Indic scripts, or two emoji."""
    if not 0 < at < len(text) - 1:
        return False
    a, b = ord(text[at - 1]), ord(text[at + 1])
    if 0x0600 <= a <= 0x0DFF and (0x0600 <= b <= 0x0DFF or b == 0x20):
        return True

    def emoji(c: int) -> bool:
        return 0x2600 <= c <= 0x27BF or 0x1F000 <= c <= 0x1FAFF or c in (0xFE0F, 0x2640, 0x2642)
    return text[at] == "\u200d" and emoji(a) and emoji(b)


def _strip_chars(text: str, acc: _Acc, whitespace: bool) -> str:
    out = []
    prev_vs = False
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        cp = ord(ch)
        i += 1
        if 0x20 <= cp < 0x7F or ch in "\t\n\r":
            out.append(ch)
            prev_vs = False
            continue
        if _is_vs(cp):
            run = 1
            while i < n and _is_vs(ord(text[i])):
                run += 1
                i += 1
            if run >= 2 or not out or prev_vs:
                acc.add("variation-run", run, cp)
            else:
                acc.add("variation-selector", 1, cp)
            prev_vs = True
            continue
        prev_vs = False
        if 0xE0000 <= cp <= 0xE007F:
            flag = _FLAG.match(text, i - 2) if i >= 2 else None       # the flags of England, Scotland, Wales, ...
            if flag:
                acc.add("joiner", flag.end() - i + 1, cp)
                i = flag.end()
                continue
            acc.add("tag", 1, cp)
            continue
        if cp in _ZERO_WIDTH:
            acc.add("joiner" if cp in (0x200C, 0x200D) and _joins(text, i - 1) else "zero-width", 1, cp)
            continue
        if cp in _BIDI:
            acc.add("bidi", 1, cp)
            continue
        cat = unicodedata.category(ch)
        if cat == "Cc":
            acc.add("control", 1, cp)
            continue
        if cat == "Co":
            acc.add("private-use", 1, cp)
            continue
        if cat == "Cs":
            acc.add("surrogate", 1, cp)
            continue
        if cat == "Cf":
            acc.add("format", 1, cp)
            continue
        if cat in ("Zs", "Zl", "Zp"):
            if cat == "Zs":
                acc.add("unicode-space", 1, cp)
                out.append(" ")
            else:
                acc.add("unicode-space", 1, cp)
                out.append("\n")
            continue
        out.append(ch)
    return "".join(out)


def _collapse_ws(text: str, acc: _Acc) -> str:
    t = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ")
    t2 = re.sub(r" {2,}", " ", t)
    t2 = re.sub(r" +\n", "\n", t2)
    t2 = re.sub(r"\n{3,}", "\n\n", t2)
    t2 = t2.strip(" \n")
    if t2 != text:
        acc.add("whitespace", 1)
    return t2


def _canon_str(text, acc: _Acc, whitespace: bool, form: str) -> str:
    if not isinstance(text, str):
        text = str(text)
    if not _FAST_OK.fullmatch(text):
        text2, n = _ANSI.subn("", text)
        if n:
            acc.add("ansi", n)
        text2 = _strip_chars(text2, acc, whitespace)
        try:
            norm = unicodedata.normalize(form, text2)
        except (ValueError, TypeError):
            norm = text2
        if norm != text2 and form in ("NFKC", "NFKD"):
            changed = sum(1 for ch in text2 if unicodedata.normalize(form, ch) != ch)
            if changed:
                acc.add("compatibility", changed)
        text = norm
    if whitespace:
        text = _collapse_ws(text, acc)
    return text


def _canon_obj(obj, acc: _Acc, whitespace: bool, form: str, depth: int = 0):
    if depth > 64:
        return obj
    if isinstance(obj, str):
        return _canon_str(obj, acc, whitespace, form)
    if isinstance(obj, list):
        return [_canon_obj(x, acc, whitespace, form, depth + 1) for x in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            ck = _canon_str(str(k), acc, whitespace, form)
            if ck == "arguments" and isinstance(v, str) and v.lstrip()[:1] in ("{", "["):
                try:
                    inner = json.loads(v)
                except ValueError:
                    inner = None
                if isinstance(inner, (dict, list)):
                    out[ck] = json.dumps(_canon_obj(inner, acc, whitespace, form, depth + 1), sort_keys=True,
                                         ensure_ascii=False, separators=(",", ":"))
                    continue
            out[ck] = _canon_obj(v, acc, whitespace, form, depth + 1)
        return out
    return obj


def canonicalise(text, whitespace: bool = True, json_keys: bool = True, form: str = "NFC") -> Canon:
    """Canonical form of text plus what was stripped. Never raises."""
    acc = _Acc()
    try:
        if not isinstance(text, str):
            text = "" if text is None else str(text)
        if json_keys and text.lstrip()[:1] in ("{", "["):
            try:
                obj = json.loads(text)
            except (ValueError, RecursionError):
                obj = None
            if isinstance(obj, (dict, list)):
                c = _canon_obj(obj, acc, whitespace, form)
                return Canon(json.dumps(c, sort_keys=True, ensure_ascii=False, separators=(",", ":")), acc.result())
        return Canon(_canon_str(text, acc, whitespace, form), acc.result())
    except Exception:  # pragma: no cover - belt and braces: a helper must never break a gate
        return Canon(text if isinstance(text, str) else "", acc.result())


def canonical_json(obj, whitespace: bool = True, form: str = "NFC") -> Canon:
    acc = _Acc()
    try:
        c = _canon_obj(obj, acc, whitespace, form)
        return Canon(json.dumps(c, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str),
                     acc.result())
    except (ValueError, TypeError, RecursionError):
        return Canon(str(obj), acc.result())


def canonical_call(call, whitespace: bool = True, form: str = "NFC") -> tuple:
    """A {"tool", "args"} call with canonical strings and args in sorted key order."""
    acc = _Acc()
    if not isinstance(call, dict):
        return call, []
    out = {}
    for k in sorted(call, key=str):
        v = call[k]
        if k == "args" and isinstance(v, dict):
            v = {ck: _canon_obj(v[ok], acc, whitespace, form)
                 for ok, ck in sorted(((ok, _canon_str(str(ok), acc, whitespace, form)) for ok in v),
                                      key=lambda t: t[1])}
        else:
            v = _canon_obj(v, acc, whitespace, form)
        out[k] = v
    return out, acc.result()


def findings(stripped, where: str) -> list:
    """One Finding per suspicious kind that was stripped. Names code points, never content."""
    out = []
    for s in stripped:
        if s.kind not in SUSPICIOUS_KINDS:
            continue
        sample = f" ({', '.join(s.samples)})" if s.samples else ""
        out.append(Finding(_SEVERITY.get(s.kind, "medium"), f"canon.{s.kind}", where,
                           f"{s.count} {s.kind} code point(s)/sequence(s) stripped{sample}: hidden text channel",
                           detail=f"kind {s.kind}"))
    return out


# ---------------------------------------------------------------- streams

class StreamCanonicaliser:
    """Line-buffered canonicaliser for streamed HTTP bodies (Ollama NDJSON, OpenAI SSE, text).

    feed() returns the canonicalised complete lines seen so far (possibly b""); flush() returns
    the rest. JSON lines (bare or after "data:") have their string values canonicalised and are
    re-serialised compactly only if something changed. A line longer than max_line is
    canonicalised as text in pieces, cut on a UTF-8 character boundary.
    """

    def __init__(self, whitespace: bool = False, form: str = "NFC", max_line: int = 4 * 1024 * 1024):
        self.whitespace = whitespace
        self.form = form
        self.max_line = max_line
        self._buf = b""
        self._acc = _Acc()

    @property
    def stripped(self) -> list:
        return self._acc.result()

    @property
    def counts(self) -> dict:
        return counts(self._acc.result())

    def _text(self, s: str) -> str:
        acc = _Acc()
        out = _canon_str(s, acc, self.whitespace, self.form)
        self._acc.extend(acc.result())
        return out

    def _json_payload(self, payload: bytes) -> bytes | None:
        try:
            obj = json.loads(payload)
        except (ValueError, RecursionError):
            return None
        if not isinstance(obj, (dict, list, str)):
            return None
        acc = _Acc()
        c = _canon_obj(obj, acc, self.whitespace, self.form)
        res = acc.result()
        if not any(s.kind != "whitespace" for s in res) and c == obj:
            return payload
        self._acc.extend(res)
        return json.dumps(c, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    def _line(self, line: bytes) -> bytes:
        body = line.rstrip(b"\r\n")
        end = line[len(body):]
        stripped_body = body.strip()
        if stripped_body.startswith(b"data:"):
            head_len = len(body) - len(body.lstrip())
            prefix_end = head_len + 5
            if body[prefix_end:prefix_end + 1] == b" ":
                prefix_end += 1
            payload = body[prefix_end:]
            if payload.strip() and payload.strip() != b"[DONE]":
                new = self._json_payload(payload)
                if new is not None:
                    return body[:prefix_end] + new + end
            # not JSON: fall through to text handling of the whole line
        elif stripped_body[:1] in (b"{", b"[", b'"'):
            new = self._json_payload(body)
            if new is not None:
                return new + end
        text = body.decode("utf-8", "replace")
        new_text = self._text(text)
        if new_text == text:
            return line
        return new_text.encode("utf-8") + end

    def feed(self, data: bytes) -> bytes:
        if not data:
            return b""
        self._buf += data
        out = []
        while True:
            nl = self._buf.find(b"\n")
            if nl < 0:
                break
            line, self._buf = self._buf[:nl + 1], self._buf[nl + 1:]
            out.append(self._line(line))
        if len(self._buf) > self.max_line:
            cut = len(self._buf)
            while cut > 0 and cut > len(self._buf) - 4 and (self._buf[cut - 1] & 0xC0) == 0x80:
                cut -= 1           # back up over continuation bytes...
            if cut > 0 and self._buf[cut - 1] >= 0xC0:
                cut -= 1           # ...and the lead byte of a possibly incomplete character
            chunk, self._buf = self._buf[:cut], self._buf[cut:]
            out.append(self._text(chunk.decode("utf-8", "replace")).encode("utf-8"))
        return b"".join(out)

    def flush(self) -> bytes:
        rest, self._buf = self._buf, b""
        return self._line(rest) if rest else b""
