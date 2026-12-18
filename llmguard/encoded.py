"""
Category: library module (pure helper, detection layer).

Purpose: Finds and decodes encoded spans inside text so canary values and secrets can be matched
even when a model base64/base32/hex-encodes them before sending them out (Model-as-a-Trojan
encodes a secret as base32 inside DNS labels; plenty of exfil tricks use base64 in a URL or a
"code example"). Pure functions, bounded work, standard library only.

Where it fits: used by toolgate.scan_egress (outbound bodies), canary.scan_text (logs and
transcripts) and dnsguard (query names). Imports nothing from the package.

Main entry points:
- decode_spans(text, max_spans=200) -> list[Decoded]: every span that decodes to printable
  text, with the encoding name and the original span.
- decode_labels(name) -> list[Decoded]: a DNS name: the labels joined (dots and the suffix
  removed) are tried as one base32/base64/hex blob, plus each label alone.
- find_hidden(text, needles) -> list[tuple[needle, encoding, span]]: which needles appear in
  the text only after decoding (direct matches are the caller's job).
- Decoded(text, encoding, span) namedtuple.

Reads/writes: nothing.
Rules and invariants: never raises on any input; spans are capped (MIN_SPAN..MAX_SPAN chars,
max_spans per call); a decode counts only if the result is mostly printable; base32 is tried
case-insensitively (DNS lowercases labels). Decoding is one level deep: a double-encoded value
is not found (documented limit).
Tests: tests/test_encoded.py (each encoding, URL-safe base64, missing padding, DNS labels,
noise rejection, caps, find_hidden).
Gotchas: hex spans of 20+ chars inside sha256 hashes decode to binary and are rejected by the
printable check; a hex-encoded ASCII secret is found. base64 of very short secrets (< 12
bytes) is below MIN_SPAN and is not searched: canary values are all >= 20 chars.
"""
from __future__ import annotations

import base64
import binascii
import re
from typing import NamedTuple

MIN_SPAN = 16
MAX_SPAN = 4096
_B64 = re.compile(r"[A-Za-z0-9+/_-]{%d,%d}={0,2}" % (MIN_SPAN, MAX_SPAN))
_B32 = re.compile(r"(?i)[A-Z2-7]{%d,%d}={0,6}" % (MIN_SPAN, MAX_SPAN))
_HEX = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{20,%d}(?![0-9a-f])" % MAX_SPAN)


class Decoded(NamedTuple):
    text: str
    encoding: str
    span: str


def _printable(b: bytes) -> str | None:
    if not b:
        return None
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    ok = sum(1 for c in t if c.isprintable() or c in "\r\n\t")
    return t if ok >= 0.9 * len(t) else None


def _try_b64(span: str) -> str | None:
    s = span.rstrip("=")
    s = s + "=" * (-len(s) % 4)
    for fn in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return _printable(fn(s))
        except (binascii.Error, ValueError):
            continue
    return None


def _try_b32(span: str) -> str | None:
    s = span.rstrip("=").upper()
    s = s + "=" * (-len(s) % 8)
    try:
        return _printable(base64.b32decode(s))
    except (binascii.Error, ValueError):
        return None


def _try_hex(span: str) -> str | None:
    if len(span) % 2:
        span = span[:-1]
    try:
        return _printable(bytes.fromhex(span))
    except ValueError:
        return None


def decode_spans(text: str, max_spans: int = 200) -> list[Decoded]:
    out: list[Decoded] = []
    seen: set[str] = set()
    if not isinstance(text, str) or not text:
        return out
    for rx, fn, name in ((_HEX, _try_hex, "hex"), (_B32, _try_b32, "base32"), (_B64, _try_b64, "base64")):
        for m in rx.finditer(text):
            span = m.group(0)
            if span in seen:
                continue
            seen.add(span)
            dec = fn(span)
            if dec and dec != span:
                out.append(Decoded(dec, name, span))
            if len(seen) >= max_spans:
                return out
    return out


def decode_labels(name: str) -> list[Decoded]:
    """A DNS query name: try the labels joined (minus a 1-2 label suffix) and each label alone."""
    out: list[Decoded] = []
    if not isinstance(name, str):
        return out
    labels = [lb for lb in name.strip(".").split(".") if lb]
    candidates = []
    for cut in (0, 1, 2, 3):
        if len(labels) - cut >= 1:
            candidates.append("".join(labels[:len(labels) - cut] if cut else labels))
    candidates.extend(labels)
    seen: set[str] = set()
    for c in candidates:
        if len(c) < 8 or c in seen:
            continue
        seen.add(c)
        for fn, enc in ((_try_b32, "base32"), (_try_hex, "hex"), (_try_b64, "base64")):
            dec = fn(c)
            if dec and len(dec) >= 4:
                out.append(Decoded(dec, enc, c))
                break
    return out


def find_hidden(text: str, needles: list[str]) -> list[tuple[str, str, str]]:
    hits = []
    for d in decode_spans(text):
        for n in needles:
            if n and n in d.text:
                hits.append((n, d.encoding, d.span))
    return hits
