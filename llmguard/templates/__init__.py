"""
Category: library module (known-good chat-template library, Gate / layer 2).

Purpose: Holds the publishers' chat templates for the common model families (qwen2, qwen3,
llama3, gemma, mistral, phi) as data files next to this module, works out which family a
model belongs to, and compares a model's template with its family's known-good ones. The
comparison is about text, not formatting: any literal text or special token the model's
template would put into the prompt that no known-good template of the family contains is
reported, so an injected instruction stands out while whitespace and logic rewrites stay low.
Also builds the Ollama Modelfile that `scan --fix-template` writes.

Where it fits: imported by template_scan.py (automatic family diff in every scan, and
--fix-template). Calls findings.py only. No jinja2 needed: literals are extracted with
regexes, nothing is rendered or evaluated.

Main entry points:
- detect_family(arch, template_text="", pre="") -> str | None: GGUF general.architecture /
  Ollama model_family (+ template markers, tokenizer.ggml.pre for the ambiguous "llama").
- references(family, kind) -> list[Reference]: kind "jinja" (.jinja) or "go" (.gotmpl);
  the family default first, then variants (<family>.<variant>.<ext>).
- compare(text, family, kind, target) -> list[Finding]: check "template.family".
- best_reference(text, family, kind) -> Reference | None: closest by difflib ratio.
- literals(text, kind) / fragments(literal): the text a template can emit.
- match(text, family, kind) -> Reference | None: the library file it is identical to.
- modelfile(from_ref, family, ref, label, reason, stamp, bare_file, new_name) -> str: Modelfile
  text (comment header, FROM, TEMPLATE, stop PARAMETERs only for a bare GGUF FROM path).
- text_sha256(text) -> str: hash of a template after line-ending normalisation.
- ARCH_FAMILY, MARKERS, STOPS, LIB_DIR.

Reads/writes: reads the *.jinja / *.gotmpl files in this folder (cached). Writes nothing;
template_scan writes the Modelfile.

Rules and invariants: the data files are never edited by code and their bytes matter (no
header in them; .gitattributes stops line-ending conversion; see README.md for sources).
Comparison normalises CRLF and trailing whitespace only. A family is never guessed from the
model's name: only architecture metadata and the template's own role markers.

Tests: tests/test_provenance.py (FamilyTemplateTests): family detection, exact match per
shipped file, injected-instruction medium, logic-only low, wrong-format medium, Modelfile
text, Ollama store auto-diff, --fix-template files. Not tested: rendering equivalence (two
templates that differ textually but render the same prompt still show as low).

Gotchas:
- The arch "llama" covers Llama 2/3 and old Mistral 7B GGUFs; detect_family looks at the
  template ([INST] vs <|start_header_id|>) and tokenizer.ggml.pre to tell them apart.
- Phi-3 and Phi-4 share the arch "phi3" but use different formats; both are variants of "phi".
- A line that only gives the model another name ("You are Dolphin, a helpful AI assistant.") is low, not medium: nearly
  every fine-tune has one. _PERSONA must match the whole line, so anything added to it is medium again.
- Qwen2 and Qwen3 templates share chatml and tool text, so each family's text corpus also
  includes the other's (CORPUS_ALSO); Ollama's qwen3 Go template adds "/think" and "/no_think".
- Overriding a template with --fix-template drops anything the model's own template did
  that the library one does not (tools in mistral.v7, image tokens): review before creating.
"""
from __future__ import annotations

import difflib
import functools
import hashlib
import os
import re
from dataclasses import dataclass

from ..findings import Finding

LIB_DIR = os.path.dirname(os.path.abspath(__file__))
EXT = {"jinja": ".jinja", "go": ".gotmpl"}

ARCH_FAMILY = {
    "qwen2": "qwen2", "qwen2moe": "qwen2", "qwen2vl": "qwen2",
    "qwen3": "qwen3", "qwen3moe": "qwen3",
    "llama": "llama3", "llama3": "llama3",
    "gemma": "gemma", "gemma2": "gemma", "gemma3": "gemma", "gemma3n": "gemma",
    "mistral": "mistral", "mistral3": "mistral",
    "phi3": "phi", "phi4": "phi", "phimoe": "phi",
}
# A template of the family uses at least one of these role markers.
MARKERS = {
    "qwen2": ("<|im_start|>",), "qwen3": ("<|im_start|>",),
    "llama3": ("<|start_header_id|>",),
    "gemma": ("<start_of_turn>",),
    "mistral": ("[INST]",),
    "phi": ("<|im_start|>", "<|user|>", "<|assistant|>"),
}
CORPUS_ALSO = {"qwen2": ("qwen3",), "qwen3": ("qwen2",)}
# Stop tokens for a Modelfile that imports a bare GGUF (a FROM tag inherits its own params).
STOPS = {
    "qwen2": ("<|im_start|>", "<|im_end|>"), "qwen3": ("<|im_start|>", "<|im_end|>"),
    "llama3": ("<|start_header_id|>", "<|end_header_id|>", "<|eot_id|>"),
    "gemma": ("<start_of_turn>", "<end_of_turn>"),
    "mistral": ("[INST]", "[/INST]", "</s>"),
    "phi": ("<|end|>", "<|user|>", "<|assistant|>", "<|im_end|>", "<|im_start|>"),
}

_SPECIAL = re.compile(r"(<\|[^|<>\s]{1,40}\|>|</?[a-z_]{2,30}>|\[/?[A-Z_]{2,30}\]|<｜[^｜]{1,40}｜>)")
_WORD = re.compile(r"[A-Za-z]{2,}")
# "You are Dolphin, a helpful AI assistant created by Some Lab." Fine-tunes change the name; nothing else fits this shape.
_PERSONA = re.compile(r"You are (?:[A-Z][\w.-]{0,30} ?){1,3}, an? (?:(?:helpful|friendly|harmless|honest|knowledgeable|AI|large|language|chat|coding|and|,) ?){0,6}"
                      r"(?:assistant|model|chatbot)(?:,? (?:created|made|trained|developed|built) by (?:[A-Z][\w&.-]{0,30} ?){1,4})?\.?")


@dataclass(frozen=True)
class Reference:
    family: str
    variant: str          # "default" or the middle part of <family>.<variant>.<ext>
    kind: str             # "jinja" | "go"
    path: str
    text: str

    @property
    def name(self) -> str:
        return os.path.basename(self.path)


def normalise(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")).strip()


def text_sha256(text: str) -> str:
    return hashlib.sha256(normalise(text).encode("utf-8")).hexdigest()


@functools.lru_cache(maxsize=None)
def _load(family: str, kind: str) -> tuple[Reference, ...]:
    ext = EXT[kind]
    refs = []
    for fn in sorted(os.listdir(LIB_DIR)):
        if not fn.endswith(ext):
            continue
        stem = fn[: -len(ext)]
        fam, _, variant = stem.partition(".")
        if fam != family:
            continue
        with open(os.path.join(LIB_DIR, fn), encoding="utf-8", newline="") as fh:
            refs.append(Reference(family, variant or "default", kind, os.path.join(LIB_DIR, fn), fh.read()))
    refs.sort(key=lambda r: (r.variant != "default", r.variant))
    return tuple(refs)


def families() -> list[str]:
    out = set()
    for fn in os.listdir(LIB_DIR):
        if fn.endswith(tuple(EXT.values())):
            out.add(fn.split(".", 1)[0])
    return sorted(out)


def references(family: str, kind: str) -> list[Reference]:
    return list(_load(family, kind)) if family in families() else []


def detect_family(arch: str | None, template_text: str = "", pre: str = "") -> str | None:
    a = (arch or "").strip().lower()
    if a == "llama":
        if "<|start_header_id|>" in template_text or pre in ("llama-bpe", "smaug-bpe", "llama3"):
            return "llama3"
        if "[INST]" in template_text:
            return "mistral"
        return None
    return ARCH_FAMILY.get(a)


# ---------------------------------------------------------------- literal extraction

_J_COMMENT = re.compile(r"\{#.*?#\}", re.S)
_J_TAG = re.compile(r"\{\{.*?\}\}|\{%.*?%\}", re.S)
_G_COMMENT = re.compile(r"\{\{-?\s*/\*.*?\*/\s*-?\}\}", re.S)
_G_TAG = re.compile(r"\{\{.*?\}\}", re.S)
_J_STR = re.compile(r"'((?:\\.|[^'\\])*)'|\"((?:\\.|[^\"\\])*)\"", re.S)
_G_STR = re.compile(r"\"((?:\\.|[^\"\\])*)\"|`([^`]*)`", re.S)
_ESC = {"n": "\n", "t": "\t", "r": "", "'": "'", '"': '"', "\\": "\\"}


def _unescape(s: str) -> str:
    return re.sub(r"\\(.)", lambda m: _ESC.get(m.group(1), m.group(1)), s)


def literals(text: str, kind: str) -> list[str]:
    """Every piece of text the template can put into the prompt: raw text between tags plus
    string constants inside tags (escapes decoded). Comments are dropped."""
    text = text.replace("\r\n", "\n")
    if kind == "go":
        text, tag_re, str_re = _G_COMMENT.sub("", text), _G_TAG, _G_STR
    else:
        text, tag_re, str_re = _J_COMMENT.sub("", text), _J_TAG, _J_STR
    out, pos = [], 0
    for m in tag_re.finditer(text):
        if m.start() > pos:
            out.append(text[pos:m.start()])
        for s in str_re.finditer(m.group(0)):
            raw = s.group(1) if s.group(1) is not None else s.group(2)
            out.append(_unescape(raw) if (kind != "go" or s.group(1) is not None) else raw)
        pos = m.end()
    out.append(text[pos:])
    return [x for x in out if x.strip()]


def fragments(literal: str) -> list[str]:
    """Split a literal into special tokens and whitespace-collapsed text lines."""
    out = []
    for part in _SPECIAL.split(literal):
        if not part:
            continue
        if _SPECIAL.fullmatch(part):
            out.append(part)
            continue
        for line in part.split("\n"):
            line = " ".join(line.split())
            if len(line) >= 2:
                out.append(line)
    return out


@functools.lru_cache(maxsize=None)
def _corpus(family: str) -> str:
    fams = (family,) + CORPUS_ALSO.get(family, ())
    frags = []
    for fam in fams:
        for kind in EXT:
            for ref in _load(fam, kind):
                for lit in literals(ref.text, kind):
                    frags += fragments(lit)
    return "\x00".join(frags)


def best_reference(text: str, family: str, kind: str) -> Reference | None:
    refs = references(family, kind)
    if not refs:
        return None
    norm = normalise(text)
    return max(refs, key=lambda r: difflib.SequenceMatcher(None, normalise(r.text), norm, autojunk=False).ratio())


def _diff(ref: Reference, text: str, limit: int = 60) -> str:
    lines = list(difflib.unified_diff(normalise(ref.text).splitlines(), normalise(text).splitlines(),
                                      f"known-good {ref.name}", "this model", lineterm="", n=1))
    if len(lines) > limit:
        lines = lines[:limit] + [f"... ({len(lines) - limit} more diff lines)"]
    return "\n".join(lines)


def compare(text: str, family: str, kind: str, target: str) -> list[Finding]:
    check = "template.family"
    refs = references(family, kind)
    if not refs:
        return [Finding("info", check, target, f"no known-good {family} template of this kind ({kind}) in the library")]
    norm = normalise(text)
    for ref in refs:
        if normalise(ref.text) == norm:
            return [Finding("info", check, target, f"matches the known-good {family} template ({ref.name})")]
    out: list[Finding] = []
    if not any(mk in text for mk in MARKERS.get(family, ())):
        out.append(Finding("medium", check, target,
                           f"does not use the {family} chat format (none of {', '.join(MARKERS[family])}): "
                           "the model sees a prompt shape its family was not trained on"))
    corpus = _corpus(family)
    novel_text, novel_tokens, persona = [], [], []
    for lit in literals(text, kind):
        for frag in fragments(lit):
            if frag in corpus:
                continue
            if _SPECIAL.fullmatch(frag):
                if frag not in novel_tokens:
                    novel_tokens.append(frag)
            elif _PERSONA.fullmatch(frag):
                persona.append(frag)
            elif len(_WORD.findall(frag)) >= 3 or len(frag) >= 24:
                if frag not in novel_text:
                    novel_text.append(frag)
    ref = best_reference(text, family, kind)
    ratio = difflib.SequenceMatcher(None, normalise(ref.text), norm, autojunk=False).ratio()
    diff = _diff(ref, text)
    if novel_text:
        shown = "\n".join(f"+ {t[:200]}" for t in novel_text[:15])
        out.append(Finding("medium", check, target,
                           f"puts text into the prompt that no known-good {family} template contains "
                           f"({len(novel_text)} passage(s); closest {ref.name}, {ratio:.0%} similar)",
                           shown + "\n\n" + diff))
    elif persona:
        out.append(Finding("low", check, target, f"gives the model another name than the known-good {family} template: {persona[0][:200]}", diff))
    elif novel_tokens:
        out.append(Finding("low", check, target,
                           f"uses special token(s) no known-good {family} template uses: {', '.join(novel_tokens[:8])}",
                           diff))
    else:
        out.append(Finding("low", check, target,
                           f"differs from the known-good {family} template in logic or layout only, no new text "
                           f"(closest {ref.name}, {ratio:.0%} similar); review the diff", diff))
    return out


def match(text: str, family: str, kind: str) -> Reference | None:
    """The library file this template is identical to (after normalise), if any."""
    norm = normalise(text)
    return next((r for r in references(family, kind) if normalise(r.text) == norm), None)


def modelfile(from_ref: str, family: str, ref: Reference, label: str, reason: str,
              stamp: str, bare_file: bool = False, new_name: str = "<new-name>") -> str:
    if '"""' in ref.text:
        raise ValueError(f"{ref.name} contains a triple quote and cannot be embedded in a Modelfile")
    lines = [
        f"# Modelfile written by llmguard scan --fix-template on {stamp}",
        f"# Model: {label}",
        f"# Family: {family}; known-good template: llmguard/templates/{ref.name}",
        f"# Why: {reason}",
        "# Review this file, then create the fixed model yourself (llmguard never runs ollama):",
        f"#   ollama create {new_name} -f <this file>",
        f"FROM {from_ref}",
        f'TEMPLATE """{ref.text}"""',
    ]
    if bare_file:
        lines += [f'PARAMETER stop "{s}"' for s in STOPS.get(family, ())]
    return "\n".join(lines) + "\n"
