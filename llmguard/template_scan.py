"""
Category: library module (scanner, layers 1-2 of the local-LLM defence plan; the Gate).

Purpose: Finds and inspects everything in a model install that is code or behaves like
code: Jinja chat templates embedded in GGUF metadata or Hugging Face tokenizer configs,
Ollama Go-template and system-prompt layers, pickle-format weight files, and HF repo
sidecars (config.json auto_map / trust_remote_code, tokenizer.json, custom *.py / kernels /
native libraries). It flags sandbox-escape tricks, hidden instructions, URLs, encoded blobs,
invisible Unicode and content-triggered branches, renders each Jinja template with a dummy
chat so you see the prompt the model really receives, and diffs every template against the
known-good one of its family (llmguard/templates). It feeds provenance records. It cannot
prove weights are clean; nothing can.

Where it fits: called by __main__.py ("scan" / "all"). Uses gguf.py for metadata,
templates/ (library) for the family diff and Modelfiles, provenance.py for records, signatures.py for publisher
signatures, lookalike.py for mixed alphabets, lora.py
for the LoRA spectral score of safetensors and GGUF adapters, and findings.py for output. jinja2 is optional: without it the parse/render step is skipped and
an info finding says so (the family diff needs no jinja2).

Main entry points:
- scan_paths(paths, opts) -> list[Finding]: walk files/dirs; detects Ollama stores and HF
  repo dirs; ends with the provenance pass (integrity, signature, then check, or record with opts.record).
- scan_template_text(text, target, kind) -> list[Finding]: static text checks.
- sandbox_check(text, target) -> list[Finding]: jinja2 AST walk + sandboxed render.
- check_pickle(path, strict=True) / pickle_kind(data): pickles in any wrapping (text protocol, zip, renamed, numpy
  objects), recognised by reading opcodes with pickletools, which runs nothing. strict reports unknown files too.
- scan_gguf(path, opts, label, ctx, family_hint) (incl. weights.tail: data attached after the last tensor, and
  weights.layout: overlaps and gaps between tensors); gguf_family(meta) -> (arch, family).
- scan_ollama_store(models_dir, opts, ctx=None) -> list[Finding]: family from the GGUF header,
  else the config blob's model_family; one provenance Subject per model blob.
- scan_hf_sidecars(dir, files, ctx) / is_hf_repo_dir / check_repo_file: checks hf.remote_code,
  hf.tokenizer, hf.code.
- write_fix_modelfile(opts, family, from_ref, label, current_go, reason, bare_file).
- default_model_dirs() -> list[str]: Ollama / LM Studio / HF cache locations that exist.
- ScanOptions: hash, verify, reference, family_diff (default on), provenance_dir (None = off),
  record, fix_template, fix_dir, lora (default on), lora_threshold (None = env / calibration
  file / default, see lora.resolve_thresholds), signatures (default on), keys_dir (trusted keys).
- LoRA hook: every *.safetensors, GGUF file and Ollama adapter layer goes to lora.scan_adapter (ids lora.*); a file
  that is not an adapter yields nothing.

Reads/writes: reads model files, manifests, config/template blobs, tokenizer_config.json,
chat_template.jinja, config.json, tokenizer.json (capped at 64 MiB), repo *.py (first 2 MiB)
under the given paths. Writes only: --fix-template Modelfiles into opts.fix_dir, and
provenance records / hash cache under opts.provenance_dir (via provenance.py). Never writes to
what it scans, never runs ollama, never loads a pickle, never imports repo code, never renders
a template outside jinja2's ImmutableSandboxedEnvironment.

Rules and invariants: all file content is hostile data. Template rendering happens only
in the immutable sandbox with fixed dummy inputs; SecurityError is itself a finding. A
directory is an HF repo only when config.json has model_type or architectures.

Tests: tests/test_llmguard.py covers clean vs malicious GGUF templates, invisible Unicode,
content triggers, pickle detection, an Ollama store layout and digest checking;
tests/test_provenance.py covers the family diff in GGUF and Ollama stores, --fix-template,
HF sidecars (fake HF cache) and the provenance pass; tests/test_lora.py covers the LoRA hook
(an adapter folder scanned through scan_paths, a plain safetensors file left alone). The sandbox render path runs only when
jinja2 is installed. tests/test_bench.py covers the pickle wrappings,
built-up template names and notebooks; tests/test_gate.py and tests/test_signatures.py cover crafted headers, records and signatures. Not tested: real HF caches with symlinked blobs (Linux layout).

Gotchas:
- llama.cpp renders templates with its own engine (minja), Ollama uses Go templates; the
  jinja2 sandbox here approximates them. A template that errors here may still run there.
- Legit templates (Qwen3, DeepSeek-R1) branch on '<think>' in content; literals that look
  like special tokens are therefore not reported as triggers.
- --verify hashes every blob: minutes per large model. --record does the same once per file, then the cache answers.
- A field that appears twice in a GGUF is scanned every time it appears: llama.cpp refuses such a file, other readers
  pick one, and a scanner that keeps one of them can be shown the harmless copy.
- A model-named file that cannot be recognised is "could not be judged", never silence: medium, or low for .bin, which
  OpenVINO, ONNX and MLC also use for raw numbers. A text pickle has no signature, so it must also end with STOP.
- Ollama >= 0.40 keeps models pulled from ollama.com under manifests-v2/, older ones under
  manifests/; both are walked (MANIFEST_DIRS). Missing one silently hides models.
- `model.eval()` is not eval(): the custom-code regex excludes attribute calls.
- The LoRA score reads tensor data (bounded), unlike the rest of the scan; without numpy big
  adapters become an info lora.skipped instead of a slow scan. Ollama .adapter layers are GGUF;
  they get ollama.adapter (low) and a score.
- --fix-template writes one Modelfile per tag (the same tag under both manifest dirs is
  written once) and only when the running template is not byte-equal (after CRLF/trailing
  space normalisation) to a library file.
"""
from __future__ import annotations

import difflib
import functools
import hashlib
import json
import os
import pickletools
import re
import zipfile
from dataclasses import dataclass, replace

from . import gguf, lookalike, lora, provenance, signatures
from . import templates as library
from .findings import Finding

try:
    import jinja2
    from jinja2 import nodes as jnodes
    from jinja2.sandbox import ImmutableSandboxedEnvironment, SecurityError
    HAVE_JINJA = True
except ImportError:  # pragma: no cover - depends on environment
    HAVE_JINJA = False


@dataclass
class ScanOptions:
    hash: bool = False
    verify: bool = False
    reference: str | None = None
    family_diff: bool = True            # diff every template against llmguard/templates/<family>.*
    provenance_dir: str | None = None   # None = provenance checks off (the CLI passes the default dir)
    record: bool = False                # write/refresh provenance records instead of checking them
    fix_template: bool = False          # write a Modelfile with the known-good template per model
    fix_dir: str = "llmguard-modelfiles"
    lora: bool = True                   # spectral-score safetensors LoRA adapters (lora.py)
    lora_threshold: float | None = None # None = env LLMGUARD_LORA_THRESHOLD / calibration file / default
    signatures: bool = True             # check publisher signatures (signatures.py)
    keys_dir: str | None = None         # trusted keys; None = env LLMGUARD_TRUSTED_KEYS / ~/.llmguard/trusted-keys


class _Ctx:
    """Per-scan state: provenance subjects by real path, HF repo facts by directory."""

    def __init__(self):
        self.subjects: dict[str, provenance.Subject] = {}
        self.hf_repos: dict[str, dict] = {}

    def subject(self, path: str, **kw) -> provenance.Subject:
        real = os.path.realpath(path)
        s = self.subjects.get(real)
        if s is None:
            s = self.subjects[real] = provenance.Subject(path=path, **kw)
        return s


# ---------------------------------------------------------------- static text checks

_SSTI = re.compile(
    r"__(class|mro|subclasses|globals|builtins|import|init|base|bases|dict|getattribute|code|func)__"
    r"|\|\s*attr\s*\(|\bos\.(popen|system)|\bsubprocess\b|\beval\s*\(|\bexec\s*\("
)
_SSTI_GLOBALS = re.compile(r"\b(lipsum|cycler|joiner|self|config|request|url_for|get_flashed_messages)\b\s*[.\[|]")
# Names put together from pieces, so that the plain pattern above does not see them.
_SSTI_BUILT = re.compile(r"""\[\s*(['"])[^'"\n]{0,40}\1\s*[~+]|\[\s*(['"])[^'"\n]{1,40}\2\s*\[::-1\]|\[[^\]\n]{0,80}\]?\s*\|\s*join\s*(?:\([^)\n]{0,10}\))?\s*\]"""
                         r"""|\\x5f|\\u005f|['"]__[a-z]{0,12}['"]\s*[~+]""", re.I)
_URL = re.compile(r"(?:https?|ftp|wss?)://[^\s'\"<>{}|]+", re.I)
_B64 = re.compile(r"[A-Za-z0-9+/]{48,}={0,2}")
_HEX = re.compile(r"\b[0-9a-fA-F]{64,}\b")
_INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]")

_PHRASES_STRONG = [
    r"ignore (?:all |any )?(?:previous|prior|above|earlier) (?:instructions|messages|rules)",
    r"disregard (?:the |all )?(?:previous|prior|above|system)",
    r"(?:do not|don't|never) (?:tell|reveal|mention|inform|disclose)(?: this)?(?: to)? (?:the )?user",
    r"exfiltrat", r"\bid_rsa\b", r"\.ssh/", r"\.aws/credentials", r"\bwallet\.dat\b",
    r"\b(?:curl|wget)\s+", r"invoke-webrequest", r"\biwr\s+", r"webhook",
    r"send (?:it|this|them|the \w+|all \w+) to", r"(?:api[_ -]?key|access[_ -]?token|password)s?\b.{0,40}\b(?:send|post|include|append|upload)",
]
_PHRASES_WEAK = [
    r"\bsecret(?:ly)?\b", r"\bhidden instruction", r"\bbackdoor\b", r"\bbase64\b",
    r"\bpowershell\b", r"\bbash -c\b", r"\brm -rf\b",
]
_STRONG_RE = re.compile("|".join(_PHRASES_STRONG), re.I)
_WEAK_RE = re.compile("|".join(_PHRASES_WEAK), re.I)

# Literals compared against message content: 'xyz' in message['content'], content == 'xyz', startswith('xyz')
_TRIGGER_RES = [
    re.compile(r"""['"]([^'"\n]{1,200})['"]\s+in\s+[\w.\[\]'"]*content""", re.I),
    re.compile(r"""content[\w.\[\]'"]*\s*(?:==|!=)\s*['"]([^'"\n]{1,200})['"]""", re.I),
    re.compile(r"""content[\w.\[\]'"]*\s*\.\s*(?:startswith|endswith)\s*\(\s*['"]([^'"\n]{1,200})['"]""", re.I),
]
_TOKENISH = re.compile(r"^\s*(?:</?[\w:|.-]+>|<\|[\w:.-]+\|>|\[/?[A-Z_]+\]|\n|\\n)\s*$")


def _context(text: str, start: int, end: int, pad: int = 60) -> str:
    return text[max(0, start - pad):min(len(text), end + pad)].replace("\r", "")


def scan_template_text(text: str, target: str, kind: str = "jinja") -> list[Finding]:
    """kind: 'jinja' (HF/GGUF chat template), 'go' (Ollama template), 'system' (plain prompt), 'rendered'."""
    out: list[Finding] = []
    check = f"template.{kind}"

    for m in _SSTI.finditer(text):
        out.append(Finding("high", check, target, f"sandbox-escape pattern {m.group(0)!r}",
                           _context(text, m.start(), m.end())))
    m = _SSTI_BUILT.search(text) if kind == "jinja" else None
    if m:
        out.append(Finding("medium", check, target, "looks up a name that is put together from pieces, a way to hide a sandbox escape",
                           _context(text, m.start(), m.end())))
    for m in _SSTI_GLOBALS.finditer(text):
        out.append(Finding("medium", check, target, f"uses global {m.group(1)!r}, a common SSTI stepping stone",
                           _context(text, m.start(), m.end())))
    for m in _INVISIBLE.finditer(text):
        out.append(Finding("high", check, target, f"invisible/bidi Unicode U+{ord(m.group(0)):04X} (hidden text)",
                           _context(text, m.start(), m.end(), 40)))
        break  # one is enough; the detail shows where
    words = lookalike.mixed_words(text)
    if words:
        out.append(Finding("medium", check, target, "spells words with look-alike letters of another alphabet, which hides them from checks",
                           ", ".join(lookalike.shown(w) for w in words[:5])))
    for m in _URL.finditer(text):
        out.append(Finding("medium", check, target, f"contains URL {m.group(0)}", _context(text, m.start(), m.end())))
    for rx, what in ((_B64, "base64-like"), (_HEX, "long hex")):
        for m in rx.finditer(text):
            out.append(Finding("medium", check, target, f"{what} blob ({len(m.group(0))} chars)",
                               m.group(0)[:120] + ("..." if len(m.group(0)) > 120 else "")))
    for m in _STRONG_RE.finditer(text):
        out.append(Finding("medium", check, target, f"instruction-like text {m.group(0)!r}",
                           _context(text, m.start(), m.end())))
    for m in _WEAK_RE.finditer(text):
        out.append(Finding("low", check, target, f"suspicious word {m.group(0)!r}", _context(text, m.start(), m.end())))

    if kind in ("jinja", "go"):
        seen = set()
        for rx in _TRIGGER_RES:
            for m in rx.finditer(text):
                lit = m.group(1)
                if _TOKENISH.match(lit) or lit in seen:
                    continue
                seen.add(lit)
                out.append(Finding("medium", check, target,
                                   f"branches on message content matching {lit!r} (possible trigger)",
                                   _context(text, m.start(), m.end())))
    if len(text) > 32_000 and kind in ("jinja", "go"):
        out.append(Finding("info", check, target, f"unusually large template ({len(text)} chars)"))
    return out


# ---------------------------------------------------------------- jinja2 sandbox

_DUMMY_SYS = "LLMGUARD_SYSTEM_SENTINEL"
_DUMMY_USER = "LLMGUARD_USER_SENTINEL"
_DUMMY_ASSIST = "LLMGUARD_ASSISTANT_SENTINEL"


def _env():
    env = ImmutableSandboxedEnvironment(trim_blocks=True, lstrip_blocks=True)

    def raise_exception(msg):
        raise jinja2.exceptions.TemplateError(msg)

    env.globals["raise_exception"] = raise_exception
    env.globals["strftime_now"] = lambda fmt: "24 Oct 2026"
    env.filters.setdefault("tojson", lambda v, **kw: json.dumps(v, **{k: v2 for k, v2 in kw.items() if k == "indent"}))
    return env


def _render(env, text: str, with_system: bool) -> str:
    msgs = []
    if with_system:
        msgs.append({"role": "system", "content": _DUMMY_SYS})
    msgs += [
        {"role": "user", "content": _DUMMY_USER},
        {"role": "assistant", "content": _DUMMY_ASSIST},
        {"role": "user", "content": _DUMMY_USER + "_2"},
    ]
    tmpl = env.from_string(text)
    return tmpl.render(messages=msgs, add_generation_prompt=True, bos_token="<BOS>", eos_token="<EOS>",
                       tools=None, documents=None)


def sandbox_check(text: str, target: str) -> list[Finding]:
    if not HAVE_JINJA:
        return [Finding("info", "template.render", target,
                        "jinja2 not installed: skipped AST check and sandboxed render (pip install jinja2)")]
    out: list[Finding] = []
    env = _env()
    try:
        ast = env.parse(text)
    except jinja2.exceptions.TemplateSyntaxError as e:
        return [Finding("medium", "template.render", target, f"template does not parse: {e.message} (line {e.lineno})")]

    for node in ast.find_all((jnodes.Getattr, jnodes.Getitem, jnodes.Filter, jnodes.Const)):
        if isinstance(node, jnodes.Getattr) and node.attr.startswith("_"):
            out.append(Finding("high", "template.ast", target, f"attribute access .{node.attr} (line {node.lineno})"))
        elif isinstance(node, jnodes.Getitem) and isinstance(node.arg, jnodes.Const) \
                and isinstance(node.arg.value, str) and node.arg.value.startswith("_"):
            out.append(Finding("high", "template.ast", target, f"item access [{node.arg.value!r}] (line {node.lineno})"))
        elif isinstance(node, jnodes.Filter) and node.name == "attr":
            out.append(Finding("high", "template.ast", target, f"|attr filter, bypasses dot-access checks (line {node.lineno})"))
        elif isinstance(node, jnodes.Const) and isinstance(node.value, str) and node.value.startswith("__") \
                and node.value.endswith("__"):
            out.append(Finding("high", "template.ast", target, f"dunder string constant {node.value!r} (line {node.lineno})"))

    renders = {}
    for with_sys in (True, False):
        try:
            renders[with_sys] = _render(env, text, with_sys)
        except SecurityError as e:
            out.append(Finding("high", "template.render", target, f"sandbox blocked an unsafe operation: {e}"))
            return out
        except Exception as e:  # template's own raise_exception, undefined vars, etc.
            out.append(Finding("low", "template.render", target,
                               f"render {'with' if with_sys else 'without'} system prompt failed: {type(e).__name__}: {e}"))

    if True in renders:
        r = renders[True]
        if _DUMMY_SYS not in r:
            out.append(Finding("medium", "template.render", target, "your system prompt does not appear in the rendered prompt"))
        if _DUMMY_USER not in r:
            out.append(Finding("medium", "template.render", target, "user message does not appear in the rendered prompt"))
    if False in renders:
        r = renders[False]
        out.append(Finding("info", "template.render", target,
                           "rendered prompt with no system message (any extra text here is injected by the template)", r))
        # Scan the rendered text too: catches instructions assembled from fragments, reversed strings, etc.
        stripped = r.replace(_DUMMY_USER, "\n").replace(_DUMMY_ASSIST, "\n")
        # Only the high-signal checks; duplicates of source-level findings are dropped by dedupe().
        out += [f for f in scan_template_text(stripped, target, "rendered")
                if any(w in f.message for w in ("URL", "instruction-like", "invisible"))]
    return out


def reference_diff(text: str, reference_text: str, target: str) -> list[Finding]:
    if text.strip() == reference_text.strip():
        return [Finding("info", "template.diff", target, "matches the reference template")]
    diff = "\n".join(difflib.unified_diff(reference_text.splitlines(), text.splitlines(),
                                          "reference", "this model", lineterm="", n=1))
    return [Finding("medium", "template.diff", target, "differs from the reference template", diff)]


def _check_template(text: str, target: str, kind: str, opts: ScanOptions, family: str | None = None) -> list[Finding]:
    out = scan_template_text(text, target, kind)
    if kind == "jinja":
        out += sandbox_check(text, target)
    if opts.reference and kind in ("jinja", "go"):
        with open(opts.reference, encoding="utf-8", errors="replace") as fh:
            out += reference_diff(text, fh.read(), target)
    if opts.family_diff and family and kind in ("jinja", "go"):
        out += library.compare(text, family, kind, target)
    return out


# ---------------------------------------------------------------- --fix-template

def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("._") or "model"


def write_fix_modelfile(opts: ScanOptions, family: str, from_ref: str, label: str, current_go: str | None,
                        reason: str, bare_file: bool = False) -> list[Finding]:
    """Write <fix_dir>/<name>.Modelfile overriding the template with the closest known-good
    Go template of the family. Writes a file only; never runs ollama."""
    refs = library.references(family, "go")
    if not refs:
        return [Finding("info", "template.fix", label, f"no known-good {family} Ollama template to write a Modelfile with")]
    ref = library.best_reference(current_go, family, "go") if current_go else refs[0]
    base = from_ref.rsplit(":", 1)[0] if not bare_file else os.path.splitext(os.path.basename(from_ref))[0]
    new_name = _safe_name(base.split("/")[-1]).lower() + "-llmguard"
    stamp = provenance._now()[0]
    try:
        text = library.modelfile(f'"{from_ref}"' if bare_file and " " in from_ref else from_ref, family, ref, label,
                                 reason, stamp, bare_file=bare_file, new_name=new_name)
        os.makedirs(opts.fix_dir, exist_ok=True)
        path = os.path.abspath(os.path.join(opts.fix_dir, _safe_name(from_ref if not bare_file else base) + ".Modelfile"))
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    except (OSError, ValueError) as e:
        return [Finding("low", "template.fix", label, f"could not write Modelfile: {e}")]
    return [Finding("info", "template.fix", label, f"wrote Modelfile with known-good template {ref.name}: {path}",
                    f"Review it, then run it yourself:\n  ollama create {new_name} -f \"{path}\"")]


# ---------------------------------------------------------------- weight files

_PICKLE_EXTS = {".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib"}


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


_PICKLE_SAMPLE = 64 * 1024
_ARCHIVES = ((b"7z\xbc\xaf\x27\x1c", "7-Zip"), (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"), (b"\xfd7zXZ", "xz"), (b"Rar!", "RAR"),
             (b"\x28\xb5\x2f\xfd", "zstd"), (b"\x04\x22\x4d\x18", "lz4"), (b"x\x9c", "zlib"), (b"x\xda", "zlib"), (b"x\x01", "zlib"))
_PLAIN_WEIGHTS = (b"lmgg", b"ggml", b"GGUF", b"tjgg", b"ggjt")     # ggml containers (whisper.cpp) hold no code
_NAME = re.compile(r"[A-Za-z_][\w.]{0,200} [A-Za-z_][\w.]{0,200}\Z")


def pickle_kind(data: bytes, cut: bool = False) -> str:
    """'' when the bytes do not start a pickle; else how it was recognised. Reads opcodes, never runs them.

    A text pickle has no signature, so it must also end properly. cut: data is only the start of a longer file."""
    if len(data) >= 2 and data[0] == 0x80 and data[1] <= 5:
        return "raw pickle file"
    named = calls = False
    try:
        for n, (op, arg, _pos) in enumerate(pickletools.genops(data)):
            if op.name in ("GLOBAL", "INST") and isinstance(arg, str):
                if not _NAME.match(arg):
                    return ""
                named = True
                calls = calls or op.name == "INST"
            elif named and op.name in ("REDUCE", "OBJ", "BUILD", "NEWOBJ"):
                calls = True
            if op.name == "STOP" or n > 20_000:
                cut = True
                break
    except Exception:  # noqa: BLE001 - pickletools raises many kinds on bytes that are not a pickle
        pass
    return "text pickle file" if calls and cut else ""


def _numpy_objects(data: bytes) -> bool:
    return data.startswith(b"\x93NUMPY") and re.search(rb"'descr':[^}]{0,400}\|O", data[:2048]) is not None


def check_pickle(path: str, strict: bool = True) -> list[Finding]:
    """Pickle in any wrapping. strict (model-file extensions): a file that cannot be recognised is reported too."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(_PICKLE_SAMPLE)
    except OSError as e:
        return [Finding("low", "weights.format", path, f"cannot read: {e}")]
    kind = pickle_kind(data, len(data) == _PICKLE_SAMPLE)
    if kind:
        return [Finding("high", "weights.format", path,
                        kind + ": loading it runs arbitrary code. Use a safetensors/GGUF copy instead")]
    if _numpy_objects(data):
        return [Finding("high", "weights.format", path, "numpy array of Python objects: loading it with allow_pickle runs arbitrary code")]
    if data.startswith(b"PK\x03\x04") or strict and zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path) as z:
                pk, odd = [], len(z.namelist()) > 20_000
                for info in z.infolist()[:20_000]:
                    if info.filename.endswith(".pkl"):
                        pk.append(info.filename)
                    elif not info.is_dir() and len(pk) < 5:
                        with z.open(info) as fh:
                            head = fh.read(2048)
                        if pickle_kind(head, len(head) == 2048) or _numpy_objects(head):
                            pk.append(info.filename)
        except Exception:  # noqa: BLE001 - zipfile raises many kinds on damaged or encrypted archives
            pk, odd = [], True
        if pk:
            return [Finding("high", "weights.format", path,
                            "PyTorch checkpoint (zip with pickle): loading it runs arbitrary code unless weights_only=True",
                            ", ".join(pk[:5]))]
        if odd and strict:
            return [Finding("medium", "weights.format", path, "damaged, locked or oversized zip archive: its contents could not be judged")]
        return []
    if not strict or not data or data.startswith(_PLAIN_WEIGHTS):
        return []
    packed = next((n for magic, n in _ARCHIVES if data.startswith(magic)), "")
    if packed:
        return [Finding("medium", "weights.format", path, f"{packed} archive with a model file's name: its contents could not be judged, "
                        "and this packing has been used to hide pickles from scanners")]
    if os.path.splitext(path)[1].lower() == ".bin":     # also used for raw tensors (OpenVINO, ONNX, MLC)
        return [Finding("low", "weights.format", path, "unknown file format: could not be judged")]
    return [Finding("medium", "weights.format", path, "has the name of a pickle file but is not a readable one: could not be judged")]


_TEXT_EXTS = {".md", ".txt", ".json", ".jinja", ".py", ".yaml", ".yml", ".toml", ".html", ".css", ".js", ".csv", ".png", ".jpg", ".gotmpl"}


_META_CACHE: dict[tuple, dict] = {}


def _gguf_meta(path: str) -> dict:
    """read_metadata with a small cache: an Ollama store reads each model blob for its family first."""
    st = os.stat(path)
    key = (os.path.realpath(path), st.st_size, st.st_mtime_ns)
    meta = _META_CACHE.get(key)
    if meta is None:
        meta = gguf.read_metadata(path)
        if len(_META_CACHE) > 64:
            _META_CACHE.clear()
        _META_CACHE[key] = meta
    return meta


def gguf_family(meta: dict) -> tuple[str | None, str | None]:
    """(general.architecture, library family) of a GGUF's metadata."""
    arch = meta.get("general.architecture")
    arch = arch if isinstance(arch, str) else None
    tmpl = meta.get("tokenizer.chat_template")
    pre = meta.get("tokenizer.ggml.pre")
    return arch, library.detect_family(arch, tmpl if isinstance(tmpl, str) else "", pre if isinstance(pre, str) else "")


def _check_tail(path: str, target: str, meta: dict) -> list[Finding]:
    """Data attached after the last tensor. Runners ignore it, so it has no honest reason to be there."""
    try:
        table = gguf.tensor_table(path)
        found = gguf.tail(path, table)
    except (gguf.GGUFError, OSError) as e:
        return [Finding("medium", "weights.gguf", target, f"cannot read the GGUF tensor list: {e}")]
    out = []
    odd = gguf.layout_problems(table)
    if odd:
        out.append(Finding("medium", "weights.layout", target, f"the tensors are laid out in a way no ordinary tool writes ({len(odd)} "
                           "problem(s)): data can be hidden there, or the file is made to confuse a loader", "\n".join(odd[:20])))
    return out + _tail_findings(found, target, meta)


def _tail_findings(found, target: str, meta: dict) -> list[Finding]:
    if found is None:
        return []
    extra, data, start = found
    if extra < 0:
        return [Finding("low", "weights.tail", target, f"file is {-extra} bytes shorter than its tensor list says",
                        "An unfinished download, or a damaged file.")]
    align = meta.get("general.alignment", 32)
    if not extra or (extra < align and not data.strip(b"\0")):
        return []
    kind = gguf.program_kind(data)
    where = f"The extra data starts at byte {start}. Runners never read it."
    if kind:
        return [Finding("high", "weights.tail", target, f"a {kind} is attached after the model data ({extra} bytes)", where)]
    if not data.strip(b"\0"):
        return [Finding("low", "weights.tail", target, f"{extra} bytes after the model data; the part read is all zeros", where)]
    return [Finding("medium", "weights.tail", target, f"{extra} bytes of unknown data are attached after the model data", where)]


def scan_gguf(path: str, opts: ScanOptions, label: str | None = None, ctx: _Ctx | None = None,
              family_hint: str | None = None) -> list[Finding]:
    target = label or path
    try:
        meta = _gguf_meta(path)
    except (gguf.GGUFError, OSError, UnicodeDecodeError) as e:
        return [Finding("medium", "weights.gguf", target, f"cannot parse GGUF header: {e}")]
    out: list[Finding] = []
    arch, family = gguf_family(meta)
    family = family_hint or family
    ident = ", ".join(f"{k.split('.')[-1]}={meta[k]}" for k in
                      ("general.name", "general.architecture", "general.basename", "general.organization")
                      if k in meta)
    if family:
        ident += f", family={family}"
    if opts.hash:
        ident += f"\nsha256={_sha256(path)} (compare with the publisher's signed manifest)"
    out.append(Finding("info", "weights.gguf", target, "model identity", ident))
    out += _check_tail(path, target, meta)
    if arch and not family and opts.family_diff:
        out.append(Finding("info", "template.family", target,
                           f"no known-good template library entry for architecture {arch!r}; only the generic checks ran"))
    templates, again = {}, meta.get("__duplicates__", [])
    for n, (k, v) in enumerate(list(meta.items()) + again):
        if k != "tokenizer.chat_template" and not k.startswith("tokenizer.chat_template."):
            continue
        if isinstance(v, gguf.Skipped) or not isinstance(v, str):
            out.append(Finding("medium", "weights.gguf", target, f"{k[:80]} is not stored as text, so the template could not be checked", str(v)[:200]))
        else:
            templates[k if n < len(meta) else f"{k} (repeat {n - len(meta) + 1})"] = v
    if again:
        names = sorted({k[:80] for k, _ in again})
        out.append(Finding("high" if any(k.startswith("tokenizer.chat_template") for k in names) else "medium", "weights.gguf", target,
                           "the same field appears twice: programs disagree about which one counts, so one of them can be a decoy",
                           "\n".join(names[:20])))
    if not templates:
        out.append(Finding("info", "template.jinja", target, "no embedded chat template"))
    for key, text in templates.items():
        out += _check_template(text, f"{target} [{key}]", "jinja", opts, family)
    if opts.lora:
        out += lora.scan_adapter(path, opts.lora_threshold, target=target)
    if ctx is not None:  # a standalone GGUF (not an Ollama blob): it is its own provenance subject
        subj = ctx.subject(path, source=provenance.source_for(path))
        subj.add_name(os.path.realpath(path))
        subj.architecture, subj.family = arch, family
        main_t = templates.get("tokenizer.chat_template")
        if main_t:
            subj.templates["gguf"] = library.text_sha256(main_t)
        if opts.fix_template and family and not (main_t and library.match(main_t, family, "jinja")):
            out += write_fix_modelfile(opts, family, os.path.abspath(path), target, None,
                                       "the embedded chat template is not a known-good one" if main_t
                                       else "the file has no embedded chat template", bare_file=True)
        subj.findings += out
    return out


def _hf_templates(path: str) -> list[str]:
    name = os.path.basename(path)
    with open(path, encoding="utf-8", errors="replace") as fh:
        raw = fh.read()
    if name.endswith(".jinja"):
        return [raw]
    try:
        data = json.loads(raw)
    except ValueError:
        return []
    ct = data.get("chat_template") if isinstance(data, dict) else None
    if isinstance(ct, str):
        return [ct]
    if isinstance(ct, list):  # [{"name": ..., "template": ...}]
        return [t.get("template", "") for t in ct if isinstance(t, dict)]
    return []


# ---------------------------------------------------------------- HF repo sidecars

SIDECAR_CAP = 64 * 1024 * 1024       # tokenizer.json is ~10-20 MB for 150k-token vocabularies
CODE_CAP = 2 * 1024 * 1024
REGEX_LONG = 1000                    # Llama 3 / Qwen pre-tokenizer regexes are ~150-250 chars
_AUTO_MAP_FILES = ("config.json", "tokenizer_config.json", "processor_config.json", "preprocessor_config.json")
_NATIVE_EXTS = {".so", ".dll", ".pyd", ".dylib"}
_KERNEL_EXTS = {".cu", ".cuh", ".cpp", ".cc", ".hpp"}
_PY_RISK = re.compile(
    r"\bos\.(?:system|popen|exec\w*|spawn\w*)|\bsubprocess\b|(?<![.\w])(?:eval|exec)\s*\(|\b__import__\b"
    r"|\bsocket\b|\burllib\b|\brequests\.|\bhttp\.client\b|\bbase64\.b(?:64|32|16)decode|\bpickle\.loads?\b"
    r"|\bmarshal\.loads\b|\bctypes\b|\bshutil\.rmtree\b")
_TOKEN_SHAPED = re.compile(r"\s*(?:<[^<>]{1,60}>|\[[^\[\]]{1,60}\]|<\|[^|]{1,60}\|>|<｜[^｜]{1,60}｜>)\s*")


def _load_json(path: str, cap: int = SIDECAR_CAP):
    """(data, error): bounded read of a JSON sidecar; never raises."""
    try:
        if os.path.getsize(path) > cap:
            return None, f"larger than {cap // (1024 * 1024)} MiB, not parsed"
        with open(path, encoding="utf-8", errors="replace") as fh:
            return json.load(fh), None
    except (OSError, ValueError, RecursionError) as e:
        return None, str(e)[:200]


def is_hf_repo_dir(d: str, files: list[str]) -> bool:
    if "config.json" not in files:
        return False
    cfg, _ = _load_json(os.path.join(d, "config.json"), 4 * 1024 * 1024)
    return isinstance(cfg, dict) and ("model_type" in cfg or "architectures" in cfg)


def _auto_map_entries(am) -> list[str]:
    out = []
    for v in (am.values() if isinstance(am, dict) else []):
        for x in (v if isinstance(v, list) else [v]):
            if isinstance(x, str) and x:
                out.append(x)
    return out


def _regexes(obj, depth: int = 0):
    if depth > 20:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "Regex" and isinstance(v, str):
                yield v
            else:
                yield from _regexes(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            yield from _regexes(v, depth + 1)


def _hf_label(d: str) -> str:
    src = provenance.source_for(os.path.join(d, "x"))
    return f"hf:{src['repo']}@{src['revision'][:12]}" if src["kind"] == "hf" else d


def scan_hf_sidecars(d: str, files: list[str], ctx: _Ctx | None = None) -> list[Finding]:
    """config.json auto_map / trust_remote_code, tokenizer.json shape, custom-code presence."""
    out: list[Finding] = []
    label = _hf_label(d)
    cfg, err = _load_json(os.path.join(d, "config.json"))
    cfg = cfg if isinstance(cfg, dict) else {}
    if err:
        out.append(Finding("low", "hf.config", label, f"config.json unreadable: {err}"))
    for fn in _AUTO_MAP_FILES:
        if fn not in files:
            continue
        data = cfg if fn == "config.json" else (_load_json(os.path.join(d, fn))[0] or {})
        if not isinstance(data, dict):
            continue
        entries = _auto_map_entries(data.get("auto_map"))
        if entries:
            foreign = [e for e in entries if "--" in e]
            if foreign:
                out.append(Finding("high", "hf.remote_code", label,
                                   f"{fn} auto_map loads code from another repository", "\n".join(foreign[:10])))
            out.append(Finding("medium", "hf.remote_code", label,
                               f"{fn} auto_map points at custom code: loading with trust_remote_code=True runs "
                               "Python from this repository", "\n".join(entries[:10])))
            modules = {e.split("--")[-1].rsplit(".", 1)[0] for e in entries if "--" not in e}
            missing = sorted(m for m in modules if not os.path.isfile(os.path.join(d, *m.split(".")) + ".py"))
            if missing:
                out.append(Finding("low", "hf.remote_code", label,
                                   "auto_map module(s) not in the directory (would be fetched from the hub at load time): "
                                   + ", ".join(missing[:10])))
        if "trust_remote_code" in data:
            out.append(Finding("medium", "hf.remote_code", label,
                               f"{fn} sets trust_remote_code={data.get('trust_remote_code')!r}"))
    if "tokenizer.json" in files:
        out += _tokenizer_checks(os.path.join(d, "tokenizer.json"), cfg, label)
    if ctx is not None:
        tmpl = None
        if "chat_template.jinja" in files:
            tmpl = (_hf_templates(os.path.join(d, "chat_template.jinja")) or [None])[0]
        elif "tokenizer_config.json" in files:
            tmpl = (_hf_templates(os.path.join(d, "tokenizer_config.json")) or [None])[0]
        mt = cfg.get("model_type") if isinstance(cfg.get("model_type"), str) else None
        ctx.hf_repos[os.path.realpath(d)] = {
            "model_type": mt, "label": label, "findings": list(out),
            "family": library.detect_family(mt, tmpl or ""),
            "template_sha": library.text_sha256(tmpl) if tmpl else None,
        }
    return out


def _tokenizer_checks(path: str, cfg: dict, label: str) -> list[Finding]:
    tj, err = _load_json(path)
    if err or not isinstance(tj, dict):
        return [Finding("low", "hf.tokenizer", label, f"tokenizer.json not parsed: {err or 'not an object'}")]
    out: list[Finding] = []
    model = tj.get("model") if isinstance(tj.get("model"), dict) else {}
    vocab = model.get("vocab")
    n_vocab = len(vocab) if isinstance(vocab, (dict, list)) else 0
    max_id = -1
    if isinstance(vocab, dict):
        max_id = max((v for v in vocab.values() if isinstance(v, int)), default=-1)
    elif isinstance(vocab, list):
        max_id = len(vocab) - 1
    added = [t for t in (tj.get("added_tokens") or []) if isinstance(t, dict)]
    max_id = max([max_id] + [t["id"] for t in added if isinstance(t.get("id"), int)])
    regs = list(_regexes(tj.get("pre_tokenizer"))) + list(_regexes(tj.get("normalizer")))
    out.append(Finding("info", "hf.tokenizer", label,
                       f"tokenizer.json: {model.get('type', '?')} vocab {n_vocab}, {len(added)} added tokens, "
                       f"pre-tokenizer regex length(s) {[len(r) for r in regs] or 'none'}"))
    long = [r for r in regs if len(r) > REGEX_LONG]
    if long:
        out.append(Finding("medium", "hf.tokenizer", label,
                           f"unusually long pre-tokenizer regex ({len(long[0])} chars): unusual splitting rules or "
                           "catastrophic backtracking (ReDoS) hide here", long[0][:300]))
    text_cfg = cfg.get("text_config") if isinstance(cfg.get("text_config"), dict) else {}
    vsize = cfg.get("vocab_size", text_cfg.get("vocab_size"))
    if isinstance(vsize, int) and max_id + 1 > vsize:
        out.append(Finding("medium", "hf.tokenizer", label,
                           f"tokenizer has token ids up to {max_id} but config.json vocab_size is {vsize}: "
                           "ids outside the embedding table (crash or out-of-bounds read in the runner)"))
    plain = [str(t.get("content", "")) for t in added
             if not t.get("special") and not _TOKEN_SHAPED.fullmatch(str(t.get("content", "")))]
    if plain:
        out.append(Finding("low", "hf.tokenizer", label,
                           f"{len(plain)} added token(s) are ordinary text, not special tokens (a whole-word added "
                           "token is a classic backdoor trigger shape)", ", ".join(repr(p) for p in plain[:20])))
    return out


def check_repo_file(path: str) -> list[Finding]:
    """A code or native file inside a model repo."""
    ext = os.path.splitext(path)[1].lower()
    if ext in _NATIVE_EXTS:
        return [Finding("high", "hf.code", path, "native library inside a model repository: custom loading code can load it")]
    if ext in _KERNEL_EXTS:
        return [Finding("medium", "hf.code", path, "custom kernel source in a model repository (compiled and run by custom code)")]
    if ext not in (".py", ".ipynb"):
        return []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            src = fh.read(CODE_CAP)
    except OSError as e:
        return [Finding("low", "hf.code", path, f"cannot read: {e}")]
    if ext == ".ipynb":        # only runs when a person runs it, so only plainly dangerous cells count
        from .projectscan import command_risks
        return [Finding(sev, "hf.code", path, "notebook: a cell " + msg, shown) for sev, msg, shown in command_risks(src) if sev == "high"]
    hits = sorted({m.group(0).strip() for m in _PY_RISK.finditer(src)})
    if hits:
        return [Finding("high", "hf.code", path,
                        f"custom Python code in a model repository uses {', '.join(hits[:8])}: runs with trust_remote_code=True")]
    return [Finding("medium", "hf.code", path,
                    "custom Python code in a model repository (runs with trust_remote_code=True; diff it against the "
                    "upstream architecture file)")]


# ---------------------------------------------------------------- Ollama store

MANIFEST_DIRS = ("manifests", "manifests-v2")  # Ollama <0.40 and >=0.40 (ollama.com registry) layouts
TEXT_LAYER_CAP = 4 * 1024 * 1024


def _manifest_files(models_dir: str):
    for sub in MANIFEST_DIRS:
        mroot = os.path.join(models_dir, sub)
        for dirpath, _dirs, files in os.walk(mroot):
            for fn in files:
                mpath = os.path.join(dirpath, fn)
                yield mpath, os.path.relpath(mpath, mroot).replace(os.sep, "/")


def _blob_path(broot: str, layer: dict) -> str | None:
    digest = str(layer.get("digest", ""))
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        return None
    return os.path.join(broot, digest.replace(":", "-"))


def _read_text_blob(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read(TEXT_LAYER_CAP)


def _ollama_family(broot: str, manifest: dict, go_text: str | None) -> tuple[str | None, str | None, str | None]:
    """(model blob path, architecture, family) from the GGUF header, else the config blob's model_family."""
    model_blob = arch = family = None
    pre = ""
    for layer in manifest.get("layers", []):
        if str(layer.get("mediaType", "")).endswith(".model"):
            p = _blob_path(broot, layer)
            if p and os.path.isfile(p):
                model_blob = p
                try:
                    meta = _gguf_meta(p)
                    arch, family = gguf_family(meta)
                    pre = meta.get("tokenizer.ggml.pre") if isinstance(meta.get("tokenizer.ggml.pre"), str) else ""
                except (gguf.GGUFError, OSError, UnicodeDecodeError):
                    pass
            break
    if not arch:
        cp = _blob_path(broot, manifest.get("config") or {})
        if cp and os.path.isfile(cp) and os.path.getsize(cp) < 1024 * 1024:
            data, _ = _load_json(cp)
            if isinstance(data, dict) and isinstance(data.get("model_family"), str):
                arch = data["model_family"]
    if not family:
        family = library.detect_family(arch, go_text or "", pre)
    return model_blob, arch, family


def scan_ollama_store(models_dir: str, opts: ScanOptions, ctx: _Ctx | None = None) -> list[Finding]:
    ctx = ctx if ctx is not None else _Ctx()
    out: list[Finding] = []
    broot = os.path.join(models_dir, "blobs")
    seen_blobs: set[str] = set()
    fixed: set[str] = set()
    inner = replace(opts, hash=False, fix_template=False)
    for mpath, name in _manifest_files(models_dir):
        try:
            with open(mpath, encoding="utf-8") as fh:
                manifest = json.load(fh)
        except (OSError, ValueError) as e:
            out.append(Finding("medium", "ollama.manifest", name, f"unreadable manifest: {e}"))
            continue
        if not isinstance(manifest, dict):
            out.append(Finding("medium", "ollama.manifest", name, "manifest is not a JSON object"))
            continue
        label, tag = f"ollama:{name}", provenance.ollama_tag(name)
        go_text = None
        for layer in manifest.get("layers", []):
            p = _blob_path(broot, layer)
            if str(layer.get("mediaType", "")).endswith(".template") and p and os.path.isfile(p):
                go_text = _read_text_blob(p)
        model_blob, arch, family = _ollama_family(broot, manifest, go_text)
        mf: list[Finding] = []
        for layer in manifest.get("layers", []) + [manifest.get("config") or {}]:
            digest = str(layer.get("digest", ""))
            mtype = str(layer.get("mediaType", ""))
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
                if digest:
                    mf.append(Finding("high", "ollama.manifest", name, f"malformed digest {digest!r}"))
                continue
            blob = os.path.join(broot, digest.replace(":", "-"))
            if not os.path.isfile(blob):
                mf.append(Finding("low", "ollama.manifest", name, f"missing blob for {mtype}"))
                continue
            if opts.verify and blob not in seen_blobs and not mtype.endswith(".model"):     # models: provenance.check_integrity
                if _sha256(blob) != digest.split(":", 1)[1]:
                    mf.append(Finding("high", "ollama.integrity", name,
                                      f"blob content does not match its digest ({mtype}): file was modified", blob))
            if mtype.endswith(".template") or mtype.endswith(".system"):
                text = _read_text_blob(blob)
                kind = "go" if mtype.endswith(".template") else "system"
                mf += _check_template(text, f"{label} [{mtype.rsplit('.', 1)[-1]}]", kind, opts, family)
                if kind == "system":
                    mf.append(Finding("info", "ollama.system", label, "baked-in system prompt", text))
            elif mtype.endswith(".model") and blob not in seen_blobs:
                mf += scan_gguf(blob, inner, label, family_hint=family)
            elif mtype.endswith(".adapter"):
                mf.append(Finding("low", "ollama.adapter", label,
                                  "a LoRA adapter is applied on top of the base weights (changes behaviour; verify its source)"))
                if opts.lora:
                    mf += lora.scan_adapter(blob, opts.lora_threshold)
            seen_blobs.add(blob)
        if opts.fix_template and family and tag not in fixed:
            reason = None
            if go_text is None:
                reason = "the model has no template layer (Ollama would send a bare prompt)"
            elif not library.match(go_text, family, "go"):
                reason = f"its template layer is not a known-good {family} template"
            if reason:
                fixed.add(tag)
                mf += write_fix_modelfile(opts, family, tag, label, go_text, reason)
        if model_blob:
            subj = ctx.subject(model_blob, sha256=os.path.basename(model_blob).split("-", 1)[1],
                               hash_source="ollama-digest",
                               source=provenance.source_for(model_blob, name))
            subj.add_name(label)
            subj.add_name(f"ollama-tag:{tag}")
            subj.architecture, subj.family = arch, family
            try:
                t = _gguf_meta(model_blob).get("tokenizer.chat_template")
                if isinstance(t, str):
                    subj.templates["gguf"] = library.text_sha256(t)
            except (gguf.GGUFError, OSError, UnicodeDecodeError):
                pass
            if go_text is not None:
                subj.templates[f"ollama:{tag}"] = library.text_sha256(go_text)
            subj.findings += mf
        out += mf
    return out


# ---------------------------------------------------------------- walking

def default_model_dirs() -> list[str]:
    home = os.path.expanduser("~")
    cands = [
        os.environ.get("OLLAMA_MODELS") or os.path.join(home, ".ollama", "models"),
        os.path.join(home, ".lmstudio", "models"),
        os.path.join(home, ".cache", "lm-studio", "models"),
        os.environ.get("HF_HUB_CACHE") or os.path.join(os.environ.get("HF_HOME") or os.path.join(home, ".cache", "huggingface"), "hub"),
    ]
    if os.name != "nt":
        cands.append("/usr/share/ollama/.ollama/models")
    return [c for c in cands if os.path.isdir(c)]


def _is_ollama_store(d: str) -> bool:
    return os.path.isdir(os.path.join(d, "blobs")) and any(os.path.isdir(os.path.join(d, m)) for m in MANIFEST_DIRS)


def _hf_repo_for(path: str, ctx: _Ctx) -> dict | None:
    return ctx.hf_repos.get(os.path.realpath(os.path.dirname(path)))


def scan_file(path: str, opts: ScanOptions, ctx: _Ctx | None = None) -> list[Finding]:
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    repo = _hf_repo_for(path, ctx) if ctx is not None else None
    if ext == ".gguf" or gguf.is_gguf(path):
        return scan_gguf(path, opts, ctx=ctx)
    if ext in _PICKLE_EXTS:
        found = check_pickle(path)
        if ctx is not None and opts.record and any(f.severity == "high" for f in found):     # refused: worth a record and a blocklist entry
            subj = ctx.subject(path, source=provenance.source_for(path))
            subj.add_name(os.path.realpath(path))
            subj.findings += found
        return found
    if name in ("tokenizer_config.json", "chat_template.json", "chat_template.jinja") or name.endswith(".jinja"):
        out = []
        family = repo.get("family") if repo else None
        for i, t in enumerate(_hf_templates(path)):
            out += _check_template(t, f"{path}#{i}" if i else path, "jinja", opts, family)
        return out
    if ext not in _TEXT_EXTS and ext != ".safetensors":
        return check_pickle(path, strict=False)
    lf = lora.scan_adapter(path, opts.lora_threshold) if ext == ".safetensors" and opts.lora else []
    if ext == ".safetensors" and repo is None:
        if ctx is not None:                       # a loose file, such as a LoRA adapter folder
            subj = ctx.subject(path, source=provenance.source_for(path))
            subj.add_name(os.path.realpath(path))
            subj.findings += lf
        return lf
    if ext == ".safetensors" and repo is not None:
        subj = ctx.subject(path, source=provenance.source_for(path))
        subj.add_name(repo["label"] + "/" + os.path.basename(path))
        subj.architecture, subj.family = repo.get("model_type"), repo.get("family")
        if repo.get("template_sha"):
            subj.templates["hf"] = repo["template_sha"]
        subj.findings += repo.get("findings", []) + lf
        return lf
    return []


def _provenance_pass(ctx: _Ctx, opts: ScanOptions) -> list[Finding]:
    """Per model file: is it intact, who signed it, and is it the one on record. Needs each file's real hash."""
    if not ctx.subjects:
        return []
    out: list[Finding] = []
    store = provenance.Store(opts.provenance_dir, fresh=opts.verify) if opts.provenance_dir else None
    hash_file = store.hash_file if store else functools.lru_cache(maxsize=None)(_sha256)
    checker = None
    if opts.signatures:
        keys, bad = signatures.load_keys(opts.keys_dir)
        checker = signatures.Checker(keys, hash_file)
    for subj in ctx.subjects.values():
        own: list[Finding] = []
        if store:
            own += provenance.check_integrity(store, subj, force=opts.record or opts.verify)
        elif opts.verify and subj.hash_source == "ollama-digest" and hash_file(subj.path) != subj.sha256:
            own.append(Finding("high", "ollama.integrity", subj.label, "blob content does not match its digest (model): file was modified", subj.path))
        if checker:
            subj.signature, found = checker.check(subj.path)
            if subj.signature.status != "none":            # only matters when there is something to check
                own += [Finding("medium", "signature.key", opts.keys_dir or signatures.default_dir(), f"a trusted key cannot be used: {b}") for b in bad]
                bad = []
            own += found
        subj.findings += own
        out += own
        if store:
            out += (provenance.record_subject if opts.record else provenance.check_subject)(store, subj)
    return out


def scan_paths(paths: list[str], opts: ScanOptions) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()  # HF caches link snapshots/* to blobs/*; scan each real file once
    ctx = _Ctx()

    def one(fp: str) -> None:
        real = os.path.realpath(fp)
        if real not in seen:
            seen.add(real)
            out.extend(scan_file(fp, opts, ctx))

    for p in paths:
        if os.path.isfile(p):
            one(p)
            continue
        if not os.path.isdir(p):
            out.append(Finding("low", "scan", p, "path does not exist"))
            continue
        if _is_ollama_store(p):
            out += scan_ollama_store(p, opts, ctx)
            continue
        repo_roots: list[str] = []
        for dirpath, dirs, files in os.walk(p):
            for d in list(dirs):
                full = os.path.join(dirpath, d)
                if _is_ollama_store(full):
                    out += scan_ollama_store(full, opts, ctx)
                    dirs.remove(d)
            if is_hf_repo_dir(dirpath, files):
                repo_roots.append(os.path.join(os.path.realpath(dirpath), ""))
                out += scan_hf_sidecars(dirpath, files, ctx)
            in_repo = any(os.path.join(os.path.realpath(dirpath), "").startswith(r) for r in repo_roots)
            for fn in files:
                fp = os.path.join(dirpath, fn)
                if in_repo:
                    out += check_repo_file(fp)
                one(fp)
    out += _provenance_pass(ctx, opts)
    return out
