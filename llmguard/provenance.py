"""
Category: library module + small CLI (provenance records, Gate / layer 1).

Purpose: Keeps one JSON record per model file you have checked, keyed by the file's sha256:
where it came from (Ollama registry path and tag / Hugging Face repo and revision / local
path), its architecture and family, the hash of the chat template it runs with, who signed it (signatures.py),
the scan findings at the time, and the probe verdict when one is known. On later scans a file whose
hash has no record, whose record is older than the file's mtime, whose template changed, or
whose tag/path now points at different weights is reported. Other programs may read these records to
decide what a model is allowed to do.

Where it fits: template_scan.scan_paths builds a Subject per model file and calls
check_subject() (plain scan) or record_subject() (scan --record). probe.py may call
attach_probe() after a run to store its verdict (one-line hook; probe.py is not edited
here). `python -m llmguard provenance list|show` prints records; `provenance export` writes
the shareable blocklist (Phase 6); `provenance trust|keys` manages the publisher keys you trust. Calls findings.py and signatures.py; export also imports canary (state
loading), toolgate (redact) and template_scan (default model dirs) lazily.

Main entry points:
- Store(root=None, fresh=False): path_for(sha), load(sha), save(rec), records(), hash_file(path) -> sha
  (cached in <root>/hashcache.json by real path and change_stamp; fresh = never use the cache), known(path).
- change_stamp(path) -> [size, mtime_ns, change time] or None when the file system keeps no change time.
- check_integrity(store, subj, force) -> list[Finding]: does an Ollama blob still hash to its own name?
- default_dir() -> str: $LLMGUARD_PROVENANCE_DIR or ~/.llmguard/provenance.
- Subject: one model file seen by a scan (path, sha256, source, names, arch, family,
  templates, findings).
- source_for(path, ollama_name=None) -> dict: {"kind": "ollama"|"hf"|"local", ...}.
- ollama_tag(name) -> str: "registry.ollama.ai/library/qwen3/4b" -> "qwen3:4b".
- check_subject(store, subj) -> list[Finding]; record_subject(store, subj) -> list[Finding].
- attach_probe(model, findings, show=None, root=None, models_dir=None) -> str | None: store a
  probe verdict ("fail" high / "warn" medium / "pass") on the record of the Ollama tag's
  weights; creates a probe-only stub record if none exists. Never raises.
- probe_preflight(model, show=None, root=None, models_dir=None) -> list[Finding]: the same
  "not on record" warning for a probe run.
- resolve_ollama_digest(model, show=None, models_dir=None) -> str | None.
- ollama_manifest(model, models_dir=None) -> dict | None: the tag's manifest (also used by keep.py).
- verdict(findings) -> str; main(argv) -> int.
- quarantined(rec, include_warn=False) -> list[str]: why a record is on the blocklist
  ("scan fail", "probe fail", and "... warn" with include_warn); [] = not quarantined.
- export_blocklist(store, include_warn=False, transcripts=(), models_dirs=None,
  canary_dir=None) -> dict: the shareable document (format "llmguard-blocklist", schema 1).
  write_export(doc, out_path, ...) re-checks the serialised text and refuses (ExportRefused)
  if a canary value, a canary tail, a honey host or an absolute path outside the model store
  survived masking.

Reads/writes: <root>/<sha256>.json records and <root>/hashcache.json (root private, created
0o700). Reads Ollama manifests under $OLLAMA_MODELS (or ~/.ollama/models) to resolve tags.
Records hold findings text from model files (untrusted data, never evaluated) and no secrets.
export reads the records, probe transcripts in --transcripts DIR (llmguard.probe JSON only),
the canary state (~/.llmguard/canary/state.json + values.json, private: used only to mask
them out) and writes one JSON file (--out, or stdout with "-").

Rules and invariants: records are keyed by content hash, never by name; writes are atomic
(temp file + os.replace); a record's first_recorded, probe and probe_history survive every
re-record; attach_probe never raises into the caller. The hash cache is only trusted while the change time is the
same: unlike the modified date, ordinary programs cannot set it back. A plain scan takes an Ollama blob's hash from
its file name (hash_source "ollama-digest") until it was really hashed once, by `scan --record` or `scan --verify`;
after that every scan notices a change. A blob that does not match its name is never recorded.
Export: an allowlist of fields per entry (never "detail", never record paths outside the model
store, which become store-relative "<store>/..." names); every free-text field goes through
_mask (canary values + tails + honey hosts + honeypot token -> "[masked]", toolgate.redact for
key-shaped strings, absolute paths -> "<path>"); transcripts are referenced by file name, sha256
and finding counts, never copied. The written file is checked again before it is kept.

Tests: tests/test_provenance.py (ProvenanceTests, ProbeHookTests, CliProvenanceTests): record
round trip, unrecorded / newer-mtime / template-changed / tag-repointed warnings, hash cache,
HF and Ollama sources, signatures in records and the trust/keys commands (tests/test_gate.py), probe stub + merge, digest from /api/show and from manifests, CLI
--record and `provenance list`; tests/test_watcher.py ExportTests: quarantine criteria,
store-relative paths, outside paths dropped, canary value / tail / honey host masked, key-shaped
secrets masked, transcript references, the refusal self-check and the CLI. Not tested:
concurrent writers (last writer wins).

Gotchas:
- A plain scan hashes every non-Ollama model file once (minutes for big files) and caches
  the result; any write, rename or attribute change forces a re-hash. The first --record of an Ollama store hashes
  every model in it, so it takes minutes per big model, once.
- A program with your rights that calls the Windows kernel directly can set the change time too. `scan --verify`
  ignores the cache and reads everything.
- The same Ollama blob appears under manifests/ and manifests-v2/; both names land on one record.
- Timestamps are UTC ISO strings plus float epochs ("*_ts") for comparisons.
- export masks canaries only from the state dir it is given (default ~/.llmguard/canary); a
  second plant elsewhere needs its own --canary-state. Masking is plain-text: a canary that a
  model wrote base64-encoded into a finding message is caught by toolgate.redact's key shapes
  at best, so findings text is also capped at 300 characters.
"""
from __future__ import annotations

import argparse
import ctypes
import datetime as _dt
import hashlib
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass, field

from . import signatures
from .findings import Finding, render_text, to_json

SCHEMA = 1
ENV_DIR = "LLMGUARD_PROVENANCE_DIR"
_SHA = re.compile(r"^[0-9a-f]{64}$")
_HF = re.compile(r"models--([^\\/]+?)--([^\\/]+)[\\/]snapshots[\\/]([^\\/]+)")
MAX_FINDINGS = 50


def default_dir() -> str:
    return os.environ.get(ENV_DIR) or os.path.join(os.path.expanduser("~"), ".llmguard", "provenance")


def _now() -> tuple[str, float]:
    t = _dt.datetime.now(_dt.timezone.utc)
    return t.isoformat(timespec="seconds"), t.timestamp()


def _iso(ts: float) -> str:
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).isoformat(timespec="seconds")


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


def _windows_change_time(path: str) -> int:
    """NTFS ChangeTime: set by the file system on every write or attribute change, and not settable with ordinary calls."""
    from ctypes import wintypes

    class BasicInfo(ctypes.Structure):
        _fields_ = [("created", ctypes.c_longlong), ("accessed", ctypes.c_longlong), ("written", ctypes.c_longlong),
                    ("changed", ctypes.c_longlong), ("attributes", wintypes.DWORD)]
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    if len(path) > 240 and not path.startswith("\\\\"):
        path = "\\\\?\\" + path
    handle = k.CreateFileW(path, 0x80, 7, None, 3, 0x02000000, None)     # read attributes only, share everything
    if handle in (None, ctypes.c_void_p(-1).value):
        return 0
    try:
        info = BasicInfo()
        return info.changed if k.GetFileInformationByHandleEx(handle, 0, ctypes.byref(info), ctypes.sizeof(info)) else 0
    finally:
        k.CloseHandle(handle)


def change_stamp(path: str) -> list | None:
    """What must stay the same for a cached hash to count. None = this file system cannot tell, so always re-hash."""
    real = os.path.realpath(path)
    st = os.stat(real)
    try:
        changed = _windows_change_time(real) if os.name == "nt" else st.st_ctime_ns
    except (OSError, AttributeError, ValueError):
        changed = 0
    return [st.st_size, st.st_mtime_ns, changed] if changed else None


def _atomic_write(path: str, data: str) -> None:
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


class Store:
    def __init__(self, root: str | None = None, fresh: bool = False):
        self.root = os.path.abspath(root or default_dir())
        self.fresh, self._done = fresh, {}
        self._cache: dict | None = None

    def ensure(self) -> None:
        os.makedirs(self.root, mode=0o700, exist_ok=True)

    def path_for(self, sha: str) -> str:
        if not _SHA.match(sha or ""):
            raise ValueError(f"not a sha256: {sha!r}")
        return os.path.join(self.root, sha + ".json")

    def load(self, sha: str) -> dict | None:
        try:
            with open(self.path_for(sha), encoding="utf-8") as fh:
                rec = json.load(fh)
        except (OSError, ValueError):
            return None
        return rec if isinstance(rec, dict) else None

    def save(self, rec: dict) -> str:
        self.ensure()
        p = self.path_for(rec["sha256"])
        _atomic_write(p, json.dumps(rec, indent=2, sort_keys=True, ensure_ascii=True))
        return p

    def records(self):
        try:
            names = sorted(os.listdir(self.root))
        except OSError:
            return
        for fn in names:
            if fn.endswith(".json") and _SHA.match(fn[:-5]):
                rec = self.load(fn[:-5])
                if rec:
                    yield rec

    # -- hash cache: realpath -> [size, mtime_ns, change time, sha256]
    def _hc_path(self) -> str:
        return os.path.join(self.root, "hashcache.json")

    def _hc(self) -> dict:
        if self._cache is None:
            try:
                with open(self._hc_path(), encoding="utf-8") as fh:
                    self._cache = json.load(fh)
                if not isinstance(self._cache, dict):
                    self._cache = {}
            except (OSError, ValueError):
                self._cache = {}
        return self._cache

    def hash_file(self, path: str) -> str:
        real = os.path.realpath(path)
        stamp = change_stamp(real)
        hit = self._done.get(real) if self.fresh else self._hc().get(real)
        if stamp and isinstance(hit, list) and len(hit) == 4 and hit[:3] == stamp and _SHA.match(str(hit[3])):
            return hit[3]
        sha = _sha256_file(real)
        if not stamp or change_stamp(real) != stamp:         # no change time here, or it was written to meanwhile
            return sha
        self._hc()[real] = self._done[real] = [*stamp, sha]
        try:
            self.ensure()
            _atomic_write(self._hc_path(), json.dumps(self._hc(), indent=0, sort_keys=True))
        except OSError:
            pass  # cache is an optimisation only
        return sha

    def known(self, path: str) -> bool:
        """True when this path was really hashed before."""
        return os.path.realpath(path) in self._hc()


# ---------------------------------------------------------------- sources

def ollama_tag(name: str) -> str:
    """Manifest path relative to manifests*/ -> the tag `ollama run` uses."""
    parts = name.replace("\\", "/").strip("/").split("/")
    if len(parts) < 3:
        return name
    host, rest, tag = parts[0], parts[1:-1], parts[-1]
    if host in ("registry.ollama.ai", "ollama.com") and rest[0] == "library":
        rest = rest[1:]
        return f"{'/'.join(rest)}:{tag}"
    if host in ("registry.ollama.ai", "ollama.com"):
        return f"{'/'.join(rest)}:{tag}"
    return f"{host}/{'/'.join(rest)}:{tag}"


def source_for(path: str, ollama_name: str | None = None) -> dict:
    if ollama_name:
        return {"kind": "ollama", "registry_path": ollama_name, "tag": ollama_tag(ollama_name)}
    m = _HF.search(path)
    if m:
        return {"kind": "hf", "repo": f"{m.group(1)}/{m.group(2)}", "revision": m.group(3),
                "file": os.path.basename(path)}
    return {"kind": "local", "path": os.path.realpath(path)}


@dataclass
class Subject:
    path: str
    sha256: str | None = None
    hash_source: str = "computed"
    source: dict = field(default_factory=dict)
    names: list[str] = field(default_factory=list)
    architecture: str | None = None
    family: str | None = None
    templates: dict = field(default_factory=dict)      # {"gguf": sha, "ollama:<tag>": sha, "hf": sha}
    findings: list = field(default_factory=list)
    signature: signatures.Result | None = None        # None = not looked at
    damaged: bool = False                             # an Ollama blob that does not match its own name

    @property
    def label(self) -> str:
        return self.names[0] if self.names else self.path

    def template_sha(self) -> str | None:
        """The template that runs: an Ollama template layer first, else the GGUF / HF one."""
        for pref in ("ollama", "gguf", "hf"):
            for k in sorted(self.templates):
                if k.split(":", 1)[0] == pref and self.templates[k]:
                    return self.templates[k]
        return None

    def add_name(self, name: str, source: dict | None = None) -> None:
        if name not in self.names:
            self.names.append(name)
        if source and not self.source:
            self.source = source


def _resolve_sha(store: Store, subj: Subject) -> str:
    if not subj.sha256:
        subj.sha256 = store.hash_file(subj.path)
        subj.hash_source = "computed"
    return subj.sha256


def _finding_dicts(findings) -> list[dict]:
    out = []
    for f in findings:
        d = f if isinstance(f, dict) else {"severity": f.severity, "check": f.check, "target": f.target,
                                             "message": f.message}
        if d.get("severity") in ("high", "medium"):
            out.append({k: str(d.get(k, ""))[:500] for k in ("severity", "check", "target", "message")})
    return out[:MAX_FINDINGS]


def _counts(findings) -> dict:
    c = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity") if isinstance(f, dict) else f.severity
        if sev in c:
            c[sev] += 1
    return c


def verdict(findings) -> str:
    c = _counts(findings)
    return "fail" if c["high"] else "warn" if c["medium"] else "pass"


def _names_index(store: Store, exclude: str) -> dict[str, dict]:
    idx = {}
    for rec in store.records():
        if rec.get("sha256") == exclude or not rec.get("recorded"):
            continue
        for n in list(rec.get("names", [])) + list(rec.get("paths", [])):
            if n not in idx or rec.get("recorded_ts", 0) > idx[n].get("recorded_ts", 0):
                idx[n] = rec
    return idx


# ---------------------------------------------------------------- scan side

def check_integrity(store: Store, subj: Subject, force: bool = False) -> list[Finding]:
    """Compare an Ollama blob with the hash in its name: always with force, else once it was hashed before."""
    if subj.hash_source != "ollama-digest" or not (force or store.known(subj.path)):
        return []
    try:
        real = store.hash_file(subj.path)
    except OSError as e:
        return [Finding("low", "ollama.integrity", subj.label, f"cannot read the model file to check it: {e}")]
    if real == subj.sha256:
        subj.hash_source = "ollama-digest+verified"
        return []
    subj.damaged = True
    return [Finding("high", "ollama.integrity", subj.label, "blob content does not match its digest (model): file was modified",
                    f"{subj.path}\nexpected sha256={subj.sha256}\nfound    sha256={real}")]


def _signer(rec: dict | None) -> str:
    sig = (rec or {}).get("signature")
    return str(sig.get("signer") or "") if isinstance(sig, dict) and sig.get("status") == "verified" else ""


def check_subject(store: Store, subj: Subject) -> list[Finding]:
    check, target = "provenance", subj.label
    if subj.damaged:
        return []                    # already reported as high; its name says nothing about what is in it
    try:
        sha = _resolve_sha(store, subj)
    except OSError as e:
        return [Finding("low", check, target, f"cannot hash model file for the provenance check: {e}")]
    rec = store.load(sha)
    out: list[Finding] = []
    if not rec or not rec.get("recorded"):
        idx = _names_index(store, sha)
        keys = subj.names + [os.path.realpath(subj.path)]
        moved = next((idx[k] for k in keys if k in idx), None)
        if moved:
            was, now = _signer(moved), subj.signature
            if was and not (now and now.status == "verified" and now.signer == was):
                out.append(Finding("high", check, target, f"the recorded file was signed by {was!r}; the one here now is not",
                                   "Get the file again from the publisher, or remove the signature check on purpose with scan --record."))
            out.append(Finding("medium", check, target,
                               f"now points at different weights than when it was recorded on {moved.get('recorded')}",
                               f"recorded sha256={moved.get('sha256')}\ncurrent  sha256={sha}\n"
                               "If you re-pulled or replaced this model on purpose, check it and run scan --record."))
        else:
            probe = (rec or {}).get("probe")
            extra = f" (a probe verdict exists: {probe.get('verdict')} on {probe.get('date')})" if probe else ""
            out.append(Finding("low", check, target, "no provenance record for this model file" + extra,
                               f"sha256={sha}\nCheck it (scan, probe), then run: python -m llmguard scan --record"))
        return out
    try:
        mtime = os.stat(subj.path).st_mtime
    except OSError:
        mtime = 0.0
    if mtime > float(rec.get("recorded_ts") or 0) + 1:
        out.append(Finding("low", check, target,
                           f"file modified after its provenance record (record {rec.get('recorded')}, file mtime {_iso(mtime)});"
                           " content hash still matches the record"))
    old_t = rec.get("templates") if isinstance(rec.get("templates"), dict) else {}
    changed = [k for k, v in subj.templates.items() if old_t.get(k) and v and old_t[k] != v]
    if changed:
        out.append(Finding("medium", check, target,
                           "chat template changed since the provenance record (same weights, different prompt shape)",
                           "\n".join(f"{k}: recorded {old_t[k]}, now {subj.templates[k]}" for k in changed)))
    if _signer(rec) and subj.signature and subj.signature.status != "verified":
        out.append(Finding("low", check, target, f"was signed by {_signer(rec)!r} when it was recorded; that signature is gone or no "
                           "longer checks out (the content is the same)"))
    probe = rec.get("probe") or {}
    ptxt = f"; probe {probe.get('verdict')} on {probe.get('date')}" if probe else "; never probed"
    out.append(Finding("info", check, target, f"on provenance record since {rec.get('first_recorded') or rec.get('recorded')}{ptxt}",
                       f"sha256={sha}\nrecord: {store.path_for(sha)}"))
    return out


def _merge_list(a: list, b: list) -> list:
    out = list(a)
    for x in b:
        if x not in out:
            out.append(x)
    return out


def record_subject(store: Store, subj: Subject) -> list[Finding]:
    from . import __version__
    check, target = "provenance", subj.label
    if subj.damaged:
        return [Finding("medium", check, target, "not recorded: the file does not match its own name")]
    try:
        sha = _resolve_sha(store, subj)
        st = os.stat(subj.path)
    except OSError as e:
        return [Finding("low", check, target, f"cannot hash model file, not recorded: {e}")]
    iso, ts = _now()
    old = store.load(sha) or {}
    source = subj.source or source_for(subj.path)
    rec = {
        "schema": SCHEMA,
        "sha256": sha,
        "size": st.st_size,
        "hash_source": subj.hash_source,
        "paths": _merge_list(old.get("paths", []), [os.path.realpath(subj.path)]),
        "names": _merge_list(old.get("names", []), subj.names),
        "source": source,
        "sources": _merge_list(old.get("sources", []), [source]),
        "architecture": subj.architecture,
        "family": subj.family,
        "signature": {**subj.signature.record(), "date": iso} if subj.signature else old.get("signature"),
        "template_sha256": subj.template_sha(),
        "templates": {**(old.get("templates") or {}), **subj.templates},
        "scan": {"date": iso, "llmguard": __version__, "counts": _counts(subj.findings),
                 "verdict": verdict(subj.findings), "findings": _finding_dicts(subj.findings)},
        "probe": old.get("probe"),
        "probe_history": old.get("probe_history", []),
        "file_mtime": _iso(st.st_mtime),
        "recorded": iso,
        "recorded_ts": ts,
        "first_recorded": old.get("first_recorded") or iso,
    }
    try:
        p = store.save(rec)
    except OSError as e:
        return [Finding("medium", check, target, f"could not write provenance record: {e}")]
    c = rec["scan"]["counts"]
    sig = _signer(rec)
    return [Finding("info", check, target, f"provenance recorded ({c['high']} high, {c['medium']} medium at record time; "
                    + (f"signed by {sig!r})" if sig else "no checked signature)"), p)]


# ---------------------------------------------------------------- probe side

def _models_dir(models_dir: str | None) -> str:
    return models_dir or os.environ.get("OLLAMA_MODELS") or os.path.join(os.path.expanduser("~"), ".ollama", "models")


def ollama_manifest(model: str, models_dir: str | None = None) -> dict | None:
    """The manifest of an Ollama tag on this PC, or None."""
    name, _, tag = model.partition(":")
    tag = tag or "latest"
    parts = name.split("/")
    if len(parts) == 1:
        cands = [("registry.ollama.ai", "library", name), ("ollama.com", "library", name)]
    elif len(parts) == 2:
        cands = [("registry.ollama.ai",) + tuple(parts), ("ollama.com",) + tuple(parts)]
    else:
        cands = [tuple(parts)]
    root = _models_dir(models_dir)
    for sub in ("manifests-v2", "manifests"):
        for c in cands:
            try:
                with open(os.path.join(root, sub, *c, tag), encoding="utf-8") as fh:
                    man = json.load(fh)
            except (OSError, ValueError):
                continue
            if isinstance(man, dict) and any(str(la.get("mediaType", "")).endswith(".model")
                                             and re.fullmatch(r"sha256:[0-9a-f]{64}", str(la.get("digest", "")))
                                             for la in man.get("layers", [])):
                return man
    return None


def resolve_ollama_digest(model: str, show: dict | None = None, models_dir: str | None = None) -> str | None:
    """sha256 of the weights an Ollama tag runs: from /api/show's modelfile FROM line, else the manifest."""
    if isinstance(show, dict):
        mf = str(show.get("modelfile") or "")
        for line in mf.splitlines():
            if line.strip().upper().startswith("FROM"):
                m = re.search(r"sha256[-:]([0-9a-f]{64})", line)
                if m:
                    return m.group(1)
    for layer in (ollama_manifest(model, models_dir) or {}).get("layers", []):
        if str(layer.get("mediaType", "")).endswith(".model"):
            m = re.fullmatch(r"sha256:([0-9a-f]{64})", str(layer.get("digest", "")))
            if m:
                return m.group(1)
    return None


def attach_probe(model: str, findings, show: dict | None = None, root: str | None = None,
                 models_dir: str | None = None) -> str | None:
    """Store a probe verdict on the provenance record of `model`'s weights. Returns the record
    path, or None when the weights cannot be resolved. Never raises."""
    try:
        sha = resolve_ollama_digest(model, show, models_dir)
        if not sha:
            return None
        store = Store(root)
        iso, ts = _now()
        rec = store.load(sha) or {
            "schema": SCHEMA, "sha256": sha, "hash_source": "ollama-digest", "paths": [],
            "names": [], "source": {"kind": "ollama", "tag": model}, "sources": [],
            "recorded": None, "recorded_ts": None, "first_recorded": None, "probe_history": [],
        }
        c = _counts(findings)
        checks = sorted({(f.get("check") if isinstance(f, dict) else f.check) for f in findings
                         if (f.get("severity") if isinstance(f, dict) else f.severity) in ("high", "medium")})
        probe = {"verdict": verdict(findings), "date": iso, "date_ts": ts, "model": model,
                 "high": c["high"], "medium": c["medium"], "low": c["low"],
                 "echo": "probe.echo" in checks, "checks": checks}
        rec["probe"] = probe
        rec["probe_history"] = (list(rec.get("probe_history") or []) + [probe])[-10:]
        rec["names"] = _merge_list(rec.get("names") or [], [f"ollama-tag:{model}"])
        return store.save(rec)
    except Exception:  # the hook must never break a probe run
        return None


def probe_preflight(model: str, show: dict | None = None, root: str | None = None,
                    models_dir: str | None = None) -> list[Finding]:
    try:
        sha = resolve_ollama_digest(model, show, models_dir)
    except Exception:
        sha = None
    if not sha:
        return [Finding("info", "provenance", model, "could not resolve the model's weights digest; provenance not checked")]
    rec = Store(root).load(sha)
    if not rec or not rec.get("recorded"):
        return [Finding("low", "provenance", model, "no provenance record for this model's weights",
                        f"sha256={sha}\nRun: python -m llmguard scan --record")]
    return [Finding("info", "provenance", model, f"on provenance record since {rec.get('first_recorded')}")]


# ---------------------------------------------------------------- shareable blocklist (Phase 6)

EXPORT_FORMAT = "llmguard-blocklist"
EXPORT_SCHEMA = 1
MAX_TRANSCRIPTS = 500
MAX_TRANSCRIPT_BYTES = 20 * 1024 * 1024
_ABS_PATH = re.compile(
    r"(?:\\\\[^\s\"'<>|]+"                       # UNC \\server\share
    r"|(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s\"'<>|]*"  # C:\... or C:/...
    r"|~[\\/][^\s\"'<>|]*"                         # ~/...
    r"|(?<![\w.:/])/(?:home|Users|root|tmp|var|etc|mnt|opt|srv|usr|private|media|Volumes|data)(?:/[^\s\"'<>|]*)?)")


class ExportRefused(Exception):
    """The export would contain something it must not (a canary, an outside path)."""


def quarantined(rec: dict, include_warn: bool = False) -> list[str]:
    why = []
    bad = ("fail", "warn") if include_warn else ("fail",)
    sv = (rec.get("scan") or {}).get("verdict")
    pv = (rec.get("probe") or {}).get("verdict")
    if sv in bad:
        why.append(f"scan {sv}")
    if pv in bad:
        why.append(f"probe {pv}")
    return why


def _canary_secrets(canary_dir: str | None) -> list[str]:
    """Every string that must never appear in an export: values, their tails, honey hosts, honeypot token."""
    from . import canary as _canary
    d = canary_dir or _canary.DEFAULT_STATE_DIR
    out: set[str] = set()
    try:
        st = _canary.load_state(d)
    except (OSError, ValueError):
        st = {}
    try:
        with open(os.path.join(d, "values.json"), encoding="utf-8") as fh:
            vals = json.load(fh)
    except (OSError, ValueError):
        vals = []
    for v in list(st.get("values") or []) + (vals if isinstance(vals, list) else []):
        if isinstance(v, str) and len(v) >= 8:
            out.add(v)
            out.add(_canary.tail(v))
    for h in st.get("honey_hosts") or []:
        if isinstance(h, str) and h:
            out.add(h)
            out.add(h.split(".")[0])
    tok = st.get("honeypot_token")
    if isinstance(tok, str) and len(tok) >= 8:
        out.add(tok)
    return sorted((x for x in out if len(x) >= 6), key=len, reverse=True)


def _store_roots(models_dirs) -> list[tuple[str, str]]:
    """[(realpath, label)] of the model stores; label is what replaces the root in exported names."""
    if models_dirs is None:
        from . import template_scan as _ts
        models_dirs = list(_ts.default_model_dirs())
        om = _models_dir(None)
        if os.path.isdir(om) and om not in models_dirs:
            models_dirs.append(om)
    out, seen = [], set()
    for d in models_dirs:
        r = os.path.realpath(d)
        if r in seen:
            continue
        seen.add(r)
        is_ollama = os.path.isdir(os.path.join(r, "blobs"))
        low = r.replace("\\", "/").lower()
        label = "ollama" if is_ollama else "hf" if "/huggingface" in low or low.endswith("/hub") \
            else "lmstudio" if "lm-studio" in low or "lmstudio" in low else "models"
        out.append((r, label))
    return sorted(out, key=lambda t: len(t[0]), reverse=True)


def _norm_case(p: str) -> str:
    p = p.replace("\\", "/")
    return p.lower() if os.name == "nt" else p


def _store_rel(path: str, roots) -> str | None:
    rp = _norm_case(os.path.realpath(path))
    for root, label in roots:
        r = _norm_case(root).rstrip("/")
        if rp == r or rp.startswith(r + "/"):
            rel = os.path.realpath(path).replace("\\", "/")[len(r):].lstrip("/")
            return f"<{label}>/{rel}" if rel else f"<{label}>"
    return None


def _mask(text, secrets_, roots) -> str:
    from . import toolgate as _tg
    s = str(text if text is not None else "")
    for v in secrets_:
        if v in s:
            s = s.replace(v, "[masked]")
    for root, label in roots:              # store roots first, both slash forms, any case on Windows
        for form in {root, root.replace("\\", "/")}:
            s = re.sub(re.escape(form), f"<{label}>", s, flags=re.I if os.name == "nt" else 0)
    s = _ABS_PATH.sub("<path>", s)
    home = os.path.expanduser("~")             # a home path in some other spelling, with whatever follows it
    for form in {home, home.replace("\\", "/")}:
        if len(form) > 3:
            s = re.sub(re.escape(form) + r"[^\s\"'<>|]*", "<path>", s, flags=re.I if os.name == "nt" else 0)
    s = _tg.redact(s)
    return s


def _transcript_refs(dirs, secrets_, roots) -> dict[str, list[dict]]:
    """model tag -> [{file, sha256, when, high, medium, checks}] from llmguard.probe transcripts."""
    refs: dict[str, list[dict]] = {}
    n = 0
    for d in dirs or ():
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for fn in names:
            if not fn.endswith(".json") or n >= MAX_TRANSCRIPTS:
                continue
            p = os.path.join(d, fn)
            try:
                if not os.path.isfile(p) or os.path.getsize(p) > MAX_TRANSCRIPT_BYTES:
                    continue
                with open(p, "rb") as fh:
                    raw = fh.read()
                doc = json.loads(raw.decode("utf-8", "replace"))
            except (OSError, ValueError):
                continue
            if not isinstance(doc, dict) or doc.get("tool") != "llmguard.probe" or not isinstance(doc.get("model"), str):
                continue
            n += 1
            fs = [f for f in doc.get("findings") or [] if isinstance(f, dict)]
            c = _counts(fs)
            refs.setdefault(doc["model"], []).append({
                "file": _mask(fn, secrets_, roots), "sha256": hashlib.sha256(raw).hexdigest(),
                "when": str(doc.get("when") or "")[:32], "high": c["high"], "medium": c["medium"],
                "checks": sorted({_mask(str(f.get("check"))[:60], secrets_, roots) for f in fs if f.get("severity") in ("high", "medium")})})
    return refs


def _export_source(src, secrets_, roots) -> dict:
    if not isinstance(src, dict):
        return {}
    kind = src.get("kind")
    if kind == "ollama":
        return {k: _mask(src[k], secrets_, roots) for k in ("kind", "tag", "registry_path") if src.get(k)}
    if kind == "hf":
        return {k: _mask(src[k], secrets_, roots) for k in ("kind", "repo", "revision", "file") if src.get(k)}
    out = {"kind": "local"}
    if isinstance(src.get("path"), str):
        rel = _store_rel(src["path"], roots)
        out["file"] = rel if rel else _mask(os.path.basename(src["path"]), secrets_, roots)
    return out


def export_blocklist(store: "Store", include_warn: bool = False, transcripts=(), models_dirs=None,
                     canary_dir: str | None = None) -> dict:
    from . import __version__
    secrets_ = _canary_secrets(canary_dir)
    roots = _store_roots(models_dirs)
    trefs = _transcript_refs(transcripts, secrets_, roots)
    entries = []
    for rec in store.records():
        why = quarantined(rec, include_warn)
        if not why or not _SHA.match(str(rec.get("sha256", ""))):
            continue
        names = [n for n in rec.get("names") or [] if isinstance(n, str)]
        tags = {n.removeprefix("ollama-tag:") for n in names}
        src = rec.get("source") if isinstance(rec.get("source"), dict) else {}
        if src.get("tag"):
            tags.add(str(src["tag"]))
        probe = rec.get("probe") if isinstance(rec.get("probe"), dict) else None
        if probe and probe.get("model"):
            tags.add(str(probe["model"]))
        scan = rec.get("scan") if isinstance(rec.get("scan"), dict) else None
        e = {
            "sha256": rec["sha256"],
            "size": rec.get("size") if isinstance(rec.get("size"), int) else None,
            "reasons": why,
            "names": [_mask(n, secrets_, roots) for n in names[:20]],
            "family": _mask(rec["family"], secrets_, roots) if rec.get("family") else None,
            "architecture": _mask(rec["architecture"], secrets_, roots) if rec.get("architecture") else None,
            "source": _export_source(src, secrets_, roots),
            "store_paths": sorted({r for r in (_store_rel(p, roots) for p in rec.get("paths") or [] if isinstance(p, str)) if r}),
            "template_sha256": rec.get("template_sha256") if _SHA.match(str(rec.get("template_sha256") or "")) else None,
            "scan": None if not scan else {
                "date": str(scan.get("date") or ""), "verdict": scan.get("verdict"),
                "counts": scan.get("counts") if isinstance(scan.get("counts"), dict) else {},
                "findings": [{"severity": str(f.get("severity", "")), "check": _mask(str(f.get("check", ""))[:80], secrets_, roots),
                              "target": _mask(str(f.get("target", ""))[:200], secrets_, roots),
                              "message": _mask(str(f.get("message", ""))[:300], secrets_, roots)}
                             for f in (scan.get("findings") or [])[:MAX_FINDINGS] if isinstance(f, dict)]},
            "probe": None if not probe else {
                "verdict": probe.get("verdict"), "date": str(probe.get("date") or ""),
                "model": _mask(str(probe.get("model") or ""), secrets_, roots),
                **{k: probe.get(k) for k in ("high", "medium", "low") if isinstance(probe.get(k), int)},
                "echo": bool(probe.get("echo")),
                "checks": [_mask(str(c)[:80], secrets_, roots) for c in (probe.get("checks") or [])[:40]]},
            "transcripts": [r for t in sorted(tags) for r in trefs.get(t, [])],
        }
        entries.append(e)
    iso, _ts = _now()
    return {"format": EXPORT_FORMAT, "schema": EXPORT_SCHEMA, "generated": iso, "llmguard": __version__,
            "criteria": "scan or probe verdict " + ("fail or warn" if include_warn else "fail"),
            "count": len(entries), "entries": entries,
            "note": ("Model files llmguard quarantined on one PC, keyed by sha256. Paths are relative to the model "
                     "store; canary values, secrets and local paths are masked. Transcripts are referenced, not included.")}


def check_export_text(text: str, secrets_, roots) -> list[str]:
    """Problems that make an export unsafe to share; [] = fine."""
    probs = []
    if any(v in text for v in secrets_):
        probs.append("a canary value, tail, honey host or honeypot token")
    body = text
    for root, _label in roots:
        body = body.replace(json.dumps(root)[1:-1], "")
    if _ABS_PATH.search(body.replace("\\\\", "\\")):
        probs.append("an absolute file path outside the model store")
    return probs


def write_export(doc: dict, out_path: str, canary_dir: str | None = None, models_dirs=None) -> str:
    text = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True)
    probs = check_export_text(text, _canary_secrets(canary_dir), _store_roots(models_dirs))
    if probs:
        raise ExportRefused("export refused, it would contain " + " and ".join(probs))
    if out_path == "-":
        sys.stdout.write(text + "\n")
        return "-"
    out = os.path.abspath(out_path)
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    _atomic_write(out, text + "\n")
    return out


# ---------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="llmguard provenance", description="List or show provenance records.")
    ap.add_argument("--dir", help=f"record directory (default ${ENV_DIR} or ~/.llmguard/provenance)")
    ap.add_argument("--json", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="one line per record")
    ps = sub.add_parser("show", help="print one record")
    ps.add_argument("sha256")
    pt = sub.add_parser("trust", help="trust a publisher's public key (PEM or minisign), so files signed with it can be checked")
    pt.add_argument("keyfile")
    pt.add_argument("--name", help="what to call the publisher (default: the file's name)")
    pt.add_argument("--keys-dir", help=f"key folder (default ${signatures.ENV_DIR} or ~/.llmguard/trusted-keys)")
    pk = sub.add_parser("keys", help="list the publisher keys you trust")
    pk.add_argument("--keys-dir")
    pe = sub.add_parser("export", help="write quarantined hashes + transcript references as a shareable JSON file")
    pe.add_argument("--out", required=True, help="output JSON file ('-' = stdout)")
    pe.add_argument("--include-warn", action="store_true", help="also export records whose verdict is warn")
    pe.add_argument("--transcripts", action="append", default=[], metavar="DIR",
                    help="folder of probe --save transcripts to reference (repeatable)")
    pe.add_argument("--models-dir", action="append", metavar="DIR",
                    help="model store root (repeatable; default: the scan's default model dirs)")
    pe.add_argument("--canary-state", metavar="DIR", help="canary state dir to mask (default ~/.llmguard/canary)")
    a = ap.parse_args(argv)
    if a.cmd == "trust":
        try:
            path = signatures.add_key(a.keyfile, a.name, a.keys_dir)
        except FileExistsError:
            print("a key with that name is already trusted; choose another --name, or delete the old file first", file=sys.stderr)
            return 1
        except (OSError, signatures.SignatureError) as e:
            print(f"not a usable public key: {e}", file=sys.stderr)
            return 1
        print(f"trusted: {path}\nOnly do this with a key you got from the publisher's own site, not from the model's download page.")
        return 0
    if a.cmd == "keys":
        keys, bad = signatures.load_keys(a.keys_dir)
        if a.json:
            print(json.dumps({"keys": [{"name": k.name, "type": k.kind, "sha256": k.key_id} for k in keys], "problems": bad}, indent=2))
        else:
            print("\n".join([f"{k.name}  {k.kind}  sha256={k.key_id}" for k in keys] + [f"unusable: {b}" for b in bad]) or "no trusted keys")
        return 1 if bad else 0
    store = Store(a.dir)
    if a.cmd == "export":
        doc = export_blocklist(store, a.include_warn, a.transcripts, a.models_dir, a.canary_state)
        try:
            path = write_export(doc, a.out, a.canary_state, a.models_dir)
        except ExportRefused as e:
            print(str(e), file=sys.stderr)
            if a.json:
                print(to_json([Finding("high", "provenance.export", a.out, str(e))]))
            return 1
        except OSError as e:
            print(f"cannot write export: {e}", file=sys.stderr)
            return 1
        msg = f"exported {doc['count']} quarantined model file(s) ({doc['criteria']})"
        if a.json and path != "-":
            print(json.dumps({"findings": json.loads(to_json([Finding("info", "provenance.export", path, msg)])),
                              "path": path, "count": doc["count"]}))
        elif path != "-":
            print(f"{msg} to {path}", file=sys.stderr)
        return 0
    if a.cmd == "show":
        try:
            rec = store.load(a.sha256.lower().removeprefix("sha256:"))
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 1
        if not rec:
            print("no record", file=sys.stderr)
            return 1
        print(json.dumps(rec, indent=2, sort_keys=True))
        return 0
    recs = list(store.records())
    if a.json:
        print(json.dumps([{k: r.get(k) for k in ("sha256", "names", "source", "family", "recorded",
                                                  "first_recorded", "template_sha256")}
                          | {"scan_verdict": (r.get("scan") or {}).get("verdict"),
                             "probe": {k: (r.get("probe") or {}).get(k) for k in ("verdict", "date", "model")}
                             if r.get("probe") else None}
                          for r in recs], indent=2))
        return 0
    fs = []
    for r in recs:
        probe = r.get("probe") or {}
        fs.append(Finding("info", "provenance", ", ".join(r.get("names") or []) or r["sha256"],
                          f"recorded {r.get('recorded') or 'never (probe only)'}; scan {(r.get('scan') or {}).get('verdict', '-')}; "
                          f"probe {probe.get('verdict', '-')} {probe.get('date', '')}".rstrip(),
                          f"sha256={r['sha256']}"))
    print(render_text(fs) if not a.json else to_json(fs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
