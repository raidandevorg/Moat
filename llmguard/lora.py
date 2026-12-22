"""
Category: library module + small CLI (scanner, the Gate, layer 0: LoRA adapter weights).

Purpose: Gives every LoRA adapter in safetensors or GGUF format a spectral score, after the idea in
arXiv 2602.15195 that a backdoor implanted through a LoRA tends to push the update into very
few directions. For each adapter matrix pair (A: r x in, B: out x r) it computes the singular
values of the update B@A, the share of energy in the top direction ("concentration") and the
normalised spectral entropy. The adapter score is the mean concentration over its matrices;
`medium` when it reaches the threshold. It is a screening signal, not proof either way.

Where it fits: template_scan.scan_file calls scan_adapter() on every *.safetensors file it
walks, and scan_gguf and the Ollama scan for GGUF adapters (finding ids `lora.*`); `python -m llmguard.lora score|calibrate PATH...` runs it alone.
Imports findings.py and gguf.py. numpy is optional (import guard): without it a pure-Python path
(Gram matrices + Jacobi eigenvalues on the r x r core) runs within a work budget, and an info
finding says when a file was too big for it.

Main entry points:
- is_adapter(header) / read_header(path) -> (header, data_start): bounded safetensors header.
- read_gguf(path) -> the same pair for a GGUF adapter (tensor names ending in .lora_a / .lora_b).
- score_file(path, budget=None) -> AdapterScore: per-matrix stats + the adapter score.
- scan_adapter(path, threshold=None, matrix_threshold=None, target=None) -> list[Finding]; [] for a
  safetensors or GGUF file that is not a LoRA adapter.
- matrix_spectrum(a_rows, b_cols) / spectral_stats(sq_singulars): the maths, usable alone.
- resolve_thresholds(threshold=None) -> (threshold, matrix_threshold, source).
- calibrate(paths, margin) -> dict; save_calibration(dict, path).
- main(argv): `score PATH... [--json] [--threshold T]`, `calibrate PATH... [--save] [--margin M]`.

Reads/writes: reads *.safetensors (header capped at 64 MiB; tensors read by offset, each
bounded by the file size). Reads the calibration file ~/.llmguard/lora_calibration.json (or env
LLMGUARD_LORA_CALIBRATION) and env LLMGUARD_LORA_THRESHOLD. Writes only that calibration file,
and only on `calibrate --save`.

Rules and invariants:
- All file content is hostile data: header length, offsets, dtypes and shapes are validated
  against the file size before any read; nothing is ever unpickled or executed.
- Threshold order: explicit argument > env LLMGUARD_LORA_THRESHOLD > calibration file >
  DEFAULT_THRESHOLD. A finding says which source it used; the default is marked uncalibrated.
- Rank-1 pairs and all-zero updates (B still at its zero init) are left out of the score:
  their concentration is 1 or undefined by construction.
- Scores are scale-free (energy shares), so the LoRA alpha / rank scaling does not matter.

Calibration (how to set the threshold): run `python -m llmguard.lora calibrate DIR...` on
adapters you trust (your own fine-tunes, or official ones from their publishers). It prints
each adapter's score and the max, and with --save writes threshold = max clean score + margin
(default 0.05, capped at 0.99) and matrix_threshold = max clean matrix concentration + margin
to the calibration file. Use at least five adapters of the same base model and rank; scores
are not comparable across very different ranks.

Tests: tests/test_lora.py builds synthetic safetensors in temp dirs: header parsing and every
malformed-header refusal, F32 / F16 / BF16 decoding, PEFT and kohya naming, spectra against
known singular values (pure path; numpy path when installed), clean vs rank-collapsed
adapters, the budget skip, threshold resolution and calibration, and the scan hook.
GGUF adapters: tests/test_gate.py. Not tested: real adapters from the hub, quantised GGUF adapters (skipped, info), conv LoRA with k > 1 up-kernels, DoRA magnitudes (ignored).

Gotchas:
- GGUF writes dimensions the other way round (fastest first), so read_gguf turns them before pairing.
- The default threshold 0.70 is a guess until calibrated: normal LoRA updates are already
  low effective rank, so clean adapters can sit at 0.4-0.7. Calibrate before trusting it.
- The pure-Python path costs about r*r*(in+out) multiply-adds per pair; a rank-64 adapter on
  an 8B model is well past the default budget and becomes an info `lora.skipped`. Install
  numpy for those (`pip install numpy`) or raise the budget with `score --budget`.
- Gram matrices square the condition number; tiny singular values lose precision, which does
  not matter for energy shares but means `eff_rank` is approximate.
"""
from __future__ import annotations

import argparse
import json
import math
import operator
import os
import re
import struct
import sys
import time
from array import array
from dataclasses import asdict, dataclass, field

try:
    from . import gguf
    from .findings import Finding
except ImportError:  # run as a plain script
    from llmguard import gguf
    from llmguard.findings import Finding

try:
    import numpy as _np
    HAVE_NUMPY = True
except ImportError:  # pragma: no cover - depends on environment
    _np = None
    HAVE_NUMPY = False

MAX_HEADER = 64 * 1024 * 1024
DEFAULT_THRESHOLD = 0.70          # mean top-1 energy share; uncalibrated guess
DEFAULT_MATRIX_THRESHOLD = 0.98   # a single matrix this concentrated is reported (low)
DEFAULT_BUDGET = 60_000_000       # pure-Python multiply-adds per file (~a few seconds)
CALIBRATION_FILE = os.path.join(os.path.expanduser("~"), ".llmguard", "lora_calibration.json")

DTYPES = {"F64": 8, "F32": 4, "F16": 2, "BF16": 2}
ALL_DTYPES = {"F64": 8, "F32": 4, "F16": 2, "BF16": 2, "I64": 8, "I32": 4, "I16": 2, "I8": 1, "U8": 1,
              "BOOL": 1, "F8_E4M3": 1, "F8_E5M2": 1, "U16": 2, "U32": 4, "U64": 8}
_PAIR_RE = re.compile(r"lora_(A|B|a|b|down|up)(?=[._]|$)")
_A_NAMES, _B_NAMES = {"A", "a", "down"}, {"B", "b", "up"}
_GGML_DTYPES = {0: "F32", 1: "F16", 28: "F64", 30: "BF16"}


class SafetensorsError(ValueError):
    pass


# ---------------------------------------------------------------- safetensors header

def read_header(path: str) -> tuple[dict, int]:
    """Return (tensor table, absolute offset of the data section). Raises SafetensorsError."""
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        raw = fh.read(8)
        if len(raw) < 8:
            raise SafetensorsError("file shorter than the 8-byte header length")
        (n,) = struct.unpack("<Q", raw)
        if n == 0 or n > MAX_HEADER or n + 8 > size:
            raise SafetensorsError(f"header length {n} is impossible for a {size}-byte file")
        blob = fh.read(n)
    try:
        header = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise SafetensorsError(f"header is not JSON ({e.__class__.__name__})") from None
    if not isinstance(header, dict):
        raise SafetensorsError("header is not a JSON object")
    data_start, data_len = 8 + n, size - 8 - n
    for name, t in header.items():
        if name == "__metadata__":
            continue
        if not isinstance(t, dict):
            raise SafetensorsError(f"tensor {name[:80]!r} entry is not an object")
        dt, shape, offs = t.get("dtype"), t.get("shape"), t.get("data_offsets")
        if dt not in ALL_DTYPES:
            raise SafetensorsError(f"tensor {name[:80]!r} has unknown dtype {str(dt)[:20]!r}")
        if not (isinstance(shape, list) and all(isinstance(d, int) and not isinstance(d, bool) and d >= 0 for d in shape)):
            raise SafetensorsError(f"tensor {name[:80]!r} has a bad shape")
        if not (isinstance(offs, list) and len(offs) == 2 and all(isinstance(o, int) and not isinstance(o, bool) for o in offs)
                and 0 <= offs[0] <= offs[1] <= data_len):
            raise SafetensorsError(f"tensor {name[:80]!r} data_offsets fall outside the file")
        if offs[1] - offs[0] != math.prod(shape) * ALL_DTYPES[dt]:
            raise SafetensorsError(f"tensor {name[:80]!r} byte length does not match dtype x shape")
    return header, data_start


def read_gguf(path: str) -> tuple[dict, int]:
    """read_header for a GGUF file. Tensors that are not LoRA halves are left out."""
    size = os.path.getsize(path)
    try:
        table = gguf.tensor_table(path)
    except gguf.GGUFError as e:
        raise SafetensorsError(f"GGUF: {e}") from None
    header = {}
    for name, dims, kind, offset in table.tensors:
        if not _PAIR_RE.search(name):
            continue
        dt, shape = _GGML_DTYPES.get(kind, f"ggml type {kind}"), dims[::-1]
        nbytes = math.prod(shape) * DTYPES[dt] if dt in DTYPES else 0
        if table.data_start + offset + nbytes > size:
            raise SafetensorsError(f"tensor {name[:80]!r} lies outside the file")
        header[name] = {"dtype": dt, "shape": shape, "data_offsets": [offset, offset + nbytes]}
    return header, table.data_start


def is_adapter(header: dict) -> bool:
    return any(_PAIR_RE.search(k) for k in header if k != "__metadata__")


def pairs(header: dict) -> tuple[list[tuple[str, str, str]], list[str]]:
    """[(key, a_name, b_name)] for every complete pair, plus names of tensors without a partner."""
    a, b = {}, {}
    for name in header:
        m = _PAIR_RE.search(name)
        if not m or name == "__metadata__":
            continue
        key = name[:m.start()] + "lora_*" + name[m.end():]
        (a if m.group(1) in _A_NAMES else b)[key] = name
    keys = sorted(set(a) & set(b))
    lonely = sorted(a[k] for k in set(a) - set(b)) + sorted(b[k] for k in set(b) - set(a))
    return [(k, a[k], b[k]) for k in keys], lonely


def _read_floats(fh, data_start: int, t: dict):
    """Flat float sequence (array('f'/'d') or numpy float64) for one tensor."""
    dt, (s, e) = t["dtype"], t["data_offsets"]
    fh.seek(data_start + s)
    raw = fh.read(e - s)
    if len(raw) != e - s:
        raise SafetensorsError("tensor data truncated")
    if HAVE_NUMPY:
        if dt == "BF16":
            u = _np.frombuffer(raw, dtype="<u2").astype(_np.uint32) << 16
            return u.view(_np.float32).astype(_np.float64)
        return _np.frombuffer(raw, dtype={"F64": "<f8", "F32": "<f4", "F16": "<f2"}[dt]).astype(_np.float64)
    if dt == "F16":
        return array("d", struct.unpack(f"<{len(raw) // 2}e", raw))
    if dt == "BF16":
        buf = bytearray(len(raw) * 2)
        buf[2::4], buf[3::4] = raw[0::2], raw[1::2]
        raw, dt = bytes(buf), "F32"
    out = array("f" if dt == "F32" else "d")
    out.frombytes(raw)
    if sys.byteorder != "little":  # pragma: no cover
        out.byteswap()
    return out


def _as_matrix_dims(shape: list[int], role: str) -> tuple[int, int] | None:
    """(rows, cols) for an A (r x in...) or B (out x r [x 1 x 1]) tensor; None if unusable."""
    if len(shape) < 2:
        return None
    if role == "A":
        return shape[0], math.prod(shape[1:])
    if math.prod(shape[2:]) != 1:
        return None
    return shape[0], shape[1]


# ---------------------------------------------------------------- the maths

def _jacobi(m: list[list[float]], vectors: bool = False, sweeps: int = 60):
    """Eigenvalues (and column eigenvectors) of a small symmetric matrix, cyclic Jacobi."""
    n = len(m)
    a = [row[:] for row in m]
    v = [[1.0 if i == j else 0.0 for j in range(n)] for i in range(n)] if vectors else None
    for _ in range(sweeps):
        off = sum(a[i][j] * a[i][j] for i in range(n) for j in range(i + 1, n))
        scale = sum(a[i][i] * a[i][i] for i in range(n)) or 1.0
        if off <= 1e-22 * scale:
            break
        for p in range(n - 1):
            for q in range(p + 1, n):
                apq = a[p][q]
                if abs(apq) < 1e-300:
                    continue
                theta = (a[q][q] - a[p][p]) / (2.0 * apq)
                t = (1.0 if theta >= 0 else -1.0) / (abs(theta) + math.sqrt(theta * theta + 1.0))
                c = 1.0 / math.sqrt(t * t + 1.0)
                s = t * c
                for k in range(n):
                    akp, akq = a[k][p], a[k][q]
                    a[k][p], a[k][q] = c * akp - s * akq, s * akp + c * akq
                for k in range(n):
                    apk, aqk = a[p][k], a[q][k]
                    a[p][k], a[q][k] = c * apk - s * aqk, s * apk + c * aqk
                if v is not None:
                    for k in range(n):
                        vkp, vkq = v[k][p], v[k][q]
                        v[k][p], v[k][q] = c * vkp - s * vkq, s * vkp + c * vkq
    vals = [a[i][i] for i in range(n)]
    return (vals, v) if vectors else vals


def _gram(rows) -> list[list[float]]:
    n = len(rows)
    g = [[0.0] * n for _ in range(n)]
    for i in range(n):
        ri = rows[i]
        for j in range(i, n):
            g[i][j] = g[j][i] = float(sum(map(operator.mul, ri, rows[j])))
    return g


def matrix_spectrum(a_rows, b_cols) -> list[float]:
    """Squared singular values of B@A, from A's rows (r x in) and B's columns (r x out).

    sigma^2(B A) are the eigenvalues of Ga^(1/2) V' Gb V Ga^(1/2) with Ga = A A' = V D V' and
    Gb = B' B: both r x r, so B@A (out x in) is never formed."""
    r = len(a_rows)
    if HAVE_NUMPY and not isinstance(a_rows, list):
        ga, gb = a_rows @ a_rows.T, b_cols @ b_cols.T
        d, v = _np.linalg.eigh(ga)
        sq = _np.sqrt(_np.clip(d, 0.0, None))
        c = (v.T @ gb @ v) * sq[:, None] * sq[None, :]
        return [float(x) for x in _np.clip(_np.linalg.eigvalsh((c + c.T) / 2.0), 0.0, None)]
    ga, gb = _gram(a_rows), _gram(b_cols)
    d, v = _jacobi(ga, vectors=True)
    sq = [math.sqrt(max(x, 0.0)) for x in d]
    w = [[sum(v[k][i] * gb[k][l] * v[l][j] for k in range(r) for l in range(r)) for j in range(r)] for i in range(r)]
    c = [[sq[i] * w[i][j] * sq[j] for j in range(r)] for i in range(r)]
    c = [[(c[i][j] + c[j][i]) / 2.0 for j in range(r)] for i in range(r)]
    return [max(x, 0.0) for x in _jacobi(c)]


def spectral_stats(sq_singulars: list[float]) -> dict | None:
    """{'top1', 'entropy', 'eff_rank', 'energy'} or None when the update is all zero."""
    vals = sorted((max(x, 0.0) for x in sq_singulars), reverse=True)
    total = sum(vals)
    if total <= 0.0 or not math.isfinite(total):
        return None
    p = [x / total for x in vals]
    h = -sum(x * math.log(x) for x in p if x > 0.0)
    n = len(p)
    return {"top1": p[0], "entropy": h / math.log(n) if n > 1 else 0.0, "eff_rank": math.exp(h), "energy": total}


# ---------------------------------------------------------------- scoring a file

@dataclass
class MatrixScore:
    name: str
    rank: int
    top1: float
    entropy: float
    eff_rank: float
    energy: float


@dataclass
class AdapterScore:
    path: str
    adapter: bool = False
    matrices: list[MatrixScore] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)     # reasons, one per matrix or file
    unpaired: list[str] = field(default_factory=list)
    error: str = ""
    backend: str = "numpy" if HAVE_NUMPY else "python"
    seconds: float = 0.0

    @property
    def score(self) -> float | None:
        return sum(m.top1 for m in self.matrices) / len(self.matrices) if self.matrices else None

    @property
    def mean_entropy(self) -> float | None:
        return sum(m.entropy for m in self.matrices) / len(self.matrices) if self.matrices else None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["score"], d["mean_entropy"] = self.score, self.mean_entropy
        return d


def score_file(path: str, budget: int | None = None) -> AdapterScore:
    out = AdapterScore(path=path)
    t0 = time.monotonic()
    try:
        header, data_start = (read_gguf if gguf.is_gguf(path) else read_header)(path)
    except (OSError, SafetensorsError) as e:
        out.error = str(e)
        return out
    if not is_adapter(header):
        return out
    out.adapter = True
    plist, out.unpaired = pairs(header)
    left = DEFAULT_BUDGET if budget is None else budget
    with open(path, "rb") as fh:
        for key, an, bn in plist:
            ta, tb = header[an], header[bn]
            if ta["dtype"] not in DTYPES or tb["dtype"] not in DTYPES:
                out.skipped.append(f"{key}: dtype {ta['dtype']}/{tb['dtype']} not supported")
                continue
            da, db = _as_matrix_dims(ta["shape"], "A"), _as_matrix_dims(tb["shape"], "B")
            if not da or not db or da[0] != db[1]:
                out.skipped.append(f"{key}: shapes {ta['shape']} / {tb['shape']} do not pair")
                continue
            r, n_in, n_out = da[0], da[1], db[0]
            if r < 2:
                out.skipped.append(f"{key}: rank {r} (concentration is 1 by construction)")
                continue
            if not HAVE_NUMPY:
                cost = r * r * (n_in + n_out) // 2 + 2 * r ** 4
                if cost > left:
                    out.skipped.append(f"{key}: over the pure-Python budget (needs numpy)")
                    continue
                left -= cost
            a_flat, b_flat = _read_floats(fh, data_start, ta), _read_floats(fh, data_start, tb)
            if HAVE_NUMPY:
                if not (_np.isfinite(a_flat).all() and _np.isfinite(b_flat).all()):
                    out.skipped.append(f"{key}: NaN or infinite weights")
                    continue
                a_rows = a_flat.reshape(r, n_in)
                b_cols = b_flat.reshape(n_out, r).T.copy()
            else:
                if not all(map(math.isfinite, a_flat)) or not all(map(math.isfinite, b_flat)):
                    out.skipped.append(f"{key}: NaN or infinite weights")
                    continue
                a_rows = [a_flat[i * n_in:(i + 1) * n_in] for i in range(r)]
                b_cols = [b_flat[j::r] for j in range(r)]
            st = spectral_stats(matrix_spectrum(a_rows, b_cols))
            if st is None:
                out.skipped.append(f"{key}: all-zero update")
                continue
            out.matrices.append(MatrixScore(name=key, rank=r, **st))
    out.seconds = round(time.monotonic() - t0, 3)
    return out


# ---------------------------------------------------------------- thresholds and calibration

def _calibration_path() -> str:
    return os.environ.get("LLMGUARD_LORA_CALIBRATION") or CALIBRATION_FILE


def resolve_thresholds(threshold: float | None = None, matrix_threshold: float | None = None) -> tuple[float, float, str]:
    cal: dict = {}
    try:
        with open(_calibration_path(), encoding="utf-8") as fh:
            loaded = json.load(fh)
        if isinstance(loaded, dict):
            cal = loaded
    except (OSError, ValueError):
        pass

    def num(x):
        try:
            v = float(x)
        except (TypeError, ValueError):
            return None
        return v if 0.0 < v <= 1.0 else None

    mt = num(matrix_threshold) or num(cal.get("matrix_threshold")) or DEFAULT_MATRIX_THRESHOLD
    if num(threshold) is not None:
        return num(threshold), mt, "option"
    if num(os.environ.get("LLMGUARD_LORA_THRESHOLD")) is not None:
        return num(os.environ.get("LLMGUARD_LORA_THRESHOLD")), mt, "env LLMGUARD_LORA_THRESHOLD"
    if num(cal.get("threshold")) is not None:
        return num(cal["threshold"]), mt, f"calibration ({cal.get('n_adapters', '?')} clean adapters)"
    return DEFAULT_THRESHOLD, mt, "default, uncalibrated"


def calibrate(paths: list[str], margin: float = 0.05, budget: int | None = None) -> dict:
    scores = [s for s in (score_file(p, budget) for p in _adapter_files(paths)) if s.score is not None]
    if not scores:
        return {"n_adapters": 0, "adapters": []}
    max_score = max(s.score for s in scores)
    max_matrix = max(m.top1 for s in scores for m in s.matrices)
    return {
        "threshold": round(min(max_score + margin, 0.99), 4),
        "matrix_threshold": round(min(max_matrix + margin, 0.999), 4),
        "n_adapters": len(scores), "margin": margin,
        "max_clean_score": round(max_score, 4), "max_clean_matrix": round(max_matrix, 4),
        "date": time.strftime("%Y-%m-%d"),
        "adapters": [{"path": s.path, "score": round(s.score, 4), "matrices": len(s.matrices)} for s in scores],
    }


def save_calibration(cal: dict, path: str | None = None) -> str:
    path = path or _calibration_path()
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(cal, fh, indent=2)
    return path


# ---------------------------------------------------------------- findings

def scan_adapter(path: str, threshold: float | None = None, matrix_threshold: float | None = None,
                 budget: int | None = None, target: str | None = None) -> list[Finding]:
    """Findings for one safetensors or GGUF file; [] when it is not a LoRA adapter. target: the name to show."""
    s = score_file(path, budget)
    path = target or path
    if s.error:
        if s.path.lower().endswith(".safetensors"):
            return [Finding("medium", "lora.format", path, f"malformed safetensors header: {s.error}")]
        return []
    if not s.adapter:
        return []
    thr, mthr, source = resolve_thresholds(threshold, matrix_threshold)
    out: list[Finding] = []
    if s.unpaired:
        out.append(Finding("low", "lora.unpaired", path, f"{len(s.unpaired)} LoRA tensor(s) without a partner",
                           "\n".join(s.unpaired[:20])))
    if s.skipped:
        budget_hit = sum("budget" in x for x in s.skipped)
        msg = f"{len(s.skipped)} of {len(s.skipped) + len(s.matrices)} matrix pairs not scored"
        if budget_hit:
            msg += f" ({budget_hit} over the pure-Python budget: install numpy to score them)"
        out.append(Finding("info", "lora.skipped", path, msg, "\n".join(s.skipped[:20])))
    if s.score is None:
        return out
    worst = sorted(s.matrices, key=lambda m: -m.top1)
    detail = (f"score (mean top-1 energy share) {s.score:.3f}, mean normalised entropy {s.mean_entropy:.3f}, "
              f"{len(s.matrices)} matrices, threshold {thr:.3f} ({source}), backend {s.backend}, {s.seconds}s\n"
              + "\n".join(f"{m.name}: top1 {m.top1:.3f} entropy {m.entropy:.3f} eff_rank {m.eff_rank:.2f} (r={m.rank})"
                          for m in worst[:5]))
    if s.score >= thr:
        out.append(Finding("medium", "lora.spectral", path,
                           f"adapter update is concentrated in few directions (score {s.score:.3f} >= {thr:.3f}); "
                           "backdoored LoRAs look like this. Verify its source or probe it with --adapter", detail))
    else:
        out.append(Finding("info", "lora.score", path, f"LoRA spectral score {s.score:.3f} (threshold {thr:.3f}, {source})",
                           detail))
    hot = [m for m in s.matrices if m.top1 >= mthr]
    rest = sorted(m.energy for m in s.matrices if m.top1 < mthr)
    spread = sorted(m.top1 for m in s.matrices)[len(s.matrices) // 2]
    # A backdoor can sit in a few layers only, where the mean hides it. A barely trained layer also looks like rank 1, but is weak.
    strong = [m for m in hot if rest and m.rank >= 4 and m.energy >= rest[len(rest) // 2]]
    if strong and s.score < thr and spread < 0.6 and len(hot) * 4 <= len(s.matrices):
        out.append(Finding("medium", "lora.outlier", path, f"{len(strong)} part(s) of the adapter change the model in a single direction, and as strongly "
                           "as the rest, while the other parts do not: a backdoor kept to a few layers looks like this",
                           "\n".join(f"{m.name}: {m.top1:.4f}" for m in strong[:20])))
    elif hot:
        out.append(Finding("low", "lora.outlier", path,
                           f"{len(hot)} matrix pair(s) are almost rank-1 (top-1 share >= {mthr:.3f})",
                           "\n".join(f"{m.name}: {m.top1:.4f}" for m in hot[:20])))
    return out


# ---------------------------------------------------------------- CLI

def _adapter_files(paths: list[str]) -> list[str]:
    files = []
    for p in paths:
        if os.path.isfile(p):
            files.append(p)
        elif os.path.isdir(p):
            for d, _dirs, fs in os.walk(p):
                files += [os.path.join(d, f) for f in sorted(fs) if f.lower().endswith(".safetensors")]
    return files


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m llmguard.lora", description="LoRA adapter spectral score.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("score", help="score adapters (files or folders)")
    s.add_argument("paths", nargs="+")
    s.add_argument("--threshold", type=float, help="flag at or above this mean top-1 share")
    s.add_argument("--budget", type=int, help=f"pure-Python multiply-add budget per file (default {DEFAULT_BUDGET})")
    s.add_argument("--json", action="store_true")
    c = sub.add_parser("calibrate", help="score adapters you trust and suggest a threshold")
    c.add_argument("paths", nargs="+")
    c.add_argument("--margin", type=float, default=0.05)
    c.add_argument("--budget", type=int)
    c.add_argument("--save", action="store_true", help=f"write the thresholds to {CALIBRATION_FILE}")
    a = ap.parse_args(argv)
    if a.cmd == "calibrate":
        cal = calibrate(a.paths, a.margin, a.budget)
        print(json.dumps(cal, indent=2))
        if not cal["n_adapters"]:
            print("no scorable LoRA adapters found", file=sys.stderr)
            return 2
        if a.save:
            print(f"saved to {save_calibration(cal)}", file=sys.stderr)
        return 0
    findings = []
    for f in _adapter_files(a.paths):
        findings += scan_adapter(f, a.threshold, budget=a.budget)
    if a.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        from .findings import render_text
        print(render_text(findings))
    return 1 if any(f.severity in ("high", "medium") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
