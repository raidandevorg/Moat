"""
Category: tests (unittest) for llmguard/lora.py and its hook in template_scan.py.

Purpose: Proves the LoRA spectral score on synthetic safetensors adapters built in temp dirs:
the bounded header parser and its refusals, F32 / F16 / BF16 decoding, PEFT (lora_A/lora_B)
and kohya (lora_down/lora_up) pairing, singular values against a brute-force reference, clean
(spread) vs rank-collapsed (backdoor-like) adapters, the pure-Python budget skip, threshold
resolution order and calibration, and that `scan` scores adapter files it walks.

Where it fits: `python -m unittest discover -s tests`. Imports llmguard.lora and
llmguard.template_scan.

Main entry points: write_safetensors() (test helper), the TestCase classes below.

Reads/writes: temp dirs only; LLMGUARD_LORA_CALIBRATION / LLMGUARD_LORA_THRESHOLD are patched
to temp values so ~/.llmguard is never read or written.

Rules and invariants: offline, deterministic (fixed random seeds), no numpy needed. The numpy
backend test runs only when numpy is installed.

Tests: n/a.

Gotchas: the pure-Python budget is per file; tests that need the skip pass a tiny budget
instead of building a big file.
"""
import json
import math
import os
import random
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llmguard import lora, template_scan  # noqa: E402


def _encode(values, dtype):
    if dtype == "F32":
        return struct.pack(f"<{len(values)}f", *values)
    if dtype == "F16":
        return struct.pack(f"<{len(values)}e", *values)
    if dtype == "BF16":
        f32 = struct.pack(f"<{len(values)}f", *values)
        return b"".join(f32[i + 2:i + 4] for i in range(0, len(f32), 4))
    raise ValueError(dtype)


def write_safetensors(path, tensors, metadata=None):
    """tensors: {name: (dtype, shape, flat_values)}"""
    header, blobs, off = {}, [], 0
    if metadata:
        header["__metadata__"] = metadata
    for name, (dtype, shape, vals) in tensors.items():
        b = _encode(vals, dtype)
        header[name] = {"dtype": dtype, "shape": list(shape), "data_offsets": [off, off + len(b)]}
        blobs.append(b)
        off += len(b)
    h = json.dumps(header).encode()
    with open(path, "wb") as fh:
        fh.write(struct.pack("<Q", len(h)) + h + b"".join(blobs))


def _rand(rng, n):
    return [rng.gauss(0.0, 1.0) for _ in range(n)]


def adapter(path, n_layers=4, r=8, d_in=32, d_out=24, collapsed=False, seed=1, dtype="F32", style="peft"):
    """Clean: random A and B (spread spectrum). Collapsed: B@A is nearly rank-1."""
    rng = random.Random(seed)
    t = {}
    an, bn = ("lora_A", "lora_B") if style == "peft" else ("lora_down", "lora_up")
    for i in range(n_layers):
        a = _rand(rng, r * d_in)
        if collapsed:
            u, v = _rand(rng, d_out), _rand(rng, r)
            b = [u[o] * v[j] + 0.01 * rng.gauss(0, 1) for o in range(d_out) for j in range(r)]
        else:
            b = _rand(rng, d_out * r)
        base = f"base_model.model.layers.{i}.self_attn.q_proj"
        t[f"{base}.{an}.weight"] = (dtype, (r, d_in), a)
        t[f"{base}.{bn}.weight"] = (dtype, (d_out, r), b)
    write_safetensors(path, t, {"format": "pt"})
    return path


def brute_sq_singulars(a, b, r, d_in, d_out):
    m = [[sum(b[o * r + j] * a[j * d_in + i] for j in range(r)) for i in range(d_in)] for o in range(d_out)]
    mmt = [[sum(x * y for x, y in zip(m[p], m[q])) for q in range(d_out)] for p in range(d_out)]
    return sorted(lora._jacobi(mmt), reverse=True)[:r]


class HeaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def p(self, name):
        return os.path.join(self.tmp.name, name)

    def test_reads_valid_header_and_detects_adapter(self):
        f = adapter(self.p("a.safetensors"), n_layers=2)
        header, start = lora.read_header(f)
        self.assertTrue(lora.is_adapter(header))
        self.assertEqual(header["__metadata__"], {"format": "pt"})
        plist, lonely = lora.pairs(header)
        self.assertEqual(len(plist), 2)
        self.assertEqual(lonely, [])
        self.assertGreater(start, 8)

    def test_plain_weights_are_not_an_adapter(self):
        f = self.p("model.safetensors")
        write_safetensors(f, {"model.embed.weight": ("F32", (2, 2), [1, 2, 3, 4])})
        self.assertFalse(lora.is_adapter(lora.read_header(f)[0]))
        self.assertEqual(lora.scan_adapter(f), [])

    def test_malformed_headers_are_refused(self):
        cases = {
            "short": b"\x01\x02",
            "huge_len": struct.pack("<Q", 1 << 40) + b"{}",
            "not_json": struct.pack("<Q", 4) + b"nope",
            "not_object": struct.pack("<Q", 2) + b"[]",
        }
        bad_tensor = {"x.lora_A.weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 999]}}
        h = json.dumps(bad_tensor).encode()
        cases["offsets"] = struct.pack("<Q", len(h)) + h + b"\0" * 16
        wrong_len = {"x.lora_A.weight": {"dtype": "F32", "shape": [2, 3], "data_offsets": [0, 16]}}
        h = json.dumps(wrong_len).encode()
        cases["length"] = struct.pack("<Q", len(h)) + h + b"\0" * 16
        bad_dtype = {"x.lora_A.weight": {"dtype": "PICKLE", "shape": [1], "data_offsets": [0, 1]}}
        h = json.dumps(bad_dtype).encode()
        cases["dtype"] = struct.pack("<Q", len(h)) + h + b"\0"
        for name, data in cases.items():
            with self.subTest(name):
                f = self.p(name + ".safetensors")
                with open(f, "wb") as fh:
                    fh.write(data)
                with self.assertRaises(lora.SafetensorsError):
                    lora.read_header(f)
                fs = lora.scan_adapter(f)
                self.assertEqual([x.check for x in fs], ["lora.format"])
                self.assertEqual(fs[0].severity, "medium")

    def test_kohya_names_pair(self):
        f = adapter(self.p("k.safetensors"), n_layers=3, style="kohya")
        plist, lonely = lora.pairs(lora.read_header(f)[0])
        self.assertEqual(len(plist), 3)
        self.assertEqual(lonely, [])

    def test_unpaired_tensor_reported(self):
        f = self.p("u.safetensors")
        write_safetensors(f, {"l.lora_A.weight": ("F32", (2, 3), [1.0] * 6)})
        self.assertIn("lora.unpaired", [x.check for x in lora.scan_adapter(f)])


class MathsTests(unittest.TestCase):
    def test_spectrum_matches_brute_force(self):
        rng = random.Random(7)
        r, d_in, d_out = 3, 6, 5
        a, b = _rand(rng, r * d_in), _rand(rng, d_out * r)
        want = brute_sq_singulars(a, b, r, d_in, d_out)
        a_rows = [a[i * d_in:(i + 1) * d_in] for i in range(r)]
        b_cols = [b[j::r] for j in range(r)]
        got = sorted(lora.matrix_spectrum(a_rows, b_cols), reverse=True)
        for g, w in zip(got, want):
            self.assertAlmostEqual(g, w, delta=1e-6 * max(1.0, w))

    def test_known_singular_values(self):
        # A rows = s_i * e_i, B columns = e_i -> singular values are s_i.
        s = [4.0, 2.0, 1.0, 1.0]
        r, n = len(s), 6
        a_rows = [[s[i] if k == i else 0.0 for k in range(n)] for i in range(r)]
        b_cols = [[1.0 if k == j else 0.0 for k in range(n)] for j in range(r)]
        st = lora.spectral_stats(lora.matrix_spectrum(a_rows, b_cols))
        self.assertAlmostEqual(st["top1"], 16.0 / 22.0, places=9)
        p = [16 / 22, 4 / 22, 1 / 22, 1 / 22]
        self.assertAlmostEqual(st["entropy"], -sum(x * math.log(x) for x in p) / math.log(4), places=9)

    def test_zero_update_is_none(self):
        self.assertIsNone(lora.spectral_stats([0.0, 0.0, 0.0]))


class ScoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = mock.patch.dict(os.environ, {"LLMGUARD_LORA_CALIBRATION": os.path.join(self.tmp.name, "cal.json")})
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop("LLMGUARD_LORA_THRESHOLD", None)

    def p(self, name):
        return os.path.join(self.tmp.name, name)

    def test_clean_vs_collapsed(self):
        clean = lora.score_file(adapter(self.p("clean.safetensors"), seed=3))
        bad = lora.score_file(adapter(self.p("bad.safetensors"), seed=3, collapsed=True))
        self.assertEqual(len(clean.matrices), 4)
        self.assertLess(clean.score, 0.5)
        self.assertGreater(bad.score, 0.95)
        self.assertGreater(clean.mean_entropy, bad.mean_entropy)
        checks = {f.check: f for f in lora.scan_adapter(bad.path)}
        self.assertEqual(checks["lora.spectral"].severity, "medium")
        self.assertIn("default, uncalibrated", checks["lora.spectral"].detail)
        self.assertIn("lora.outlier", checks)
        clean_checks = [f.check for f in lora.scan_adapter(clean.path)]
        self.assertEqual(clean_checks, ["lora.score"])

    def test_half_precision_dtypes(self):
        ref = lora.score_file(adapter(self.p("f32.safetensors"), seed=5)).score
        for dt in ("F16", "BF16"):
            with self.subTest(dt):
                s = lora.score_file(adapter(self.p(dt + ".safetensors"), seed=5, dtype=dt)).score
                self.assertAlmostEqual(s, ref, delta=0.02)

    def test_rank_one_and_zero_init_are_skipped(self):
        f = self.p("r1.safetensors")
        write_safetensors(f, {
            "a.lora_A.weight": ("F32", (1, 4), [1, 2, 3, 4]), "a.lora_B.weight": ("F32", (3, 1), [1, 1, 1]),
            "b.lora_A.weight": ("F32", (2, 4), [1] * 8), "b.lora_B.weight": ("F32", (3, 2), [0] * 6),
        })
        s = lora.score_file(f)
        self.assertIsNone(s.score)
        self.assertEqual(len(s.skipped), 2)
        self.assertEqual([x.check for x in lora.scan_adapter(f)], ["lora.skipped"])

    def test_budget_skip_is_info(self):
        f = adapter(self.p("big.safetensors"))
        with mock.patch.object(lora, "HAVE_NUMPY", False):
            fs = lora.scan_adapter(f, budget=10)
        self.assertEqual([x.check for x in fs], ["lora.skipped"])
        self.assertIn("numpy", fs[0].message)

    def test_threshold_order(self):
        self.assertEqual(lora.resolve_thresholds()[2], "default, uncalibrated")
        lora.save_calibration({"threshold": 0.5, "matrix_threshold": 0.9, "n_adapters": 6})
        thr, mthr, src = lora.resolve_thresholds()
        self.assertEqual((thr, mthr), (0.5, 0.9))
        self.assertIn("calibration (6", src)
        with mock.patch.dict(os.environ, {"LLMGUARD_LORA_THRESHOLD": "0.6"}):
            self.assertEqual(lora.resolve_thresholds()[:1], (0.6,))
            self.assertEqual(lora.resolve_thresholds(0.3)[0], 0.3)
        with mock.patch.dict(os.environ, {"LLMGUARD_LORA_THRESHOLD": "banana"}):
            self.assertEqual(lora.resolve_thresholds()[0], 0.5)

    def test_calibrate_and_threshold_flag(self):
        d = os.path.join(self.tmp.name, "clean")
        os.makedirs(d)
        for i in range(3):
            adapter(os.path.join(d, f"c{i}.safetensors"), seed=10 + i)
        cal = lora.calibrate([d], margin=0.05)
        self.assertEqual(cal["n_adapters"], 3)
        self.assertAlmostEqual(cal["threshold"], cal["max_clean_score"] + 0.05, places=3)
        f = adapter(self.p("c.safetensors"), seed=10)
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(lora.main(["calibrate", d, "--save"]), 0)
            self.assertEqual(lora.main(["score", f, "--threshold", "0.01", "--json"]), 1)
            self.assertEqual(lora.main(["score", f]), 0)
        self.assertTrue(os.path.isfile(os.environ["LLMGUARD_LORA_CALIBRATION"]))

    @unittest.skipUnless(lora.HAVE_NUMPY, "numpy not installed")
    def test_numpy_and_python_agree(self):  # pragma: no cover - depends on environment
        f = adapter(self.p("n.safetensors"), seed=9)
        with_np = lora.score_file(f).score
        with mock.patch.object(lora, "HAVE_NUMPY", False):
            pure = lora.score_file(f).score
        self.assertAlmostEqual(with_np, pure, places=6)


class ScanHookTests(unittest.TestCase):
    def test_scan_paths_scores_adapter_folder(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"LLMGUARD_LORA_CALIBRATION": os.path.join(tmp, "none.json")}):
            d = os.path.join(tmp, "my-adapter")
            os.makedirs(d)
            with open(os.path.join(d, "adapter_config.json"), "w") as fh:
                json.dump({"peft_type": "LORA", "r": 8}, fh)
            adapter(os.path.join(d, "adapter_model.safetensors"), collapsed=True)
            write_safetensors(os.path.join(d, "plain.safetensors"), {"w": ("F32", (2,), [1, 2])})
            fs = template_scan.scan_paths([tmp], template_scan.ScanOptions())
            checks = [(f.check, os.path.basename(f.target)) for f in fs]
            self.assertIn(("lora.spectral", "adapter_model.safetensors"), checks)
            self.assertFalse(any(t == "plain.safetensors" for _c, t in checks))
            off = template_scan.scan_paths([tmp], template_scan.ScanOptions(lora=False))
            self.assertFalse(any(f.check.startswith("lora.") for f in off))
            opt = template_scan.scan_paths([tmp], template_scan.ScanOptions(lora_threshold=0.42))
            spectral = [f for f in opt if f.check == "lora.spectral"]
            self.assertIn("threshold 0.420 (option)", spectral[0].detail)


if __name__ == "__main__":
    unittest.main()
