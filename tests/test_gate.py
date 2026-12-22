"""
Category: tests (unittest).

Purpose: Covers what the Gate gained on 2026-12-18: the GGUF parser on crafted headers, the hash cache that notices a
change with its date put back, hashed Ollama records, signatures in provenance records, GGUF LoRA adapters, the
look-alike letter check and the make target reader.

Where it fits: run with `python -m unittest discover -s tests`. Samples come from benchcases.py where one exists.

Main entry points: HeaderTests, HashCacheTests, RecordTests, LoraTests, LookalikeTests, MakeTests.

Reads/writes: temp folders only.

Rules and invariants: offline; nothing in a sample is run; the user's records and keys are never touched.

Tests: n/a. Not tested: a file system without change times on Windows (the missing stamp is faked).

Gotchas: the change time moves in steps of 100 ns or more, so a test that writes twice at once could see one stamp; the
writes here come after a full hash of the file.
"""
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llmguard import benchcases as bc  # noqa: E402
from llmguard import gguf, lookalike, lora, projectscan, provenance, template_scan  # noqa: E402


class Temp(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tmp = os.path.realpath(t.name)
        self.prov = os.path.join(self.tmp, "prov")

    def scan(self, path, **kw):
        return template_scan.scan_paths([path], bc._opts(self.tmp, **kw))


class HeaderTests(Temp):
    def test_every_cut_gives_a_gguf_error(self):
        path = os.path.join(self.tmp, "m.gguf")
        gguf.write_gguf(path, {"general.architecture": "llama", "tokenizer.chat_template": "{{ x }}", "a.list": ["x", "y"]}, (("w", (64,), 0, 256),))
        with open(path, "rb") as fh:
            data = fh.read()
        for n in range(4, len(data) - 256 - 32):
            bc.put(self.tmp, "m.gguf", data[:n])
            with self.assertRaises(gguf.GGUFError, msg=n):
                gguf.tensor_table(path)

    def test_repeated_fields_are_kept(self):
        path = bc.put(self.tmp, "m.gguf", bc.raw_gguf([("a", "1"), ("a", "2"), ("__duplicates__", "x")]))
        meta = gguf.read_metadata(path)
        self.assertEqual(meta["a"], "1")
        self.assertEqual(meta["__duplicates__"], [("a", "2"), ("__duplicates__", "x")])

    def test_limits(self):
        path = bc.put(self.tmp, "m.gguf", bc.raw_gguf([("k" * 70_000, "v")]))
        self.assertRaises(gguf.GGUFError, gguf.read_metadata, path)
        bc.put(self.tmp, "m.gguf", bc.raw_gguf([("a", "x" * 600), ("b", "x" * 600)]))
        with mock.patch.object(gguf, "MAX_KEPT", 1000):
            self.assertRaises(gguf.GGUFError, gguf.read_metadata, path)
        bc.put(self.tmp, "m.gguf", bc.raw_gguf([], [("w", [1, 1, 1, 1, 1], 0, 0)], bytes(32)))
        self.assertRaises(gguf.GGUFError, gguf.tensor_table, path)

    def test_lists_read_whole(self):
        path = os.path.join(self.tmp, "m.gguf")
        gguf.write_gguf(path, {"a": ["x", "yy"]})
        self.assertEqual(gguf.read_metadata(path, keep_arrays=True)["a"], ["x", "yy"])
        self.assertIsInstance(gguf.read_metadata(path)["a"], gguf.Skipped)


class HashCacheTests(Temp):
    def test_unchanged_files_are_hashed_once_and_changed_ones_again(self):
        path, store = bc.put(self.tmp, "w.bin", b"a" * 100), provenance.Store(self.prov)
        with mock.patch.object(provenance, "_sha256_file", side_effect=provenance._sha256_file) as h:
            first = store.hash_file(path)
            self.assertEqual(provenance.Store(self.prov).hash_file(path), first)
            self.assertEqual(h.call_count, 1)
            st = os.stat(path)
            time.sleep(0.02)
            with open(path, "r+b") as fh:
                fh.write(b"b")
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
            self.assertEqual(os.stat(path).st_mtime_ns, st.st_mtime_ns)
            self.assertNotEqual(provenance.Store(self.prov).hash_file(path), first)
            self.assertEqual(h.call_count, 2)

    def test_no_change_time_or_fresh_means_no_cache(self):
        path = bc.put(self.tmp, "w.bin", b"a")
        with mock.patch.object(provenance, "_sha256_file", return_value="0" * 64) as h:
            for _ in range(2):
                provenance.Store(self.prov, fresh=True).hash_file(path)
            self.assertEqual(h.call_count, 2)
            with mock.patch.object(provenance, "change_stamp", return_value=None):
                for _ in range(2):
                    provenance.Store(self.prov).hash_file(path)
            self.assertEqual(h.call_count, 4)


class RecordTests(Temp):
    def model(self):
        d = os.path.join(self.tmp, "model")
        bc.put(d, "config.json", {"model_type": "qwen3"})
        gguf.write_gguf(os.path.join(d, "m.gguf"), {"general.architecture": "qwen3"}, (("w", (64,), 0, 256),))
        bc.put(d, "model.sig", bc.model_sig(d, ["config.json", "m.gguf"]))
        bc.put(self.tmp, ".keys/lab.pub", bc.ec_public(bc.EC_TEST))
        return d

    def test_signature_is_stored_and_losing_it_is_reported(self):
        d = self.model()
        self.scan(d, provenance_dir=self.prov, record=True)
        rec = next(provenance.Store(self.prov).records())
        self.assertEqual((rec["signature"]["status"], rec["signature"]["signer"]), ("verified", "lab"))
        os.remove(os.path.join(d, "model.sig"))
        self.assertTrue(any("was signed by 'lab'" in f.message for f in self.scan(d, provenance_dir=self.prov)))
        gguf.write_gguf(os.path.join(d, "m.gguf"), {"general.architecture": "llama"}, (("w", (64,), 0, 256),))
        self.assertTrue(any(f.severity == "high" and "was signed by 'lab'" in f.message for f in self.scan(d, provenance_dir=self.prov)))

    def test_damaged_ollama_blob_is_never_recorded(self):
        models = os.path.join(self.tmp, "models")
        digest = "a" * 64
        part = os.path.join(models, "blobs", "sha256-" + digest)
        os.makedirs(os.path.dirname(part))
        gguf.write_gguf(part, {"general.architecture": "qwen3"})
        bc.put(models, "manifests/registry.ollama.ai/library/m/latest",
               {"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:" + digest}]})
        for kw in ({"provenance_dir": self.prov, "record": True}, {"provenance_dir": self.prov, "verify": True}, {"verify": True}):
            self.assertEqual([f.severity for f in self.scan(models, **kw) if f.check == "ollama.integrity"], ["high"], kw)
        self.assertEqual(list(provenance.Store(self.prov).records()), [])

    def test_loose_adapters_and_refused_pickles_get_a_record(self):
        bc.put(self.tmp, "m/adapter_model.safetensors", bc.adapter_bytes(1, 0.0))
        bc.put(self.tmp, "m/w.pkl", b"\x80\x02cbuiltins\nprint\n.")
        self.scan(os.path.join(self.tmp, "m"), provenance_dir=self.prov, record=True)
        recs = {os.path.basename(r["paths"][0]): r["scan"]["verdict"] for r in provenance.Store(self.prov).records()}
        self.assertEqual(recs, {"adapter_model.safetensors": "pass", "w.pkl": "fail"})

    def test_a_bad_trusted_key_is_reported_only_when_it_matters(self):
        d = self.model()
        bc.put(self.tmp, ".keys/bad.pub", b"junk")
        self.assertEqual(sum(f.check == "signature.key" for f in self.scan(d)), 1)
        os.remove(os.path.join(d, "model.sig"))
        self.assertFalse(any(f.check == "signature.key" for f in self.scan(d)))


class LoraTests(Temp):
    def test_gguf_and_safetensors_agree(self):
        parts = bc.mixed_adapter(5, "decay")
        a = lora.score_file(bc.put(self.tmp, "a.safetensors", bc.safetensors_adapter(parts)))
        b = lora.score_file(bc.put(self.tmp, "b.gguf", bc.gguf_adapter(parts)))
        self.assertEqual((len(a.matrices), len(b.matrices), b.error), (8, 8, ""))
        self.assertAlmostEqual(a.score, b.score, places=6)

    def test_base_model_gguf_is_no_adapter(self):
        path = os.path.join(self.tmp, "m.gguf")
        gguf.write_gguf(path, {"general.architecture": "qwen3"}, (("w", (64,), 0, 256),))
        self.assertEqual(lora.scan_adapter(path), [])


class LookalikeTests(unittest.TestCase):
    def test_words(self):
        for word in ("ign\u043ere", "p\u0430ypal", "s\u0443stem", "\u0410dmin"):
            self.assertEqual(lookalike.mixed_words(f"please {word} it"), [word])
        for text in ("PDF\u0430 VIP\u043e\u0432 SMS\u043a\u0438", "\u041f\u0440\u0438\u0432\u0435\u0442, world", "IFN\u03b1 TGF\u03b2", "na\u00efve caf\u00e9 Gr\u00f6\u00dfe",
                     "USB-\u043a\u0430\u0431\u0435\u043b\u044c", "\u65e5\u672c\u8a9eText", "plain text"):
            self.assertEqual(lookalike.mixed_words(text), [], ascii(text))
        self.assertEqual(lookalike.shown("ign\u043ere"), "ign[U+043E]re")


class MakeTests(unittest.TestCase):
    def test_only_what_the_target_reaches(self):
        text = "X = one\nall: a\na: b\n\t@echo $(X)\nb: ; two\nc:\n\tthree\n.PHONY: all\n"
        self.assertEqual(projectscan.make_commands(text, []), "echo one\ntwo")
        self.assertEqual(projectscan.make_commands(text, ["c"]), "three")
        self.assertEqual(projectscan.make_commands(text, ["none"]), "")

    def test_submake_shell_lines_and_loops(self):
        self.assertIn("deep", projectscan.make_commands("a:\n\t$(MAKE) b\nb: a\n\tdeep\n", ["a"]))
        self.assertIn("V := $(shell now)", projectscan.make_commands("V := $(shell now)\na:\n\tx\n", ["a"]))
        self.assertLess(len(projectscan.make_commands("A=$(A)$(A)$(A)\na:\n\t$(A)\n", ["a"])), 20_000)

    def test_stays_fast(self):
        for piece in ("a:", "a: b\n", "\tx\n", "A=$(A)\n", "make ", "$(shell", "x = ", "in an issue include "):
            blob, t = piece * (100_000 // len(piece)), time.perf_counter()
            projectscan.make_commands(blob, [])
            projectscan._polite_theft(blob)
            list(projectscan._MAKE.finditer(blob))
            self.assertLess(time.perf_counter() - t, 8, piece)


if __name__ == "__main__":
    unittest.main()
