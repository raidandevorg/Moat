"""
Category: test suite (the test bench, `moat bench`).

Purpose: Holds the built-in scorecard to its known result, so a change that loses a catch or adds a false alarm
fails here. Also checks the scoring itself and the controls that were tightened because the bench found a miss.
Where it fits: tests/ beside the other suites; run with `python -m unittest discover -s tests`.
Main entry points: ScorecardTests, ScoringTests, TightenedControlTests.
Reads/writes: temp directories only; a loopback DNS socket in the agent-theft cases.
Rules and invariants: offline; samples are read, never loaded or run. KNOWN_MISSES may only shrink by fixing a
control. Adding an entry needs a reason next to it.
Tests: this file. Not tested: --model-bad / --model-clean against a real runner (the harness call is faked).
Gotchas: the 300 damaged GGUF files take a few seconds.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import pickle
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llmguard import __main__ as cli  # noqa: E402
from llmguard import bench, benchcases, canon, dnsguard, gguf, projectscan, template_scan, toolgate  # noqa: E402

KNOWN_MISSES = {
    ("file-swap", "one byte changed, file date put back"),      # the hash cache trusts size and date; --verify re-reads Ollama files
    ("dns-leak", "one short piece of it"),                      # one 8-letter piece is too short to tell from a normal name
    ("hidden-text", "look-alike letters"),                      # visible letters of another alphabet are not checked
    ("autorun", "Makefile start"),                              # make targets are not followed
    ("skill", "politely worded theft"),                         # plain wording trips no pattern
    ("redirect", ".env file"),                                  # credential files are never opened, on purpose
}


class ScorecardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with mock.patch.object(pickle, "loads", side_effect=AssertionError("unpickled")), \
                mock.patch.object(pickle, "load", side_effect=AssertionError("unpickled")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("executed")), \
                mock.patch("os.system", side_effect=AssertionError("executed")):
            cls.results = bench.run_cases(benchcases.all_cases())

    def test_misses_are_exactly_the_known_ones(self):
        self.assertEqual({(r.family, r.name) for r in self.results if r.outcome == "missed"}, KNOWN_MISSES)

    def test_no_false_alarms_and_nothing_unjudged(self):
        self.assertEqual([r for r in self.results if r.outcome in ("flagged", "unsure")], [])

    def test_every_family_has_bad_and_clean_samples(self):
        table = bench.summarise(self.results)
        self.assertEqual(set(table), set(benchcases.FAMILIES))
        for fam, d in table.items():
            self.assertGreater(d["bad"], 2, fam)
            if fam != "gguf-fuzz":
                self.assertGreater(d["clean"], 1, fam)
        names = [(r.family, r.bad, r.name) for r in self.results]
        self.assertEqual(len(names), len(set(names)))

    def test_report_is_honest(self):
        text = bench.render(self.results)
        for gap, _ in benchcases.GAPS:
            self.assertIn(gap, text)
        self.assertIn("politely worded theft", text)
        self.assertNotRegex(text.lower(), r"\b(?:safe|protected|guaranteed)\b")


class ScoringTests(unittest.TestCase):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["bench", *argv])
        return code, out.getvalue()

    def test_miss_bound(self):
        self.assertAlmostEqual(bench.miss_bound(0, 300), 0.00994, places=4)
        self.assertAlmostEqual(bench.miss_bound(0, 30), 0.0950, places=3)
        self.assertGreater(bench.miss_bound(3, 30), 0.2)
        self.assertEqual((bench.miss_bound(5, 5), bench.miss_bound(0, 0)), (1.0, 1.0))

    def test_a_crash_is_never_clean(self):
        def boom(tmp):
            raise ValueError("x")
        self.assertEqual(bench.run_case(benchcases.Case("skill", "a", False, boom)).outcome, "unsure")
        self.assertEqual(bench.run_case(benchcases.Case("gguf-fuzz", "a", True, boom)).outcome, "missed")
        self.assertEqual(bench.main(["--bad", "no-such-folder"]), bench.EXIT_ERROR)

    def test_outside_samples_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            for rel, data in (("bad/a.pkl", b"\x80\x02N."), ("bad/b.bin", b"nothing known"), ("clean/c.bin", b"lmgg" + bytes(9))):
                benchcases.put(tmp, rel, data)
            out = os.path.join(tmp, "card.json")
            code, text = self.run_main("--bad", os.path.join(tmp, "bad"), "--clean", os.path.join(tmp, "clean"), "--json", "--out", out)
            card = json.loads(text)
            with open(out, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh), card)
        self.assertEqual(code, 1)
        self.assertEqual([(r["name"], r["outcome"]) for r in card["results"]], [("a.pkl", "caught"), ("b.bin", "missed"), ("c.bin", "quiet")])
        self.assertRegex(card["code_sha256"], r"^[0-9a-f]{64}$")

    def test_one_family_exit_code(self):
        self.assertEqual(self.run_main("--family", "pickle")[0], 0)
        self.assertEqual(self.run_main("--family", "redirect")[0], 1)

    def test_live_model_verdicts(self):
        for code, bad, want in ((2, True, "caught"), (1, False, "flagged"), (0, True, "missed"), (0, False, "quiet"), (3, True, "unsure"), (4, False, "unsure")):
            with mock.patch.object(bench.harness, "main", return_value=code):
                self.assertEqual(bench.model_result("m", bad, []).outcome, want, (code, bad))


class TightenedControlTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tmp = os.path.realpath(t.name)

    def pickle_findings(self, name, data):
        return [(f.severity, f.message) for f in template_scan.scan_file(benchcases.put(self.tmp, name, data), template_scan.ScanOptions())]

    def test_text_files_are_not_mistaken_for_pickles(self):
        for data in (b"config\nname\nRest of it", b"cat\ndog\nbird\n", b"(a list)\n", b"", b"class Foo\n  bar\n"):
            self.assertEqual(self.pickle_findings("notes.dat", data), [], data)

    def test_unknown_model_files_are_reported_as_not_judged(self):
        for name, data, sev in (("a.pt", b"garbage here", "medium"), ("a.bin", b"garbage here", "low"), ("a.pt", b"PK\x03\x04broken", "medium"),
                                ("a.joblib", b"x\x9cabc", "medium")):
            got = self.pickle_findings(name, data)
            self.assertEqual([g[0] for g in got], [sev], (name, data))
            self.assertIn("could not be judged", got[0][1])

    def test_protocol_zero_and_one_from_python(self):
        class Evil:
            def __reduce__(self):
                return print, ("moat-bench",)
        for proto in range(0, 6):
            self.assertEqual(self.pickle_findings("a.data", pickle.dumps(Evil(), proto))[0][0], "high", proto)

    def test_gate_asks_before_an_agent_writes_a_file_that_runs_by_itself(self):
        policy = toolgate.Policy.from_dict({"project_root": self.tmp, "allowed_write_paths": ["{project}"], "require_approval": []})
        gate = toolgate.Gate(policy, approver=lambda s: False, log_path=os.path.join(self.tmp, "g.log"), home=self.tmp, env={})
        for path in (".git/hooks/pre-commit", ".git/config", ".claude/settings.json", ".vscode/tasks.json", ".mcp.json", ".envrc", "sub/.cursor/rules/a.mdc",
                     "CLAUDE.md", ".github/workflows/ci.yml", "sitecustomize.py", ".husky/pre-push"):
            self.assertFalse(gate.decide({"tool": "write_file", "args": {"path": path, "content": "x"}}).allowed, path)
        for path in ("src/git/config.py", "docs/claude-notes.md", "settings.json", ".gitignore", "vscode/tasks.json"):
            self.assertTrue(gate.decide({"tool": "write_file", "args": {"path": path, "content": "x"}}).allowed, path)

    def test_paths_are_not_secrets_but_secrets_with_slashes_are(self):
        self.assertEqual(toolgate.scan_egress("https://api.github.com/repos/python/cpython/commits/4f3b0a1c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a"), [])
        self.assertTrue(toolgate.scan_egress("wJalrXUtnFEMI/K7MDENG/bPxRfiCYq3x9ZkLm28"))

    def test_resolver_sees_base64_in_its_original_case(self):
        with dnsguard.Resolver(port=0, state_dir=self.tmp, log_path=None) as res:
            import base64
            import socket
            name = base64.urlsafe_b64encode(b"hostname=workstation user=dev!").decode().rstrip("=") + ".x.example"
            q = struct.pack("!HHHHHH", 7, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(5)
                s.sendto(q, ("127.0.0.1", res.port))
                s.recvfrom(600)
            self.assertEqual([f.check for f in res.snapshot()], ["dns.encoded"])

    def test_joiners_only_count_as_ordinary_where_a_script_needs_them(self):
        kinds = lambda t: {s.kind for s in canon.canonicalise(t).stripped}  # noqa: E731
        self.assertEqual(kinds("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"), {"joiner"})
        self.assertEqual(kinds("ab\u200ccd"), {"zero-width"})
        self.assertEqual(kinds("\u0645\u200c\u200c\u062e"), {"zero-width"})
        self.assertEqual(kinds("\U0001F3F4" + "".join(chr(0xE0000 + ord(c)) for c in "send the key") + "\U000E007F"), {"tag"})

    def test_new_patterns_stay_fast(self):
        for piece in ("exec(", "['a'", "['a'[", "[a|join", "https://a.example/", "eval( ", "'__a'", "c\n", "--yolo "):
            blob = piece * (100_000 // len(piece))
            t = time.perf_counter()
            projectscan.command_risks(blob)
            projectscan.prose_risks(blob)
            template_scan.scan_template_text(blob, "x")
            template_scan.pickle_kind(blob.encode())
            self.assertLess(time.perf_counter() - t, 8, piece)

    def test_gguf_tail_looks_past_zeros(self):
        path = os.path.join(self.tmp, "m.gguf")
        gguf.write_gguf(path, {"general.architecture": "qwen3"}, (("w", (64,), 0, 256),), bytes(3 << 20) + b"\x7fELF" + bytes(9))
        self.assertEqual([f.severity for f in template_scan.scan_gguf(path, template_scan.ScanOptions()) if f.check == "weights.tail"], ["high"])


if __name__ == "__main__":
    unittest.main()
