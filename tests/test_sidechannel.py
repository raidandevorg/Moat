"""
Category: tests (unittest) for Phase 7, covert and side channels.

Purpose: Offline coverage for every Phase 7 piece: the read-only mitigation audit in
config_audit (Linux sysfs / cmdline / SMT, Windows registry override and runtime flags, macOS,
unknown platform, crashing readers), output-timing normalisation in authproxy (pace_schedule,
Pacer, the proxy serving a paced NDJSON stream, the log record, path scoping, CLI validation),
the strict tier for untrusted models in toolgate (lower budget, timing-sensitive commands,
call rate, policy validation) and the channelmeter benchmark.

Where it fits: `python -m unittest discover tests`. Imports llmguard.config_audit, authproxy,
toolgate and channelmeter.

Main entry points: the TestCase classes below; _PacedRunner is the fake upstream.

Reads/writes: one ephemeral 127.0.0.1 port pair; token, log and gate files in temp dirs. Every
mitigation reader is faked: no registry, /sys or ctypes call runs here.

Rules and invariants: loopback only, synthetic data only, every wait has a timeout.

Tests: n/a. Not covered: the real Windows NtQuerySystemInformation call and registry read, real
/sys on Linux, macOS sysctl (all are thin readers around the pure classifiers tested here).

Gotchas: the paced-proxy test measures wall time with a 60 ms pace over 4 lines, so it asserts a
lower bound (>= 150 ms) only; an upper bound would be flaky on a busy machine. The proxy logs a
request after its reply is sent, so _last_log waits for the record matching the request's method
and path; reading "the last line" right away raced and failed about 1 run in 4 (fixed 2026-10-28).
"""
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from llmguard import authproxy, channelmeter, config_audit  # noqa: E402
from llmguard.toolgate import Gate, Policy  # noqa: E402

TOKEN = "test-token-not-secret"


def checks(found, sev=None):
    return [f.check for f in found if sev is None or f.severity == sev]


class LinuxAuditTests(unittest.TestCase):
    def test_mitigated_and_not_affected_are_one_info(self):
        out = config_audit.classify_linux_vulns({"meltdown": "Not affected\n",
                                                 "spectre_v2": "Mitigation: Retpolines; IBPB: conditional\n"})
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].severity, "info")
        self.assertIn("meltdown", out[0].message)

    def test_vulnerable_is_medium(self):
        out = config_audit.classify_linux_vulns({"mds": "Vulnerable: Clear CPU buffers attempted, no microcode"})
        self.assertEqual(checks(out, "medium"), ["sidechannel.vuln"])

    def test_partial_is_low(self):
        out = config_audit.classify_linux_vulns({"mds": "Mitigation: Clear CPU buffers; SMT vulnerable"})
        self.assertEqual(checks(out, "low"), ["sidechannel.vuln"])

    def test_unknown_is_low(self):
        out = config_audit.classify_linux_vulns({"x": "Unknown: Dependent on hypervisor status"})
        self.assertEqual(out[0].severity, "low")

    def test_cmdline(self):
        self.assertEqual(config_audit.classify_linux_cmdline("root=/dev/sda1 quiet"), [])
        self.assertEqual(config_audit.classify_linux_cmdline(None), [])
        hi = config_audit.classify_linux_cmdline("BOOT_IMAGE=/vmlinuz mitigations=off")
        self.assertEqual((hi[0].severity, hi[0].check), ("high", "sidechannel.boot"))
        med = config_audit.classify_linux_cmdline("quiet nopti nospectre_v2")
        self.assertEqual(med[0].severity, "medium")
        self.assertIn("nopti", med[0].message)

    def test_smt(self):
        self.assertEqual(config_audit.classify_linux_smt(None), [])
        on = config_audit.classify_linux_smt("on\n")
        self.assertEqual((on[0].severity, on[0].check), ("info", "sidechannel.smt"))
        self.assertIn("forceoff", config_audit.classify_linux_smt("forceoff")[0].message)

    def test_full_linux_report_with_fake_reader(self):
        data = {"vulns": {"meltdown": "Not affected", "mds": "Vulnerable"}, "smt": "on",
                "cmdline": "quiet", "cpu": "Synthetic CPU 9000"}
        out = config_audit.sidechannel_findings("linux", reader=lambda: data)
        self.assertIn("sidechannel.cpu", checks(out))
        self.assertEqual(checks(out, "medium"), ["sidechannel.vuln"])
        self.assertIn("sidechannel.smt", checks(out))

    def test_linux_without_sysfs(self):
        out = config_audit.sidechannel_findings("linux", reader=lambda: {"vulns": {}})
        self.assertEqual(checks(out), ["sidechannel.platform"])


class WindowsAuditTests(unittest.TestCase):
    def test_override_absent_is_info(self):
        out = config_audit.classify_windows_override(None, None)
        self.assertEqual((out[0].severity, out[0].check), ("info", "sidechannel.override"))

    def test_override_disabling_is_high(self):
        out = config_audit.classify_windows_override(3, 3)
        self.assertEqual(out[0].severity, "high")
        self.assertIn("CVE-2017-5715", out[0].message)
        self.assertIn("CVE-2017-5754", out[0].message)

    def test_override_enabling_is_info(self):
        self.assertEqual(config_audit.classify_windows_override(0, 3)[0].severity, "info")
        # a bit outside the mask does not count
        self.assertEqual(config_audit.classify_windows_override(1, 2)[0].severity, "info")

    def test_runtime_flags(self):
        f = config_audit.classify_windows_runtime
        self.assertEqual(f(None, None)[0].check, "sidechannel.runtime")
        on = f(0x01 | 0x10000, 0x01)
        self.assertTrue(all(x.severity == "info" for x in on))
        self.assertIn("enhanced IBRS", on[0].message)
        self.assertEqual(checks(f(0x02, None), "high"), ["sidechannel.runtime"])
        self.assertEqual(checks(f(0x04, None), "medium"), ["sidechannel.runtime"])
        self.assertEqual(checks(f(0x01 | 0x1000, None), "low"), ["sidechannel.runtime"])
        self.assertEqual(checks(f(None, 0x10), "high"), ["sidechannel.runtime"])
        self.assertEqual(f(None, 0x00)[0].severity, "info")

    def test_full_windows_report_with_fake_reader(self):
        data = {"override": None, "mask": None, "spec": 0x01, "kva": 0x00, "cpu": "Synthetic CPU"}
        out = config_audit.sidechannel_findings("windows", reader=lambda: data)
        self.assertEqual({f.severity for f in out}, {"info"})


class OtherPlatformTests(unittest.TestCase):
    def test_macos_is_info(self):
        out = config_audit.sidechannel_findings("darwin", reader=lambda: {"cpu": "Apple M3", "os": "15.1"})
        self.assertEqual({f.severity for f in out}, {"info"})
        self.assertIn("sidechannel.platform", checks(out))

    def test_unknown_platform(self):
        out = config_audit.sidechannel_findings("plan9")
        self.assertEqual(checks(out), ["sidechannel.platform"])

    def test_crashing_reader_never_raises(self):
        def boom():
            raise RuntimeError("odd /sys")
        for plat in ("linux", "windows", "darwin"):
            out = config_audit.sidechannel_findings(plat, reader=boom)
            self.assertTrue(all(f.severity in ("info", "low") for f in out))

    def test_live_call_is_read_only_and_safe(self):
        # Runs the real reader for this machine; it must return findings and never raise.
        out = config_audit.sidechannel_findings()
        self.assertTrue(out)
        self.assertTrue(all(f.check.startswith("sidechannel.") for f in out))


class PaceScheduleTests(unittest.TestCase):
    def test_even_pace_when_generation_is_faster(self):
        rel = authproxy.pace_schedule([0.0, 0.01, 0.02, 0.03], 0.1)
        gaps = [round(b - a, 6) for a, b in zip(rel, rel[1:])]
        self.assertEqual(gaps, [0.1, 0.1, 0.1])

    def test_first_delay_and_slow_generation(self):
        rel = authproxy.pace_schedule([0.05, 0.06, 1.0], 0.1, first=0.5)
        self.assertEqual(rel[0], 0.5)
        self.assertAlmostEqual(rel[1], 0.6)
        self.assertEqual(rel[2], 1.0)       # generation slower than the pace: leaves when ready

    def test_pacer_matches_schedule(self):
        now = [0.0]
        slept = []

        def clock():
            return now[0]

        def sleep(d):
            slept.append(d)
            now[0] += d
        p = authproxy.Pacer(100, first_ms=0, start=0.0, clock=clock, sleep=sleep)
        times = []
        for _ in range(3):
            p.wait()
            times.append(now[0])
        self.assertEqual([round(t, 6) for t in times], [0.0, 0.1, 0.2])
        self.assertEqual(p.stats["lines"], 3)
        self.assertEqual(p.stats["late"], 0)
        now[0] += 1.0                     # generation stalls: a late line
        p.wait()
        self.assertEqual(p.stats["late"], 1)

    def test_split_keeps_lines_whole(self):
        p = authproxy.Pacer(10, max_hold=8)
        self.assertEqual(p.split(b'{"a":1}\n{"b"'), [b'{"a":1}\n'])
        self.assertEqual(p.split(b':2}\n'), [b'{"b":2}\n'])
        self.assertEqual(p.split(b"0123456789"), [b"01234567"])
        self.assertEqual(p.split(b"", final=True), [b"89"])


class _PacedRunner(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        data = json.dumps({"models": []}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        body = b"".join(json.dumps({"message": {"content": c}}).encode() + b"\n" for c in ("a", "b", "c"))
        body += json.dumps({"done": True}).encode() + b"\n"
        self.wfile.write(f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n")   # all at once: a burst
        self.wfile.flush()

    def log_message(self, *a):
        pass


class PacedProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.up = ThreadingHTTPServer(("127.0.0.1", 0), _PacedRunner)
        cls.up.daemon_threads = True
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        cls.log = os.path.join(cls.tmp.name, "p.log")
        cls.cfg = authproxy.Config(bind_port=0, upstream=f"http://127.0.0.1:{cls.up.server_address[1]}",
                                   token=TOKEN, token_file=os.path.join(cls.tmp.name, "t"), log_file=cls.log,
                                   pace_ms=60)
        cls.proxy = authproxy.make_server(cls.cfg)
        threading.Thread(target=cls.proxy.serve_forever, daemon=True).start()
        cls.port = cls.proxy.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.proxy.shutdown()
        cls.proxy.server_close()
        cls.up.shutdown()
        cls.up.server_close()
        cls.tmp.cleanup()

    def _req(self, method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Authorization": f"Bearer {TOKEN}", "Host": f"127.0.0.1:{self.port}"}
        if body is not None:
            hdrs["Content-Type"] = "application/json"
        c.request(method, path, body=body, headers=hdrs)
        r = c.getresponse()
        arrivals, data, t0 = [], b"", time.monotonic()
        while True:
            piece = r.read1(65536)
            if not piece:
                break
            arrivals.append(time.monotonic() - t0)
            data += piece
        c.close()
        return r.status, data, arrivals

    def _last_log(self, method, path):
        # The proxy writes its log line after the reply is sent, so the client can get here
        # first. Wait for the newest record that belongs to this request, not just any record.
        for _ in range(100):
            try:
                with open(self.log, encoding="utf-8") as fh:
                    lines = fh.read().splitlines()
                if lines:
                    rec = json.loads(lines[-1])
                    if rec.get("method") == method and rec.get("path") == path:
                        return rec
            except (OSError, ValueError):
                pass
            time.sleep(0.02)
        self.fail(f"no log record for {method} {path}")

    def test_burst_is_released_evenly_and_unchanged(self):
        status, data, arrivals = self._req("POST", "/api/chat", b'{"model":"m","messages":[]}')
        self.assertEqual(status, 200)
        self.assertEqual(len(data.splitlines()), 4)
        self.assertEqual(json.loads(data.splitlines()[-1]), {"done": True})
        self.assertGreaterEqual(arrivals[-1] - arrivals[0], 0.15)   # 3 gaps x 60 ms, minus slack
        rec = self._last_log("POST", "/api/chat")
        self.assertEqual(rec["pace"]["lines"], 4)
        self.assertNotIn("content", json.dumps(rec["pace"]))

    def test_non_generation_paths_are_not_paced(self):
        status, _, _ = self._req("GET", "/api/tags")
        self.assertEqual(status, 200)
        self.assertNotIn("pace", self._last_log("GET", "/api/tags"))


class PaceCliTests(unittest.TestCase):
    def test_cli_validation(self):
        self.assertEqual(authproxy.main(["serve", "--pace-ms", "99999", "--no-log"]), 2)
        self.assertEqual(authproxy.main(["serve", "--pace-first-ms", "100", "--no-log"]), 2)

    def test_lines(self):
        self.assertEqual(authproxy.pace_lines(authproxy.Config()), [])
        self.assertIn("60 ms", authproxy.pace_lines(authproxy.Config(pace_ms=60))[0])


class StrictTierTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def gate(self, extra, clock=None):
        d = {"project_root": self.tmp.name, "allowed_domains": ["api.example.test"], "require_approval": [],
             "log_file": os.path.join(self.tmp.name, "g.log"),
             "canary_values_file": os.path.join(self.tmp.name, "none.json")}
        d.update(extra)
        return Gate(Policy.from_dict(d), approver=None, home=self.tmp.name, env={}, clock=clock)

    def post(self, g, model, n=200):
        return g.decide({"tool": "http_request", "args": {"method": "POST", "url": "https://api.example.test/x",
                                                          "body": "status ok " * (n // 10)}},
                        session="s", model=model)

    def test_untrusted_budget_is_lower(self):
        g = self.gate({"session_budget_bytes": 2000, "untrusted_budget_bytes": 500,
                       "untrusted_models": ["bad-*"]})
        plain = [self.post(g, "good-model").verdict for _ in range(5)]
        g2 = self.gate({"session_budget_bytes": 2000, "untrusted_budget_bytes": 500,
                        "untrusted_models": ["bad-*"]})
        strict = [self.post(g2, "bad-model").verdict for _ in range(5)]
        self.assertEqual(plain.count("allow"), 5)
        self.assertEqual(strict.count("allow"), 2)
        self.assertIn("bit_budget", self.post(g2, "bad-model").reason)

    def test_untrusted_beats_trusted(self):
        g = self.gate({"untrusted_budget_bytes": 300, "untrusted_models": ["x*"], "trusted_models": ["x*"]})
        self.assertEqual(self.post(g, "xmodel").verdict, "allow")
        self.assertEqual(self.post(g, "xmodel").verdict, "needs_approval")

    def test_untrusted_budget_alone(self):
        g = self.gate({"untrusted_budget_bytes": 300, "untrusted_models": ["bad-*"]})
        self.assertEqual([self.post(g, "other").verdict for _ in range(3)], ["allow"] * 3)

    def test_timing_sensitive_commands(self):
        g = self.gate({"untrusted_models": ["bad-*"]})
        for cmd in ("sleep 5", "ping -n 3 127.0.0.1", "powershell Start-Sleep 2", "while true; do :; done",
                    "nohup x &", "for i in 1 2; do echo; done", "time make", "cd x && wait"):
            d = g.decide({"tool": "shell", "args": {"command": cmd}}, model="bad-model")
            self.assertEqual(d.verdict, "needs_approval", cmd)
            self.assertIn("timing", d.reason)
        for cmd in ("dir", "git status", "python -m unittest", "echo format"):
            self.assertEqual(g.decide({"tool": "shell", "args": {"command": cmd}}, model="bad-model").verdict,
                             "allow", cmd)
        # trusted or unlisted models are unaffected; "allow" turns the rule off
        self.assertEqual(g.decide({"tool": "shell", "args": {"command": "sleep 5"}}, model="ok").verdict, "allow")
        g2 = self.gate({"untrusted_models": ["bad-*"], "timing_sensitive": "allow"})
        self.assertEqual(g2.decide({"tool": "shell", "args": {"command": "sleep 5"}}, model="bad-m").verdict,
                         "allow")

    def test_call_rate(self):
        t = [0.0]
        g = self.gate({"untrusted_models": ["bad-*"], "untrusted_max_calls_per_minute": 3}, clock=lambda: t[0])
        get = {"tool": "http_request", "args": {"url": "https://api.example.test/p"}}
        v = []
        for _ in range(5):
            v.append(g.decide(get, session="s", model="bad-model").verdict)
            t[0] += 1
        self.assertEqual(v, ["allow"] * 3 + ["needs_approval"] * 2)
        t[0] += 120                        # a minute later the window is empty again
        d = g.decide(get, session="s", model="bad-model")
        self.assertEqual(d.verdict, "allow")
        self.assertEqual(g.decide(get, session="other", model="bad-model").verdict, "allow")

    def test_policy_validation(self):
        base = {"untrusted_models": ["x"]}
        for bad in ({"untrusted_budget_bytes": -1}, {"untrusted_max_calls_per_minute": -1},
                    {"timing_sensitive": "deny"}, {"session_budget_bytes": 100, "untrusted_budget_bytes": 200},
                    {"untrusted_budget_bytes": True}):
            with self.assertRaises(ValueError, msg=bad):
                Policy.from_dict({**base, **bad})
        Policy.from_dict({**base, "session_budget_bytes": 200, "untrusted_budget_bytes": 100})

    def test_example_policy_still_loads(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        Policy.load(os.path.join(here, "llmguard", "toolgate_policy.example.json"))


class ChannelMeterTests(unittest.TestCase):
    def test_mi_estimator(self):
        mi = channelmeter.mutual_information
        self.assertEqual(mi([], 0.01), 0.0)
        self.assertAlmostEqual(mi([(0, 0.01), (1, 0.05)] * 500, 0.01), 1.0, places=6)
        self.assertEqual(mi([(0, 0.06), (1, 0.06)] * 500, 0.005), 0.0)

    def test_every_control_reduces_its_channel(self):
        results = channelmeter.run_all()
        self.assertEqual(len(results), 4)
        for r in results:
            self.assertTrue(r["reduced"], r)
        timing = results[0]
        self.assertGreater(timing["without"], 0.9)
        self.assertEqual(timing["with"], 0.0)

    def test_too_fast_pace_is_reported(self):
        r = channelmeter.measure_timing(pace_ms=20)
        self.assertFalse(r["reduced"])
        f = channelmeter.findings([r])
        self.assertEqual((f[0].severity, f[0].check), ("medium", "sidechannel.measure"))

    def test_cli(self):
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(channelmeter.main(["--json"]), 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 4)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(channelmeter.main(["--pace-ms", "20"]), 1)
        self.assertEqual(channelmeter.main(["--pace-ms", "0"]), 2)


if __name__ == "__main__":
    unittest.main()
