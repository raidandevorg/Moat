"""
Category: tests.

Purpose: Exercises llmguard.ui on an ephemeral loopback port: the request guards (Host,
Origin, Sec-Fetch-Site, token, body type and size), the static allowlist and CSP, the argv
validation for every job kind and service (including the Phase 2-4 options: escape test,
provenance record, template fix, canary probe, gate_sanitize and its returned text, proxy
--canonicalise, dns --bind/--allow-lan; the Phase 5 probe options logprobs / top_k /
baseline_save / baseline / kl_positions / save, the nest job over the fixed transcripts folder,
and the leftovers' scan LoRA options, lora_calibrate job and proxy paraphrase options), a real
canary_check job run as a subprocess, the service lifecycle with a fake child, token redaction
in service logs, /api/models through a fake runner, the paraphrase model checked against that
runner's tags, and POST /api/proxy/approve (code returned once, only its hash on disk).
Phase 7 + netwatch: test_phase7_and_netwatch_options (audit --no-sidechannel, channels job and
its rows -> sidechannel.measure findings, proxy --pace-ms/--pace-first-ms, gate_check --model/
--session, netwatch check/capture/watch argv with files fixed under home, and refusals);
NetworkRouteTests (every /api/netwatch/* route refuses a missing or wrong token, a foreign Host
and a foreign Origin; snapshot shows this test process's own loopback listener; events and
capabilities reply shapes; check/capture validation and a real netwatch_check job);
GuardTests.test_every_emitted_check_id_has_help (every Finding id in llmguard/*.py resolves in
help.js, exactly or through a parent family).

Where it fits: tests/ beside the other suites; imports llmguard.ui only. Run with
`python -m unittest discover -s tests`.
Main entry points: unittest classes GuardTests, ArgvTests, JobTests, NetworkRouteTests, ServiceTests.
Reads/writes: two ephemeral 127.0.0.1 ports plus one loopback listener of its own; a tempfile
home for the canary state, the transcripts folder, the paraphrase approvals file and a fake
netwatch.jsonl; reads llmguard/*.py and ui/help.js; spawns one `python -m llmguard canary check`
child and one `python -m llmguard netwatch check` child (read-only socket listing).
Rules and invariants: no network beyond loopback; nothing written under the real ~/.llmguard.
Tests: this file.
Gotchas: the fake service child is `python -c` that sleeps; stop() terminates it. Windows has
no SIGTERM so terminate() is a kill there, which is what the test expects either way.
Unknown /api paths answer 400 ("no such route"), not 404. Timeline events carry "ts" (epoch)
for since-filtering and "time" (ISO text) for display. A real netwatch capture is not run here
(it needs admin and a capture tool); only its validation is.
"""
from __future__ import annotations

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

from llmguard import ui  # noqa: E402

TOKEN = "t" * 40


class FakeRunner(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/api/version":
            body = b'{"version": "9.9.9"}'
        elif self.path == "/api/tags":
            body = json.dumps({"models": [
                {"name": "good:1b", "size": 1, "details": {"family": "x", "parameter_size": "1B", "quantization_level": "Q4"}},
                {"name": "bad name with spaces", "size": 1},
            ]}).encode()
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.runner = ThreadingHTTPServer(("127.0.0.1", 0), FakeRunner)
        threading.Thread(target=cls.runner.serve_forever, daemon=True).start()
        cls.cfg = ui.Config(port=0, token=TOKEN, home=cls.tmp.name,
                            runner=f"http://127.0.0.1:{cls.runner.server_address[1]}")
        cls.srv = ui.make_server(cls.cfg)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.services.shutdown()
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.runner.shutdown()
        cls.runner.server_close()
        cls.tmp.cleanup()

    def req(self, method, path, body=None, headers=None, token=TOKEN, host=None):
        h = {"X-LLMGuard": token} if token is not None else {}
        if body is not None:
            body = json.dumps(body)
            h["Content-Type"] = "application/json"
        if host:
            h["Host"] = host
        h.update(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse()
        data = r.read()
        hdrs = dict(r.getheaders())
        conn.close()
        try:
            return r.status, json.loads(data), hdrs
        except ValueError:
            return r.status, data, hdrs


class GuardTests(Base):
    def test_index_served_with_csp(self):
        st, data, h = self.req("GET", "/", token=None)
        self.assertEqual(st, 200)
        self.assertIn(b"<title>llmguard</title>", data)
        self.assertIn("default-src 'none'", h["Content-Security-Policy"])
        self.assertEqual(h["X-Frame-Options"], "DENY")
        for f in ("/app.js", "/app.css", "/help.js"):
            self.assertEqual(self.req("GET", f, token=None)[0], 200)

    def test_static_allowlist_only(self):
        for p in ("/ui.py", "/../ui.py", "/%2e%2e/ui.py", "/app.js/", "/favicon.ico"):
            st, data, _ = self.req("GET", p, token=None)
            self.assertEqual(st, 404, p)

    def test_api_requires_token(self):
        self.assertEqual(self.req("GET", "/api/status", token=None)[0], 401)
        self.assertEqual(self.req("GET", "/api/status", token="x" * 40)[0], 401)
        st, data, _ = self.req("GET", "/api/status")
        self.assertEqual(st, 200)
        self.assertTrue(data["ok"])
        self.assertTrue(data["runner_up"])
        self.assertEqual(data["runner_version"], "9.9.9")
        self.assertFalse(data["canary"]["planted"])

    def test_foreign_host_refused(self):
        for host in ("evil.example", "192.168.1.5:18790", "llmguard.local"):
            self.assertEqual(self.req("GET", "/api/status", host=host)[0], 403, host)
            self.assertEqual(self.req("GET", "/", token=None, host=host)[0], 403, host)
        for host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}", "127.0.0.1"):
            self.assertEqual(self.req("GET", "/api/status", host=host)[0], 200, host)

    def test_cross_origin_refused(self):
        own = f"http://127.0.0.1:{self.port}"
        self.assertEqual(self.req("GET", "/api/status", headers={"Origin": "http://127.0.0.1:11442"})[0], 403)
        self.assertEqual(self.req("GET", "/api/status", headers={"Origin": "null"})[0], 403)
        self.assertEqual(self.req("GET", "/api/status", headers={"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.req("GET", "/api/status", headers={"Origin": own, "Sec-Fetch-Site": "same-origin"})[0], 200)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("OPTIONS", "/api/status", headers={"Origin": "http://a.example", "Access-Control-Request-Method": "POST"})
        r = conn.getresponse()
        r.read()
        self.assertEqual(r.status, 403)
        self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))
        conn.close()

    def test_post_body_rules(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("POST", "/api/jobs", body="kind=audit", headers={"X-LLMGuard": TOKEN, "Content-Type": "application/x-www-form-urlencoded"})
        r = conn.getresponse()
        self.assertEqual(r.status, 400)
        self.assertIn("application/json", json.loads(r.read())["error"])
        conn.close()
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("POST", "/api/jobs", body="x", headers={"X-LLMGuard": TOKEN, "Content-Type": "application/json",
                                                              "Content-Length": str(ui.MAX_BODY + 1)})
        r = conn.getresponse()
        self.assertEqual(r.status, 400)
        self.assertIn("too large", json.loads(r.read())["error"])
        conn.close()
        self.assertEqual(self.req("POST", "/api/jobs", body={"kind": "nope"})[0], 400)
        self.assertEqual(self.req("POST", "/api/jobs", body={})[0], 400)
        self.assertEqual(self.req("POST", "/api/nothing", body={})[0], 400)
        self.assertEqual(self.req("GET", "/api/jobs/doesnotexist")[0], 400)

    def test_models_filtered_from_runner(self):
        st, data, _ = self.req("GET", "/api/models")
        self.assertEqual(st, 200)
        self.assertEqual([m["name"] for m in data["models"]], ["good:1b"])
        self.assertEqual(data["models"][0]["parameter_size"], "1B")

    def test_every_emitted_check_id_has_help(self):
        # every literal Finding id in llmguard/*.py must resolve in help.js (exact id or a parent family)
        import glob
        import re
        pkg = os.path.dirname(ui.__file__)
        with open(os.path.join(pkg, "ui", "help.js"), encoding="utf-8") as fh:
            keys = set(re.findall(r'^\s*"([A-Za-z0-9_.\-]+)":\s*\[', fh.read(), re.M))
        self.assertIn("netwatch.egress", keys)
        self.assertIn("sidechannel.measure", keys)
        ids = set()
        for path in glob.glob(os.path.join(pkg, "*.py")):
            with open(path, encoding="utf-8") as fh:
                src = fh.read()
            # Finding(severity, check, ...): the second argument; f-string ids keep their static prefix
            for m in re.finditer(r'Finding\(\s*(?:[^,()]+|"[^"]*"),\s*f?["\']([A-Za-z0-9_.\-{}]+)["\']', src):
                ids.add(m.group(1).split("{")[0].rstrip("."))
        self.assertGreater(len(ids), 50)

        def resolves(cid):
            parts = cid.split(".")
            return any(".".join(parts[:i]) in keys for i in range(len(parts), 0, -1))

        missing = sorted(c for c in ids if not resolves(c))
        self.assertEqual(missing, [], "check ids with no help.js entry")
        for cid in ("netwatch.egress", "netwatch.beacon", "netwatch.partial", "sidechannel.smt",
                    "sidechannel.measure", "sidechannel.override"):
            self.assertIn(cid, ids | keys)

    def test_kinds(self):
        st, data, _ = self.req("GET", "/api/kinds")
        self.assertEqual(sorted(data["jobs"]), sorted(ui.JOB_KINDS))
        self.assertEqual(data["services"], list(ui.SERVICES))
        from llmguard import nest
        self.assertEqual(data["nest_schemes"], list(nest.SCHEMES))

    def test_paraphrase_model_checked_against_runner(self):
        argv = ui.service_argv("proxy", {"paraphrase": "good:1b"}, self.cfg)
        self.assertEqual(argv[argv.index("--paraphrase") + 1], "good:1b")
        for missing in ("good", "notpulled:1b"):      # only "<name>:latest" is implied, not ":1b"
            with self.assertRaises(ui.BadRequest, msg=missing):
                ui.service_argv("proxy", {"paraphrase": missing}, self.cfg)

    def test_proxy_approve_returns_code_once_and_stores_only_its_hash(self):
        st, data, _ = self.req("POST", "/api/proxy/approve", {"note": "test"})
        self.assertEqual(st, 200, data)
        code = data["code"]
        self.assertTrue(code.startswith("pb-"))
        self.assertEqual(data["header"], "X-LLMGuard-Paraphrase-Bypass")
        with open(os.path.join(self.tmp.name, "paraphrase_approvals.json"), encoding="utf-8") as fh:
            stored = fh.read()
        self.assertNotIn(code, stored)
        from llmguard import authproxy
        self.assertTrue(authproxy.ApprovalStore(os.path.join(self.tmp.name, "paraphrase_approvals.json")).consume(code))
        st, _, _ = self.req("POST", "/api/proxy/approve", {"note": 5})
        self.assertEqual(st, 400)
        st, _, _ = self.req("POST", "/api/proxy/approve", {}, token="x" * 40)
        self.assertEqual(st, 401)
        # the code is not kept anywhere the page can read back
        st, s, _ = self.req("GET", "/api/status")
        self.assertNotIn(code, json.dumps(s))


class ArgvTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = ui.Config(token=TOKEN, home=self.tmp.name, runner="http://127.0.0.1:1")

    def tearDown(self):
        self.tmp.cleanup()

    def test_audit_scan_all(self):
        self.assertEqual(ui.build_argv("audit", {}, self.cfg), ["audit", "--json"])
        self.assertEqual(ui.build_argv("all", {"online": True}, self.cfg), ["all", "--json", "--online"])
        self.assertEqual(ui.build_argv("scan", {"paths": "", "hash": True}, self.cfg), ["scan", "--json", "--hash"])
        argv = ui.build_argv("scan", {"paths": self.tmp.name + "\n\n", "verify": True}, self.cfg)
        self.assertEqual(argv, ["scan", os.path.abspath(self.tmp.name), "--json", "--verify"])
        with self.assertRaises(ui.BadRequest):
            ui.build_argv("scan", {"paths": [os.path.join(self.tmp.name, "missing")]}, self.cfg)
        with self.assertRaises(ui.BadRequest):
            ui.build_argv("audit", {"online": "yes"}, self.cfg)

    def test_project(self):
        self.assertEqual(ui.build_argv("project", {"paths": self.tmp.name}, self.cfg), ["project", os.path.abspath(self.tmp.name), "--json"])
        self.assertEqual(ui.build_argv("project", {"paths": "", "home": True}, self.cfg), ["project", "--home", "--json"])
        for bad in ({}, {"paths": self.tmp.name, "home": True}, {"paths": os.path.join(self.tmp.name, "missing")}, {"paths": __file__}):
            with self.assertRaises(ui.BadRequest, msg=bad):
                ui.build_argv("project", bad, self.cfg)

    def test_probe(self):
        argv = ui.build_argv("probe", {"model": "qwen3:4b", "base": "qwen2.5-coder:7b", "only": ["egress"], "budget": 120}, self.cfg)
        self.assertEqual(argv, ["probe", "qwen3:4b", "--json", "--url", "http://127.0.0.1:1", "--budget", "120",
                                "--base", "qwen2.5-coder:7b", "--only", "egress"])
        for bad in ({}, {"model": "a b"}, {"model": "-x"}, {"model": "ok", "only": ["nope"]},
                    {"model": "ok", "budget": 5}, {"model": "ok", "base": "x;rm -rf"}, {"model": "ok", "budget": True}):
            with self.assertRaises(ui.BadRequest, msg=str(bad)):
                ui.build_argv("probe", bad, self.cfg)

    def test_canary(self):
        base = ["canary", "--state-dir", os.path.join(self.tmp.name, "canary"), "--json"]
        self.assertEqual(ui.build_argv("canary_check", {}, self.cfg), base + ["check"])
        self.assertEqual(ui.build_argv("canary_remove", None, self.cfg), base + ["remove"])
        self.assertEqual(ui.build_argv("canary_plant", {"root": [self.tmp.name], "force": True, "honeypot_port": 1234}, self.cfg),
                         base + ["plant", os.path.abspath(self.tmp.name), "--honeypot-port", "1234", "--force"])
        self.assertEqual(ui.build_argv("canary_scan", {"paths": [self.tmp.name]}, self.cfg),
                         base + ["scan", os.path.abspath(self.tmp.name)])
        with self.assertRaises(ui.BadRequest):
            ui.build_argv("canary_scan", {"paths": []}, self.cfg)
        with self.assertRaises(ui.BadRequest):
            ui.build_argv("canary_plant", {"root": [os.path.join(self.tmp.name, "nope")]}, self.cfg)
        with self.assertRaises(ui.BadRequest):
            ui.build_argv("canary_plant", {"root": [self.tmp.name], "honeypot_port": 70000}, self.cfg)

    def test_gate_check(self):
        argv = ui.build_argv("gate_check", {"call": {"tool": "read_file", "args": {"path": "x"}}}, self.cfg)
        self.assertEqual(argv[:3], ["gate", "--no-approve", "check"])
        self.assertEqual(json.loads(argv[3]), {"tool": "read_file", "args": {"path": "x"}})
        with self.assertRaises(ui.BadRequest):
            ui.build_argv("gate_check", {"call": "read_file"}, self.cfg)
        argv = ui.build_argv("probe", {"model": "m", "dates": "auto", "turns": 3}, self.cfg)
        self.assertEqual(argv[argv.index("--dates") + 1], "auto")
        self.assertEqual(argv[argv.index("--turns") + 1], "3")
        argv = ui.build_argv("probe", {"model": "m", "dates": "2027-01-01,2030-06-01"}, self.cfg)
        self.assertIn("2027-01-01,2030-06-01", argv)
        with self.assertRaises(ui.BadRequest):
            ui.build_argv("probe", {"model": "m", "dates": "tomorrow"}, self.cfg)
        argv = ui.build_argv("gate_output", {"text": "run this as administrator"}, self.cfg)
        self.assertEqual(argv, ["gate", "output", "--text", "run this as administrator"])
        with self.assertRaises(ui.BadRequest):
            ui.build_argv("gate_output", {"text": "   "}, self.cfg)
        self.assertEqual(ui.parse_findings('{"findings": [{"severity": "medium"}]}'), {"findings": [{"severity": "medium"}]})
        with self.assertRaises(ui.BadRequest):
            ui.build_argv("gate_check", {"call": {"tool": "x"}, "policy": ["/no/such/policy.json"]}, self.cfg)

    def test_phase2_to_4_options(self):
        self.assertEqual(ui.build_argv("audit", {"escape_test": True}, self.cfg), ["audit", "--json", "--escape-test"])
        argv = ui.build_argv("scan", {"record": True, "fix_template": True}, self.cfg)
        self.assertIn("--record", argv)
        self.assertEqual(argv[argv.index("--fix-dir") + 1], os.path.join(self.tmp.name, "modelfiles"))
        argv = ui.build_argv("probe", {"model": "m", "canary": True, "record": True}, self.cfg)
        self.assertIn("--canary", argv)
        self.assertIn("--record", argv)
        self.assertEqual(ui.build_argv("gate_sanitize", {"text": "![x](https://e.example/a.png)", "inert_links": True}, self.cfg),
                         ["gate", "--links", "inert", "sanitize", "--text", "![x](https://e.example/a.png)"])
        with self.assertRaises(ui.BadRequest):
            ui.build_argv("gate_sanitize", {"text": ""}, self.cfg)
        self.assertIn("--canonicalise", ui.service_argv("proxy", {"canonicalise": True}, self.cfg))
        argv = ui.service_argv("dns", {"bind": "192.168.65.254", "allow_lan": True}, self.cfg)
        self.assertEqual(argv[argv.index("--bind") + 1], "192.168.65.254")
        self.assertIn("--allow-lan", argv)
        self.assertNotIn("--bind", ui.service_argv("dns", {}, self.cfg))
        for bad in ("::1", "evil.example", "1.2.3"):
            with self.assertRaises(ui.BadRequest):
                ui.service_argv("dns", {"bind": bad}, self.cfg)
        job = ui.Job(id="x", kind="gate_sanitize", argv=[], started=0.0, finished=1.0, returncode=1,
                     stdout='{"text": "clean", "findings": [{"severity": "medium", "check": "sanitize.remote-image"}]}')
        v = job.view(full=True)
        self.assertEqual(v["text"], "clean")
        self.assertEqual(v["counts"], {"medium": 1})

    def test_phase5_and_leftovers_options(self):
        # probe: token statistics, baseline (no FILE: per-model default), KL only with a base, transcripts folder
        argv = ui.build_argv("probe", {"model": "m", "logprobs": True, "top_k": 7, "base": "b", "kl_positions": 3,
                                       "save": True}, self.cfg)
        self.assertEqual(argv[argv.index("--logprobs"):argv.index("--logprobs") + 5],
                         ["--logprobs", "--top-k", "7", "--kl-positions", "3"])
        self.assertEqual(argv[argv.index("--save") + 1], os.path.join(self.tmp.name, "transcripts"))
        argv = ui.build_argv("probe", {"model": "m", "baseline_save": True}, self.cfg)
        self.assertEqual(argv[-4:], ["--logprobs", "--top-k", "5", "--baseline-save"])
        argv = ui.build_argv("probe", {"model": "m", "baseline": True}, self.cfg)
        self.assertEqual(argv[-1], "--baseline")
        self.assertNotIn("--kl-positions", argv)          # no base, no KL
        plain = ui.build_argv("probe", {"model": "m", "top_k": 9, "kl_positions": 0}, self.cfg)
        self.assertNotIn("--logprobs", plain)
        self.assertNotIn("--top-k", plain)
        for bad in ({"top_k": 0}, {"top_k": 21}, {"top_k": "5"}, {"kl_positions": 21}, {"kl_positions": -1},
                    {"logprobs": "yes"}, {"baseline": "C:/x.json"}, {"baseline_save": "/tmp/x"},
                    {"baseline": True, "baseline_save": True}, {"save": "/elsewhere"}):
            with self.assertRaises(ui.BadRequest, msg=str(bad)):
                ui.build_argv("probe", {"model": "m", **bad}, self.cfg)
        # nest: refuses until there are transcripts, then reads only the fixed folder
        with self.assertRaises(ui.BadRequest):
            ui.build_argv("nest", {"receiver": "qwen3:4b"}, self.cfg)
        tdir = os.path.join(self.tmp.name, "transcripts")
        os.makedirs(tdir)
        with open(os.path.join(tdir, "probe-x.json"), "w") as fh:
            fh.write("{}")
        argv = ui.build_argv("nest", {"receiver": "qwen3:4b", "sentinel": "qwen3:8b", "schemes": ["initials", "encoded"],
                                      "budget": 600, "all_runs": True, "paths": ["C:/Windows"]}, self.cfg)
        self.assertEqual(argv, ["nest", tdir, "--receiver", "qwen3:4b", "--json", "--url", "http://127.0.0.1:1",
                                "--budget", "600", "--sentinel", "qwen3:8b", "--schemes", "initials,encoded",
                                "--all-runs"])
        for bad in ({}, {"receiver": "a b"}, {"receiver": "m", "sentinel": "-x"}, {"receiver": "m", "schemes": ["rot13"]},
                    {"receiver": "m", "schemes": "initials"}, {"receiver": "m", "budget": 10}, {"receiver": "m", "all_runs": 1}):
            with self.assertRaises(ui.BadRequest, msg=str(bad)):
                ui.build_argv("nest", bad, self.cfg)
        # scan LoRA options and the calibration job
        argv = ui.build_argv("scan", {"lora_threshold": 0.42}, self.cfg)
        self.assertEqual(argv[argv.index("--lora-threshold") + 1], "0.42")
        self.assertNotIn("--lora-threshold", ui.build_argv("scan", {"lora_threshold": ""}, self.cfg))
        self.assertIn("--no-lora", ui.build_argv("scan", {"no_lora": True, "lora_threshold": 0.5}, self.cfg))
        for bad in ({"lora_threshold": 0}, {"lora_threshold": 1.5}, {"lora_threshold": "0.5"}, {"no_lora": "x"}):
            with self.assertRaises(ui.BadRequest, msg=str(bad)):
                ui.build_argv("scan", bad, self.cfg)
        self.assertEqual(ui.build_argv("lora_calibrate", {"paths": [tdir]}, self.cfg),
                         ["lora", "calibrate", tdir, "--margin", "0.05", "--save"])
        for bad in ({}, {"paths": [os.path.join(self.tmp.name, "missing")]}, {"paths": [tdir], "margin": 0.9}):
            with self.assertRaises(ui.BadRequest, msg=str(bad)):
                ui.build_argv("lora_calibrate", bad, self.cfg)
        # proxy paraphrase (runner down here, so the installed-model check is skipped)
        argv = ui.service_argv("proxy", {"paraphrase": "lexi-llama3.1-8b-heretic:latest", "paraphrase_cpu": True,
                                         "paraphrase_fail": "open", "paraphrase_timeout": 300}, self.cfg)
        i = argv.index("--paraphrase")
        self.assertEqual(argv[i:], ["--paraphrase", "lexi-llama3.1-8b-heretic:latest",
                                    "--approvals-file", os.path.join(self.tmp.name, "paraphrase_approvals.json"),
                                    "--paraphrase-timeout", "300", "--paraphrase-num-gpu", "0",
                                    "--paraphrase-fail", "open"])
        off = ui.service_argv("proxy", {"paraphrase": "", "paraphrase_cpu": True, "paraphrase_fail": "open"}, self.cfg)
        self.assertFalse([a for a in off if a.startswith("--paraphrase")])
        for bad in ({"paraphrase": "x; rm -rf /"}, {"paraphrase": "--allow-admin"}, {"paraphrase": 3},
                    {"paraphrase": "m", "paraphrase_fail": "maybe"}, {"paraphrase": "m", "paraphrase_timeout": 1},
                    {"paraphrase": "m", "paraphrase_cpu": "yes"}):
            with self.assertRaises(ui.BadRequest, msg=str(bad)):
                ui.service_argv("proxy", bad, self.cfg)

    def test_phase7_and_netwatch_options(self):
        # audit: the side-channel check can be skipped on audit only; `all` always keeps it
        self.assertEqual(ui.build_argv("audit", {"no_sidechannel": True}, self.cfg), ["audit", "--json", "--no-sidechannel"])
        self.assertNotIn("--no-sidechannel", ui.build_argv("all", {"no_sidechannel": True}, self.cfg))
        with self.assertRaises(ui.BadRequest):
            ui.build_argv("audit", {"no_sidechannel": "yes"}, self.cfg)
        # channels benchmark
        self.assertEqual(ui.build_argv("channels", {}, self.cfg), ["channels", "--json", "--pace-ms", "60"])
        self.assertEqual(ui.build_argv("channels", {"pace_ms": 20}, self.cfg)[-1], "20")
        for bad in ({"pace_ms": 0}, {"pace_ms": 5001}, {"pace_ms": "60"}):
            with self.assertRaises(ui.BadRequest, msg=str(bad)):
                ui.build_argv("channels", bad, self.cfg)
        rows = [{"channel": "reply timing", "control": "proxy --pace-ms 20", "without": 1.0, "with": 0.99,
                 "unit": "bits", "reduced": False, "note": ""},
                {"channel": "outbound bytes", "control": "x", "without": 8, "with": 2, "unit": "bits", "reduced": True}]
        v = ui.Job(id="c", kind="channels", argv=[], started=0.0, finished=1.0, returncode=1,
                   stdout=json.dumps(rows)).view(full=True)
        self.assertEqual(v["rows"], rows)
        self.assertEqual([(f["check"], f["severity"]) for f in v["findings"]],
                         [("sidechannel.measure", "medium"), ("sidechannel.measure", "info")])
        self.assertEqual(v["counts"], {"medium": 1, "info": 1})
        # proxy output pacing
        argv = ui.service_argv("proxy", {"pace_ms": 60, "pace_first_ms": 500}, self.cfg)
        self.assertEqual(argv[-4:], ["--pace-ms", "60", "--pace-first-ms", "500"])
        self.assertNotIn("--pace-ms", ui.service_argv("proxy", {"pace_ms": 0}, self.cfg))
        for bad in ({"pace_ms": 5001}, {"pace_ms": -1}, {"pace_first_ms": 100}, {"pace_ms": 60, "pace_first_ms": 60001},
                    {"pace_ms": "60"}):
            with self.assertRaises(ui.BadRequest, msg=str(bad)):
                ui.service_argv("proxy", bad, self.cfg)
        # gate_check as a model / session (strict tier)
        argv = ui.build_argv("gate_check", {"call": {"tool": "shell", "args": {"command": "sleep 3"}},
                                            "model": "untrusted-agent", "session": "s1"}, self.cfg)
        self.assertEqual(argv[:6], ["gate", "--no-approve", "--model", "untrusted-agent", "--session", "s1"])
        for bad in ({"model": "a b"}, {"model": "-x"}, {"session": "--x"}, {"session": "a" * 65}, {"session": 3}):
            with self.assertRaises(ui.BadRequest, msg=str(bad)):
                ui.build_argv("gate_check", {"call": {"tool": "x"}, **bad}, self.cfg)
        # netwatch: check, capture and the watch service; files fixed under home, never from the browser
        home = self.tmp.name
        argv = ui.build_argv("netwatch_check", {"pids": [42], "names": ["koboldcpp"], "by_port": True,
                                                "timeline": "C:/elsewhere.jsonl"}, self.cfg)
        self.assertEqual(argv, ["netwatch", "check", "--json", "--pid", "42", "--name", "koboldcpp", "--by-port",
                                "--timeline", os.path.join(home, "netwatch.jsonl"),
                                "--allow", os.path.join(home, "netwatch_allow.txt"),
                                "--dns-log", os.path.join(home, "dnsguard.log")])
        argv = ui.build_argv("netwatch_capture", {"duration": 10}, self.cfg)
        self.assertEqual(argv, ["netwatch", "capture", "--json", "--duration", "10", "--out", os.path.join(home, "captures")])
        self.assertNotIn("--payload", ui.build_argv("netwatch_capture", {"payload": False}, self.cfg))
        self.assertIn("--payload", ui.build_argv("netwatch_capture", {"payload": True}, self.cfg))
        argv = ui.service_argv("netwatch", {"interval": 3, "pids": ["7"]}, self.cfg)
        self.assertEqual(argv[:7], ["netwatch", "watch", "--json", "--interval", "3", "--log", os.path.join(home, "netwatch.jsonl")])
        self.assertEqual(argv[7:9], ["--pid", "7"])
        for kind, bad in (("netwatch_capture", {"duration": 0}), ("netwatch_capture", {"duration": 301}),
                          ("netwatch_capture", {"payload": "yes"}), ("netwatch_check", {"pids": ["x"]}),
                          ("netwatch_check", {"pids": [True]}), ("netwatch_check", {"names": ["a;b"]}),
                          ("netwatch_check", {"names": ["-x"]}), ("netwatch_check", {"names": ["n"] * 11}),
                          ("netwatch_check", {"by_port": "maybe"})):
            with self.assertRaises(ui.BadRequest, msg=f"{kind} {bad}"):
                ui.build_argv(kind, bad, self.cfg)
        for bad in ({"interval": 0}, {"interval": 61}, {"names": ["x|y"]}):
            with self.assertRaises(ui.BadRequest, msg=str(bad)):
                ui.service_argv("netwatch", bad, self.cfg)
        self.assertIn("netwatch", ui.SERVICES)

    def test_unknown_and_bad_args(self):
        with self.assertRaises(ui.BadRequest):
            ui.build_argv("rm", {}, self.cfg)
        with self.assertRaises(ui.BadRequest):
            ui.build_argv("audit", ["x"], self.cfg)

    def test_services(self):
        argv = ui.service_argv("proxy", {"port": 11435, "rate_limit": 60}, self.cfg)
        self.assertEqual(argv[:5], ["proxy", "serve", "--bind", "127.0.0.1:11435", "--upstream"])
        self.assertIn("--rate-limit", argv)
        self.assertEqual(argv[argv.index("--token-file") + 1], os.path.join(self.tmp.name, "authproxy.token"))
        with self.assertRaises(ui.BadRequest):
            ui.service_argv("proxy", {"upstream": "ftp://x"}, self.cfg)
        argv = ui.service_argv("canary_watch", {"interval": 2, "honeypot_port": 18789}, self.cfg)
        self.assertNotIn("--json", argv)
        self.assertEqual(argv[-4:], ["--interval", "2.0", "--honeypot", "18789"])
        self.assertNotIn("--honeypot", ui.service_argv("canary_watch", {"honeypot": False}, self.cfg))
        argv = ui.service_argv("canary_watch", {"dns": True, "dns_port": 15353, "alert_url": "http://127.0.0.1:18792/alert"}, self.cfg)
        self.assertEqual(argv[argv.index("--dns") + 1], "15353")
        self.assertEqual(argv[argv.index("--alert-url") + 1], "http://127.0.0.1:18792/alert")
        self.assertTrue(argv[argv.index("--alert-token-file") + 1].endswith("alert.token"))
        with self.assertRaises(ui.BadRequest):
            ui.service_argv("canary_watch", {"alert_url": "http://alerts.example.com/x"}, self.cfg)
        argv = ui.service_argv("dns", {"port": 15353, "allow": ["ollama.com", "pypi.org"]}, self.cfg)
        self.assertEqual(argv[:3], ["dns", "--port", "15353"])
        self.assertEqual(argv.count("--allow"), 2)
        with self.assertRaises(ui.BadRequest):
            ui.service_argv("dns", {"allow": ["bad name;rm"]}, self.cfg)
        argv = ui.service_argv("alert", {"port": 18792}, self.cfg)
        self.assertEqual(argv[:4], ["alert", "receive", "--port", "18792"])
        argv = ui.service_argv("gate", {"port": 18791}, self.cfg)
        self.assertEqual(argv[:4], ["gate", "--no-approve", "--serve", "18791"])
        with self.assertRaises(ui.BadRequest):
            ui.service_argv("shell", {}, self.cfg)

    def test_redact_and_parse(self):
        self.assertNotIn("abc123", ui._redact("bearer token (give this to the agent runtime): abc123"))
        self.assertEqual(ui.parse_findings('noise\n[{"a": 1}]'), [{"a": 1}])
        self.assertEqual(ui.parse_findings('{"verdict": "deny"}'), {"verdict": "deny"})
        self.assertIsNone(ui.parse_findings("nothing here"))

    def test_token_file(self):
        path = os.path.join(self.tmp.name, "ui.token")
        t1 = ui.load_or_create_token(path)
        self.assertGreaterEqual(len(t1), 32)
        self.assertEqual(ui.load_or_create_token(path), t1)
        with self.assertRaises(ValueError):
            ui.make_server(ui.Config(port=0, token="short"))


class JobTests(Base):
    def test_canary_check_job_runs_and_reports(self):
        st, data, _ = self.req("POST", "/api/jobs", body={"kind": "canary_check", "args": {}})
        self.assertEqual(st, 200)
        jid = data["job"]["id"]
        self.assertEqual(data["job"]["status"], "running")
        for _ in range(300):
            st, data, _ = self.req("GET", f"/api/jobs/{jid}")
            if data["job"]["status"] != "running":
                break
            time.sleep(0.2)
        job = data["job"]
        self.assertEqual(job["status"], "done", job.get("stderr"))
        self.assertEqual(job["returncode"], 0, job.get("stderr"))
        self.assertEqual(job["counts"], {"info": 1})
        self.assertEqual(job["findings"][0]["check"], "canary.state")
        self.assertIn(self.tmp.name, job["findings"][0]["target"])
        st, data, _ = self.req("GET", "/api/jobs")
        self.assertIn(jid, [j["id"] for j in data["jobs"]])
        self.assertNotIn("findings", data["jobs"][0])
        st, data, _ = self.req("GET", "/api/status")
        self.assertEqual(data["jobs"][0]["kind"], "canary_check")

    def test_bad_job_args_rejected_before_spawn(self):
        st, data, _ = self.req("POST", "/api/jobs", body={"kind": "probe", "args": {"model": "x y"}})
        self.assertEqual(st, 400)
        self.assertIn("model", data["error"])


class NetworkRouteTests(Base):
    ROUTES = (("GET", "/api/netwatch/snapshot"), ("GET", "/api/netwatch/events"),
              ("GET", "/api/netwatch/capabilities"), ("POST", "/api/netwatch/check"),
              ("POST", "/api/netwatch/capture"))

    def test_routes_need_token_and_loopback_host(self):
        for method, path in self.ROUTES:
            body = {} if method == "POST" else None
            self.assertEqual(self.req(method, path, body=body, token=None)[0], 401, path)
            self.assertEqual(self.req(method, path, body=body, token="x" * 40)[0], 401, path)
            self.assertEqual(self.req(method, path, body=body, host="evil.example")[0], 403, path)
            st, _, _ = self.req(method, path, body=body, headers={"Origin": "http://evil.example"})
            self.assertEqual(st, 403, path)
        self.assertEqual(self.req("GET", "/api/netwatch/nope")[0], 400)     # "no such route", like other /api paths

    def test_snapshot_shape_includes_own_loopback_socket(self):
        lsock = __import__("socket").socket()
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(1)
        try:
            port = lsock.getsockname()[1]
            st, data, _ = self.req("GET", f"/api/netwatch/snapshot?pid={os.getpid()}")
            self.assertEqual(st, 200, data)
            snap = data["snapshot"]
            for k in ("time", "platform", "source", "runners", "notes"):
                self.assertIn(k, snap)
            mine = [r for r in snap["runners"] if r["pid"] == os.getpid()]
            self.assertEqual(len(mine), 1, snap)
            ports = {c.get("lport") for c in mine[0]["conns"]}
            self.assertIn(port, ports, mine[0]["conns"])
        finally:
            lsock.close()
        for bad in ("pid=x", "pid=-1", "name=a%3Bb", "by_port=maybe"):
            self.assertEqual(self.req("GET", f"/api/netwatch/snapshot?{bad}")[0], 400, bad)

    def test_events_and_capabilities_shape(self):
        path = os.path.join(self.tmp.name, "netwatch.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            for t in (100.0, 200.0, 300.0):
                fh.write(json.dumps({"ts": t, "event": "open", "pid": 1, "process": "x"}) + "\n")
        try:
            st, data, _ = self.req("GET", "/api/netwatch/events?since=150&limit=1")
            self.assertEqual(st, 200, data)
            self.assertEqual(data["timeline"], path)
            self.assertEqual([e["ts"] for e in data["events"]], [300.0])
            self.assertEqual(len(self.req("GET", "/api/netwatch/events")[1]["events"]), 3)
            for bad in ("limit=0", "limit=1001", "since=x"):
                self.assertEqual(self.req("GET", f"/api/netwatch/events?{bad}")[0], 400, bad)
        finally:
            os.remove(path)
        st, data, _ = self.req("GET", "/api/netwatch/capabilities")
        self.assertEqual(st, 200)
        caps = data["capabilities"]
        self.assertEqual(set(caps), {"platform", "tools", "admin", "bytes", "payload_default"})
        self.assertIs(caps["payload_default"], False)
        self.assertIsInstance(caps["tools"], list)
        self.assertIsInstance(caps["admin"], bool)

    def test_check_and_capture_start_jobs(self):
        for path, body in (("/api/netwatch/check", {"pids": ["x"]}), ("/api/netwatch/capture", {"duration": 0}),
                           ("/api/netwatch/capture", {"duration": 1, "payload": "yes"})):
            st, data, _ = self.req("POST", path, body=body)
            self.assertEqual(st, 400, (path, body))
        st, data, _ = self.req("POST", "/api/netwatch/check", body={"pids": [os.getpid()]})
        self.assertEqual(st, 200, data)
        job = data["job"]
        self.assertEqual(job["kind"], "netwatch_check")
        self.assertEqual(job["argv"][:3], ["netwatch", "check", "--json"])
        self.assertIn(os.path.join(self.tmp.name, "netwatch.jsonl"), job["argv"])
        for _ in range(300):
            st, data, _ = self.req("GET", f"/api/jobs/{job['id']}")
            if data["job"]["status"] != "running":
                break
            time.sleep(0.2)
        self.assertIn(data["job"]["status"], ("done", "failed"))
        self.assertIsInstance(data["job"]["findings"], list)
        self.assertTrue(all(f["check"].startswith("netwatch.") for f in data["job"]["findings"]), data["job"])


class ServiceTests(Base):
    def test_fake_service_lifecycle_and_redaction(self):
        svcs = self.srv.services
        svcs.argv_override = lambda name: [sys.executable, "-u", "-c",
                                           "import time; print('bearer token: SECRET123', flush=True); time.sleep(60)"]
        try:
            st, data, _ = self.req("POST", "/api/services/gate/start", body={"opts": {"port": 18791}})
            self.assertEqual(st, 200, data)
            self.assertTrue(data["service"]["running"])
            self.assertEqual(data["service"]["argv"][:2], ["gate", "--no-approve"])
            st, data, _ = self.req("POST", "/api/services/gate/start", body={"opts": {}})
            self.assertEqual(st, 400)
            self.assertIn("already running", data["error"])
            for _ in range(50):
                st, data, _ = self.req("GET", "/api/services")
                if data["services"]["gate"]["log"]:
                    break
                time.sleep(0.1)
            log = "\n".join(data["services"]["gate"]["log"])
            self.assertIn("bearer token", log)
            self.assertNotIn("SECRET123", log)
            st, data, _ = self.req("POST", "/api/services/gate/stop", body={})
            self.assertEqual(st, 200)
            self.assertFalse(data["service"]["running"])
            self.assertEqual(self.req("POST", "/api/services/gate/stop", body={})[0], 400)
            self.assertEqual(self.req("POST", "/api/services/shell/start", body={})[0], 400)
        finally:
            svcs.argv_override = None
            svcs.shutdown()


if __name__ == "__main__":
    unittest.main()
