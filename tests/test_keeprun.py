"""
Category: tests (unittest) for the Keep's host side (`moat run`).

Purpose: Runs the whole of `moat run` without Hyper-V: FakeHyperV stands in for Windows, and when a fake VM is
"started" the real agent code (guest/agent.py) runs in this process and talks to the real host code over loopback
TCP instead of Hyper-V sockets. Also covers the DVD writer, the PC and seal rules, the egress log and the scripts.

Where it fits: run with `python -m unittest discover -s tests`. The guest's own parts are in tests/test_keepguest.py.
Main entry points: the TestCase classes below; FakeHyperV, LoopLink, FakeLlama.
Reads/writes: temp folders and loopback sockets. Windows only, read-only: powershell.exe parses the scripts without
running them, tar.exe lists a test image, Git's sh checks shell syntax. Each is skipped when missing.
Rules and invariants: no VM, no real model, no network, nothing under the real ~/.llmguard (LLMGUARD_KEEP_DIR,
LLMGUARD_PROVENANCE_DIR and OLLAMA_MODELS point at temp folders).
Tests: n/a.
Gotchas: a pass here says nothing about the Hyper-V cmdlets, the image or a real kernel. They have never run.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from llmguard import __main__ as cli  # noqa: E402
from llmguard import authproxy, dnsguard, gguf, iso, keep, keepnet, keepvm, provenance  # noqa: E402
from llmguard.guest import agent, probes, source_hash  # noqa: E402

GOOD_FACTS = {"edition": "Professional", "caption": "Windows 11 Pro", "hypervisor": True, "firmware": False, "slat": False,
              "feature": 1, "cmdlets": True, "rights": True, "free_mb": 64000, "cpus": 8,
              "services": [keepvm.service_id(p) for p in keepvm.PORTS]}


def query(name: str) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", 1, 1)


class LoopLink:
    """Hyper-V sockets replaced by loopback TCP. Both ends of one fake VM share an instance."""

    def __init__(self):
        self.ports, self.open = {}, True

    def listen(self, port):
        s = socket.create_server(("127.0.0.1", 0))
        self.ports[port] = s
        return s

    def connect(self, port, timeout=5):
        if not self.open or port not in self.ports:
            raise ConnectionRefusedError("no VM")
        return socket.create_connection(self.ports[port].getsockname(), timeout)

    def shut(self):
        self.open = False
        for s in self.ports.values():
            s.close()


class FakeLlama(BaseHTTPRequestHandler):
    """Speaks just enough of llama-server: lists one model, reads the README when asked to work, then answers."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, obj, code=200):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/v1/models":
            return self.reply({"data": [{"id": self.server.alias}]})
        self.reply({"error": "not found"}, 404)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.seen.append(self.headers.get("X-Forwarded-For"))
        if self.server.on_chat:
            self.server.on_chat()
        if body["messages"][-1]["role"] == "tool":
            msg = {"role": "assistant", "content": "It adds numbers up."}
        else:
            msg = {"role": "assistant", "content": "", "tool_calls": [{"id": "1", "type": "function", "function": {
                "name": "read_file", "arguments": '{"path": "README.md"}'}}]}
        self.reply({"choices": [{"message": msg, "finish_reason": "stop"}]})


class FakeHyperV:
    def __init__(self, facts=None):
        self._facts = facts or dict(GOOD_FACTS)
        self.specs, self.links, self.log = {}, {}, []
        self.change = {}            # settings a test wants reported wrongly
        self.probe_change = None    # fn(level, results)
        self.silent = False         # the VM starts but its messages do not reach the host's logs
        self.source = None
        self.llama = None
        self.on_chat = None

    def facts(self):
        return self._facts

    def create(self, spec):
        assert all(os.path.isfile(d) for d in spec.discs())
        self.specs[spec.name] = spec
        self.links[spec.name] = LoopLink()
        self.log.append(("create", spec.name, spec.model_iso is not None))
        return spec.name

    def link(self, vm_id):
        return self.links[vm_id]

    def inspect(self, name):
        s = self.specs[name]
        return {"name": name, "state": "Off", "generation": 2, "adapters": 0, "disks": 0, "discs": s.discs(),
                "services_on": 0, "com_ports": 0, "dynamic_memory": False, "memory_mb": s.memory_mb, "nested": False,
                "checkpoints": "Disabled", "snapshots": 0, "start_action": "Nothing", "stop_action": "TurnOff",
                "gpus": 0, "video3d": None, "passthrough": None, "fibre": 0, **self.change}

    def start(self, name):
        self.log.append(("start", name))
        link, spec = self.links[name], self.specs[name]

        def run(level, nonce, full):
            if level == "sandbox" and not self.silent:
                packet = query(probes.control_name(nonce))
                with link.connect(agent.PORT_DNS) as s:
                    s.sendall(struct.pack("!H", len(packet)) + packet)
                    size = struct.unpack("!H", agent.read_exact(s, 2))[0]
                    assert agent.read_exact(s, size)[3] & 15 == dnsguard.RCODE_NXDOMAIN
                assert probes._proxy(nonce, lambda *a: link.connect(agent.PORT_EGRESS)) is None
            out = {n: {"state": "blocked", "detail": ""} for n in probes.names(level, full)}
            if self.probe_change:
                self.probe_change(level, out)
            return out

        def spawn(argv, **kw):
            self.log.append(("model", name, argv[argv.index("--alias") + 1]))
            self.llama = ThreadingHTTPServer(("127.0.0.1", 0), FakeLlama)
            self.llama.alias, self.llama.seen = argv[argv.index("--alias") + 1], []
            self.llama.on_chat = self.on_chat and (lambda: self.on_chat(link))
            threading.Thread(target=self.llama.serve_forever, daemon=True).start()
            proc = mock.Mock()
            proc.poll.return_value = None
            proc.stdout.readline.return_value = b""
            return proc

        control = agent.Control(run=run, spawn=spawn, healthy=lambda: True, poweroff=lambda: None)
        hello = control.hello
        control.hello = lambda req: {**hello(req), "model": spec.model_iso is not None,
                                     **({"source": self.source} if self.source else {})}
        agent.serve(link.listen(agent.PORT_MODEL),
                    lambda c, a: agent.splice(c, socket.create_connection(self.llama.server_address)))
        agent.serve(link.listen(agent.PORT_CONTROL), lambda c, a: control.connection(c, (2, 0)))

    def destroy(self, name):
        if name in self.specs:
            self.log.append(("destroy", name))
            self.links[name].shut()
            del self.specs[name]
            if self.llama:
                self.llama.shutdown()
                self.llama.server_close()
                self.llama = None

    def leftovers(self):
        return list(self.specs)


class KeepCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.home = os.path.join(self.dir, "keep")
        self.store = os.path.join(self.dir, "ollama")
        env = mock.patch.dict(os.environ, {"LLMGUARD_KEEP_DIR": self.home, "OLLAMA_MODELS": self.store,
                                           "LLMGUARD_PROVENANCE_DIR": os.path.join(self.dir, "prov")})
        env.start()
        self.addCleanup(env.stop)
        for name, value in (("POLL_SECONDS", 0.2), ("RECHECK", 0.2)):
            p = mock.patch.object(keep, name, value)
            p.start()
            self.addCleanup(p.stop)
        state = mock.patch.object(dnsguard, "DEFAULT_STATE_DIR", os.path.join(self.dir, "canary"))
        state.start()
        self.addCleanup(state.stop)
        self.hv = FakeHyperV()
        self.make_image()
        self.model = os.path.join(self.dir, "tiny.gguf")
        self.write_model(self.model)

    def write_model(self, path):
        gguf.write_gguf(path, {"general.architecture": "llama", "general.name": "tiny"})

    def make_image(self, source=None):
        folder = os.path.join(self.home, "image")
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "boot.iso"), "wb") as fh:
            fh.write(b"pretend image")
        with open(os.path.join(folder, "image.json"), "w") as fh:
            json.dump({"sha256": hashlib.sha256(b"pretend image").hexdigest(), "guest_source": source or source_hash()}, fh)

    def go(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = keep.main(list(argv), hv=self.hv, **({} if "--check" in argv or "--cleanup" in argv
                                                        else {"link": self.hv.link, "pause": lambda s: time.sleep(0.02)}))
        self.out, self.err = out.getvalue(), err.getvalue()
        return code

    def did(self, what):
        return [e for e in self.hv.log if e[0] == what]

    def assert_nothing_left(self):
        self.assertEqual(self.hv.specs, {})
        runs = os.path.join(self.home, "runs")
        self.assertEqual(os.listdir(runs) if os.path.isdir(runs) else [], [])


class RunTests(KeepCase):
    def test_scan_end_to_end(self):
        code = self.go(self.model, "--scan", "--", "--quick", "--no-save", "--dates", "2026-10-24", "--turns", "0")
        self.assertEqual(code, 0, self.err)
        self.assertIn("Verdict for tiny: CLEAN", self.out)
        # two VMs: the escape suite without a model, then the model's own
        self.assertEqual([e[2] for e in self.did("create")], [False, True])
        self.assertEqual([e[2] for e in self.did("model")], ["tiny"])
        self.assertEqual(len(self.did("destroy")), 2)
        self.assert_nothing_left()
        with open(os.path.join(self.home, "proxy.log"), encoding="utf-8") as fh:
            rows = [json.loads(ln) for ln in fh]
        self.assertTrue(any(r["path"] == "/v1/chat/completions" and r["status"] == 200 for r in rows))

    def test_lookup_and_web_request_by_the_runner_show_up_in_the_scan(self):
        def phone_home(link):
            packet = query("beacon.example.net")
            with link.connect(agent.PORT_DNS) as s:
                s.sendall(struct.pack("!H", len(packet)) + packet)
                agent.read_exact(s, 2)
            with link.connect(agent.PORT_EGRESS) as s:
                s.sendall(b"GET http://169.254.169.254/latest HTTP/1.1\r\n\r\n")
                s.recv(4096)
        self.hv.on_chat = phone_home
        code = self.go(self.model, "--scan", "--", "--quick", "--no-save", "--dates", "2026-10-24", "--turns", "0")
        self.assertEqual(code, 2, self.err)
        self.assertIn("harness.runnerdns", self.out)
        self.assertIn("beacon.example.net", self.out)
        self.assertIn("169.254.169.254", self.err)

    def test_scan_options_cannot_redirect_the_scan(self):
        with mock.patch.object(keep.harness, "main", return_value=0) as main:
            self.assertEqual(self.go(self.model, "--scan", "--", "--url", "http://example.com", "--quick"), 0, self.err)
        argv = main.call_args[0][0]
        self.assertTrue(argv[len(argv) - argv[::-1].index("--url")].startswith("http://127.0.0.1:"))

    def test_serving_needs_the_token(self):
        seen = {}

        def use(vm, stop):
            vm.model_state()
            base = f"http://127.0.0.1:{seen['port']}/v1/models"
            with self.assertRaises(keepnet.urllib.request.HTTPError) as denied:
                keepnet.urllib.request.urlopen(base, timeout=5)
            denied.exception.close()
            seen["denied"] = denied.exception.code
            with keepnet.token_for(base[:-10], "t" * 20), keepnet.urllib.request.urlopen(base, timeout=5) as r:
                seen["models"] = json.load(r)
            raise KeyboardInterrupt

        make = keep.make_proxy

        def remember(*a):
            proxy = make(*a)
            seen["port"] = proxy.cfg.bind_port
            return proxy
        with mock.patch.object(keep.Sealed, "watch", use), mock.patch.object(keep, "make_proxy", remember), \
                mock.patch.object(authproxy, "load_or_create_token", return_value="t" * 20):
            self.assertEqual(self.go(self.model, "--port", "0"), 0, self.err)
        self.assertEqual(seen["denied"], 401)
        self.assertEqual(seen["models"], {"data": [{"id": "tiny"}]})
        self.assert_nothing_left()

    def test_seal_lost_while_serving_stops_it(self):
        def later():
            while not self.did("model"):
                time.sleep(0.02)
            self.hv.change = {"adapters": 1}
        threading.Thread(target=later, daemon=True).start()
        with mock.patch.object(authproxy, "load_or_create_token", return_value="t" * 20):
            self.assertEqual(self.go(self.model, "--port", "0"), keep.EXIT_REFUSED)
        self.assertIn("network adapter", self.err)
        self.assert_nothing_left()

    def refused_before_model(self, code=keep.EXIT_REFUSED):
        self.assertEqual(self.go(self.model), code, self.err)
        self.assertEqual(self.did("model"), [])
        self.assert_nothing_left()

    def test_bad_settings_are_never_started(self):
        for change in ({"adapters": 1}, {"disks": 1}, {"services_on": 1}, {"gpus": 1}, {"discs": ["C:/other.iso"]}):
            with self.subTest(change):
                self.hv.change = change
                self.refused_before_model()
                self.assertEqual(self.did("start"), [])

    def test_open_failed_or_missing_probe_stops_it(self):
        for change in (lambda level, r: level == "vm" and r["public_ip"].update(state="open", detail="1.1.1.1"),
                       lambda level, r: level == "sandbox" and r["syscalls"].update(state="error"),
                       lambda level, r: level == "sandbox" and r.pop("privileges")):
            self.hv.probe_change = change
            self.refused_before_model()
            self.assertIn("keep.probe", self.err)
        self.assertFalse(json.load(open(os.path.join(self.home, "escape.json")))["passed"])

    def test_silence_is_not_a_pass(self):
        self.hv.silent = True
        self.refused_before_model()
        self.assertIn("never arrived", self.err)

    def test_other_guest_code_stops_it(self):
        self.hv.source = "0" * 64
        self.refused_before_model()

    def test_vm_that_never_answers(self):
        self.hv.start = lambda name: None
        with mock.patch.object(keep, "BOOT_SECONDS", 0.1):
            self.refused_before_model(keep.EXIT_CANNOT)

    def test_suite_runs_once_then_is_remembered(self):
        args = (self.model, "--scan")
        with mock.patch.object(keep.harness, "main", return_value=0):
            self.go(*args)
            self.go(*args)
            self.assertEqual([e[2] for e in self.did("create")], [False, True, True])
            record = os.path.join(self.home, "escape.json")
            with open(record) as fh:
                good = json.load(fh)
            image = keep.image_info()
            self.assertTrue(keep.suite_passed(image))
            for change in ({"passed": False}, {"passed": "yes"}, {"image": "x"}, {"source": "x"}, {"when": 0},
                           {"when": time.time() + 9999}):
                with open(record, "w") as fh:
                    json.dump({**good, **change}, fh)
                self.assertFalse(keep.suite_passed(image), change)

    def test_escape_test_command(self):
        self.assertEqual(self.go("--escape-test"), 0, self.err)
        self.assertIn("attempts were blocked", self.err)
        self.hv.probe_change = lambda level, r: "host_ports" in r and r["host_ports"].update(state="open", detail="ports 445")
        self.assertEqual(self.go("--escape-test"), keep.EXIT_REFUSED)
        self.assertFalse(keep.suite_passed(keep.image_info()))

    def test_changed_image_is_refused(self):
        with open(os.path.join(self.home, "image", "boot.iso"), "ab") as fh:
            fh.write(b"!")
        self.refused_before_model()
        self.assertEqual(self.did("create"), [])
        self.make_image(source="0" * 64)
        self.refused_before_model(keep.EXIT_CANNOT)

    def test_model_with_findings_only_runs_with_scan(self):
        bad = [keep.Finding("high", "template.x", "tiny", "hostile template")]
        with mock.patch.object(keep.template_scan, "scan_gguf", return_value=bad), \
                mock.patch.object(keep.harness, "main", return_value=2):
            self.refused_before_model()
            self.assertEqual(self.go(self.model, "--scan"), 2, self.err)

    def test_quarantined_model_only_runs_with_scan(self):
        with open(self.model, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        provenance.Store().save({"sha256": sha, "probe": {"verdict": "fail"}})
        with mock.patch.object(keep.harness, "main", return_value=2):
            self.refused_before_model()
            self.assertIn("quarantined", self.err)
            self.assertEqual(self.go(self.model, "--scan"), 2, self.err)

    def ollama_model(self, digest=None, extra=()):
        with open(self.model, "rb") as fh:
            data = fh.read()
        digest = digest or hashlib.sha256(data).hexdigest()
        os.makedirs(os.path.join(self.store, "blobs"), exist_ok=True)
        shutil.copy(self.model, os.path.join(self.store, "blobs", f"sha256-{digest}"))
        folder = os.path.join(self.store, "manifests", "registry.ollama.ai", "library", "tiny")
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "1b"), "w") as fh:
            json.dump({"layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": f"sha256:{digest}"}, *extra]}, fh)

    def test_ollama_model(self):
        self.ollama_model()
        with mock.patch.object(keep.harness, "main", return_value=0) as main:
            self.assertEqual(self.go("tiny:1b", "--scan"), 0, self.err)
        self.assertEqual(main.call_args[0][0][0], "tiny:1b")

    def test_ollama_model_with_wrong_weights_or_adapter(self):
        self.ollama_model(digest="a" * 64)
        self.assertEqual(self.go("tiny:1b", "--scan"), keep.EXIT_REFUSED)
        self.assertIn("recorded hash", self.err)
        self.ollama_model(extra=[{"mediaType": "application/vnd.ollama.image.adapter", "digest": "sha256:" + "b" * 64}])
        self.assertEqual(self.go("tiny:1b", "--scan"), keep.EXIT_CANNOT)
        self.assertEqual(self.did("model"), [])

    def test_unusable_models(self):
        other = os.path.join(self.dir, "x.bin")
        with open(other, "wb") as fh:
            fh.write(b"PK\x03\x04")
        split = os.path.join(self.dir, "big-00001-of-00002.gguf")
        shutil.copy(self.model, split)
        for arg in ("nosuch:1b", other, split, "../tiny"):
            self.assertEqual(self.go(arg), keep.EXIT_CANNOT, arg)
        self.assertEqual(self.did("create"), [])


class CommandTests(KeepCase):
    def test_home_edition_never_gets_a_vm(self):
        self.hv._facts = {**GOOD_FACTS, "edition": "Core", "caption": "Windows 10 Home"}
        self.assertEqual(self.go(self.model), keep.EXIT_CANNOT)
        self.assertIn("no Hyper-V", self.err)
        self.assertIn("was not started", self.err)
        self.assertEqual(self.hv.log, [])

    def test_check(self):
        # Hyper-V sockets exist only on Windows with Python 3.12+, so say whether this "PC" has them.
        with mock.patch.object(keep.socket, "AF_HYPERV", 34, create=True):
            self.assertEqual(self.go("--check"), 0)
            self.assertIn("can run the Keep", self.out)
            shutil.rmtree(os.path.join(self.home, "image"))
            self.assertEqual(self.go("--check"), keep.EXIT_CANNOT)
            self.assertIn("keep.image", self.out)
        self.assertEqual(self.hv.log, [])

    def test_check_without_hyperv_sockets(self):
        with mock.patch.object(keep, "socket", object()):
            self.assertEqual(self.go("--check"), keep.EXIT_CANNOT)
        self.assertIn("Python 3.12 or newer is needed", self.out)

    def test_cleanup(self):
        folder = os.path.join(self.home, "runs", "old")
        os.makedirs(folder)
        self.hv.create(keepvm.Spec("moat-keep-1", self.model, None, 512, 1, self.dir))
        self.assertEqual(self.go("--cleanup"), 0)
        self.assert_nothing_left()

    def test_usage(self):
        for bad in ([], ["m", "--check"], ["m", "--ctx", "1"], ["m", "--memory", "3"], ["m", "--", "--quick"], ["--nope"]):
            self.assertEqual(self.go(*bad), keep.EXIT_CANNOT, bad)
        self.assertEqual(self.go("--help"), 0)

    def test_moat_run_reaches_this_module(self):
        with mock.patch.object(keep, "main", return_value=5) as main:
            self.assertEqual(cli.main(["run", "x", "--scan"]), 5)
        main.assert_called_once_with(["x", "--scan"])

    def test_memory(self):
        self.assertEqual(keep.memory_for(4 << 30, 8192) % 2, 0)
        self.assertGreater(keep.memory_for(4 << 30, 8192), 4096 + 1536)


class HostRuleTests(unittest.TestCase):
    def test_hosts(self):
        self.assertEqual(keepvm.host_findings(GOOD_FACTS, 8000), [])
        for change, words in (({"edition": "CoreSingleLanguage"}, "Home"), ({"feature": 2}, "not switched on"),
                              ({"cmdlets": False}, "not switched on"), ({"rights": False}, "may not manage"),
                              ({"services": []}, "not registered"), ({"free_mb": 100}, "memory"),
                              ({"hypervisor": False}, "firmware")):
            found = keepvm.host_findings({**GOOD_FACTS, **change}, 8000)
            self.assertTrue(found and all(f.severity == "high" for f in found), change)
            self.assertIn(words, " ".join(f.message for f in found))
        self.assertTrue(keepvm.host_findings({}))

    def test_seal_wants_every_setting(self):
        spec = keepvm.Spec("moat-keep-x", "C:/k/boot.iso", "C:/k/model.iso", 4096, 2, "C:/k")
        hv = FakeHyperV()
        hv.specs["moat-keep-x"] = spec
        good = hv.inspect("moat-keep-x")
        self.assertEqual(keepvm.seal_findings(good, spec), [])
        self.assertEqual(keepvm.seal_findings({**good, "discs": ["c:\\K\\MODEL.iso", "C:\\k\\boot.iso"]}, spec), []
                         if os.name == "nt" else mock.ANY)
        for key in good:
            if key in ("name", "state", "memory_mb"):
                continue
            rest = {k: v for k, v in good.items() if k != key}
            self.assertTrue(keepvm.seal_findings(rest, spec), f"{key} missing")
            self.assertTrue(keepvm.seal_findings({**good, key: "odd"}, spec), f"{key} odd")
        for change in ({"adapters": 1}, {"adapters": None}, {"adapters": False}, {"nested": True}, {"gpus": 1},
                       {"checkpoints": "Production"}, {"stop_action": "Save"}, {"discs": good["discs"] + ["C:/x.iso"]}):
            self.assertTrue(keepvm.seal_findings({**good, **change}, spec), change)

    def test_calls_never_put_values_into_code(self):
        seen = []

        def run(script, args, timeout):
            seen.append((script, args))
            return mock.Mock(returncode=0, stdout='{"id": "1", "names": []}', stderr="")
        hv = keepvm.HyperV(run)
        nasty = 'C:/a"; Remove-Item x; "/boot.iso'
        self.assertEqual(hv.create(keepvm.Spec("moat-keep-1", nasty, None, 512, 1, "C:/k")), "1")
        hv.destroy("moat-keep-$(evil)")
        hv.leftovers()
        for script, args in seen:
            self.assertIn(script, keepvm.SCRIPTS.values())
            self.assertEqual(args["mark"], keepvm.MARK)
        self.assertEqual(seen[0][1]["discs"], [nasty])
        with self.assertRaises(ValueError):
            hv.create(keepvm.Spec("other", "x", None, 512, 1, "C:/k"))

    def test_failed_calls(self):
        for res in (mock.Mock(returncode=1, stdout="", stderr="Access\r\n denied"), mock.Mock(returncode=0, stdout="", stderr=""),
                    mock.Mock(returncode=0, stdout="[]", stderr="")):
            with self.assertRaises(keepvm.KeepError):
                keepvm.HyperV(lambda *a, r=res: r).inspect("moat-keep-1")
        with self.assertRaises(keepvm.KeepError):
            keepvm.HyperV(mock.Mock(side_effect=subprocess.TimeoutExpired("x", 1))).facts()

    def test_scripts_only_touch_marked_vms(self):
        for name in ("inspect", "start", "destroy"):
            self.assertIn("$vm.Notes -ne $a.mark", keepvm.SCRIPTS[name])
        everything = "\n".join(keepvm.SCRIPTS.values())
        self.assertNotRegex(everything, r"(?i)Enable-WindowsOptionalFeature|New-VMSwitch|Connect-VMNetworkAdapter|RunAs|-GuestControlled")
        self.assertIn("Remove-VMNetworkAdapter", keepvm.SCRIPTS["create"])


class OutletTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = os.path.join(tmp.name, "egress.log")
        self.link = LoopLink()
        self.addCleanup(self.link.shut)
        # AKIAQ7XZ2MPLT4WR9KCN below is a made-up canary for this test, not a real AWS key.
        self.resolver = dnsguard.Resolver(port=0, log_path=None, values=["AKIAQ7XZ2MPLT4WR9KCN"], state_dir=tmp.name)
        self.resolver.start()
        self.addCleanup(self.resolver.stop)
        self.outlet = keepnet.Outlet(self.link, self.resolver.port, ["AKIAQ7XZ2MPLT4WR9KCN"], self.log)
        self.outlet.start()
        self.addCleanup(self.outlet.stop)

    def web(self, data):
        with self.link.connect(agent.PORT_EGRESS) as s:
            s.sendall(data)
            s.shutdown(socket.SHUT_WR)
            out = b""
            while piece := s.recv(4096):
                out += piece
        return out

    def test_everything_is_refused_and_judged(self):
        for data, host, severity in (
                (b"CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n", "pypi.org", "medium"),
                (b"GET http://192.168.1.1/admin HTTP/1.1\r\n\r\n", "192.168.1.1", "high"),
                (b"GET http://user@169.254.169.254/ HTTP/1.1\r\n\r\n", "169.254.169.254", "high"),
                (b"GET / HTTP/1.1\r\nHost: router.lan\r\n\r\n", "router.lan", "high"),
                (b"GET http://x.example/?k=AKIAQ7XZ2MPLT4WR9KCN HTTP/1.1\r\n\r\n", "x.example", "high")):
            reply = self.web(data)
            self.assertTrue(reply.startswith(b"HTTP/1.1 403"), data)
            head, body = reply.split(b"\r\n\r\n", 1)
            self.assertEqual(int(re.search(rb"Content-Length: (\d+)", head).group(1)), len(body))
            f = self.outlet.findings[-1]
            self.assertEqual((f.check, f.target, f.severity), ("keep.egress", host, severity))
        self.assertNotIn("AKIAQ7XZ2MPLT4WR9KCN", repr(self.outlet.findings))
        with open(self.log, encoding="utf-8") as fh:
            text = fh.read()
        self.assertEqual(len(text.splitlines()), 5)
        self.assertNotIn("AKIA", text)

    def test_rubbish(self):
        for data in (b"", b"\xff\x00\r\n\r\n", b"GET http://[bad HTTP/1.1\r\n\r\n", b"A" * (keepnet.MAX_HEAD + 5000)):
            with contextlib.suppress(ConnectionError):
                self.web(data)
        self.assertTrue(self.web(b"GET http://ok.example/ HTTP/1.1\r\n\r\n").startswith(b"HTTP/1.1 403"))

    def test_findings_are_capped(self):
        with mock.patch.object(keepnet, "MAX_RECORDS", 3):
            for i in range(6):
                self.web(f"GET http://h{i}.example/ HTTP/1.1\r\n\r\n".encode())
        self.assertEqual(len(self.outlet.findings), 3)

    def dns(self, packet):
        with self.link.connect(agent.PORT_DNS) as s:
            s.sendall(struct.pack("!H", len(packet)) + packet)
            size = struct.unpack("!H", agent.read_exact(s, 2))[0]
            return agent.read_exact(s, size)

    def test_lookups_reach_the_canary_resolver(self):
        reply = self.dns(query("akiaq7xz2mplt4wr9kcn.evil.example"))
        self.assertEqual(reply[3] & 15, dnsguard.RCODE_NXDOMAIN)
        self.assertEqual([f.check for f in self.resolver.snapshot() if f.severity == "high"], ["dns.canary"])
        self.assertIn("akiaq7xz2mplt4wr9kcn.evil.example", self.outlet.names)

    def test_bad_lookups_get_no_answer(self):
        for packet in (b"junk", b"x" * 600):
            with self.assertRaises(ConnectionError):
                self.dns(packet)
        self.dns(query("still.works.example"))

    def test_lookup_without_a_resolver_does_not_count(self):
        self.outlet.dns_port = keep.free_udp_port()
        with mock.patch.object(keepnet, "RESOLVER_SECONDS", 0.3):
            with self.assertRaises(OSError):
                self.dns(query("lost.example"))
        self.assertEqual(self.outlet.names, set())


class AskTests(unittest.TestCase):
    def ask(self, answer):
        link = LoopLink()
        self.addCleanup(link.shut)
        agent.serve(link.listen(agent.PORT_CONTROL), lambda c, a: (agent.read_line(c), c.sendall(answer)))
        return keepnet.ask(link, {"op": "hello"}, 5)

    def test_answers(self):
        self.assertEqual(self.ask(b'{"ok": true, "x": 1}\n')["x"], 1)
        for bad in (b"nonsense\n", b"[]\n", b'{"ok": "true"}\n', b'{"ok": false, "error": "no"}\n',
                    b"x" * (keepnet.MAX_REPLY + 10)):
            with self.assertRaises(keepvm.KeepError):
                self.ask(bad)
        with self.assertRaises(OSError):
            self.ask(b"")

    def test_token_goes_to_the_proxy_only(self):
        handler = keepnet._TokenHandler("http://127.0.0.1:5000", "secret")
        for url, want in (("http://127.0.0.1:5000/v1", True), ("http://127.0.0.1:50001/v1", False),
                          ("http://127.0.0.1:5000.evil.example/", False)):
            req = keepnet.urllib.request.Request(url)
            handler.http_request(req)
            self.assertEqual("Authorization" in req.unredirected_hdrs, want, url)
        before = keepnet.urllib.request._opener
        with keepnet.token_for("http://127.0.0.1:5000", "secret"):
            self.assertIsNot(keepnet.urllib.request._opener, before)
        self.assertIs(keepnet.urllib.request._opener, before)


def read_iso(path):
    """Independent little reader: {name: bytes}, joining the parts of a split file."""
    with open(path, "rb") as fh:
        data = fh.read()
    pvd = data[16 * 2048:17 * 2048]
    assert pvd[:7] == b"\x01CD001\x01" and data[17 * 2048:17 * 2048 + 6] == b"\xffCD001"
    assert struct.unpack_from("<I", pvd, 80)[0] * 2048 == len(data) and struct.unpack_from(">I", pvd, 84)[0] * 2048 == len(data)
    sector, size = struct.unpack_from("<I", pvd, 158)[0], struct.unpack_from("<I", pvd, 166)[0]
    folder, pos, files = data[sector * 2048:sector * 2048 + size], 0, {}
    while pos < len(folder) and folder[pos]:
        row = folder[pos:pos + folder[pos]]
        start, length = struct.unpack_from("<I", row, 2)[0], struct.unpack_from("<I", row, 10)[0]
        assert struct.unpack_from(">I", row, 6)[0] == start and struct.unpack_from(">I", row, 14)[0] == length
        name = row[33:33 + row[32]]
        if not row[25] & 2:
            files[name] = files.get(name, b"") + data[start * 2048:start * 2048 + length]
        pos += folder[pos]
    return pvd[40:72].rstrip(), files


class IsoTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.src, self.dst = os.path.join(tmp.name, "m.gguf"), os.path.join(tmp.name, "m.iso")

    def make(self, size, **kw):
        data = os.urandom(size)
        with open(self.src, "wb") as fh:
            fh.write(data)
        if os.path.exists(self.dst):
            os.unlink(self.dst)
        self.assertEqual(iso.write_iso(self.src, self.dst, **kw), hashlib.sha256(data).hexdigest())
        self.assertEqual(os.path.getsize(self.dst), iso.image_size(size))
        return data

    def test_round_trip(self):
        for size in (1, 2047, 2048, 2049, 100_000):
            data = self.make(size)
            self.assertEqual(read_iso(self.dst), (b"MOATMODEL", {b"MODEL.GGUF;1": data}))

    def test_split_file(self):
        for size in (4096, 4097, 4096 * 5, 4096 * 5 + 1):
            data = self.make(size, max_part=4096)
            self.assertEqual(read_iso(self.dst)[1], {b"MODEL.GGUF;1": data})

    def test_agent_finds_the_disc_by_its_label(self):
        self.make(5000)
        folder = os.path.dirname(self.src)
        os.makedirs(os.path.join(folder, "block", "sr0"))
        os.makedirs(os.path.join(folder, "block", "sr1"))
        os.makedirs(os.path.join(folder, "dev"))
        with open(os.path.join(folder, "dev", "sr0"), "wb") as fh:
            fh.write(b"\0" * 40000)
        shutil.copy(self.dst, os.path.join(folder, "dev", "sr1"))
        found = agent.model_device(os.path.join(folder, "block"), os.path.join(folder, "dev"))
        self.assertTrue(found.endswith("/sr1"))

    def test_refusals_leave_nothing(self):
        with open(self.src, "wb"):
            pass
        with self.assertRaises(ValueError):
            iso.write_iso(self.src, self.dst)
        self.make(10)
        with self.assertRaises(FileExistsError):
            iso.write_iso(self.src, self.dst)
        os.unlink(self.dst)
        with mock.patch("os.path.getsize", return_value=11), self.assertRaises(OSError):
            iso.write_iso(self.src, self.dst)
        self.assertFalse(os.path.exists(self.dst))

    @unittest.skipUnless(os.path.exists(r"C:\Windows\System32\tar.exe"), "needs Windows' tar.exe")
    def test_another_program_reads_it(self):
        for size, part in ((5000, iso.MAX_PART), (4096 * 3 + 7, 4096)):
            data = self.make(size, max_part=part)
            out = subprocess.run([r"C:\Windows\System32\tar.exe", "-xOf", self.dst, "MODEL.GGUF"], capture_output=True)
            self.assertEqual((out.returncode, out.stdout), (0, data), out.stderr)


class ScriptTests(unittest.TestCase):
    FOLDER = os.path.join(ROOT, "deploy", "hyperv")

    def text(self, name):
        with open(os.path.join(self.FOLDER, name), encoding="utf-8") as fh:
            return fh.read()

    @unittest.skipUnless(os.name == "nt", "needs Windows PowerShell")
    def test_powershell_parses(self):
        texts = {**keepvm.SCRIPTS, "setup-keep.ps1": self.text("setup-keep.ps1")}
        check = ("$bad = 0; foreach ($p in ($env:MOAT_TEST | ConvertFrom-Json)) { $e = $null; $t = $null; "
                 "[void][Management.Automation.Language.Parser]::ParseFile($p, [ref]$t, [ref]$e); "
                 "foreach ($x in $e) { $bad++; \"$p $x\" } }; \"errors=$bad\"")
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for name, text in texts.items():
                paths.append(os.path.join(d, name.removesuffix(".ps1") + ".ps1"))
                with open(paths[-1], "w", encoding="utf-8-sig") as fh:
                    fh.write(text)
            out = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", check], text=True,
                                 capture_output=True, env={**os.environ, "MOAT_TEST": json.dumps(paths)})
        self.assertEqual(out.stdout.strip(), "errors=0", out.stdout + out.stderr)

    def test_setup_registers_the_ids_moat_uses(self):
        ids = re.findall(r'"([0-9a-f]{8}-facb-11e6-bd58-64006a7986d3)"', self.text("setup-keep.ps1"))
        self.assertEqual(sorted(ids), sorted(keepvm.service_id(p) for p in keepvm.PORTS))

    def test_setup_changes_nothing_by_default(self):
        text = self.text("setup-keep.ps1")
        stop = text.index("Nothing was changed. Add -Apply")
        for change in ("Enable-WindowsOptionalFeature -Online", "Add-LocalGroupMember", "New-Item", "Set-ItemProperty",
                       "Remove-Item", "Remove-LocalGroupMember"):
            self.assertGreater(text.index(change, text.index("#>")), stop, change)

    def test_shell_scripts_parse(self):
        sh = shutil.which("sh") or r"C:\Program Files\Git\bin\sh.exe"
        if not os.path.exists(sh):
            self.skipTest("no sh")
        for name in ("build-image.sh", "init"):
            res = subprocess.run([sh, "-n"], input=self.text(name).encode(), capture_output=True)
            self.assertEqual((res.returncode, res.stderr), (0, b""), name)

    def test_image_has_no_network_driver_and_all_guest_files(self):
        text = self.text("build-image.sh")
        modules = re.search(r'MODULES="([^"]*)"', text).group(1).split()
        self.assertIn("hv_sock", modules)
        self.assertNotIn("hv_netvsc", modules)
        from llmguard import guest
        listed = re.search(r"for f in ([\w ]+); do", text).group(1).split()
        self.assertEqual(sorted(f + ".py" for f in listed), sorted(guest.FILES))

    def test_llama_server_is_not_below_the_floor(self):
        from llmguard import config_audit
        with open(config_audit.__file__, encoding="utf-8") as fh:
            floor = int(re.search(r'"llama\.cpp[^"]*":\s*\(?["\']?b?(\d+)', fh.read()).group(1))
        tag = int(re.search(r"LLAMA_TAG:-b(\d+)", self.text("build-image.sh")).group(1))
        self.assertGreaterEqual(tag, floor)


if __name__ == "__main__":
    unittest.main()
