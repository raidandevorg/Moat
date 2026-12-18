"""
Category: tests.

Purpose: Checks that the gate, proxy, UI and alert servers deliver a refusal even when the request body is still on
its way, and that a sender who stalls cannot hold a server up for long.

Where it fits: `python -m unittest discover -s tests`. Covers llmguard/httputil.py through the four servers.

Main entry points: RefusalTests.

Reads/writes: temp dirs and ephemeral 127.0.0.1 ports only.

Rules and invariants: loopback only; every wait has a timeout.

Tests: this file.

Gotchas: the body is sent in two parts with the reply read in between, which makes the old fault (an early close,
then a reset) happen every time instead of now and then.
"""
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from llmguard import alert, authproxy, toolgate, ui  # noqa: E402

TOKEN = "T" * 43


class RefusalTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tmp = os.path.realpath(t.name)

    def start(self, srv):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    def gate(self):
        policy = toolgate.Policy.from_dict({"project_root": self.tmp})
        g = toolgate.Gate(policy, log_path=os.path.join(self.tmp, "gate.log"), home=self.tmp, env={})
        return self.start(toolgate.make_server(g, 0, TOKEN))

    def open(self, port, path, length, headers=()):
        s = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.addCleanup(s.close)
        lines = [f"POST {path} HTTP/1.1", f"Host: 127.0.0.1:{port}", "Content-Type: application/json", f"Content-Length: {length}", *headers]
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        return s

    def refused(self, port, path, status, headers=(), length=200_000):
        s = self.open(port, path, length, headers)
        s.sendall(b"x" * (length // 2))
        first = s.recv(4096)
        self.assertIn(f" {status} ".encode(), first.split(b"\r\n", 1)[0])
        s.sendall(b"x" * (length - length // 2))
        while s.recv(4096):         # a reset raises here
            pass

    def test_gate(self):
        port = self.gate()
        good = (f"Authorization: Bearer {TOKEN}",)
        self.refused(port, "/call", 401)
        self.refused(port, "/other", 404, good)
        self.refused(port, "/call", 413, good, length=900_000)

    def test_proxy(self):
        cfg = authproxy.Config(bind_port=0, upstream="http://127.0.0.1:9", token=TOKEN, token_file=os.path.join(self.tmp, "t"),
                               log_file=os.path.join(self.tmp, "p.log"), max_body=4096, rate_limit=0)
        port = self.start(authproxy.make_server(cfg))
        good = (f"Authorization: Bearer {TOKEN}",)
        self.refused(port, "/api/chat", 401)
        self.refused(port, "/api/delete", 403, good)
        self.refused(port, "/api/chat", 413, good)

    def test_ui(self):
        srv = ui.make_server(ui.Config(port=0, token=TOKEN, home=self.tmp, runner="http://127.0.0.1:9"))
        self.addCleanup(srv.services.shutdown)
        port = self.start(srv)
        self.refused(port, "/nowhere", 404)
        self.refused(port, "/api/status", 401)

    def test_alert_receiver(self):
        rx = alert.Receiver(0, TOKEN, "127.0.0.1", os.path.join(self.tmp, "a.log")).start()
        self.addCleanup(rx.stop)
        self.refused(rx.port, "/nowhere", 404)

    def test_stalled_sender_without_token_does_not_hold_the_gate(self):
        port = self.gate()
        self.open(port, "/call", 5000)          # never sends its body
        start = time.monotonic()
        self.refused(port, "/call", 401)
        self.assertLess(time.monotonic() - start, 5)

    def test_stalled_headers_do_not_hold_the_gate_for_ever(self):
        g = toolgate.Gate(toolgate.Policy.from_dict({}), log_path=os.path.join(self.tmp, "gate.log"), home=self.tmp, env={})
        srv = toolgate.make_server(g, 0, TOKEN)
        self.assertLessEqual(srv.RequestHandlerClass.timeout, 10)
        srv.RequestHandlerClass.timeout = 0.5
        port = self.start(srv)
        s = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.addCleanup(s.close)
        s.sendall(b"POST /call HTTP/1.1\r\n")       # and then nothing
        start = time.monotonic()
        self.refused(port, "/call", 401)
        self.assertLess(time.monotonic() - start, 5)


if __name__ == "__main__":
    unittest.main()
