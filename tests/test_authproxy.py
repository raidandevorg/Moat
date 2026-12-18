"""
Category: tests (unittest) for llmguard/authproxy.py.

Purpose: Runs the real proxy on an ephemeral loopback port in front of a fake runner that
streams NDJSON and pauses on a latch, so the tests can prove chunks reach the client before
the upstream has finished. Then checks every refusal path: 401 (no / wrong token), 403
(foreign Host, Origin, cross-site, admin endpoint), 413 (oversize body), 429 (rate limit),
preflight without CORS headers, and the token-file store on Windows.
CanonicaliseProxyTests runs a second proxy with canonicalise=True in front of _HiddenRunner
(replies carrying zero-width / tag / ANSI characters) and proves NDJSON split mid-line is
cleaned and still live, SSE and fixed-length JSON are rewritten and re-chunked, gzip and
binary replies pass through untouched, the log holds counts only, and the CLI flag is wired.

Where it fits: `python -m unittest discover -s tests` from the project root, alongside
tests/test_llmguard.py. Imports llmguard.authproxy (which imports llmguard.canon).

Main entry points: the TestCase classes below. _FakeRunner is the upstream stand-in.

Reads/writes: two ephemeral 127.0.0.1 ports; token and log files in a tempfile directory
(never ~/.llmguard).

Rules and invariants: loopback only; no real runner, no Docker, no firewall changes.
Every blocking wait has a timeout so a regression fails instead of hanging the suite.

Tests: n/a.

Gotchas: the client must read the streamed body with read1(), like the proxy does; a plain
read() would wait for the upstream to close and the "chunks before finish" assertion would
be meaningless. restrict_perms runs icacls on the temp token file on Windows; that is
harmless and is part of what is under test.
"""
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llmguard import authproxy  # noqa: E402

TOKEN = "test-token-not-secret"
UPSTREAM_TOKEN = "upstream-key"


class _FakeRunner(BaseHTTPRequestHandler):
    """Streams two NDJSON lines, waits on `latch`, then sends the final line."""
    protocol_version = "HTTP/1.1"
    latch = threading.Event()
    seen_headers: list = []

    def _json(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")   # a careless upstream; proxy must strip it
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        _FakeRunner.seen_headers.append(dict(self.headers))
        if self.path == "/api/tags":
            return self._json(200, {"models": [{"name": "tiny"}]})
        if self.path == "/health":
            return self._json(200, {"status": "ok"})
        self._json(404, {"error": "nope"})

    def do_POST(self):
        _FakeRunner.seen_headers.append(dict(self.headers))
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        if self.path == "/api/pull":
            return self._json(200, {"status": "pulling"})
        if self.path == "/api/chat":
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for piece in ({"message": {"content": "Hel"}}, {"message": {"content": "lo"}}):
                self._chunk(json.dumps(piece).encode() + b"\n")
            _FakeRunner.latch.wait(5)
            self._chunk(json.dumps({"done": True, "echo_len": len(body)}).encode() + b"\n")
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            return
        self._json(404, {"error": "nope"})

    def _chunk(self, data: bytes):
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()

    def log_message(self, *a):
        pass


class ProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.upstream = ThreadingHTTPServer(("127.0.0.1", 0), _FakeRunner)
        cls.upstream.daemon_threads = True
        cls.upstream.handle_error = lambda *a: None          # client resets are expected here
        threading.Thread(target=cls.upstream.serve_forever, daemon=True).start()
        up_port = cls.upstream.server_address[1]
        cls.cfg = authproxy.Config(bind_port=0, upstream=f"http://127.0.0.1:{up_port}", token=TOKEN,
                                   token_file=os.path.join(cls.tmp.name, "t.token"),
                                   log_file=os.path.join(cls.tmp.name, "p.log"),
                                   upstream_token=UPSTREAM_TOKEN, max_body=4096, rate_limit=0)
        cls.proxy = authproxy.make_server(cls.cfg)
        threading.Thread(target=cls.proxy.serve_forever, daemon=True).start()
        cls.port = cls.cfg.bind_port

    @classmethod
    def tearDownClass(cls):
        for s in (cls.proxy, cls.upstream):
            s.shutdown()
            s.server_close()
        cls.tmp.cleanup()

    def setUp(self):
        _FakeRunner.latch.clear()
        _FakeRunner.seen_headers.clear()

    def req(self, method, path, body=None, headers=None, token=TOKEN, host=None):
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        if token is not None:
            h["Authorization"] = f"Bearer {token}"
        if body is not None:
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for k, v in h.items():
            conn.putheader(k, v)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        return conn, conn.getresponse()

    def _wait_for_log(self, pred, timeout=3.0):
        deadline = time.monotonic() + timeout
        while True:
            try:
                with open(self.cfg.log_file, encoding="utf-8") as fh:
                    hits = [x for x in (json.loads(l) for l in fh if l.strip()) if pred(x)]
            except OSError:
                hits = []
            if hits:
                return hits[-1]
            if time.monotonic() > deadline:
                self.fail("expected log record never appeared")
            time.sleep(0.05)

    def test_no_token_401(self):
        conn, r = self.req("GET", "/api/tags", token=None)
        self.assertEqual(r.status, 401)
        self.assertIn("Bearer", r.getheader("WWW-Authenticate", ""))
        conn.close()

    def test_wrong_token_401(self):
        conn, r = self.req("GET", "/api/tags", token="wrong")
        self.assertEqual(r.status, 401)
        conn.close()
        conn, r = self.req("GET", "/api/tags", token=None, headers={"X-API-Key": "wrong"})
        self.assertEqual(r.status, 401)
        conn.close()

    def test_right_token_200_and_headers_rewritten(self):
        conn, r = self.req("GET", "/api/tags")
        self.assertEqual(r.status, 200)
        self.assertEqual(json.loads(r.read())["models"][0]["name"], "tiny")
        self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))
        conn.close()
        up = _FakeRunner.seen_headers[-1]
        self.assertEqual(up.get("Authorization"), f"Bearer {UPSTREAM_TOKEN}")  # client token replaced
        self.assertEqual(up.get("X-Forwarded-For"), "127.0.0.1")
        self.assertEqual(up.get("Host"), self.cfg.upstream.split("//")[1])
        conn, r = self.req("GET", "/api/tags", token=None, headers={"X-API-Key": TOKEN})
        self.assertEqual(r.status, 200)
        conn.close()

    def test_streaming_chunks_arrive_before_upstream_finishes(self):
        body = json.dumps({"model": "tiny", "messages": [{"role": "user", "content": "hi"}]}).encode()
        conn, r = self.req("POST", "/api/chat", body=body)
        self.assertEqual(r.status, 200)
        got = b""
        while got.count(b"\n") < 2:
            piece = r.read1(65536)
            self.assertTrue(piece, "stream ended before two chunks arrived")
            got += piece
        self.assertFalse(_FakeRunner.latch.is_set())           # upstream is still held: chunks were live
        _FakeRunner.latch.set()
        rest = r.read()
        lines = [json.loads(x) for x in (got + rest).splitlines() if x]
        self.assertEqual(lines[-1]["done"], True)
        self.assertEqual(lines[-1]["echo_len"], len(body))
        conn.close()
        rec = self._wait_for_log(lambda x: x["path"] == "/api/chat" and x.get("model") == "tiny")
        self.assertEqual(rec["status"], 200)
        self.assertNotIn(TOKEN, open(self.cfg.log_file, encoding="utf-8").read())
        self.assertNotIn("hi", json.dumps(rec.get("model")))

    def test_client_disconnect_mid_stream_keeps_server_alive(self):
        conn, r = self.req("POST", "/api/chat", body=b"{}")
        r.read1(10)
        conn.sock.close()                                         # walk away mid-stream
        _FakeRunner.latch.set()
        conn2, r2 = self.req("GET", "/api/tags")
        self.assertEqual(r2.status, 200)
        conn2.close()

    def test_foreign_host_403(self):
        for host in ("llmguard-rebind-test.example", f"evil.example:{self.port}", f"127.0.0.1:{self.port + 1}",
                     "192.168.1.5", "0.0.0.0"):
            conn, r = self.req("GET", "/api/tags", host=host)
            self.assertEqual(r.status, 403, host)
            conn.close()
        for host in (f"localhost:{self.port}", f"[::1]:{self.port}", "localhost", "127.0.0.1"):
            conn, r = self.req("GET", "/api/tags", host=host)
            self.assertEqual(r.status, 200, host)
            conn.close()

    def test_origin_and_cross_site_403(self):
        conn, r = self.req("GET", "/api/tags", headers={"Origin": "http://evil.example"})
        self.assertEqual(r.status, 403)
        self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))
        conn.close()
        conn, r = self.req("GET", "/api/tags", headers={"Origin": "http://localhost:3000"})
        self.assertEqual(r.status, 403)       # even localhost origins need --allow-origin
        conn.close()
        conn, r = self.req("GET", "/api/tags", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(r.status, 403)
        conn.close()

    def test_options_preflight_has_no_cors(self):
        conn, r = self.req("OPTIONS", "/api/chat", token=None,
                           headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "POST"})
        self.assertEqual(r.status, 403)
        self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))
        self.assertIsNone(r.getheader("Access-Control-Allow-Methods"))
        conn.close()
        conn, r = self.req("OPTIONS", "/api/chat", token=None)
        self.assertEqual(r.status, 403)
        self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))
        conn.close()

    def test_admin_paths(self):
        conn, r = self.req("POST", "/api/pull", body=b'{"name":"x"}')
        self.assertEqual(r.status, 403)
        conn.close()
        conn, r = self.req("GET", "/api/blobs/sha256:abc")
        self.assertEqual(r.status, 403)
        conn.close()
        conn, r = self.req("GET", "/not/an/api")
        self.assertEqual(r.status, 403)
        conn.close()
        self.cfg.allow_admin = True
        try:
            conn, r = self.req("POST", "/api/pull", body=b'{"name":"x"}')
            self.assertEqual(r.status, 200)
            conn.close()
        finally:
            self.cfg.allow_admin = False

    def test_oversize_body_413(self):
        conn, r = self.req("POST", "/api/chat", body=b"x" * (self.cfg.max_body + 1))
        self.assertEqual(r.status, 413)
        conn.close()

    def test_rate_limit_429(self):
        self.proxy.limiter = authproxy._RateLimiter(3)
        try:
            codes = []
            for _ in range(4):
                conn, r = self.req("GET", "/api/tags")
                codes.append(r.status)
                conn.close()
            self.assertEqual(codes, [200, 200, 200, 429])
        finally:
            self.proxy.limiter = authproxy._RateLimiter(0)

    def test_unauth_health_switch(self):
        conn, r = self.req("GET", "/health", token=None)
        self.assertEqual(r.status, 401)
        conn.close()
        self.cfg.allow_unauth_health = True
        try:
            conn, r = self.req("GET", "/health", token=None)
            self.assertEqual(r.status, 200)
            conn.close()
            conn, r = self.req("GET", "/api/tags", token=None)
            self.assertEqual(r.status, 401)       # only /health is open
            conn.close()
        finally:
            self.cfg.allow_unauth_health = False


class HelperTests(unittest.TestCase):
    def test_token_file_create_rotate(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "sub", "authproxy.token")
            t1 = authproxy.load_or_create_token(p)
            self.assertGreaterEqual(len(t1), 32)
            self.assertEqual(authproxy.load_or_create_token(p), t1)
            t2 = authproxy.rotate_token(p)
            self.assertNotEqual(t1, t2)
            self.assertEqual(authproxy.load_or_create_token(p), t2)
            authproxy.restrict_perms(p)                           # must not raise on any OS
            if os.name != "nt":
                self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)

    def test_path_policy(self):
        self.assertEqual(authproxy.path_policy("/api/chat", False), "allow")
        self.assertEqual(authproxy.path_policy("/v1/chat/completions?x=1", False), "allow")
        self.assertEqual(authproxy.path_policy("/api/pull", False), "admin")
        self.assertEqual(authproxy.path_policy("/api/blobs/sha256:1", False), "admin")
        self.assertEqual(authproxy.path_policy("/api/delete", True), "allow")
        self.assertEqual(authproxy.path_policy("/api/chatx", False), "deny")
        self.assertEqual(authproxy.path_policy("/api/../api/pull", True), "deny")
        self.assertEqual(authproxy.path_policy("/", False), "deny")

    def test_check_host(self):
        cfg = authproxy.Config(bind_port=11435, allow_hosts=("llm.lan",))
        for ok in ("localhost:11435", "127.0.0.1", "[::1]:11435", "LLM.LAN:11435"):
            self.assertTrue(authproxy.check_host(ok, cfg), ok)
        for bad in (None, "", "localhost:11434", "evil.example:11435", "::1:11435", "[::1", "localhost:abc"):
            self.assertFalse(authproxy.check_host(bad, cfg), bad)

    def test_token_compare_and_model_name(self):
        self.assertTrue(authproxy.token_ok("abc", "abc"))
        self.assertFalse(authproxy.token_ok("", "abc"))
        self.assertFalse(authproxy.token_ok(None, "abc"))
        self.assertFalse(authproxy.token_ok("abc", ""))
        self.assertEqual(authproxy.model_name(b'{"model":"llama3","prompt":"secret"}', "application/json"), "llama3")
        self.assertIsNone(authproxy.model_name(b"not json", "application/json"))
        self.assertIsNone(authproxy.model_name(b'{"model":"x"}', "text/plain"))

    def test_client_config_lines_never_contain_token(self):
        cfg = authproxy.Config(token="SECRET-TOKEN-VALUE")
        text = "\n".join(authproxy.client_config_lines(cfg))
        self.assertNotIn("SECRET-TOKEN-VALUE", text)
        self.assertIn("127.0.0.1:11435", text)
        self.assertIn("base_url", text)


ZW = chr(0x200B)
TAG_A = chr(0xE0041)


class _HiddenRunner(BaseHTTPRequestHandler):
    """Replies carrying hidden characters: NDJSON (live, held on a latch), SSE, fixed JSON, gzip, binary."""
    protocol_version = "HTTP/1.1"
    latch = threading.Event()
    seen_headers: list = []

    def _chunk(self, data: bytes):
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()

    def _fixed(self, ctype, data, extra=None):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        _HiddenRunner.seen_headers.append(dict(self.headers))
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/api/chat":
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            line1 = json.dumps({"message": {"content": "Hel" + ZW + "lo"}}).encode() + b"\n"   # escaped \u200b
            self._chunk(line1[:20])                                                           # split mid-line
            self._chunk(line1[20:] + json.dumps({"message": {"content": " world"}}).encode() + b"\n")
            _HiddenRunner.latch.wait(5)
            self._chunk(json.dumps({"done": True}).encode() + b"\n")
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            return
        if self.path == "/v1/chat/completions":
            ev = {"choices": [{"delta": {"content": "x" + TAG_A + "y\x1b[31m"}}]}
            data = b"data: " + json.dumps(ev, ensure_ascii=False).encode() + b"\n\ndata: [DONE]\n\n"
            return self._fixed("text/event-stream", data)
        if self.path == "/api/generate":
            return self._fixed("application/json", json.dumps({"response": "a" + ZW + "b"}).encode())
        if self.path == "/api/embed":
            return self._fixed("application/json", b"gzipped-bytes" + ZW.encode(), {"Content-Encoding": "gzip"})
        if self.path == "/api/show":
            return self._fixed("application/octet-stream", ZW.encode() + b"\x00\x01")

    def log_message(self, *a):
        pass


class CanonicaliseProxyTests(unittest.TestCase):
    """serve --canonicalise: replies are cleaned chunk by chunk and streaming stays live."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.upstream = ThreadingHTTPServer(("127.0.0.1", 0), _HiddenRunner)
        cls.upstream.daemon_threads = True
        cls.upstream.handle_error = lambda *a: None
        threading.Thread(target=cls.upstream.serve_forever, daemon=True).start()
        cls.cfg = authproxy.Config(bind_port=0, upstream=f"http://127.0.0.1:{cls.upstream.server_address[1]}",
                                   token=TOKEN, token_file=os.path.join(cls.tmp.name, "t.token"),
                                   log_file=os.path.join(cls.tmp.name, "c.log"), canonicalise=True)
        cls.proxy = authproxy.make_server(cls.cfg)
        threading.Thread(target=cls.proxy.serve_forever, daemon=True).start()
        cls.port = cls.cfg.bind_port

    @classmethod
    def tearDownClass(cls):
        for s in (cls.proxy, cls.upstream):
            s.shutdown()
            s.server_close()
        cls.tmp.cleanup()

    def setUp(self):
        _HiddenRunner.latch.clear()

    def post(self, path, body=b"{}", headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": f"127.0.0.1:{self.port}", "Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json",
             "Accept-Encoding": "gzip"}
        h.update(headers or {})
        conn.request("POST", path, body=body, headers=h)
        return conn, conn.getresponse()

    def log_records(self):
        deadline = time.monotonic() + 3
        while True:
            try:
                with open(self.cfg.log_file, encoding="utf-8") as fh:
                    return [json.loads(x) for x in fh if x.strip()]
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)

    def test_ndjson_cleaned_and_still_live(self):
        conn, r = self.post("/api/chat", b'{"model":"m"}')
        self.assertEqual(r.status, 200)
        got = b""
        while got.count(b"\n") < 2:
            piece = r.read1(65536)
            self.assertTrue(piece, "stream ended early")
            got += piece
        self.assertFalse(_HiddenRunner.latch.is_set())            # still live with --canonicalise
        _HiddenRunner.latch.set()
        lines = [json.loads(x) for x in (got + r.read()).splitlines() if x]
        conn.close()
        self.assertEqual(lines[0]["message"]["content"], "Hello")
        self.assertEqual(lines[1]["message"]["content"], " world")
        self.assertTrue(lines[2]["done"])
        self.assertEqual(_HiddenRunner.seen_headers[-1].get("Accept-Encoding"), "identity")
        deadline = time.monotonic() + 3
        while True:
            recs = [x for x in self.log_records() if x["path"] == "/api/chat"]
            if recs or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        self.assertEqual(recs[-1]["canon"], {"zero-width": 1})
        self.assertNotIn("Hel", json.dumps(recs[-1]))

    def test_sse_and_fixed_length_json(self):
        conn, r = self.post("/v1/chat/completions")
        body = r.read()
        conn.close()
        self.assertIn(b'data: {"choices":[{"delta":{"content":"xy"}}]}\n\n', body)
        self.assertTrue(body.endswith(b"data: [DONE]\n\n"))
        conn, r = self.post("/api/generate")
        self.assertIsNone(r.getheader("Content-Length"))           # length changed: re-chunked
        self.assertEqual(json.loads(r.read()), {"response": "ab"})
        conn.close()

    def test_encoded_and_binary_pass_through(self):
        conn, r = self.post("/api/embed")
        self.assertEqual(r.read(), b"gzipped-bytes" + ZW.encode())
        conn.close()
        conn, r = self.post("/api/show")
        self.assertEqual(r.read(), ZW.encode() + b"\x00\x01")
        conn.close()
        deadline = time.monotonic() + 3
        while not any(x.get("reason") == "canon-skipped-encoded" for x in self.log_records()):
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.05)

    def test_cli_flag(self):
        with mock.patch.object(authproxy, "make_server", side_effect=SystemExit(0)) as ms:
            with self.assertRaises(SystemExit):
                authproxy.main(["serve", "--canonicalise", "--no-log"])
        self.assertTrue(ms.call_args[0][0].canonicalise)


if __name__ == "__main__":
    unittest.main()
