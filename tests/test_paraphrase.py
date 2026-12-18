"""
Category: tests (unittest) for the paraphrase proxy in llmguard/authproxy.py (--paraphrase).

Purpose: Proves that with --paraphrase every prose sentence of a reply is rewritten by a second
model while fenced code passes verbatim, for Ollama NDJSON chat and generate, OpenAI SSE and
non-streaming JSON; that the stream stays live sentence by sentence; that thinking fields and
/api/generate's token context are dropped, tool calls pass, failures are withheld (fail
closed) or passed (fail open); that one-time approval codes bypass exactly one reply and the
header never reaches the runner; that JSON-mode requests are skipped; that same-family models
are logged; and that it chains with --canonicalise. Pure parts (Segmenter, Rewriter) are tested
alone too.

Where it fits: `python -m unittest discover -s tests`. Imports llmguard.authproxy only.

Main entry points: _FakeOllama (answer model "answer", paraphrase model "para" which
upper-cases the text it is given), the TestCase classes below.

Reads/writes: two ephemeral 127.0.0.1 ports per class; token, log and approvals files in a
tempfile directory (never ~/.llmguard).

Rules and invariants: loopback only, no real model. Every blocking wait has a timeout.

Tests: n/a.

Gotchas: the fake paraphraser upper-cases, so "rewritten" means "upper-case" in assertions,
and code / URLs / inline code staying lower-case proves they were not sent to it. Text that
contains FAILME makes the fake return an empty reply (an invalid rewrite). The proxy writes its log line
after the reply, so every request waits for its own line; otherwise a late line is taken for the next one's.
"""
import http.client
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llmguard import authproxy  # noqa: E402
from llmguard.authproxy import Rewriter, Segmenter  # noqa: E402

TOKEN = "test-token-not-secret"

REPLY = ("Here is the fix you asked for. It changes a single line in `main.py` only.\n\n"
         "```python\nprint('keep me exactly')  # code. Not prose.\n```\n"
         "Read https://example.com/docs for more. FAILME this sentence breaks the paraphraser.\n")


def _pieces(text, size=7):
    return [text[i:i + size] for i in range(0, len(text), size)]


class _FakeOllama(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    latch = threading.Event()
    hold = False
    para_calls: list = []
    para_options: list = []
    seen_headers: list = []
    families = {"answer": "qwen3", "para": "llama", "twin": "llama"}

    def log_message(self, *a):
        pass

    def _json(self, status, obj, ctype="application/json"):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _start_stream(self, ctype):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

    def _chunk(self, data: bytes):
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()

    def _end(self):
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def do_POST(self):
        _FakeOllama.seen_headers.append({k.lower(): v for k, v in self.headers.items()})
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        model = body.get("model")
        if self.path == "/api/show":
            fam = self.families.get(model)
            return self._json(200, {"details": {"family": fam}}) if fam else self._json(404, {"error": "no"})
        if self.path == "/api/chat" and model in ("para", "oldpara"):
            if model == "oldpara" and "think" in body:
                return self._json(400, {"error": "unknown field think"})
            text = body["messages"][-1]["content"]
            text = text.split("<text>\n", 1)[1].rsplit("\n</text>", 1)[0]
            _FakeOllama.para_calls.append(text)
            _FakeOllama.para_options.append(body.get("options") or {})
            out = "" if "FAILME" in text else text.upper()
            return self._json(200, {"message": {"role": "assistant", "content": out}, "done": True})
        stream = body.get("stream", True)
        if self.path == "/api/chat":
            if not stream:
                return self._json(200, {"model": model, "message": {"role": "assistant", "content": REPLY,
                                                                      "thinking": "secret plan"}, "done": True})
            self._start_stream("application/x-ndjson")
            self._chunk(json.dumps({"message": {"role": "assistant", "content": "", "thinking": "hidden plan"},
                                    "done": False}).encode() + b"\n")
            for p in _pieces(REPLY):
                self._chunk(json.dumps({"model": model, "message": {"role": "assistant", "content": p},
                                        "done": False}).encode() + b"\n")
            if self.hold:                                  # proxy must have sent sentences by now
                _FakeOllama.latch.wait(5)
            self._chunk(json.dumps({"message": {"role": "assistant", "content": "",
                                                "tool_calls": [{"function": {"name": "ls", "arguments": {}}}]},
                                    "done": False}).encode() + b"\n")
            self._chunk(json.dumps({"message": {"role": "assistant", "content": ""}, "done": True,
                                    "eval_count": 9}).encode() + b"\n")
            return self._end()
        if self.path == "/api/generate":
            self._start_stream("application/x-ndjson")
            for p in _pieces("Generate replies are rewritten as well. Nothing else here."):
                self._chunk(json.dumps({"response": p, "done": False}).encode() + b"\n")
            self._chunk(json.dumps({"response": "", "done": True, "context": [1, 2, 3]}).encode() + b"\n")
            return self._end()
        if self.path == "/v1/chat/completions":
            if not stream:
                return self._json(200, {"choices": [{"index": 0, "message": {"role": "assistant", "content": REPLY},
                                                     "finish_reason": "stop"}]})
            self._start_stream("text/event-stream")
            self._chunk(b'data: {"choices":[{"index":0,"delta":{"role":"assistant","content":""}}]}\n\n')
            for p in _pieces(REPLY):
                ev = {"choices": [{"index": 0, "delta": {"content": p, "reasoning_content": "x"}, "finish_reason": None}]}
                self._chunk(b"data: " + json.dumps(ev).encode() + b"\n\n")
            self._chunk(b'data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n')
            self._chunk(b"data: [DONE]\n\n")
            return self._end()
        self._json(404, {"error": "nope"})


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    srv.handle_error = lambda *a: None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class SegmenterTests(unittest.TestCase):
    def run_seg(self, text, size=3):
        s, out = Segmenter(), []
        for p in _pieces(text, size):
            out += s.feed(p)
        return out + s.flush()

    def test_pieces_rejoin_exactly(self):
        for size in (1, 2, 5, 64):
            with self.subTest(size=size):
                self.assertEqual("".join(t for _k, t in self.run_seg(REPLY, size)), REPLY)

    def test_kinds(self):
        out = self.run_seg(REPLY)
        code = [t for k, t in out if k == "code"]
        self.assertEqual(code, ["```python\n", "print('keep me exactly')  # code. Not prose.\n", "```\n"])
        prose = [t for k, t in out if k == "prose"]
        self.assertEqual(prose[0], "Here is the fix you asked for. ")
        self.assertIn("It changes a single line in `main.py` only.", prose)

    def test_inline_code_and_abbreviations_not_cut(self):
        out = self.run_seg("Run `a. b. c` now please, e.g. today. Second sentence is here.\n")
        self.assertEqual([t for k, t in out if k == "prose"],
                         ["Run `a. b. c` now please, e.g. today. ", "Second sentence is here."])

    def test_tables_and_unclosed_fence(self):
        out = self.run_seg("| a | b |\n|---|---|\n~~~\nx = 1\n")
        self.assertEqual([k for k, _t in out], ["table", "raw", "table", "raw", "code", "code"])

    def test_long_run_without_boundary_is_cut(self):
        s = Segmenter(max_chars=50)
        out = s.feed("word " * 40)
        self.assertTrue(out and all(len(t) <= 50 for _k, t in out))


class RewriterTests(unittest.TestCase):
    def test_protects_code_urls_and_markdown_prefix(self):
        rw = Rewriter(lambda t: t.upper())
        out = rw.rewrite("prose", "- see `my_func()` at https://x.org/a_b now. ")
        self.assertEqual(out, "- SEE `my_func()` AT https://x.org/a_b NOW. ")
        self.assertEqual(rw.stats["rewritten"], 1)

    def test_fail_closed_and_open_and_retry(self):
        calls = []

        def flaky(t):
            calls.append(t)
            if len(calls) == 1:
                raise OSError("down")
            return t.upper()
        self.assertEqual(Rewriter(flaky).rewrite("prose", "one two three four."), "ONE TWO THREE FOUR.")
        drop = lambda t: t.replace("⟦0⟧", "")  # noqa: E731 - loses the marker
        self.assertEqual(Rewriter(drop).rewrite("prose", "use `x` here now. "), authproxy.WITHHELD + " ")
        self.assertEqual(Rewriter(drop, fail="open").rewrite("prose", "use `x` here now."), "use `x` here now.")
        long = lambda t: t * 10  # noqa: E731
        self.assertEqual(Rewriter(long).rewrite("prose", "short one here."), authproxy.WITHHELD)

    def test_tables_keep_pipes_and_skip_separators(self):
        rw = Rewriter(lambda t: t.upper())
        self.assertEqual(rw.rewrite("table", "| a | b |"), "| A | B |")
        self.assertEqual(rw.rewrite("table", "|---|:-:|"), "|---|:-:|")
        self.assertEqual(Rewriter(lambda t: t.replace("|", "")).rewrite("table", "| a | b |"), authproxy.WITHHELD)

    def test_no_words_and_code_pass(self):
        rw = Rewriter(lambda t: 1 / 0)
        self.assertEqual(rw.rewrite("prose", "42. "), "42. ")
        self.assertEqual(rw.rewrite("code", "x = 1\n"), "x = 1\n")
        self.assertEqual(rw.stats["failed"], 0)

    def test_thinking_tags_stripped_from_paraphraser(self):
        rw = Rewriter(lambda t: "<think>hmm</think>\n" + t.upper())
        self.assertEqual(rw.rewrite("prose", "make it so now."), "MAKE IT SO NOW.")


class ParaphraseProxyTests(unittest.TestCase):
    canonicalise = False

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.up = _serve(_FakeOllama)
        cls.cfg = authproxy.Config(bind_port=0, upstream=f"http://127.0.0.1:{cls.up.server_address[1]}", token=TOKEN,
                                   token_file=os.path.join(cls.tmp.name, "t.token"),
                                   log_file=os.path.join(cls.tmp.name, "p.log"), paraphrase="para",
                                   approvals_file=os.path.join(cls.tmp.name, "approvals.json"),
                                   canonicalise=cls.canonicalise)
        cls.proxy = authproxy.make_server(cls.cfg)
        threading.Thread(target=cls.proxy.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.proxy.shutdown()
        cls.proxy.server_close()
        cls.up.shutdown()
        cls.up.server_close()
        cls.tmp.cleanup()

    def setUp(self):
        _FakeOllama.para_calls.clear()
        _FakeOllama.seen_headers.clear()
        _FakeOllama.hold = False
        _FakeOllama.latch.clear()

    def conn(self):
        return http.client.HTTPConnection("127.0.0.1", self.cfg.bind_port, timeout=10)

    def _log_lines(self):
        try:
            with open(self.cfg.log_file, encoding="utf-8") as fh:
                return [json.loads(x) for x in fh if x.strip()]
        except OSError:
            return []

    def post(self, path, obj, headers=None):
        self._seen = len(self._log_lines())
        c = self.conn()
        h = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json", "Host": f"127.0.0.1:{self.cfg.bind_port}"}
        h.update(headers or {})
        c.request("POST", path, body=json.dumps(obj).encode(), headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        self.last_log()
        return r, data

    def last_log(self):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            lines = self._log_lines()
            if len(lines) > self._seen:
                return lines[-1]
            time.sleep(0.02)
        self.fail("no new log line")

    def ndjson_text(self, data, key="message"):
        evs = [json.loads(x) for x in data.decode().splitlines() if x.strip()]
        if key == "message":
            return evs, "".join((e.get("message") or {}).get("content", "") for e in evs)
        return evs, "".join(e.get("response", "") for e in evs)

    def check_rewritten(self, text):
        self.assertIn("HERE IS THE FIX YOU ASKED FOR. ", text)
        self.assertIn("IT CHANGES A SINGLE LINE IN `main.py` ONLY.", text)
        self.assertIn("```python\nprint('keep me exactly')  # code. Not prose.\n```\n", text)
        self.assertIn("READ https://example.com/docs FOR MORE.", text)
        self.assertIn(authproxy.WITHHELD, text)
        self.assertNotIn("FAILME", text)
        self.assertNotIn("Here is", text)

    def test_ndjson_chat(self):
        r, data = self.post("/api/chat", {"model": "answer", "messages": []})
        self.assertEqual(r.status, 200)
        evs, text = self.ndjson_text(data)
        self.check_rewritten(text)
        self.assertNotIn("hidden plan", data.decode())
        self.assertTrue(any((e.get("message") or {}).get("tool_calls") for e in evs))
        self.assertTrue(evs[-1]["done"])
        self.assertEqual(evs[-1]["eval_count"], 9)
        self.assertFalse(any("keep me" in c for c in _FakeOllama.para_calls), "code went to the paraphraser")
        self.assertTrue(all("example.com" not in c for c in _FakeOllama.para_calls), "URL went to the paraphraser")
        rec = self.last_log()
        self.assertEqual(rec["paraphrase"]["failed"], 1)
        self.assertEqual(rec["paraphrase"]["code_lines"], 3)
        self.assertEqual(rec["paraphrase"]["thinking_dropped"], 1)
        self.assertNotIn("FIX", json.dumps(rec))

    def test_stream_stays_live_per_sentence(self):
        _FakeOllama.hold = True
        self._seen = len(self._log_lines())
        c = self.conn()
        c.request("POST", "/api/chat", body=json.dumps({"model": "answer"}).encode(),
                  headers={"Authorization": f"Bearer {TOKEN}", "Host": f"127.0.0.1:{self.cfg.bind_port}"})
        r = c.getresponse()
        got = b""
        deadline = time.monotonic() + 5
        while b"HERE IS THE FIX" not in got and time.monotonic() < deadline:
            got += r.read1(65536)
        self.assertIn(b"HERE IS THE FIX", got)
        self.assertFalse(_FakeOllama.latch.is_set())        # upstream has not finished yet
        _FakeOllama.latch.set()
        r.read()
        c.close()
        self.last_log()

    def test_generate_drops_context(self):
        r, data = self.post("/api/generate", {"model": "answer", "prompt": "hi"})
        evs, text = self.ndjson_text(data, key="response")
        self.assertEqual(text, "GENERATE REPLIES ARE REWRITTEN AS WELL. NOTHING ELSE HERE.")
        self.assertNotIn("context", evs[-1])

    def test_openai_sse(self):
        r, data = self.post("/v1/chat/completions", {"model": "answer", "stream": True})
        self.assertIn("event-stream", r.getheader("Content-Type"))
        lines = data.decode().split("\n\n")
        self.assertEqual(lines[-2], "data: [DONE]")
        evs = [json.loads(x[6:]) for x in lines if x.startswith("data: {")]
        text = "".join(e["choices"][0]["delta"].get("content", "") for e in evs)
        self.check_rewritten(text)
        self.assertNotIn("reasoning_content", data.decode())
        self.assertEqual(evs[-1]["choices"][0]["finish_reason"], "stop")

    def test_non_streaming_json(self):
        for path, get in (("/api/chat", lambda o: o["message"]["content"]),
                          ("/v1/chat/completions", lambda o: o["choices"][0]["message"]["content"])):
            with self.subTest(path):
                r, data = self.post(path, {"model": "answer", "stream": False})
                obj = json.loads(data)
                self.check_rewritten(get(obj))
                self.assertNotIn("thinking", obj.get("message", {}))

    def test_bypass_needs_a_valid_one_time_code(self):
        code = self.proxy.approvals.issue(60, "test")
        r, data = self.post("/api/chat", {"model": "answer", "stream": False},
                            {authproxy.BYPASS_HEADER: code})
        self.assertEqual(json.loads(data)["message"]["content"], REPLY)
        self.assertEqual(self.last_log()["reason"], "paraphrase-bypass-approved")
        self.assertFalse(any("x-llmguard-paraphrase-bypass" in h for h in _FakeOllama.seen_headers))
        r, data = self.post("/api/chat", {"model": "answer", "stream": False},
                            {authproxy.BYPASS_HEADER: code})        # used up
        self.check_rewritten(json.loads(data)["message"]["content"])
        self.assertIn("paraphrase-bypass-denied", self.last_log()["reason"])

    def test_expired_code_is_refused(self):
        code = self.proxy.approvals.issue(-1)
        self.assertFalse(self.proxy.approvals.consume(code))
        self.assertFalse(self.proxy.approvals.consume("pb-wrong"))
        with open(self.cfg.approvals_file, encoding="utf-8") as fh:
            self.assertNotIn(code, fh.read())

    def test_structured_requests_skip(self):
        r, data = self.post("/api/chat", {"model": "answer", "stream": False, "format": "json"})
        self.assertEqual(json.loads(data)["message"]["content"], REPLY)
        self.assertIn("paraphrase-skipped-structured", self.last_log()["reason"])

    def test_same_lineage_is_logged(self):
        with redirect_stderr(StringIO()) as err:
            self.post("/api/chat", {"model": "twin", "stream": False})
        self.assertIn("paraphrase-same-lineage", self.last_log()["reason"])
        self.assertIn("same family", err.getvalue())

    def test_other_paths_untouched(self):
        r, data = self.post("/api/embed", {"model": "answer"})
        self.assertEqual(r.status, 404)
        self.assertEqual(_FakeOllama.para_calls, [])


class ParaphraseWithCanonTests(ParaphraseProxyTests):
    canonicalise = True

    def test_chain_strips_hidden_characters_too(self):
        rw = Rewriter(lambda t: t.upper() + "​")
        relay = authproxy.ParaphraseRelay("ndjson", rw)
        out = relay.feed(json.dumps({"response": "One two three four. "}).encode() + b"\n") + relay.flush()
        from llmguard import canon
        c = canon.StreamCanonicaliser(whitespace=False)
        cleaned = c.feed(out) + c.flush()
        self.assertNotIn("​", json.loads(cleaned)["response"])
        self.assertIn("ONE TWO THREE FOUR.", json.loads(cleaned)["response"])


class CliAndParaphraserTests(unittest.TestCase):
    def test_approve_and_serve_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = os.path.join(tmp, "a.json")
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
                self.assertEqual(authproxy.main(["approve", "--ttl", "30", "--approvals-file", f]), 0)
            code = out.getvalue().strip()
            self.assertTrue(code.startswith("pb-"))
            self.assertTrue(authproxy.ApprovalStore(f).consume(code))
            self.assertFalse(authproxy.ApprovalStore(f).consume(code))
        a = authproxy._parse(["serve", "--paraphrase", "llama3.2:1b", "--paraphrase-fail", "open",
                              "--paraphrase-num-gpu", "0"])
        self.assertEqual((a.paraphrase, a.paraphrase_fail, a.paraphrase_num_gpu), ("llama3.2:1b", "open", 0))
        self.assertEqual(authproxy._parse(["serve"]).paraphrase, "")
        lines = authproxy.paraphrase_lines(authproxy.Config(paraphrase="m"))
        self.assertIn("one model call per sentence", " ".join(lines))
        self.assertEqual(authproxy.paraphrase_lines(authproxy.Config()), [])

    def test_paraphraser_drops_think_for_old_runners(self):
        up = _serve(_FakeOllama)
        try:
            p = authproxy.OllamaParaphraser("oldpara", f"http://127.0.0.1:{up.server_address[1]}", num_gpu=0)
            self.assertEqual(p("hello there"), "HELLO THERE")
            self.assertEqual(_FakeOllama.para_options[-1].get("num_gpu"), 0)
            self.assertFalse(p.send_think)
            self.assertEqual(p.family("para"), "llama")
            self.assertIsNone(p.family("missing"))
        finally:
            up.shutdown()
            up.server_close()

    def test_bad_fail_mode_refused(self):
        with self.assertRaises(ValueError):
            authproxy.ProxyServer(authproxy.Config(bind_port=0, token="x", paraphrase="m", paraphrase_fail="maybe",
                                                   log_file=None))


if __name__ == "__main__":
    unittest.main()
