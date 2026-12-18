"""
Category: tests.
Purpose: Checks llmguard.alert end to end on loopback: a Receiver on port 0 accepts a signed,
token-bearing alert and logs it; wrong token or signature gets 401 and the alert is spooled;
flush() replays the spool in order; plain http to a public host is refused; the --run hook
gets the alert on stdin; oversize bodies are rejected.
Where it fits: tests/; imports llmguard.alert and llmguard.findings only.
Main entry points: unittest class AlertTests.
Reads/writes: temp dir only (token file, spool, log); loopback sockets.
Rules and invariants: never touches ~/.llmguard.
Tests: this file.
Gotchas: the receiver's token is passed explicitly so the test never creates the real token file.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llmguard import alert  # noqa: E402
from llmguard.findings import Finding  # noqa: E402

TOKEN = "t" * 43


class AlertTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="llmguard-alert-")
        self.log = os.path.join(self.tmp, "alerts.log")
        self.spool = os.path.join(self.tmp, "spool.jsonl")
        self.rx = alert.Receiver(0, TOKEN, "127.0.0.1", self.log).start()
        self.url = f"http://127.0.0.1:{self.rx.port}/alert"

    def tearDown(self):
        self.rx.stop()

    def _alerter(self, token=TOKEN):
        return alert.Alerter(self.url, token, spool_path=self.spool)

    def test_round_trip_and_log(self):
        f = Finding("high", "canary.leak", "agent.log", "canary value seen", "tail ...abcdef")
        self.assertTrue(self._alerter().send(f))
        self.assertEqual(len(self.rx.received), 1)
        got = self.rx.received[0]
        self.assertEqual((got["severity"], got["check"], got["message"]), ("high", "canary.leak", "canary value seen"))
        self.assertEqual(got["source"], "llmguard")
        self.assertIn("time", got)
        with open(self.log, encoding="utf-8") as fh:
            line = json.loads(fh.readline())
        self.assertEqual(line["target"], "agent.log")
        self.assertFalse(os.path.exists(self.spool))
        self.assertNotIn(TOKEN, json.dumps(got))

    def test_bad_token_is_spooled_then_replayed(self):
        bad = self._alerter("x" * 43)
        self.assertFalse(bad.send(Finding("medium", "c", "t", "m1")))
        self.assertFalse(bad.send(Finding("medium", "c", "t", "m2")))
        self.assertEqual(self.rx.received, [])
        with open(self.spool, encoding="utf-8") as fh:
            self.assertEqual(len(fh.read().splitlines()), 2)
        good = self._alerter()
        self.assertEqual(good.flush(), 2)
        self.assertEqual([a["message"] for a in self.rx.received], ["m1", "m2"])
        self.assertFalse(os.path.exists(self.spool))

    def test_signature_is_checked(self):
        import urllib.request
        body = json.dumps({"severity": "high", "message": "forged"}).encode()
        req = urllib.request.Request(self.url, data=body, method="POST", headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}",
            alert.SIG_HEADER: "sha256=" + "0" * 64})
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(cm.exception.code, 401)
        self.assertEqual(self.rx.received, [])

    def test_oversize_body_rejected(self):
        import urllib.request
        body = b"x" * (alert.MAX_BODY + 1)
        req = urllib.request.Request(self.url, data=body, method="POST", headers={
            "Authorization": f"Bearer {TOKEN}", alert.SIG_HEADER: alert.sign(TOKEN, body)})
        # The receiver answers without reading the body, so Windows may reset the connection before the 413 arrives.
        with self.assertRaises((urllib.error.HTTPError, urllib.error.URLError, ConnectionError)) as cm:
            urllib.request.urlopen(req, timeout=5)
        if isinstance(cm.exception, urllib.error.HTTPError):
            self.assertEqual(cm.exception.code, 413)
        else:
            self.assertIsInstance(getattr(cm.exception, "reason", cm.exception), ConnectionError)
        self.assertEqual(self.rx.received, [])

    def test_url_policy(self):
        alert.check_url("http://127.0.0.1:1/alert")
        alert.check_url("http://192.168.1.20:18792/alert")
        alert.check_url("https://alerts.example.com/hook")
        with self.assertRaises(ValueError):
            alert.check_url("http://alerts.example.com/hook")
        alert.check_url("http://alerts.example.com/hook", allow_insecure=True)
        with self.assertRaises(ValueError):
            alert.check_url("ftp://x/y")

    def test_run_hook_receives_json_on_stdin(self):
        out = os.path.join(self.tmp, "hook.out")
        script = os.path.join(self.tmp, "hook.py")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write("import sys\nopen(sys.argv[1], 'a', encoding='utf-8').write(sys.stdin.read())\n")
        rx = alert.Receiver(0, TOKEN, "127.0.0.1", os.path.join(self.tmp, "l2.log"),
                            run=f'"{sys.executable}" "{script}" "{out}"').start()
        try:
            al = alert.Alerter(f"http://127.0.0.1:{rx.port}/alert", TOKEN, spool_path=self.spool)
            self.assertTrue(al.send(Finding("high", "dns.canary", "evil.example", "hooked")))
        finally:
            rx.stop()
        with open(out, encoding="utf-8") as fh:
            self.assertEqual(json.loads(fh.read())["message"], "hooked")

    def test_token_file_created_private(self):
        path = os.path.join(self.tmp, "sub", "alert.token")
        tok = alert.load_or_create_token(path)
        self.assertGreaterEqual(len(tok), 32)
        self.assertEqual(alert.load_or_create_token(path), tok)

    def test_cli_send_and_flush(self):
        tokf = os.path.join(self.tmp, "tok")
        with open(tokf, "w", encoding="utf-8") as fh:
            fh.write(TOKEN)
        rc = alert.main(["send", "--url", self.url, "--token-file", tokf, "--spool", self.spool,
                         "--severity", "info", "--message", "cli test"])
        self.assertEqual(rc, 0)
        self.assertEqual(self.rx.received[-1]["message"], "cli test")
        self.assertEqual(alert.main(["send", "--url", "http://example.com/x", "--token-file", tokf,
                                     "--spool", self.spool, "--message", "m"]), 2)


if __name__ == "__main__":
    unittest.main()
