"""
Category: tests.
Purpose: Checks llmguard.encoded finds canary-like strings hidden by base64 (standard and
URL-safe, with and without padding), base32 (any case, split across DNS labels) and hex, and
that random noise, binary blobs and sha256 hashes do not decode to false hits.
Where it fits: tests/; imports llmguard.encoded only.
Main entry points: unittest class EncodedTests.
Reads/writes: nothing.
Rules and invariants: pure, no network, no files.
Tests: this file.
Gotchas: base32 spans must be >= 16 chars, so test values are long.
"""
from __future__ import annotations

import base64
import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llmguard import encoded  # noqa: E402

SECRET = "AKIAIOSFODNN7EXAMPLEKEY42"


class EncodedTests(unittest.TestCase):
    def test_base64_variants(self):
        raw = SECRET.encode()
        for enc in (base64.b64encode(raw).decode(), base64.b64encode(raw).decode().rstrip("="),
                    base64.urlsafe_b64encode(raw).decode()):
            hits = encoded.find_hidden(f"see https://x.example/?q={enc}&v=1", [SECRET])
            self.assertTrue(hits, enc)
            self.assertEqual(hits[0][0], SECRET)
            self.assertEqual(hits[0][1], "base64")

    def test_base32_any_case_and_dns_labels(self):
        b32 = base64.b32encode(SECRET.encode()).decode().rstrip("=")
        self.assertTrue(encoded.find_hidden("blob " + b32.lower() + " end", [SECRET]))
        name = b32[:20].lower() + "." + b32[20:].lower() + ".evil.example"
        decs = encoded.decode_labels(name)
        self.assertTrue(any(SECRET in d.text for d in decs), decs)

    def test_hex(self):
        hx = SECRET.encode().hex()
        hits = encoded.find_hidden("x = " + hx, [SECRET])
        self.assertEqual(hits[0][1], "hex")

    def test_noise_and_hashes_do_not_hit(self):
        sha = hashlib.sha256(b"abc").hexdigest()
        noise = "QWERTYUIOPASDFGHJKLZXCVBNM1234567890" * 3
        self.assertEqual(encoded.find_hidden(sha + " " + noise, [SECRET]), [])
        for d in encoded.decode_spans(sha):
            self.assertNotEqual(d.encoding, "hex")
        self.assertEqual(encoded.decode_spans(""), [])
        self.assertEqual(encoded.decode_spans(None), [])  # type: ignore[arg-type]

    def test_caps(self):
        many = " ".join(base64.b64encode(f"value number {i:05d} padded".encode()).decode() for i in range(500))
        self.assertLessEqual(len(encoded.decode_spans(many, max_spans=50)), 50)

    def test_plain_text_is_not_reported_as_decoded(self):
        decs = encoded.decode_spans("thequickbrownfoxjumpsoverthelazydog and more plain words here")
        self.assertFalse(any(d.text == d.span for d in decs))


if __name__ == "__main__":
    unittest.main()
