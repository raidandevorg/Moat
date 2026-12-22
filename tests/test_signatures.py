"""
Category: tests (unittest).

Purpose: Checks signatures.py: the elliptic-curve verification against an RFC 8032 vector and against signatures made
with OpenSSL 3.5.7, key parsing, every status a model file can get, and the `provenance trust|keys` commands.

Where it fits: run with `python -m unittest discover -s tests`. Uses the test signers in benchcases.py.

Main entry points: MathTests, KeyTests, CheckerTests, CommandTests.

Reads/writes: temp folders only. The private halves of the OpenSSL keys were thrown away; nothing here is a secret.

Rules and invariants: offline; the user's own key folder is never read.

Tests: n/a. Not tested: a real publisher's model.sig, the real minisign program's output.

Gotchas: the OpenSSL vectors matter, because benchcases.py signs with the same curve code that signatures.py verifies with,
so those samples alone would not notice a mistake both share.
"""
import base64
import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llmguard import benchcases as bc  # noqa: E402
from llmguard import provenance, signatures  # noqa: E402

MESSAGE = b"moat test message\n"
OPENSSL = {
    "P-256": ("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAELL2KD5WDqIOTJI6k0PgcAIm6qK3wA2rSI0Os9yrC6kC9GZ2a4Lw0C57oDkDrGBD6XL+9YsAQQYY68IYy0ywIRw==",
              "MEYCIQD2u3RnYSf2T/XA+fIXnycg3SVxHZyZMteTxaPPpUGW/gIhAITRnlA4G7TPaQdWt7cqre9c2D7VQ2pxmmJR5B6hJ0dp"),
    "P-384": ("MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEZHVF5qM7Rwuo1TM89IZjxzreLbAQydvRwtIGTD8zg4ck8FC/LxFo9C0j05p5N9IxL+qTBcNRLQxYPncf20j+GNFl+hI5v2y9"
              "Fjw39lWNrR7TUJIENrLwPruz3bxFyG3L",
              "MGUCMGKRaWlomoz+YJXLpsBf297Su0xN0Nwaxh0bGJ0u57D55dreePaAOy4JKz5jJF+EwAIxAMnrgrLyvqlZJmYpIIS0JMU+5ymSyI4VhsVYLOuqrXFpLXA44zvjJ5TLL0x+gxeaKg=="),
    "P-521": ("MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQAaYylvcgZqbcuh0vEhu+WUA3q1Je9GsL+sRtT7ZDN7Oc4MUZpbfs+7CHwaEfdu2NklRlaqg+ubm0FjVkv86q02XUA9x32"
              "SuK13fDQwTZYYVOTrJ6z8AtDVlPGlFlYWAClEDA4c7dfTUHbrwMS6T2Ih5dgmWQPpntH+Zjz+YsRUdYDLwA=",
              "MIGIAkIAjrFT7IJ9rz8fKR98RXL9WqGzz8pwbZQ9+MgRKpAokWWScKyE8YFScwM7IHoIlhXs96LUqAkO5lAvoaChlRU8s0ICQgEuirswec5c+k3LNLFFUiH1WWgSc9fgkrbT7VKetI6r"
              "fwVbpbi85VdzSSVn70qYLX1WJMTepV24QmV5TJO4hQ5GsA=="),
    "Ed25519": ("MCowBQYDK2VwAyEAXacaPzR8BxwebuJoieD1ABzy9WKdphKXC4p2116pkPU=",
                "5bc5QM0zeI1f24Jq3XE+Etz1XQXoeL3ZNKP6rSHRHoomaa0rqochTXJNkJvYuFZRX8hEdMuug/yyAKcY8ExnDA=="),
}


def pem(b64):
    return f"-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n".encode()


def verify(key, sig, message):
    return signatures.ed25519_verify(key, sig, message) if key.ed else \
        signatures.ecdsa_verify(key, sig, hashlib.new(key.curve.hash, message).digest())


class MathTests(unittest.TestCase):
    def test_openssl_signatures(self):
        for name, (pub, sig) in OPENSSL.items():
            key, sig = signatures.parse_key(pem(pub), name), base64.b64decode(sig)
            self.assertEqual(key.kind, name)
            self.assertTrue(verify(key, sig, MESSAGE), name)
            self.assertFalse(verify(key, sig, MESSAGE + b"x"), name)
            for at in (0, 5, len(sig) // 2, len(sig) - 1):
                self.assertFalse(verify(key, sig[:at] + bytes([sig[at] ^ 1]) + sig[at + 1:], MESSAGE), (name, at))
            self.assertFalse(verify(key, sig + b"\0", MESSAGE), name)
            self.assertFalse(verify(key, b"", MESSAGE), name)

    def test_rfc8032_vector(self):
        key = signatures.Key("r", "Ed25519", ed=bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"))
        sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(signatures.ed25519_verify(key, sig, b""))
        high = sig[:32] + (int.from_bytes(sig[32:], "little") + signatures.ED_L).to_bytes(32, "little")
        self.assertFalse(signatures.ed25519_verify(key, high, b""), "a second form of the same signature")

    def test_worthless_signatures(self):
        key = signatures.parse_key(bc.ec_public(bc.EC_TEST), "k")
        n = key.curve.n
        for r, s in ((0, 0), (0, 1), (1, 0), (n, n), (n, 1)):
            body = bc._der_int(r) + bc._der_int(s)
            self.assertFalse(signatures.ecdsa_verify(key, b"\x30" + bytes([len(body)]) + body, bytes(32)))
        weak = signatures.Key("w", "Ed25519", ed=(1).to_bytes(32, "little"))        # the neutral point "verifies" anything
        self.assertFalse(signatures.ed25519_verify(weak, (1).to_bytes(32, "little") + bytes(32), b"anything"))


class KeyTests(unittest.TestCase):
    def test_bad_keys_are_refused(self):
        der = base64.b64decode(OPENSSL["P-256"][0])
        off_curve = base64.b64encode(der[:-1] + bytes([der[-1] ^ 1])).decode()
        for data in (b"", b"hello", pem(off_curve), pem("AAAA"), b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"):
            with self.assertRaises(signatures.SignatureError):
                signatures.parse_key(data, "x")

    def test_hint_is_the_hash_of_the_pem_text(self):
        data = bc.ec_public(bc.EC_TEST)
        self.assertEqual(signatures.parse_key(data, "k").pem_sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(signatures.parse_key(data.replace(b"\n", b"\r\n"), "k").pem_sha256, hashlib.sha256(data).hexdigest())


class CheckerTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = os.path.realpath(t.name)
        self.file = bc.put(self.dir, "m.gguf", b"weights")
        bc.put(self.dir, "config.json", b"{}")
        self.keys = [signatures.parse_key(bc.ec_public(bc.EC_TEST), "lab"), signatures.parse_key(bc.minisign_public(bc.ED_TEST), "mini")]

    def check(self, path=None, keys=None):
        c = signatures.Checker(self.keys if keys is None else keys, provenance._sha256_file)
        res, found = c.check(path or self.file)
        return res, {(f.severity, f.check) for f in found}

    def sign(self, names=("config.json", "m.gguf"), **kw):
        bc.put(self.dir, "model.sig", bc.model_sig(self.dir, names, **kw))

    def test_model_sig(self):
        self.assertEqual(self.check(), (signatures.Result(), set()))
        self.sign()
        res, found = self.check()
        self.assertEqual((res.status, res.signer, res.format), ("verified", "lab", "model.sig"))
        self.assertEqual(found, {("info", "signature.verified")})
        res, found = self.check(keys=[])
        self.assertEqual((res.status, found), ("unknown-key", {("low", "signature.unknown")}))
        bc.put(self.dir, "m.gguf", b"changed")
        res, found = self.check()
        self.assertEqual(res.status, "mismatch")
        self.assertIn(("high", "signature.mismatch"), found)
        self.assertIn(("medium", "signature.mismatch"), self.check(keys=[])[1])

    def test_a_file_outside_the_list_is_not_called_signed(self):
        self.sign(("config.json",))
        res, found = self.check()
        self.assertEqual(res.status, "uncovered")
        self.assertIn(("low", "signature.uncovered"), found)
        os.remove(os.path.join(self.dir, "config.json"))
        self.assertIn(("low", "signature.missing"), self.check()[1])

    def test_file_in_a_subfolder(self):
        sub = bc.put(self.dir, "part/w.gguf", b"more")
        self.sign(("part/w.gguf",))
        self.assertEqual(self.check(sub)[0].status, "verified")

    def test_hostile_lists(self):
        for name in ("../x", "/etc/x", "C:/x", "a\\b", "a//b", ""):
            self.assertIsNone(signatures._safe_name(name), name)
        self.sign()
        with open(os.path.join(self.dir, "model.sig"), "rb") as fh:
            good = json.load(fh)
        for data in (b"", b"[]", b"{}", b"\xff\xfe", b"[" * 100_000, json.dumps({**good, "dsseEnvelope": {"payload": "!"}}).encode(),
                     json.dumps(good).encode()[:-1] + b', "mediaType": "again"}'):
            bc.put(self.dir, "model.sig", data)
            res, found = self.check()
            self.assertEqual(res.status, "invalid", data[:40])
            self.assertEqual(found, {("medium", "signature.invalid")}, data[:40])

    def test_minisign(self):
        good = bc.minisig(bc.ED_TEST, b"weights")
        for data, status in ((good, "verified"), (good.replace(b"timestamp:1", b"timestamp:2"), "invalid"), (bc.minisig(bc.ED_TEST, b"other"), "invalid"),
                             (bc.minisig(b"stranger", b"weights"), "unknown-key"), (b"junk", "invalid")):
            bc.put(self.dir, "m.gguf.minisig", data)
            self.assertEqual(self.check()[0].status, status, data[:80])

    def test_cosign_and_unsupported(self):
        sig = base64.b64encode(bc.ec_sign(bc.EC_TEST, b"weights"))
        bundle = json.dumps({"messageSignature": {"signature": sig.decode()}, "verificationMaterial": {"publicKey": {"hint": "x"}}}).encode()
        online = json.dumps({"messageSignature": {"signature": sig.decode()}, "verificationMaterial": {"certificate": {}, "x509CertificateChain": {"a": 1}}}).encode()
        for suffix, data, status in ((".sig", sig, "verified"), (".sigstore.json", bundle, "verified"), (".sigstore.json", online, "unsupported"),
                                     (".asc", b"-----BEGIN PGP SIGNATURE-----", "unsupported"), (".sig", b"\x00binary", "unsupported")):
            path = bc.put(self.dir, "m.gguf" + suffix, data)
            self.assertEqual(self.check()[0].status, status, (suffix, data[:30]))
            os.remove(path)

    def test_a_good_signature_does_not_hide_a_bad_one(self):
        self.sign()
        bc.put(self.dir, "m.gguf.minisig", bc.minisig(bc.ED_TEST, b"other"))
        self.assertEqual(self.check()[0].status, "invalid")


class CommandTests(unittest.TestCase):
    def test_trust_and_keys(self):
        with tempfile.TemporaryDirectory() as d:
            src, folder = bc.put(d, "in.pem", bc.ec_public(bc.EC_TEST)), os.path.join(d, "keys")

            def run(*argv):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    return provenance.main([*argv, "--keys-dir", folder]), out.getvalue()
            self.assertEqual(run("trust", src, "--name", "../Some Lab")[0], 0)
            self.assertEqual(os.listdir(folder), ["Some_Lab.pub"])
            self.assertEqual(run("trust", src, "--name", "Some Lab")[0], 1, "never replaces a key")
            self.assertEqual(run("trust", bc.put(d, "junk", b"junk"))[0], 1)
            code, text = run("keys")
            self.assertEqual(code, 0)
            self.assertIn("Some_Lab  P-256", text)
            bc.put(folder, "bad.pub", b"junk")
            self.assertEqual(run("keys")[0], 1)


if __name__ == "__main__":
    unittest.main()
