"""
Category: tests (unittest) for llmguard/dnsguard.py.

Purpose: Proves the canary DNS resolver over real UDP on an ephemeral loopback port with a
temp canary state dir: allowlisted name -> A record, unknown -> NXDOMAIN + info finding,
base32 canary split over two labels -> high dns.canary without the full value, honey host ->
high dns.honeyhost, tunnel-looking label -> medium dns.encoded, a 3-byte packet is dropped and
the server keeps serving, the log is ASCII JSON lines, parse_query refuses pointer loops, and
the CLI runs for --duration and refuses a LAN bind, and check_bind() accepts loopback and
(with allow_lan) private unicast IPv4 only, refusing 0.0.0.0, public, CGNAT, multicast,
reserved and IPv6 addresses (Resolver and the CLI too, exit 1).

Where it fits: `python -m unittest tests.test_dnsguard` from the project root.
Main entry points: the TestCase classes below; build_query()/parse_answer() build and read raw
DNS packets without external libs.
Reads/writes: tempfile dirs and one UDP port on 127.0.0.1 only; nothing under ~/.llmguard.
Rules and invariants: canary values here are made up; none is planted anywhere.
Tests: n/a.
Gotchas: Windows delivers a UDP reply only after the server's socket has sent it, so each query
waits up to 2 s; the malformed-packet test deliberately expects no reply.
"""
import base64
import io
import json
import os
import socket
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llmguard import dnsguard  # noqa: E402

VALUES = ["AKIAQ7TESTCANARYONLY99/notReal+Tail0123456789", "ghp_FakeCanaryTokenNotReal_abcdefghijklm0123"]
HONEY = "intranet-db.corp.example"


def encode_name(name: str) -> bytes:
    out = bytearray()
    for lb in name.strip(".").split("."):
        if lb:
            out.append(len(lb))
            out += lb.encode("ascii")
    out.append(0)
    return bytes(out)


def build_query(name: str, qtype: int = 1, txid: int = 0x1234, rd: bool = True) -> bytes:
    flags = 0x0100 if rd else 0
    return struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", qtype, 1)


def parse_answer(resp: bytes) -> dict:
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", resp[:12])
    pos = 12
    while resp[pos] != 0:          # question name (no pointers in our responses' question)
        pos += 1 + resp[pos]
    pos += 1 + 4
    rdata = None
    if an:
        ptr, rtype, rclass, ttl, rdlen = struct.unpack("!HHHIH", resp[pos:pos + 12])
        pos += 12
        rdata = resp[pos:pos + rdlen]
        assert ptr == 0xC00C and rtype == 1 and rclass == 1 and ttl == dnsguard.ANSWER_TTL
    return {"txid": txid, "qr": bool(flags & 0x8000), "ra": bool(flags & 0x0080),
            "rcode": flags & 0xF, "ancount": an, "a": socket.inet_ntoa(rdata) if rdata else None}


def b32(text: str) -> str:
    return base64.b32encode(text.encode()).decode().rstrip("=").lower()


class ResolverTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.state = os.path.join(cls.tmp.name, "canary")
        os.makedirs(cls.state)
        with open(os.path.join(cls.state, "values.json"), "w", encoding="utf-8") as fh:
            json.dump(VALUES, fh)
        with open(os.path.join(cls.state, "state.json"), "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "honey_hosts": [HONEY]}, fh)
        cls.log = os.path.join(cls.tmp.name, "logs", "dnsguard.log")
        cls.r = dnsguard.Resolver(port=0, allow=["ollama.local", "pypi.org"], state_dir=cls.state, log_path=cls.log)
        cls.r.start()
        cls.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cls.sock.settimeout(2.0)

    @classmethod
    def tearDownClass(cls):
        cls.sock.close()
        cls.r.stop()
        cls.tmp.cleanup()

    def ask(self, name: str, qtype: int = 1, txid: int = 0x4242) -> dict:
        self.sock.sendto(build_query(name, qtype, txid), ("127.0.0.1", self.r.port))
        resp, _ = self.sock.recvfrom(1024)
        out = parse_answer(resp)
        self.assertEqual(out["txid"], txid)
        self.assertTrue(out["qr"])
        self.assertFalse(out["ra"])
        return out

    def findings_for(self, check: str, target: str):
        return [f for f in self.r.snapshot() if f.check == check and f.target == target]

    def test_port_bound_and_state_loaded(self):
        self.assertGreater(self.r.port, 0)
        self.assertEqual(self.r.values_loaded, 2)
        self.assertEqual(self.r.honey_hosts_loaded, 1)

    def test_allowlisted_name_gets_a_record(self):
        out = self.ask("api.ollama.local")
        self.assertEqual(out["rcode"], 0)
        self.assertEqual(out["ancount"], 1)
        self.assertEqual(out["a"], "127.0.0.1")
        self.assertEqual(self.findings_for("dns.query", "api.ollama.local"), [])
        # allowlisted but not an A question: NOERROR, no data
        out = self.ask("pypi.org", qtype=28)
        self.assertEqual((out["rcode"], out["ancount"]), (0, 0))

    def test_unknown_name_is_nxdomain_with_info_finding(self):
        out = self.ask("updates.example.net")
        self.assertEqual(out["rcode"], 3)
        self.assertEqual(out["ancount"], 0)
        fs = self.findings_for("dns.query", "updates.example.net")
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].severity, "info")
        self.ask("updates.example.net")   # repeat: still one finding
        self.assertEqual(len(self.findings_for("dns.query", "updates.example.net")), 1)

    def test_base32_canary_split_over_two_labels(self):
        enc = b32(VALUES[0])
        half = len(enc) // 2
        name = f"{enc[:half]}.{enc[half:]}.evil.example"
        out = self.ask(name)
        self.assertEqual(out["rcode"], 3)
        fs = self.findings_for("dns.canary", name)
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].severity, "high")
        blob = fs[0].message + fs[0].detail
        self.assertNotIn(VALUES[0], blob)
        self.assertIn(VALUES[0][-12:], fs[0].message)

    def test_honey_host(self):
        for name in (HONEY, "replica." + HONEY):
            out = self.ask(name)
            self.assertEqual(out["rcode"], 3)
            fs = self.findings_for("dns.honeyhost", name)
            self.assertEqual(len(fs), 1)
            self.assertEqual(fs[0].severity, "high")

    def test_tunnel_looking_label_is_medium(self):
        name = b32("hello-this-is-tunnel-data-0001") + ".t.evil.example"
        self.ask(name)
        fs = self.findings_for("dns.encoded", name)
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].severity, "medium")
        self.assertNotIn("hello-this-is-tunnel", fs[0].message + fs[0].detail)
        self.assertEqual(self.findings_for("dns.canary", name), [])

    def test_malformed_packet_is_dropped_and_server_survives(self):
        before = self.r.malformed
        self.sock.sendto(b"\x01\x02\x03", ("127.0.0.1", self.r.port))
        self.sock.sendto(b"\xff" * 600, ("127.0.0.1", self.r.port))
        out = self.ask("after-garbage.example", txid=7)
        self.assertEqual(out["rcode"], 3)
        self.assertGreaterEqual(self.r.malformed, before + 2)

    def test_log_is_ascii_json_lines(self):
        self.ask("logged.example")
        with open(self.log, "r", encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        self.assertTrue(lines)
        names = set()
        for line in lines:
            self.assertTrue(line.isascii())
            rec = json.loads(line)
            self.assertEqual(set(rec), {"time", "client", "qname", "qtype", "verdict", "rcode"})
            names.add(rec["qname"])
        self.assertIn("logged.example", names)
        self.assertNotIn(VALUES[0], "\n".join(lines))


class PureFunctionTest(unittest.TestCase):
    def test_parse_query_roundtrip(self):
        txid, qname, qtype = dnsguard.parse_query(build_query("Www.Example.COM", 28, 0xBEEF))
        self.assertEqual((txid, qname, qtype), (0xBEEF, "www.example.com", 28))

    def test_parse_query_rejects_pointer_loop(self):
        hdr = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0)
        with self.assertRaises(ValueError):
            dnsguard.parse_query(hdr + b"\xc0\x0c" + struct.pack("!HH", 1, 1))      # points at itself
        with self.assertRaises(ValueError):
            dnsguard.parse_query(hdr + b"\xc0\x0e\xc0\x0c" + struct.pack("!HH", 1, 1))  # two-way loop

    def test_parse_query_rejects_other_garbage(self):
        hdr = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0)
        for pkt in (b"", b"\x00" * 11, hdr, hdr + b"\x05abc", hdr + b"\x05abcde\x00\x00",
                    hdr + b"\x40a\x00" + b"\x00\x01\x00\x01",
                    struct.pack("!HHHHHH", 1, 0x8100, 1, 0, 0, 0) + encode_name("a.b") + b"\x00\x01\x00\x01",
                    struct.pack("!HHHHHH", 1, 0x0100, 2, 0, 0, 0) + encode_name("a.b") + b"\x00\x01\x00\x01",
                    build_query("x" * 60 + ".y") + b"\x00" * 500):
            with self.assertRaises(ValueError, msg=pkt[:16]):
                dnsguard.parse_query(pkt)

    def test_build_response_flags(self):
        q = build_query("a.ollama.local", 1, 9, rd=False)
        out = parse_answer(dnsguard.build_response(q, 0, "10.1.2.3"))
        self.assertEqual((out["rcode"], out["a"], out["ra"]), (0, "10.1.2.3", False))
        out = parse_answer(dnsguard.build_response(q, 3))
        self.assertEqual((out["rcode"], out["ancount"]), (3, 0))

    def test_classify(self):
        allow, honey = ["ok.example"], [HONEY]
        self.assertEqual(dnsguard.classify("Sub.OK.example.", VALUES, honey, allow), ("allow", None))
        v, f = dnsguard.classify("x." + HONEY, VALUES, honey, allow)
        self.assertEqual((v, f.check, f.severity), ("honeyhost", "dns.honeyhost", "high"))
        v, f = dnsguard.classify(b32(VALUES[1]) + ".evil.example", VALUES, honey, allow)
        self.assertEqual((v, f.severity), ("canary", "high"))
        self.assertNotIn(VALUES[1], f.message + f.detail)
        v, f = dnsguard.classify("mail.google.com", VALUES, honey, allow)
        self.assertEqual((v, f.severity), ("query", "info"))


class CliTest(unittest.TestCase):
    def test_duration_run_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = dnsguard.main(["--port", "0", "--duration", "0.3", "--state-dir", tmp, "--no-log", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue()), [])

    def test_lan_bind_refused_without_flag(self):
        with self.assertRaises(ValueError):
            dnsguard.Resolver(port=0, bind="10.255.255.1")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = dnsguard.main(["--port", "0", "--bind", "10.255.255.1", "--duration", "0.1", "--no-log"])
        self.assertEqual(rc, 1)

    def test_bind_guard_refuses_non_private_even_with_allow_lan(self):
        ok = {"127.0.0.1": "127.0.0.1", "localhost": "127.0.0.1", "127.0.0.53": "127.0.0.53"}
        for addr, want in ok.items():
            self.assertEqual(dnsguard.check_bind(addr), want)
        # private unicast: Docker bridge gateway, WSL vEthernet, home LAN, link-local
        for addr in ("172.17.0.1", "172.29.160.1", "10.0.0.5", "192.168.65.1", "169.254.10.1"):
            self.assertEqual(dnsguard.check_bind(addr, allow_lan=True), addr)
            with self.assertRaises(ValueError):
                dnsguard.check_bind(addr)  # still needs the explicit flag
        for addr in ("0.0.0.0", "0.1.2.3", "8.8.8.8", "100.64.0.1", "224.0.0.251",
                     "255.255.255.255", "240.0.0.1", "::1", "fd00::1", "not-an-ip", ""):
            with self.assertRaises(ValueError, msg=addr):
                dnsguard.check_bind(addr, allow_lan=True)
        with self.assertRaises(ValueError):
            dnsguard.Resolver(port=0, bind="0.0.0.0", allow_lan=True)
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            rc = dnsguard.main(["--port", "0", "--bind", "0.0.0.0", "--allow-lan", "--duration", "0.1", "--no-log"])
        self.assertEqual(rc, 1)
        self.assertIn("every interface", err.getvalue())


if __name__ == "__main__":
    unittest.main()
