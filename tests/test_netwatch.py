"""
Category: tests.

Purpose: Offline tests for llmguard/netwatch.py, the read-only per-process network monitor:
the OS-output parsers on captured sample text, snapshot() per platform through injected
command output and a fake /proc, watch() event diffing and its JSONL timeline, every netwatch.*
finding, the churn/beacon heuristics, the allow list, headers-only pcap/pcapng stripping and the
flow summary, capture() with a fake tcpdump, the CLI, and one live loopback-socket snapshot.

Where it fits: tests/ beside the other suites; run with `python -m unittest discover tests`.
Imports llmguard.netwatch only. Fixtures: tests/fixtures/netwatch/ (synthetic samples in the
real formats; addresses are from documentation ranges 192.0.2/24, 198.51.100/24, 203.0.113/24,
2001:db8::/32 and private LAN space, so nothing from a real machine).

Main entry points: unittest classes ParserTests, SnapshotTests, WatchTests, FindingTests,
CadenceTests, PcapTests, CaptureTests, CliTests, LiveLoopbackTests.

Reads/writes: fixtures; temp dirs for the timeline, captures and allow lists. LiveLoopbackTests
opens a listener and one connection on 127.0.0.1 and runs the real OS tool (netstat / /proc /
lsof); it is skipped when that tool is missing.

Rules and invariants: no network beyond loopback, no admin rights, no real capture tool, never
writes under the real ~/.llmguard.

Tests: this file. Gotchas: on Windows the live test takes ~1 s (netstat -ano + tasklist).
"""
import io
import json
import os
import socket
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llmguard import netwatch as nw  # noqa: E402

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "netwatch")


def fx(name: str) -> str:
    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
        return fh.read()


def rb(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def fake_run(table: dict):
    """run(cmd) -> fixture text, keyed by the joined command (prefix match)."""
    def run(cmd, timeout=20.0):
        j = " ".join(cmd)
        for k, v in table.items():
            if j.startswith(k):
                return v
        return None
    return run


class FakeProc(nw.ProcFS):
    def __init__(self, files: dict, links: dict):
        self.files, self.links = files, links

    def listdir(self, *parts):
        p = "/".join(parts)
        if p == "":
            return sorted({k.split("/")[0] for k in self.files} | {"self", "net"})
        if p.endswith("/fd"):
            pid = p.split("/")[0]
            fds = [k.split("/")[2] for k in self.links if k.startswith(pid + "/fd/")]
            if not fds and pid in self.denied():
                raise PermissionError(p)
            return fds
        raise OSError(p)

    def denied(self):
        return {"1"}

    def read(self, *parts):
        p = "/".join(parts)
        if p not in self.files:
            raise OSError(p)
        return self.files[p]

    def readlink(self, *parts):
        return self.links["/".join(parts)]


def linux_fs():
    files = {
        "net/tcp": fx("proc_net_tcp.txt"), "net/tcp6": fx("proc_net_tcp6.txt"), "net/udp": fx("proc_net_udp.txt"),
        "812/comm": "ollama\n", "812/cmdline": "/usr/bin/ollama\x00serve\x00",
        "900/comm": "llama-server\n", "900/cmdline": "llama-server\x00--host\x000.0.0.0\x00",
        "1/comm": "sshd\n", "1/cmdline": "/usr/sbin/sshd\x00",
        "960/comm": "python3\n", "960/cmdline": "python3\x00-m\x00vllm.entrypoints.openai.api_server\x00--api-key\x00sk-NOTREAL\x00",
        "970/comm": "python3\n", "970/cmdline": "python3\x00manage.py\x00runserver\x00",
    }
    links = {"812/fd/3": "socket:[1001]", "812/fd/4": "socket:[1002]", "812/fd/5": "socket:[1004]",
             "812/fd/6": "socket:[1007]", "812/fd/0": "/dev/null",
             "900/fd/3": "socket:[1003]", "900/fd/4": "socket:[1005]",
             "960/fd/7": "socket:[1008]"}
    return FakeProc(files, links)


def win_snap(**kw):
    run = fake_run({"netstat -ano": fx("netstat_windows.txt"), "tasklist": fx("tasklist.csv"),
                    "powershell": "7777\tpython.exe -m http.server\n8888\tpython -m vllm.entrypoints.api_server --api-key sk-NOTREAL\n"})
    return nw.snapshot(platform="win32", run=run, **kw)


def mac_snap(**kw):
    run = fake_run({"ps -axww -o pid=,comm=": fx("ps_comm_macos.txt"),
                    "ps -axww -o pid=,args=": fx("ps_args_macos.txt"),
                    "lsof": fx("lsof_macos.txt"), "nettop": fx("nettop_macos.csv")})
    return nw.snapshot(platform="darwin", run=run, **kw)


# ---------------------------------------------------------------- parsers

class ParserTests(unittest.TestCase):
    def test_hostport(self):
        self.assertEqual(nw.split_hostport("127.0.0.1:11434"), ("127.0.0.1", 11434))
        self.assertEqual(nw.split_hostport("[::1]:80"), ("::1", 80))
        self.assertEqual(nw.split_hostport("[fe80::1%12]:1900"), ("fe80::1", 1900))
        self.assertEqual(nw.split_hostport("*:*"), ("*", 0))
        self.assertEqual(nw.split_hostport("[::ffff:10.0.0.2]:5"), ("10.0.0.2", 5))

    def test_scope(self):
        self.assertEqual(nw.scope("127.0.0.5"), "loopback")
        self.assertEqual(nw.scope("::"), "wildcard")
        self.assertEqual(nw.scope("*"), "wildcard")
        self.assertEqual(nw.scope("192.168.1.2"), "lan")
        self.assertEqual(nw.scope("100.64.1.1"), "lan")
        self.assertEqual(nw.scope("fe80::1"), "linklocal")
        self.assertEqual(nw.scope("8.8.8.8"), "public")
        self.assertEqual(nw.scope("224.0.0.251"), "multicast")

    def test_netstat_windows(self):
        cs = nw.parse_netstat_windows(fx("netstat_windows.txt"))
        by = {(c.pid, c.laddr, c.lport, c.raddr, c.rport): c for c in cs}
        self.assertEqual(by[(4242, "127.0.0.1", 11434, "", 0)].state, "LISTEN")
        self.assertEqual(by[(4242, "192.168.1.20", 52900, "203.0.113.7", 443)].state, "ESTABLISHED")
        self.assertEqual(by[(4242, "192.168.1.20", 52901, "198.51.100.9", 443)].kind, "active")
        self.assertEqual(by[(6000, "0.0.0.0", 7000, "", 0)].state, "LISTEN")   # localised word
        self.assertEqual(by[(6000, "::", 1234, "", 0)].kind, "listen")
        udp = by[(6000, "0.0.0.0", 5353, "", 0)]
        self.assertEqual((udp.proto, udp.state, udp.kind), ("udp", "BOUND", "listen"))
        self.assertIn((1016, "fe80::1c2b:3a4d:5e6f:7a8b", 1900, "", 0), by)

    def test_tasklist(self):
        p = nw.parse_tasklist_csv(fx("tasklist.csv"))
        self.assertEqual(p[6000], "LM Studio.exe")
        self.assertEqual(p[4242], "ollama.exe")

    def test_proc_net(self):
        cs = nw.parse_proc_net(fx("proc_net_tcp.txt"), "tcp")
        by = {c.inode: c for c in cs}
        self.assertEqual((by[1001].laddr, by[1001].lport, by[1001].state), ("127.0.0.1", 11434, "LISTEN"))
        self.assertEqual((by[1002].laddr, by[1002].raddr, by[1002].rport), ("192.168.1.20", "203.0.113.7", 443))
        self.assertEqual(by[1002].lport, 52900)
        self.assertEqual(by[1001].raddr, "")
        c6 = {c.inode: c for c in nw.parse_proc_net(fx("proc_net_tcp6.txt"), "tcp")}
        self.assertEqual((c6[1004].laddr, c6[1004].lport), ("::1", 11434))
        self.assertEqual(c6[1008].laddr, "::")
        u = nw.parse_proc_net(fx("proc_net_udp.txt"), "udp")[0]
        self.assertEqual((u.lport, u.kind), (5353, "listen"))

    def test_lsof(self):
        cs = nw.parse_lsof(fx("lsof_macos.txt"))
        self.assertEqual(len(cs), 7)
        eg = [c for c in cs if c.raddr == "203.0.113.7"][0]
        self.assertEqual((eg.pid, eg.process, eg.lport, eg.state), (812, "ollama", 52900, "ESTABLISHED"))
        lm = [c for c in cs if c.pid == 901]
        self.assertEqual(lm[0].process, "LM Studio")
        self.assertEqual((lm[0].laddr, lm[0].kind), ("*", "listen"))
        self.assertEqual((lm[1].proto, lm[1].kind), ("udp", "listen"))
        self.assertEqual([c.laddr for c in cs if c.pid == 950], ["fe80::1"])

    def test_nettop(self):
        procs, conns = nw.parse_nettop(fx("nettop_macos.csv"))
        self.assertEqual(procs[812], (10240, 2048))
        self.assertEqual(procs[901], (0, 0))
        self.assertEqual(conns[(812, "192.168.1.20", 52900, "203.0.113.7", 443)], (9000, 1500))

    def test_ss(self):
        b = nw.parse_ss_bytes(fx("ss_tinH.txt"))
        self.assertEqual(b[("192.168.1.20", 52900, "203.0.113.7", 443)], (9000, 1500))
        self.assertEqual(b[("127.0.0.1", 11434, "127.0.0.1", 51000)], (1240, 548))

    def test_ps(self):
        names = nw.parse_ps(fx("ps_comm_macos.txt"), basename=True)
        self.assertEqual(names[901], "LM Studio")
        self.assertEqual(names[812], "ollama")
        args = nw.parse_ps(fx("ps_args_macos.txt"))
        self.assertIn("vllm", args[960])

    def test_displaydns(self):
        d = nw.parse_displaydns(fx("displaydns.txt"))
        self.assertEqual(d["203.0.113.7"], {"registry.ollama.ai"})
        self.assertEqual(d["2001:db8::7"], {"example.net"})

    def test_runner_match(self):
        m = nw._match_runner
        self.assertEqual(m(1, "ollama.exe", None, set(), []), "ollama.exe")
        self.assertEqual(m(1, "llama-server", None, set(), []), "llama-server")
        self.assertEqual(m(1, "LM Studio.exe", None, set(), []), "LM Studio.exe")
        self.assertIsNone(m(1, "chrome.exe", None, set(), []))
        self.assertEqual(m(1, "chrome.exe", None, {1}, []), "chrome.exe")
        self.assertEqual(m(1, "myrunner", None, set(), ["RUNNER"]), "myrunner")
        lab = m(1, "python3", "python3 -m vllm.entrypoints.openai.api_server --api-key sk-NOTREAL", set(), [])
        self.assertEqual(lab, "python3 (vllm)")
        self.assertNotIn("sk-", lab)
        self.assertIsNone(m(1, "python3", "python3 manage.py runserver", set(), []))


# ---------------------------------------------------------------- snapshot

class SnapshotTests(unittest.TestCase):
    def test_windows(self):
        s = win_snap()
        self.assertEqual(s.platform, "windows")
        self.assertEqual(set(s.runners), {4242, 5150, 6000, 8888})
        self.assertEqual(s.runners[8888], "python.exe (vllm)")
        self.assertNotIn(7777, {c.pid for c in s.conns})
        self.assertNotIn(1016, {c.pid for c in s.conns})
        self.assertTrue(all(c.bytes_in is None for c in s.conns))
        d = s.to_dict()
        json.dumps(d)
        self.assertNotIn("sk-NOTREAL", json.dumps(d))
        self.assertIn("kind", d["runners"][0]["conns"][0])

    def test_windows_user_named(self):
        s = win_snap(pids=[7777], names=["svchost"])
        self.assertIn(7777, s.runners)
        self.assertIn(1016, s.runners)

    def test_by_port(self):
        run = fake_run({"netstat -ano": fx("netstat_windows.txt"),
                        "tasklist": '"weird.exe","5150","C","1","1 K"\n'})
        s = nw.snapshot(platform="win32", run=run, by_port=True)
        self.assertIn("port 8080", s.runners[5150])
        self.assertEqual(nw.snapshot(platform="win32", run=run).runners, {})

    def test_linux(self):
        run = fake_run({"ss -tinH": fx("ss_tinH.txt")})
        s = nw.snapshot(platform="linux", run=run, procfs=linux_fs())
        self.assertEqual(set(s.runners), {812, 900, 960})
        inodes = {c.inode for c in s.conns}
        self.assertEqual(inodes, {1001, 1002, 1003, 1004, 1005, 1007, 1008})
        eg = [c for c in s.conns if c.raddr == "203.0.113.7"][0]
        self.assertEqual((eg.pid, eg.bytes_in, eg.bytes_out), (812, 9000, 1500))
        self.assertEqual(s.bytes_source, "ss -ti")

    def test_linux_denied_note(self):
        fs = linux_fs()
        s = nw.snapshot(platform="linux", run=fake_run({}), procfs=fs, pids=[1])
        self.assertTrue(any("not readable" in n for n in s.notes))
        self.assertTrue(any("ss not found" in n for n in s.notes))

    def test_macos(self):
        s = mac_snap()
        self.assertEqual(set(s.runners), {812, 901, 950, 960})
        self.assertEqual(s.runners[960], "python3 (vllm)")
        self.assertEqual(s.proc_bytes[812], (10240, 2048))
        self.assertEqual(len([c for c in s.conns if c.pid == 812]), 4)
        self.assertEqual(s.to_dict()["runners"][0]["bytes"], [10240, 2048])

    def test_no_runner_note(self):
        s = nw.snapshot(platform="win32", run=fake_run({"netstat -ano": "", "tasklist": ""}))
        self.assertTrue(any("no runner process" in n for n in s.notes))

    def test_netstat_missing(self):
        s = nw.snapshot(platform="win32", run=fake_run({}))
        self.assertTrue(any("no socket data" in n for n in s.notes))
        fs = nw.findings_from(s)
        self.assertEqual([f.check for f in fs], ["netwatch.partial"])

    def test_render(self):
        txt = nw.render_snapshot(win_snap())
        self.assertIn("llama-server.exe  pid 5150", txt)
        self.assertIn("<- not loopback", txt)
        self.assertNotIn("sk-NOTREAL", txt)


# ---------------------------------------------------------------- watch

def snap_of(conns):
    s = nw.Snapshot(time="t", platform="test", source="test")
    s.conns = conns
    for c in conns:
        s.runners[c.pid] = c.process
    return s


def C(lport, raddr="", rport=0, state="ESTABLISHED", pid=1, proto="tcp", laddr="192.168.1.20"):
    return nw.Conn(proto, laddr, lport, raddr, rport, state, pid, "ollama")


class WatchTests(unittest.TestCase):
    def run_watch(self, seq, log=None):
        it = iter(seq)
        clock = iter(range(0, 1000, 2))
        t = {"now": 0}

        def clk():
            return t["now"]

        def slp(s):
            t["now"] += s
        return list(nw.watch(interval=2.0, count=len(seq), log_path=log, snap_fn=lambda: snap_of(next(it)),
                             clock=clk, sleep=slp))

    def test_open_close_state(self):
        listen = C(11434, laddr="127.0.0.1", state="LISTEN")
        a = C(50000, "203.0.113.7", 443, state="SYN_SENT")
        a2 = C(50000, "203.0.113.7", 443)
        tw = C(50001, "203.0.113.7", 443, state="TIME_WAIT")
        evs = self.run_watch([[listen], [listen, a], [listen, a2, tw], [listen]])
        kinds = [(e["event"], e["lport"]) for e in evs]
        self.assertEqual(kinds, [("open", 11434), ("open", 50000), ("state", 50000), ("close", 50000)])
        self.assertTrue(evs[0]["initial"])
        self.assertNotIn("initial", evs[1])
        self.assertEqual(evs[2]["previous"], "SYN_SENT")
        self.assertEqual(evs[3]["duration"], 4.0)
        self.assertIn("time", evs[3])

    def test_jsonl(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "sub", "netwatch.jsonl")
            self.run_watch([[C(1, "203.0.113.7", 443)], []], log)
            self.run_watch([[C(2, "203.0.113.8", 443)]], log)
            evs = nw.read_timeline(log)
            self.assertEqual([e["event"] for e in evs], ["open", "close", "open"])
            self.assertEqual(nw.read_timeline(log, since=1e12), [])
            with open(log, "a") as fh:
                fh.write("not json\n")
            self.assertEqual(len(nw.read_timeline(log)), 3)
        self.assertEqual(nw.read_timeline(os.path.join(d, "missing")), [])

    def test_duration_stop(self):
        t = {"now": 0.0}

        def slp(s):
            t["now"] += s
        evs = nw.watch(interval=1.0, duration=3.0, log_path=None, snap_fn=lambda: snap_of([]),
                       clock=lambda: t["now"], sleep=slp)
        self.assertEqual(list(evs), [])
        self.assertEqual(t["now"], 3.0)


# ---------------------------------------------------------------- findings

class FindingTests(unittest.TestCase):
    def checks(self, fs):
        return sorted({(f.check, f.severity) for f in fs})

    def test_windows_fixture(self):
        fs = nw.findings_from(win_snap())
        c = self.checks(fs)
        self.assertIn(("netwatch.egress", "high"), c)
        self.assertIn(("netwatch.listen", "high"), c)       # llama-server 0.0.0.0:8080
        self.assertIn(("netwatch.listen", "medium"), c)     # LM Studio UDP 5353
        self.assertIn(("netwatch.inbound", "medium"), c)    # LAN client on 8080
        eg = [f for f in fs if f.check == "netwatch.egress"]
        self.assertEqual({f.message.split(" to ")[1].split()[0] for f in eg}, {"public"})
        self.assertEqual(len(eg), 2)
        self.assertFalse(any(f.check == "netwatch.unlisted" for f in fs))  # no allow list given
        listen = [f for f in fs if f.check == "netwatch.listen"]
        self.assertFalse(any("11434" in f.message for f in listen))       # loopback is fine
        self.assertTrue(any("every interface" in f.message for f in listen))

    def test_allow_list(self):
        allow = nw.Allow.parse("# ok\n203.0.113.0/24\nexample.org:443\n[2001:db8::1]:80\n")
        fs = nw.findings_from(win_snap(), allow=allow)
        eg = {(f.severity, "203.0.113.7" in f.message) for f in fs if f.check == "netwatch.egress"}
        self.assertEqual(eg, {("info", True), ("high", False)})
        un = [f for f in fs if f.check == "netwatch.unlisted"]
        self.assertEqual(len(un), 1)
        self.assertIn("198.51.100.9", un[0].message)
        self.assertTrue(allow.allows("2001:db8::1", 80))
        self.assertFalse(allow.allows("2001:db8::1", 81))
        self.assertTrue(allow.allows("192.0.2.1", 443, names={"cdn.example.org"}))
        self.assertFalse(allow.allows("192.0.2.1", 443, names={"badexample.org"}))

    def test_allow_by_name_via_dns_cache(self):
        allow = nw.Allow.parse("registry.ollama.ai\n")
        cache = nw.parse_displaydns(fx("displaydns.txt"))
        fs = nw.findings_from(win_snap(), allow=allow, dns_cache=cache)
        info = [f for f in fs if f.check == "netwatch.egress" and f.severity == "info"]
        self.assertEqual(len(info), 1)
        self.assertIn("registry.ollama.ai", info[0].message)
        nod = [f for f in fs if f.check == "netwatch.nodns"]
        self.assertEqual([("low", True) for _ in nod], [(f.severity, "198.51.100.9" in f.message) for f in nod])

    def test_load_allow(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "allow.txt")
            with open(p, "w", encoding="utf-8-sig") as fh:
                fh.write("10.0.0.0/8\n")
            self.assertTrue(nw.load_allow(p).allows("10.1.2.3"))
            self.assertIsNone(nw.load_allow(os.path.join(d, "none")))
            self.assertIsNone(nw.load_allow(None))

    def test_dnsguard_log(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "dnsguard.log")
            with open(log, "w") as fh:
                fh.write(json.dumps({"time": "x", "client": "127.0.0.1:5", "qname": "Registry.Ollama.AI.",
                                     "qtype": "A", "verdict": "allow", "rcode": 0}) + "\n")
                fh.write("garbage\n")
                fh.write(json.dumps({"qname": "7.113.0.203.in-addr.arpa"}) + "\n")
            names = nw.load_dns_names(log)
            self.assertEqual(names, {"registry.ollama.ai", "7.113.0.203.in-addr.arpa"})
            self.assertIsNone(nw.load_dns_names(os.path.join(d, "missing.log")))
            fs = nw.findings_from(win_snap(), dns_names=names)
            nod = [f for f in fs if f.check == "netwatch.nodns"]
            self.assertEqual(len(nod), 1)                      # 203.0.113.7 has a PTR query logged
            self.assertEqual(nod[0].severity, "medium")
            self.assertIn("198.51.100.9", nod[0].message)
            self.assertNotIn("in-addr", nod[0].detail)          # no log content copied
            cache = {"198.51.100.9": {"registry.ollama.ai"}}
            fs = nw.findings_from(win_snap(), dns_names=names, dns_cache=cache)
            self.assertFalse(any(f.check == "netwatch.nodns" for f in fs))

    def test_events_count_closed_egress(self):
        ev = nw._ev("open", C(50000, "203.0.113.50", 8443), 10.0)
        fs = nw.findings_from(None, [ev])
        self.assertEqual([f.check for f in fs], ["netwatch.egress"])

    def test_loopback_only_is_clean(self):
        s = snap_of([C(11434, laddr="127.0.0.1", state="LISTEN"),
                     C(11434, "127.0.0.1", 51000, laddr="127.0.0.1"),
                     C(5353, proto="udp", laddr="::1", state="BOUND")])
        self.assertEqual(nw.findings_from(s), [])

    def test_multicast_ignored(self):
        s = snap_of([C(5353, "224.0.0.251", 5353, proto="udp")])
        self.assertEqual(nw.findings_from(s), [])


class CadenceTests(unittest.TestCase):
    def opens(self, times, host="203.0.113.9", dur=None, pid=1):
        evs = []
        for i, t in enumerate(times):
            c = C(40000 + i, host, 443, pid=pid)
            evs.append(nw._ev("open", c, t))
            if dur is not None:
                evs.append(nw._ev("close", c, t + dur, duration=dur))
        return evs

    def test_beacon(self):
        evs = self.opens([0, 30, 60.5, 90, 119.6, 150, 180])
        fs = nw.cadence_findings(evs, interval=2.0)
        self.assertEqual([f.check for f in fs], ["netwatch.beacon"])
        self.assertIn("about every 30.0 s", fs[0].message)

    def test_irregular_is_not_beacon(self):
        evs = self.opens([0, 5, 60, 64, 200, 210, 400])
        self.assertEqual(nw.cadence_findings(evs, 2.0), [])

    def test_too_few_or_too_fast(self):
        self.assertEqual(nw.cadence_findings(self.opens([0, 30, 60, 90, 120]), 2.0), [])
        self.assertEqual(nw.cadence_findings(self.opens([0, 4, 8, 12, 16, 20, 24]), 2.0), [])  # < 3 intervals

    def test_churn(self):
        evs = self.opens([i * 7.3 for i in range(25)], dur=1.0)
        fs = nw.cadence_findings(evs, 2.0)
        self.assertIn("netwatch.churn", [f.check for f in fs])
        evs = self.opens([i * 7.3 for i in range(10)], dur=1.0)
        self.assertNotIn("netwatch.churn", [f.check for f in nw.cadence_findings(evs, 2.0)])

    def test_loopback_initial_and_inbound_ignored(self):
        evs = self.opens([0, 30, 60, 90, 120, 150, 180], host="127.0.0.1")
        self.assertEqual(nw.cadence_findings(evs, 2.0), [])
        evs = self.opens([0, 30, 60, 90, 120, 150, 180])
        for e in evs:
            e["initial"] = True
        self.assertEqual(nw.cadence_findings(evs, 2.0), [])
        evs = []
        for i, t in enumerate([0, 30, 60, 90, 120, 150, 180]):
            evs.append(nw._ev("open", C(8080, "192.168.1.50", 40000 + i), t))
        self.assertEqual(nw.cadence_findings(evs, 2.0, {1: {("tcp", 8080)}}), [])
        self.assertEqual(len(nw.cadence_findings(evs, 2.0)), 1)


# ---------------------------------------------------------------- pcap

PAYLOAD = b"PROMPT: my secret question SECRET-PAYLOAD"


def eth_tcp(src="192.168.1.20", dst="203.0.113.7", sport=52900, dport=443, payload=PAYLOAD, v6=False):
    import ipaddress
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + payload
    if v6:
        ip = struct.pack("!IHBB", 6 << 28, len(tcp), 6, 64) + ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed
        et = 0x86DD
    else:
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0,
                         ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
        et = 0x0800
    return b"\x02" * 6 + b"\x04" * 6 + struct.pack("!H", et) + ip + tcp


def write_pcap(path, frames, dlt=1):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, dlt))
        for i, f in enumerate(frames):
            fh.write(struct.pack("<IIII", 1000 + i, 0, len(f), len(f)) + f)


def write_pcapng(path, frames, dlt=1):
    def block(t, body):
        pad = (-len(body)) % 4
        n = 12 + len(body) + pad
        return struct.pack("<II", t, n) + body + b"\0" * pad + struct.pack("<I", n)
    with open(path, "wb") as fh:
        fh.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        fh.write(block(1, struct.pack("<HHI", dlt, 0, 65535)))
        for i, f in enumerate(frames):
            ts = (1000 + i) * 1_000_000
            fh.write(block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(f), len(f)) + f))


class PcapTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)

    def p(self, n):
        return os.path.join(self.d.name, n)

    def test_strip_pcap(self):
        frames = [eth_tcp(), eth_tcp(src="203.0.113.7", dst="192.168.1.20", sport=443, dport=52900),
                  eth_tcp(src="2001:db8::1", dst="2001:db8::2", v6=True), b"\x00" * 10]
        write_pcap(self.p("raw.pcap"), frames)
        st = nw.strip_payload(self.p("raw.pcap"), self.p("out.pcap"))
        self.assertEqual(st, {"packets": 4, "trimmed": 3, "no_header": 1})
        data = rb(self.p("out.pcap"))
        self.assertNotIn(b"SECRET", data)
        recs = list(nw.iter_capture(self.p("out.pcap")))
        self.assertEqual(len(recs[0][4]), 14 + 20 + 20)
        self.assertEqual(recs[0][3], len(frames[0]))         # wire length kept
        self.assertEqual(len(recs[2][4]), 14 + 40 + 20)
        self.assertEqual(recs[3][4], b"")
        s = nw.summarize_pcap(self.p("out.pcap"))
        self.assertTrue(s["private"])
        self.assertEqual(s["packets"], 4)
        self.assertEqual(s["unparsed"], 1)
        f0 = [f for f in s["flows"] if f["dst"] == "203.0.113.7"][0]
        self.assertEqual((f0["proto"], f0["sport"], f0["dport"], f0["packets"]), ("tcp", 52900, 443, 1))

    def test_strip_pcapng(self):
        write_pcapng(self.p("raw.pcapng"), [eth_tcp(), eth_tcp(dport=80)])
        st = nw.strip_payload(self.p("raw.pcapng"), self.p("out.pcap"))
        self.assertEqual(st["trimmed"], 2)
        self.assertNotIn(b"SECRET", rb(self.p("out.pcap")))
        s = nw.summarize_pcap(self.p("raw.pcapng"))
        self.assertEqual({f["dport"] for f in s["flows"]}, {443, 80})
        self.assertEqual(s["seconds"], 1)

    def test_other_link_types(self):
        ip = eth_tcp()[14:]
        self.assertEqual(nw.parse_packet(nw.DLT_RAW2, ip)["dst"], "203.0.113.7")
        self.assertEqual(nw.parse_packet(nw.DLT_NULL, struct.pack("<I", 2) + ip)["dport"], 443)
        sll = b"\0" * 14 + struct.pack("!H", 0x0800) + ip
        self.assertEqual(nw.parse_packet(nw.DLT_LINUX_SLL, sll)["src"], "192.168.1.20")
        sll2 = struct.pack("!H", 0x0800) + b"\0" * 18 + ip
        self.assertEqual(nw.parse_packet(nw.DLT_LINUX_SLL2, sll2)["sport"], 52900)
        # pktap: 108-byte header, inner DLT Ethernet, pid 812 and comm "ollama"
        hdr = bytearray(108)
        struct.pack_into("<III", hdr, 0, 108, 1, 1)
        struct.pack_into("<i", hdr, 52, 812)
        hdr[56:62] = b"ollama"
        p = nw.parse_packet(nw.DLT_PKTAP, bytes(hdr) + eth_tcp())
        self.assertEqual((p["pid"], p["comm"], p["dport"], p["header_end"]), (812, "ollama", 443, 108 + 54))
        self.assertIsNone(nw.parse_packet(999, ip))

    def test_not_pcap(self):
        with open(self.p("x"), "wb") as fh:
            fh.write(b"hello world, this is not a capture")
        with self.assertRaises(ValueError):
            nw.summarize_pcap(self.p("x"))


class FakePopen:
    frames = None
    stderr = b""
    last = None

    def __init__(self, cmd, stdout=None, stderr=None):
        FakePopen.last = cmd
        out = cmd[cmd.index("-w") + 1]
        if FakePopen.frames is not None:
            write_pcap(out, FakePopen.frames)

    def terminate(self):
        pass

    def kill(self):
        pass

    def communicate(self, timeout=None):
        return b"", FakePopen.stderr


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        FakePopen.frames, FakePopen.stderr = [eth_tcp(), eth_tcp(dport=11434)], b""
        self.snap = snap_of([C(11434, laddr="127.0.0.1", state="LISTEN"), C(52900, "203.0.113.7", 443)])

    def cap(self, **kw):
        with mock.patch.object(nw, "capture_tool", lambda prefer=None: kw.pop("tool", "tcpdump")):
            return nw.capture(self.snap, duration=0.01, out_dir=self.d.name, popen=FakePopen,
                              sleep=lambda s: None, **kw)

    def test_headers_only(self):
        r = self.cap(platform="linux")
        self.assertTrue(r["ok"], r)
        self.assertEqual(os.listdir(self.d.name).__len__(), 2)   # pcap + summary, raw removed
        self.assertNotIn(b"SECRET", rb(r["pcap"]))
        s = json.loads(rb(r["summary"]))
        self.assertTrue(s["private"])
        self.assertFalse(s["payload"])
        cmd = FakePopen.last
        self.assertEqual(cmd[cmd.index("-s") + 1], str(nw.SNAPLEN_HEADERS))
        self.assertIn("(tcp port 11434) or (tcp port 52900)", cmd[-1])

    def test_payload_kept_only_when_asked(self):
        r = self.cap(platform="linux", payload=True)
        self.assertIn(b"SECRET", rb(r["pcap"]))
        self.assertEqual(FakePopen.last[FakePopen.last.index("-s") + 1], "0")

    def test_macos_pktap(self):
        self.cap(platform="darwin")
        cmd = FakePopen.last
        self.assertEqual(cmd[cmd.index("-i") + 1], "pktap,all")
        self.assertIn("-k", cmd)
        self.assertEqual(cmd[cmd.index("-Q") + 1], "pid=1")

    def test_tshark_cmd(self):
        cmd = nw.capture_command("tshark", "x.pcap", self.snap, 5, False, None, "win32")
        self.assertEqual(cmd[:2], ["tshark", "-q"])
        self.assertIn("duration:5", cmd)
        self.assertEqual(cmd[cmd.index("-F") + 1], "pcap")

    def test_permission_error(self):
        FakePopen.frames, FakePopen.stderr = None, b"tcpdump: any: You don't have permission to capture on that device\n"
        r = self.cap(platform="linux")
        self.assertFalse(r["ok"])
        self.assertIn("admin", r["error"])
        self.assertEqual(os.listdir(self.d.name), [])

    def test_no_tool(self):
        with mock.patch.object(nw, "capture_tool", lambda prefer=None: None):
            r = nw.capture(self.snap, out_dir=self.d.name)
        self.assertFalse(r["ok"])
        self.assertIn("tcpdump", r["error"])

    def test_no_sockets(self):
        with mock.patch.object(nw, "capture_tool", lambda prefer=None: "tcpdump"):
            r = nw.capture(snap_of([]), out_dir=self.d.name, platform="linux")
        self.assertIn("no sockets", r["error"])


# ---------------------------------------------------------------- CLI

class CliTests(unittest.TestCase):
    def cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = nw.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_snapshot_and_check(self):
        snap = win_snap()
        with mock.patch.object(nw, "snapshot", lambda **kw: snap), \
                mock.patch.object(nw, "os_dns_cache", lambda: None):
            rc, out, _ = self.cli(["snapshot", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(len(json.loads(out)["runners"]), 4)
            with tempfile.TemporaryDirectory() as d:
                rc, out, _ = self.cli(["check", "--json", "--timeline", os.path.join(d, "none"),
                                       "--allow", os.path.join(d, "none"), "--dns-log", os.path.join(d, "none")])
            self.assertEqual(rc, 2)
            self.assertIn("netwatch.egress", {f["check"] for f in json.loads(out)})

    def test_watch_cli(self):
        seq = iter([[C(1, "203.0.113.7", 443)], []])
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(nw, "snapshot", lambda **kw: snap_of(next(seq))), \
                mock.patch.object(nw.time, "sleep", lambda s: None):
            log = os.path.join(d, "t.jsonl")
            rc, out, err = self.cli(["watch", "--count", "2", "--interval", "0.01", "--log", log, "--json",
                                     "--allow", os.path.join(d, "x"), "--dns-log", os.path.join(d, "x"),
                                     "--no-dns-cache"])
            self.assertEqual(rc, 2)
            self.assertEqual([json.loads(l)["event"] for l in out.splitlines()], ["open", "close"])
            self.assertEqual(len(nw.read_timeline(log)), 2)

    def test_summary_cli(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.pcap")
            write_pcap(p, [eth_tcp()])
            rc, out, _ = self.cli(["summary", p])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["packets"], 1)
            rc, _, err = self.cli(["summary", os.path.join(d, "missing.pcap")])
            self.assertEqual(rc, 1)

    def test_capture_cli_without_tool(self):
        snap = win_snap()
        with mock.patch.object(nw, "snapshot", lambda **kw: snap), \
                mock.patch.object(nw, "capture_tool", lambda prefer=None: None):
            rc, _, err = self.cli(["capture", "--duration", "1"])
        self.assertEqual(rc, 1)
        self.assertIn("no packet capture tool", err)


# ---------------------------------------------------------------- live

class LiveLoopbackTests(unittest.TestCase):
    def test_own_loopback_sockets(self):
        plat = nw._platform(None)
        need = {"windows": "netstat", "macos": "lsof", "linux": None}[plat]
        if need and not nw.shutil.which(need):
            self.skipTest(f"{need} not available")
        if plat == "linux" and not os.path.isdir("/proc/self/fd"):
            self.skipTest("no /proc")
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        cli = socket.create_connection(("127.0.0.1", port))
        acc, _ = srv.accept()
        try:
            s = nw.snapshot(pids=[os.getpid()], with_bytes=False)
            mine = [c for c in s.conns if c.pid == os.getpid()]
            self.assertTrue(any(c.kind == "listen" and c.lport == port for c in mine), mine)
            self.assertTrue(any(c.state == "ESTABLISHED" and c.rport == port for c in mine), mine)
            self.assertTrue(any(c.state == "ESTABLISHED" and c.lport == port for c in mine), mine)
            fs = nw.findings_from(s)
            self.assertFalse([f for f in fs if f.check in ("netwatch.egress", "netwatch.listen")
                              and str(port) in f.message])
        finally:
            for x in (acc, cli, srv):
                x.close()


if __name__ == "__main__":
    unittest.main()
