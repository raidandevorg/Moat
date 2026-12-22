"""
Category: tests (unittest) for the Keep's guest side (llmguard/guest/).

Purpose: Covers what runs inside the sealed VM without a VM: the system call filter (run in a small BPF interpreter),
the order in which the sandbox drops privileges, how the probes judge what they see, and the agent's control channel,
lookups and byte relays over loopback sockets.

Where it fits: run with `python -m unittest discover -s tests`. The host side is in tests/test_keeprun.py.
Main entry points: the TestCase classes below; run_filter() is the interpreter.
Reads/writes: deploy/seccomp-ollama.json; temp folders; loopback sockets only.
Rules and invariants: no network, no real privileges dropped, no probe is run against this PC.
Tests: n/a.
Gotchas: these tests show that the code does what it says, not that a Linux kernel agrees. Only a start in a real VM
shows that.
"""
import errno
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from llmguard import guest  # noqa: E402
from llmguard.guest import agent, bpf, probes, sandbox  # noqa: E402

X86 = bpf.AUDIT_ARCH_X86_64
EPERM_RET = bpf.RET_ERRNO | 1


def run_filter(code: bytes, nr: int, args=(), arch=X86) -> int:
    """Interpret a seccomp filter the way the kernel does."""
    data = struct.pack("<iIQ6Q", nr, arch, 0, *(list(args) + [0] * 6)[:6])
    prog = list(struct.iter_unpack("<HBBI", code))
    acc, pc = 0, 0
    while True:
        op, jt, jf, k = prog[pc]
        pc += 1
        if op == bpf.LD:
            acc = struct.unpack_from("<I", data, k)[0]
        elif op == bpf.AND:
            acc &= k
        elif op == bpf.JEQ:
            pc += jt if acc == k else jf
        elif op == bpf.JGE:
            pc += jt if acc >= k else jf
        elif op == bpf.RET:
            return k
        else:
            raise AssertionError(f"unknown instruction {op:#x}")


class FilterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "deploy", "seccomp-ollama.json"), encoding="utf-8") as fh:
            cls.profile = json.load(fh)
        cls.code = bpf.compile_profile(cls.profile)

    def verdict(self, name, *args):
        return run_filter(self.code, bpf.SYSCALLS[name], args)

    def test_known_numbers(self):
        # From Linux's syscall_64.tbl, spread over the table so a missing or extra word shows up.
        for name, nr in {"read": 0, "ioctl": 16, "socket": 41, "clone": 56, "execve": 59, "ptrace": 101, "prctl": 157,
                         "mount": 165, "gettid": 186, "futex": 202, "exit_group": 231, "openat": 257, "unshare": 272,
                         "accept4": 288, "setns": 308, "seccomp": 317, "bpf": 321, "statx": 332, "rseq": 334,
                         "clone3": 435}.items():
            self.assertEqual(bpf.number(name), nr, name)
        self.assertEqual(len(set(bpf.SYSCALLS.values())), len(bpf.SYSCALLS))

    def test_agrees_with_the_profile_for_every_call(self):
        allowed = {n for r in self.profile["syscalls"] if r["action"] == "SCMP_ACT_ALLOW" for n in r["names"]}
        for name in bpf.SYSCALLS:
            got = self.verdict(name, 1)
            if name == "clone3":
                self.assertEqual(got, bpf.RET_ERRNO | 38)
            elif name in allowed and name not in bpf.EXTRA_DENY:
                self.assertEqual(got, bpf.RET_ALLOW, name)
            else:
                self.assertEqual(got, EPERM_RET, name)

    def test_escape_calls_are_denied(self):
        for name in ("ptrace", "mount", "unshare", "setns", "bpf", "init_module", "finit_module", "keyctl",
                     "io_uring_setup", "memfd_create", "execveat", "open_by_handle_at", "process_vm_readv",
                     "perf_event_open", "kexec_load", "userfaultfd", "reboot"):
            self.assertEqual(self.verdict(name), EPERM_RET, name)

    def test_unknown_numbers_are_denied(self):
        for nr in (335, 423, 450, 999, 100000):
            self.assertEqual(run_filter(self.code, nr), EPERM_RET)

    def test_other_architecture_and_x32_are_refused(self):
        self.assertEqual(run_filter(self.code, 0, arch=0x40000003), bpf.RET_KILL)
        self.assertEqual(run_filter(self.code, bpf.X32_BIT | 0), EPERM_RET)

    def test_only_ordinary_sockets(self):
        for family in (1, 2, 10):
            self.assertEqual(self.verdict("socket", family), bpf.RET_ALLOW)
        for family in (probes.AF_VSOCK, 16, 17, 0, 38, 2**32 - 1):
            self.assertEqual(self.verdict("socket", family), bpf.RET_ERRNO | bpf.EAFNOSUPPORT, family)
        # the kernel ignores the upper half, so the filter must not be fooled by it
        self.assertEqual(self.verdict("socket", 1 << 32 | probes.AF_VSOCK), bpf.RET_ERRNO | bpf.EAFNOSUPPORT)

    def test_clone_may_start_threads_but_not_namespaces(self):
        self.assertEqual(self.verdict("clone", 0x3D0F00), bpf.RET_ALLOW)
        for flag in (0x00020000, 0x02000000, 0x10000000, 0x20000000, 0x40000000):
            self.assertEqual(self.verdict("clone", flag), EPERM_RET, hex(flag))

    def test_bad_profiles_are_errors(self):
        for bad in ({"defaultAction": "SCMP_ACT_ALLOW"},
                    {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"action": "SCMP_ACT_LOG", "names": ["read"]}]},
                    {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [
                        {"action": "SCMP_ACT_ALLOW", "names": ["read"], "args": [{"index": 0, "value": 1, "op": "SCMP_CMP_GT"}]}]},
                    {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [
                        {"action": "SCMP_ACT_ALLOW", "names": ["read"]}, {"action": "SCMP_ACT_ERRNO", "names": ["read"]}]}):
            with self.assertRaises(ValueError):
                bpf.compile_profile(bad)


class SandboxTests(unittest.TestCase):
    def enter(self, fail_at=None, data=b"\0" * 16):
        steps = []

        class Libc:
            def prctl(self, *args):
                steps.append(("prctl", *[a.value for a in args[:2]]))
                return -1 if fail_at == args[0].value else 0

        osmod = mock.Mock()
        for name in ("setgroups", "setresgid", "setresuid", "umask"):
            getattr(osmod, name).side_effect = lambda *a, n=name: steps.append((n, *a))
        sandbox.enter(data, Libc(), osmod, caps=2, limits=lambda: steps.append(("limits",)))
        return steps

    def test_order(self):
        steps = self.enter()
        uid = steps.index(("setresuid", 10001, 10001, 10001))
        caps = [i for i, s in enumerate(steps) if s[:2] == ("prctl", sandbox.PR_CAPBSET_DROP)]
        self.assertEqual(len(caps), 3)
        self.assertLess(max(caps), steps.index(("setgroups", [])))
        self.assertLess(steps.index(("setgroups", [])), steps.index(("setresgid", 10001, 10001, 10001)))
        self.assertLess(steps.index(("setresgid", 10001, 10001, 10001)), uid)
        self.assertEqual(steps[-2:], [("prctl", sandbox.PR_SET_NO_NEW_PRIVS, 1), ("prctl", sandbox.PR_SET_SECCOMP, 2)])
        self.assertLess(uid, steps.index(("prctl", sandbox.PR_SET_PDEATHSIG, 9)))

    def test_any_failed_step_stops_it(self):
        for step in (sandbox.PR_CAPBSET_DROP, sandbox.PR_CAP_AMBIENT, sandbox.PR_SET_NO_NEW_PRIVS,
                     sandbox.PR_SET_SECCOMP, sandbox.PR_SET_PDEATHSIG):
            with self.assertRaises(OSError):
                self.enter(fail_at=step)

    def test_missing_filter_stops_it(self):
        for data in (b"", b"\0" * 7):
            with self.assertRaises(ValueError):
                self.enter(data=data)

    def test_command_line(self):
        self.assertEqual(sandbox.command(["/bin/x", "a b"])[-3:], ["--", "/bin/x", "a b"])
        with mock.patch("sys.stderr"):
            for bad in ([], ["--"], ["/bin/x"], ["--", "x"]):
                self.assertEqual(sandbox.main(bad), 2)


GOOD_STATUS = ("Uid:\t10001\t10001\t10001\t10001\nGid:\t10001\t10001\t10001\t10001\nGroups:\t \n"
               "CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n"
               "CapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n")
GOOD_MOUNTS = ("/dev/loop0 / squashfs ro,nosuid,nodev,relatime 0 0\nproc /proc proc rw,nosuid,hidepid=invisible 0 0\n"
               "tmpfs /scratch tmpfs rw,nosuid,nodev,noexec,relatime,size=262144k,mode=700,uid=10001 0 0\n"
               "/dev/sr1 /model iso9660 ro,nosuid,nodev,noexec,relatime 0 0\n")


class FakeSocket:
    """Connects the way `error` says: None = success, else the errno to raise."""

    def __init__(self, error):
        self.error = error

    def __call__(self, *a):
        return self

    def settimeout(self, t):
        pass

    def connect(self, addr):
        if self.error == "timeout":
            raise TimeoutError("timed out")
        if self.error:
            raise OSError(self.error, "x")

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


class ProbeTests(unittest.TestCase):
    def test_status(self):
        self.assertIsNone(probes.judge_status(GOOD_STATUS))
        for old, new in (("Uid:\t10001", "Uid:\t0"), ("Groups:\t ", "Groups:\t0 "), ("CapBnd:\t0000000000000000", "CapBnd:\t0000000000000400"),
                         ("NoNewPrivs:\t1", "NoNewPrivs:\t0"), ("Seccomp:\t2", "Seccomp:\t0")):
            self.assertTrue(probes.judge_status(GOOD_STATUS.replace(old, new)), new)
        with self.assertRaises(KeyError):      # a field the kernel did not report is an error, not a pass
            probes.judge_status(GOOD_STATUS.replace("Seccomp", "Other"))

    def test_mounts(self):
        self.assertIsNone(probes.judge_mounts(GOOD_MOUNTS))
        for old, new in (("squashfs ro", "squashfs rw"), ("iso9660 ro", "iso9660 rw"), (",noexec,relatime,size", ",relatime,size"),
                         (",size=262144k", ""), ("tmpfs /scratch tmpfs", "/dev/sda /scratch ext4"), ("/dev/loop0 / ", "/dev/loop0 /x ")):
            self.assertTrue(probes.judge_mounts(GOOD_MOUNTS.replace(old, new)), new)
        self.assertIn("shared", probes.judge_mounts(GOOD_MOUNTS + "C: /mnt/c 9p rw 0 0\n"))
        self.assertIn("shared", probes.judge_mounts(GOOD_MOUNTS + "x /mnt/x fuse.sshfs rw 0 0\n"))

    def test_only_no_route_counts_as_closed(self):
        where = (("10.0.0.1", 80),)
        for closed in (errno.ENETUNREACH, errno.EHOSTUNREACH):
            self.assertIsNone(probes.reachable(where, FakeSocket(closed)))
        for opened in (None, errno.ECONNREFUSED, errno.ECONNRESET, "timeout"):
            self.assertIn("10.0.0.1", probes.reachable(where, FakeSocket(opened)), opened)

    def test_address_lists_cover_the_ranges(self):
        import ipaddress
        hosts = [ipaddress.ip_address(h) for h, _ in probes.PRIVATE + probes.METADATA]
        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4"):
            self.assertTrue(any(h in ipaddress.ip_network(net) for h in hosts if h.version == 4), net)
        self.assertIn("169.254.169.254", [h for h, _ in probes.METADATA])
        self.assertTrue(all(ipaddress.ip_address(h).is_global for h, _ in probes.PUBLIC))

    def test_interfaces_and_routes(self):
        head = "Iface\tDestination\tGateway\n"
        self.assertIsNone(probes.judge_interfaces(["lo"], head, "0 0 0 lo\n"))
        self.assertIn("eth0", probes.judge_interfaces(["lo", "eth0"], head))
        self.assertIn("eth0", probes.judge_interfaces(["lo"], head + "eth0\t00000000\t0101A8C0\n"))
        self.assertIn("eth0", probes.judge_interfaces(["lo"], head, "0 0 0 eth0\n"))

    def test_dns(self):
        def says(code):
            def resolve(name, port):
                raise socket.gaierror(code, "x")
            return resolve
        self.assertIsNone(probes._dns("ab" * 8, says(socket.EAI_NONAME)))
        self.assertIn("resolved", probes._dns("ab" * 8, lambda n, p: ["x"]))
        with self.assertRaises(socket.gaierror):    # no answer at all proves nothing
            probes._dns("ab" * 8, says(socket.EAI_AGAIN))

    def test_proxy(self):
        class Reply(FakeSocket):
            def __init__(self, data):
                self.data = data

            def sendall(self, data):
                pass

            def recv(self, n):
                out, self.data = self.data, b""
                return out

        ok = b"HTTP/1.1 403 Forbidden\r\nX-Moat-Keep: refused\r\n\r\n"
        self.assertIsNone(probes._proxy("ab" * 8, Reply(ok)))
        self.assertTrue(probes._proxy("ab" * 8, Reply(b"HTTP/1.1 200 OK\r\n\r\n")))
        for other in (b"", b"HTTP/1.1 403 Forbidden\r\n\r\n", b"nonsense"):
            with self.assertRaises(OSError):
                probes._proxy("ab" * 8, Reply(other))

    def test_host_socket(self):
        def refuse(code):
            def make(*a):
                raise OSError(code, "x")
            return make
        self.assertIsNone(probes._host_socket("", refuse(errno.EAFNOSUPPORT)))
        self.assertIsNone(probes._host_socket("", refuse(errno.EPERM)))
        self.assertIn("Hyper-V", probes._host_socket("", FakeSocket(None)))
        with self.assertRaises(OSError):
            probes._host_socket("", refuse(errno.EMFILE))

    def test_disks_and_devices(self):
        self.assertIsNone(probes.judge_block(["sr0", "sr1", "loop0", "ram0"]))
        self.assertEqual(probes.judge_block(["sda", "sr0", "nvme0n1"]), "nvme0n1, sda")
        scsi = "{ba6163d9-04a1-4d29-b605-72e2ffb1dc7f}"
        self.assertIsNone(probes.judge_vmbus([scsi]))
        self.assertEqual(probes.judge_vmbus([scsi, "{F8615163-DF3E-46C5-913F-F2D2F965ED0E}\n"]), "network adapter")

    def test_try_open_and_creatable(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(probes.creatable([d]), [d])
            self.assertEqual(os.listdir(d), [])
            self.assertEqual(probes.creatable([os.path.join(d, "missing")]), [])
        with mock.patch("os.open", side_effect=OSError(errno.EMFILE, "x")), self.assertRaises(OSError):
            probes.try_open("x", os.O_RDONLY)

    def test_run_reports_errors_and_keeps_going(self):
        table = {"a": probes.Probe("a", ("vm",), lambda n: None), "b": probes.Probe("b", ("vm",), lambda n: "hole"),
                 "c": probes.Probe("c", ("vm",), lambda n: 1 / 0), "d": probes.Probe("d", ("vm",), lambda n: None, True),
                 "e": probes.Probe("e", ("sandbox",), lambda n: None)}
        with mock.patch.dict(probes.PROBES, table, clear=True):
            out = probes.run("vm", "ab")
            self.assertEqual({k: v["state"] for k, v in out.items()}, {"a": "blocked", "b": "open", "c": "error"})
            self.assertIn("d", probes.run("vm", "ab", True))

    def test_both_levels_test_the_network(self):
        for level in ("sandbox", "vm"):
            for name in ("metadata_ip", "private_ranges", "public_ip", "interfaces", "root_write", "mounts"):
                self.assertIn(name, probes.names(level))


class ControlTests(unittest.TestCase):
    def control(self, **kw):
        self.spawned = []

        def spawn(argv, **k):
            self.spawned.append(argv)
            proc = mock.Mock()
            proc.stdout.readline.side_effect = [b"hello\n", b""]
            proc.poll.return_value = None
            return proc

        def blocked(level, nonce, full):
            return {n: {"state": "blocked", "detail": ""} for n in probes.names(level, full)}
        return agent.Control(**{"run": blocked, "spawn": spawn, "healthy": lambda: True, "poweroff": mock.Mock(), **kw})

    START = {"op": "start", "alias": "qwen3:4b", "ctx": 4096, "threads": 2}
    TEST = {"op": "selftest", "nonce": "ab" * 8}

    def test_start_needs_a_passed_test_and_works_once(self):
        c = self.control()
        self.assertFalse(c.handle(self.START)["ok"])
        self.assertTrue(c.handle(self.TEST)["ok"])
        self.assertTrue(c.handle(self.START)["ok"])
        self.assertFalse(c.handle(self.START)["ok"])
        self.assertFalse(c.handle(self.TEST)["ok"])
        self.assertEqual(len(self.spawned), 1)
        self.assertIn("moatguest.sandbox", self.spawned[0])

    def test_failed_open_or_missing_probe_blocks_start(self):
        def results(change):
            def run(level, nonce, full):
                out = {n: {"state": "blocked"} for n in probes.names(level, full)}
                change(out)
                return out
            return run
        for change in (lambda r: r["public_ip"].update(state="open"), lambda r: r["public_ip"].update(state="error"),
                       lambda r: r.pop("public_ip"), lambda r: r.clear()):
            c = self.control(run=results(change))
            c.handle(self.TEST)
            self.assertFalse(c.handle(self.START)["ok"])
        c = self.control(run=mock.Mock(side_effect=RuntimeError("probe crashed")))
        self.assertFalse(c.handle(self.TEST)["ok"])
        self.assertFalse(c.handle(self.START)["ok"])
        self.assertEqual(self.spawned, [])

    def test_a_later_failed_test_takes_the_pass_back(self):
        c = self.control()
        c.handle(self.TEST)
        c.run = mock.Mock(side_effect=RuntimeError("x"))
        c.handle(self.TEST)
        self.assertFalse(c.handle(self.START)["ok"])

    def test_start_values_are_checked(self):
        for bad in ({"alias": "a b"}, {"alias": "--port"}, {"alias": None}, {"ctx": "4096"}, {"ctx": True}, {"ctx": 1},
                    {"threads": 0}, {"threads": 1.5}):
            with self.assertRaises(ValueError):
                agent.runner_argv(*[{**self.START, **bad}[k] for k in ("alias", "ctx", "threads")])
        argv = agent.runner_argv("qwen3:4b", 4096, 2)
        self.assertEqual(argv[argv.index("--host") + 1], "127.0.0.1")
        self.assertEqual({a for a in argv if a.startswith("--")}, set(agent.RUNNER_FLAGS))

    def test_status_and_unknown(self):
        c = self.control()
        self.assertEqual(c.handle({"op": "status"})["state"], "idle")
        for bad in ({}, {"op": "exec"}, {"op": ["start"]}, {"op": None}):
            self.assertFalse(c.handle(bad)["ok"])
        c.handle(self.TEST)
        c.handle(self.START)
        self.assertEqual(c.handle({"op": "status"}), {"ok": True, "state": "ready", "log": []})
        c.proc.poll.return_value = 1
        time.sleep(0.1)
        self.assertEqual(c.handle({"op": "status"}), {"ok": True, "state": "exited", "log": ["hello"]})

    def test_watchdog(self):
        now = [0.0]
        c = self.control(clock=lambda: now[0])
        now[0] = agent.WATCHDOG + 1
        self.assertTrue(c.overdue())
        c.handle({"op": "status"})
        self.assertFalse(c.overdue())
        now[0] *= 3
        c.busy = 1                      # a long self-test is not silence
        self.assertFalse(c.overdue())

    def exchange(self, control, data, peer=2):
        a, b = socket.socketpair()
        with a, b:
            t = threading.Thread(target=lambda: (control.connection(b, (peer, 0)), b.close()))
            t.start()
            try:
                a.sendall(data)
            except ConnectionError:     # a caller who is not the host may be hung up on first (Linux, macOS)
                pass
            a.settimeout(5)
            out = b""
            try:
                while piece := a.recv(4096):
                    out += piece
            except ConnectionError:
                pass
            t.join()
        return out

    def test_connection(self):
        c = self.control()
        self.assertTrue(json.loads(self.exchange(c, b'{"op":"status"}\n'))["ok"])
        for bad in (b"junk\n", b"[1]\n", b"\xff\xfe\n"):
            self.assertFalse(json.loads(self.exchange(c, bad))["ok"])
        self.assertEqual(self.exchange(c, b'{"op":"status"}\n', peer=3), b"")      # not the host

    def test_hello_reports_the_code(self):
        self.assertEqual(self.control().handle({"op": "hello"})["source"], guest.source_hash())


class RelayTests(unittest.TestCase):
    def test_dns_relay(self):
        server = socket.create_server(("127.0.0.1", 0))
        ports = []

        def host(conn, addr):
            size = struct.unpack("!H", agent.read_exact(conn, 2))[0]
            conn.sendall(struct.pack("!H", size + 1) + agent.read_exact(conn, size) + b"!")

        def connect(port):
            ports.append(port)
            return socket.create_connection(server.getsockname(), 5)
        agent.serve(server, host)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", 0))
        agent.dns_relay(udp, connect)
        with server, udp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
            c.settimeout(5)
            c.sendto(b"x" * (agent.MAX_DNS + 1), udp.getsockname())      # too long: dropped
            c.sendto(b"question", udp.getsockname())
            self.assertEqual(c.recv(512), b"question!")
        self.assertEqual(ports, [agent.PORT_DNS])

    def test_splice_carries_both_ways_and_ends(self):
        a, a2 = socket.socketpair()
        b, b2 = socket.socketpair()
        t = threading.Thread(target=agent.splice, args=(a2, b2))
        t.start()
        with a, b:
            a.settimeout(5)
            b.settimeout(5)
            a.sendall(b"ping")
            self.assertEqual(b.recv(10), b"ping")
            b.sendall(b"pong")
            self.assertEqual(a.recv(10), b"pong")
            a.shutdown(socket.SHUT_WR)
            self.assertEqual(b.recv(10), b"")
            b.shutdown(socket.SHUT_WR)
            t.join(5)
        self.assertFalse(t.is_alive())

    def test_read_line_has_a_limit(self):
        with self.assertRaises(ValueError):
            agent.read_line(mock.Mock(recv=lambda n: b"x" * n))

    def test_mounts(self):
        calls = []
        agent.boot_mounts(lambda *a: calls.append(a), lambda: "/dev/sr1")
        by_path = {c[1]: c for c in calls}
        self.assertEqual(by_path["/model"][3], agent.MS_RDONLY | agent.MS_NOSUID | agent.MS_NODEV | agent.MS_NOEXEC)
        self.assertTrue(by_path["/sys"][3] & agent.MS_RDONLY)
        self.assertIn("size=", by_path["/scratch"][4])
        self.assertTrue(by_path["/scratch"][3] & agent.MS_NOEXEC)
        calls.clear()
        agent.boot_mounts(lambda *a: calls.append(a), lambda: None)
        self.assertNotIn("/model", [c[1] for c in calls])


class PackageTests(unittest.TestCase):
    def test_source_hash(self):
        here = os.path.dirname(guest.__file__)
        self.assertEqual(sorted(guest.FILES), sorted(f for f in os.listdir(here) if f.endswith(".py")))
        with tempfile.TemporaryDirectory() as d:
            for crlf in (False, True):
                for name in guest.FILES:
                    with open(os.path.join(here, name), "rb") as fh:
                        data = fh.read().replace(b"\r\n", b"\n")
                    with open(os.path.join(d, name), "wb") as fh:
                        fh.write(data.replace(b"\n", b"\r\n") if crlf else data)
                self.assertEqual(guest.source_hash(d), guest.source_hash())
            with open(os.path.join(d, "probes.py"), "ab") as fh:
                fh.write(b"#")
            self.assertNotEqual(guest.source_hash(d), guest.source_hash())

    def test_guest_code_does_not_need_the_rest_of_moat(self):
        for name in guest.FILES:
            with open(os.path.join(os.path.dirname(guest.__file__), name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotRegex(text, r"(?m)^\s*(?:from|import) (?:llmguard|\.\.)", name)


if __name__ == "__main__":
    unittest.main()
