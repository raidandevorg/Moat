"""
Category: service (Keep, guest: the first process of the sealed VM).

Purpose: Sets up the VM after the initramfs hands over, connects the few permitted channels to the host, runs the
escape probes when the host asks, and starts the model runner only after they all failed to get out. There is no
login, no shell and no package manager in the VM: this program is all there is besides llama-server.

Where it fits: deploy/hyperv/init execs `python3 -I -B -m moatguest.agent` as process 1. llmguard/keep.py on the host
is the only client. Uses probes.py and sandbox.py as child processes.

Main entry points: main(); Control.handle(request) -> reply; PORT_* (also used by the host side); RUNNER_FLAGS
(build-image.sh checks them against the llama-server it built); boot_mounts().

Channels, all Hyper-V sockets; the VM has no network adapter:
- PORT_CONTROL host -> VM: one JSON line each way. Ops: hello, selftest, start, status, poweroff.
- PORT_MODEL   host -> VM: raw bytes to llama-server on 127.0.0.1:8080.
- PORT_DNS     VM -> host: each lookup made to 127.0.0.1:53, to Moat's logging resolver. Never forwarded.
- PORT_EGRESS  VM -> host: anything sent to the proxy address 127.0.0.1:3128, to Moat's egress log, which refuses it.

Reads/writes: mounts /proc, /sys, /dev, /scratch (memory, size limit, thrown away with the VM) and the model DVD at
/model, read-only. Writes nothing that outlives the VM.

Rules and invariants:
- start is refused until a selftest on this boot came back with every probe blocked, and works once per boot.
- Only connections from the host are served; the runner cannot open such sockets anyway (bpf.py).
- The host must stay in touch: after WATCHDOG seconds without a request the VM powers itself off.
- Values from the host are checked again here, and the runner's command line is a fixed list, never a shell string.
- Runner output goes back to the host as data from an untrusted program.

Tests: tests/test_keepguest.py runs Control and the relays over loopback sockets with fake probes and a fake runner.
Not tested: boot, mounts and real Hyper-V sockets, which need the VM.

Gotchas: process 1 must never exit, or the kernel panics; main() powers off instead. Port numbers become part of the
service ids registered on the host (deploy/hyperv/setup-keep.ps1), so changing one means running the setup again.
"""
from __future__ import annotations

import collections
import ctypes
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request

from . import probes, sandbox, source_hash

PORT_CONTROL, PORT_MODEL, PORT_DNS, PORT_EGRESS = 0x4D4F4101, 0x4D4F4102, 0x4D4F4103, 0x4D4F4104
RUNNER, RUNNER_PORT, MODEL_FILE = "/usr/bin/llama-server", 8080, "/model/model.gguf"
RUNNER_FLAGS = ("--model", "--alias", "--host", "--port", "--ctx-size", "--threads", "--jinja", "--no-webui")
MODEL_LABEL = b"MOATMODEL"
SCRATCH_SIZE = "256m"
WATCHDOG = 120.0
MAX_LINE = 64 * 1024
MAX_DNS = 512
ALIAS_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")


# ---------------------------------------------------------------- byte relays

def pump(src, dst) -> None:
    try:
        while data := src.recv(65536):
            dst.sendall(data)
    except OSError:
        pass
    for s, how in ((dst, socket.SHUT_WR), (src, socket.SHUT_RD)):
        try:
            s.shutdown(how)
        except OSError:
            pass


def splice(a, b) -> None:
    """Copy both ways until both sides are done, then close both."""
    t = threading.Thread(target=pump, args=(b, a), daemon=True)
    t.start()
    pump(a, b)
    t.join()
    a.close()
    b.close()


def read_exact(s, n: int) -> bytes:
    out = b""
    while len(out) < n:
        piece = s.recv(n - len(out))
        if not piece:
            raise ConnectionError("closed early")
        out += piece
    return out


def read_line(s) -> bytes:
    out = b""
    while not out.endswith(b"\n"):
        piece = s.recv(4096)
        if not piece:
            break
        out += piece
        if len(out) > MAX_LINE:
            raise ValueError("request too long")
    return out


def serve(listener, handler) -> threading.Thread:
    """Accept forever in the background, one thread per connection. A failing connection never stops the service."""
    def one(conn, addr):
        try:
            handler(conn, addr)
        except Exception as exc:  # noqa: BLE001
            print(f"agent: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        finally:
            conn.close()

    def loop():
        while True:
            try:
                conn, addr = listener.accept()
            except OSError:
                if listener.fileno() < 0:
                    return
                time.sleep(0.1)
                continue
            threading.Thread(target=one, args=(conn, addr), daemon=True).start()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return t


def dns_relay(sock, connect_host) -> threading.Thread:
    """UDP lookups on 127.0.0.1:53 -> one length-prefixed exchange each with the host's resolver."""
    def one(packet, client):
        try:
            with connect_host(PORT_DNS) as up:
                up.settimeout(5)
                up.sendall(struct.pack("!H", len(packet)) + packet)
                sock.sendto(read_exact(up, struct.unpack("!H", read_exact(up, 2))[0]), client)
        except (OSError, struct.error):
            pass                            # no answer: the lookup times out, which is also a failure to resolve

    def loop():
        while True:
            try:
                packet, client = sock.recvfrom(4096)
            except OSError:
                if sock.fileno() < 0:
                    return
                continue
            if len(packet) <= MAX_DNS:
                threading.Thread(target=one, args=(packet, client), daemon=True).start()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return t


# ---------------------------------------------------------------- control channel

def run_probes(level: str, nonce: str, full: bool) -> dict:
    """One probe run in its own process: in the runner's sandbox, or as root for level "vm"."""
    argv = ["/usr/bin/python3", "-I", "-B", "-m", "moatguest.probes", level, nonce] + (["full"] if full else [])
    if level == "sandbox":
        argv = sandbox.command(argv)
    res = subprocess.run(argv, capture_output=True, text=True, timeout=240, env=dict(sandbox.ENV))
    if res.returncode != 0:
        raise RuntimeError(f"the {level} probes did not run: {res.stderr.strip()[-300:]}")
    return json.loads(res.stdout)


def all_blocked(level: str, full: bool, result: dict) -> bool:
    return all((result.get(n) or {}).get("state") == "blocked" for n in probes.names(level, full))


def runner_argv(alias, ctx, threads) -> list[str]:
    if not isinstance(alias, str) or not ALIAS_RE.fullmatch(alias):
        raise ValueError("bad model name")
    for label, value, low, high in (("context size", ctx, 256, 1 << 20), ("thread count", threads, 1, 256)):
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f"bad {label}")
    return [RUNNER, "--model", MODEL_FILE, "--alias", alias, "--host", "127.0.0.1", "--port", str(RUNNER_PORT),
            "--ctx-size", str(ctx), "--threads", str(threads), "--jinja", "--no-webui"]


class Control:
    def __init__(self, run=run_probes, spawn=subprocess.Popen, healthy=None, poweroff=None, clock=time.monotonic):
        self.run, self.spawn, self.clock = run, spawn, clock
        self.healthy, self.poweroff = healthy or runner_healthy, poweroff or power_off
        self.sealed = False
        self.proc = None
        self.log: collections.deque = collections.deque(maxlen=60)
        self.lock = threading.Lock()
        self.busy = 0
        self.last = clock()

    def handle(self, req: dict) -> dict:
        op = req.get("op")
        fn = {"hello": self.hello, "selftest": self.selftest, "start": self.start, "status": self.status,
              "poweroff": self.off}.get(op if isinstance(op, str) else "")
        if fn is None:
            return {"ok": False, "error": "unknown request"}
        with self.lock:
            self.busy += 1
        try:
            return {"ok": True, **fn(req)}
        except Exception as exc:  # noqa: BLE001 - the host needs the reason, and the agent must go on
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:600]}
        finally:
            with self.lock:
                self.busy -= 1
                self.last = self.clock()

    def hello(self, req) -> dict:
        return {"source": source_hash(), "model": os.path.exists(MODEL_FILE)}

    def selftest(self, req) -> dict:
        nonce, full = str(req.get("nonce")), req.get("full") is True
        if self.proc is not None:
            raise RuntimeError("the model is already running; the test must come first")
        self.sealed = False
        out = {level: self.run(level, nonce, full) for level in ("sandbox", "vm")}
        self.sealed = all(all_blocked(level, full, out[level]) for level in out)
        return {"nonce": nonce, "results": out}

    def start(self, req) -> dict:
        argv = runner_argv(req.get("alias"), req.get("ctx"), req.get("threads"))
        with self.lock:
            if not self.sealed:
                raise RuntimeError("refused: the self-test has not passed on this boot")
            if self.proc is not None:
                raise RuntimeError("refused: already started once on this boot")
            self.proc = self.spawn(sandbox.command(argv), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, env=dict(sandbox.ENV))
        threading.Thread(target=self._drain, daemon=True).start()
        return {}

    def _drain(self) -> None:
        while chunk := self.proc.stdout.readline(500):
            self.log.append(chunk.decode("utf-8", "replace").rstrip())

    def status(self, req) -> dict:
        if self.proc is None:
            state = "idle"
        elif self.proc.poll() is not None:
            state = "exited"
        else:
            state = "ready" if self.healthy() else "loading"
        return {"state": state, "log": list(self.log)[-15:] if state == "exited" else []}

    def off(self, req) -> dict:
        threading.Timer(0.5, self.poweroff).start()
        return {}

    def overdue(self) -> bool:
        with self.lock:
            return not self.busy and self.clock() - self.last > WATCHDOG

    def connection(self, conn, addr) -> None:
        if addr[0] != probes.HOST_CID:
            return
        conn.settimeout(30)
        try:
            req = json.loads(read_line(conn))
            reply = self.handle(req if isinstance(req, dict) else {})
        except ValueError as exc:
            reply = {"ok": False, "error": f"bad request: {exc}"[:200]}
        conn.settimeout(30)
        conn.sendall(json.dumps(reply).encode() + b"\n")


def runner_healthy() -> bool:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{RUNNER_PORT}/health", timeout=3) as resp:
            return resp.status == 200
    except OSError:
        return False


# ---------------------------------------------------------------- VM set-up (Linux only)

MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8


def _mount(src: str, path: str, kind: str, flags: int, data: str = "") -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(src.encode(), path.encode(), kind.encode(), ctypes.c_ulong(flags), data.encode() or None) != 0:
        raise OSError(ctypes.get_errno(), f"cannot mount {path}")


def model_device(folder: str = "/sys/block", dev: str = "/dev") -> str | None:
    """The DVD drive whose volume label says it holds the model."""
    for name in sorted(n for n in os.listdir(folder) if n.startswith("sr")):
        try:
            with open(f"{dev}/{name}", "rb") as fh:
                fh.seek(16 * 2048)
                head = fh.read(2048)
        except OSError:
            continue
        if head[1:6] == b"CD001" and head[40:72].rstrip() == MODEL_LABEL:
            return f"{dev}/{name}"
    return None


def boot_mounts(mount=_mount, find=model_device) -> None:
    quiet = MS_NOSUID | MS_NODEV | MS_NOEXEC
    mount("proc", "/proc", "proc", quiet, "hidepid=2")
    mount("sysfs", "/sys", "sysfs", quiet | MS_RDONLY)
    mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, "mode=0755")
    mount("tmpfs", "/scratch", "tmpfs", quiet,
          f"size={SCRATCH_SIZE},mode=0700,uid={sandbox.UID},gid={sandbox.GID}")
    device = find()
    if device:
        mount(device, "/model", "iso9660", quiet | MS_RDONLY)


def loopback_up() -> None:
    import fcntl
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", b"lo", 0x1 | 0x40))      # SIOCSIFFLAGS, IFF_UP | IFF_RUNNING


def power_off() -> None:
    ctypes.CDLL(None).reboot(0x4321FEDC)


def host_connect(port: int):
    s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    try:
        s.settimeout(10)
        s.connect((probes.HOST_CID, port))
        s.settimeout(None)
        return s
    except OSError:
        s.close()
        raise


def host_listen(port: int):
    s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    s.bind((socket.VMADDR_CID_ANY, port))
    s.listen(32)
    return s


def to_runner(conn, addr) -> None:
    if addr[0] == probes.HOST_CID:
        splice(conn, socket.create_connection(("127.0.0.1", RUNNER_PORT), 5))


def to_egress_log(conn, addr) -> None:
    splice(conn, host_connect(PORT_EGRESS))


def start_services(control: Control) -> None:
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 53))
    dns_relay(udp, host_connect)
    serve(socket.create_server(("127.0.0.1", 3128)), to_egress_log)
    serve(host_listen(PORT_MODEL), to_runner)
    serve(host_listen(PORT_CONTROL), control.connection)    # last: once it answers, the rest is up


def main() -> None:
    try:
        boot_mounts()
        loopback_up()
        with open("/proc/sys/kernel/modules_disabled", "w") as fh:
            fh.write("1")
        control = Control()
        start_services(control)
        while not control.overdue():
            time.sleep(2)
        print("agent: the host went silent, switching off", flush=True)
    except BaseException as exc:  # noqa: BLE001 - process 1 may not die: say why, then switch off
        print(f"agent: {type(exc).__name__}: {exc}", flush=True)
        time.sleep(5)
    power_off()


if __name__ == "__main__":
    main()
