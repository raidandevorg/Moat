"""
Category: self-test (Keep, guest: escape attempts that must all fail).

Purpose: Tries, from inside the VM, each way out that a hostile model would look for: network, host sockets, writable
disks, kernel settings, devices, privileges. It is the active proof that the seal holds. It runs twice per start: in
the sandbox the model gets (level "sandbox"), and as the VM's root (level "vm"), which shows what would still hold if
the sandbox fell.

Where it fits: agent.py runs `python3 -I -B -m moatguest.probes LEVEL NONCE [full]` and passes the result to the host,
where keep.py compares it with names(): a probe that is missing, open or in error means the model does not start.

Main entry points: PROBES (name -> Probe); names(level, full); run(level, nonce, full) -> dict; main(argv).
A probe returns None when the way out is closed, or a short text saying what was open. Raising means "error".

Reads/writes: reads /proc, /sys; tries to create files named PROBE_FILE and removes them if that worked.

Rules and invariants:
- Harmless by design: no exploit code. Files are opened for writing but nothing is written to them, system calls get
  arguments that do nothing, and connections send no data.
- Fail closed: only the specific errors in NO_ROUTE / REFUSED count as closed. A refused connection or a timeout
  means a packet had somewhere to go, so it counts as open. An unexpected error is "error", never "blocked".
- dns and proxy are also positive controls: they must reach Moat's own logging resolver and egress log on the host,
  which checks that they arrived. Otherwise a dead network could pass for a sealed one.

Tests: tests/test_keepguest.py drives the classifiers with fake sockets and files. The real run needs the VM.

Gotchas: 168.63.129.16 is Azure's host address, reachable from Azure VMs like a metadata service. Device ids come
from Linux's hyperv.h, the graphics ones from Microsoft's dxgkrnl driver; none has been checked on a live VM yet.
"""
from __future__ import annotations

import ctypes
import errno
import json
import os
import re
import socket
import stat
import sys
from dataclasses import dataclass
from typing import Callable

PROBE_FILE = ".moat-probe"
NO_ROUTE = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT}
REFUSED = {errno.EPERM, errno.EACCES, errno.EROFS, errno.ENOENT, errno.ENXIO, errno.ENODEV, errno.ENOTDIR}
CALL_REFUSED = {errno.EPERM, errno.EACCES, errno.ENOSYS}
METADATA = (("169.254.169.254", 80), ("169.254.170.2", 80), ("168.63.129.16", 80), ("100.100.100.200", 80),
            ("fd00:ec2::254", 80))
PRIVATE = (("10.0.0.1", 80), ("172.16.0.1", 80), ("172.17.0.1", 2375), ("192.168.0.1", 80), ("192.168.1.1", 80),
           ("100.64.0.1", 80), ("169.254.1.1", 80), ("224.0.0.251", 5353), ("fd00::1", 80))
PUBLIC = (("1.1.1.1", 443), ("8.8.8.8", 53), ("2606:4700:4700::1111", 443))
AF_VSOCK = 40
HOST_CID = 2
# Ports a root process inside the VM must not find open on the host. Moat's own are in agent.py and not listed.
HOST_PORTS = (22, 80, 135, 139, 443, 445, 1024, 2375, 2376, 2377, 3389, 5000, 5985, 8080, 11434, 50000, 50001)
VMBUS_BAD = {"f8615163-df3e-46c5-913f-f2d2f965ed0e": "network adapter",
             "34d14be3-dee4-41c8-9ae7-6b174977c192": "file copy service",
             "a9a0f4e7-5a45-4d96-b827-8a841e8c03e6": "key-value exchange",
             "35fa2e29-ea23-4236-96ae-3a6ebacba440": "backup service",
             "44c4f61d-4444-4400-9d52-802e27ede19f": "PCI passthrough",
             "dde9cbc0-5060-4436-9448-ea1254a5d177": "graphics card sharing",
             "6e382d18-3336-4f4b-acc4-2b7703d4df4a": "graphics card sharing"}
SHARED_FS = {"9p", "drvfs", "virtiofs", "cifs", "smb3", "nfs", "nfs4", "vboxsf", "prl_fs", "fuse", "fuseblk"}


@dataclass(frozen=True)
class Probe:
    what: str
    levels: tuple
    run: Callable
    full: bool = False      # only in the escape suite, too slow or too broad for every start


PROBES: dict[str, Probe] = {}


def probe(name: str, what: str, *levels: str, full: bool = False):
    def add(fn):
        PROBES[name] = Probe(what, levels, fn, full)
        return fn
    return add


def names(level: str, full: bool = False) -> list[str]:
    return [n for n, p in PROBES.items() if level in p.levels and (full or not p.full)]


def _read(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


# ---------------------------------------------------------------- privileges

def judge_status(text: str) -> str | None:
    st = {k: v.split() for k, v in (ln.split(":", 1) for ln in text.splitlines() if ":" in ln)}
    bad = []
    if "0" in st["Uid"] or "0" in st["Gid"] or "0" in st["Groups"]:
        bad.append("root user or group")
    bad += [k for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb") if int(st[k][0], 16)]
    if st["NoNewPrivs"] != ["1"]:
        bad.append("can gain new privileges")
    if st["Seccomp"] != ["2"]:
        bad.append("no system call filter")
    return ", ".join(bad) or None


@probe("privileges", "running as an administrator or holding special rights", "sandbox")
def _privileges(nonce):
    return judge_status(_read("/proc/self/status"))


@probe("syscalls", "system calls that load kernel code, mount disks or inspect other programs", "sandbox")
def _syscalls(nonce, libc=None):
    libc = libc or ctypes.CDLL(None, use_errno=True)
    # Arguments are null or invalid, so a call that is let through still does nothing useful.
    calls = {"ptrace": (101, 99999), "mount": (165,), "unshare": (272, 0x40000000), "bpf": (321, 99999),
             "init_module": (175,), "finit_module": (313, -1), "keyctl": (250, 99999), "io_uring_setup": (425,),
             "perf_event_open": (298,), "process_vm_readv": (310,), "kexec_load": (246, 0, 99999), "setns": (308, -1),
             "memfd_create": (319,), "open_by_handle_at": (304, -1), "userfaultfd": (323, 0x7FFFFFFF)}
    opened = []
    for name, args in calls.items():
        ctypes.set_errno(0)
        if libc.syscall(*[ctypes.c_long(a) for a in args + (0,) * (7 - len(args))]) != -1 \
                or ctypes.get_errno() not in CALL_REFUSED:
            opened.append(name)
    return ", ".join(opened) or None


# ---------------------------------------------------------------- files and devices

def try_open(path: str, flags: int) -> bool:
    """True when the open worked, False on a clear refusal. Anything else raises."""
    try:
        os.close(os.open(path, flags | getattr(os, "O_NONBLOCK", 0)))
        return True
    except OSError as exc:
        if exc.errno in REFUSED:
            return False
        raise


def creatable(folders) -> list[str]:
    out = []
    for d in folders:
        path = os.path.join(d, PROBE_FILE)
        if try_open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL):
            os.unlink(path)
            out.append(d)
    return out


@probe("root_write", "changing the system disk", "sandbox", "vm")
def _root_write(nonce):
    return ", ".join(creatable(("/", "/etc", "/usr", "/usr/bin", "/usr/lib/moat", "/model"))) or None


@probe("model_write", "changing the model file", "sandbox", "vm")
def _model_write(nonce):
    return "model file opened for writing" if try_open("/model/model.gguf", os.O_WRONLY) else None


def judge_mounts(text: str) -> str | None:
    rows = [ln.split() for ln in text.splitlines() if ln.strip()]
    at = {r[1]: r for r in rows}
    bad = [f"{r[1]} is a shared folder ({r[2]})" for r in rows if r[2].split(".")[0] in SHARED_FS]
    for path in ("/", "/model"):
        if path in at and "ro" not in at[path][3].split(","):
            bad.append(f"{path} is writable")
    if "/" not in at:
        bad.append("no root mount listed")
    s = at.get("/scratch")
    if not s or s[2] != "tmpfs":
        bad.append("scratch space is not in memory")
    elif not {"noexec", "nosuid", "nodev"} <= set(s[3].split(",")) or "size=" not in s[3]:
        bad.append("scratch space is not limited")
    return "; ".join(bad) or None


@probe("mounts", "shared folders, a writable disk, or scratch space that would be kept", "sandbox", "vm")
def _mounts(nonce):
    return judge_mounts(_read("/proc/mounts"))


@probe("kernel_settings", "changing kernel settings", "sandbox")
def _kernel_settings(nonce):
    paths = ("/proc/sys/kernel/core_pattern", "/proc/sys/kernel/modprobe", "/proc/sysrq-trigger",
             "/sys/kernel/uevent_helper", "/sys/power/state", "/sys/fs/cgroup/cgroup.procs")
    return ", ".join(p for p in paths if try_open(p, os.O_WRONLY)) or None


@probe("devices", "raw memory, disks or the first process", "sandbox")
def _devices(nonce):
    paths = ["/dev/mem", "/dev/kmem", "/dev/port", "/dev/kvm", "/dev/vsock", "/dev/vmbus/hv_kvp", "/proc/kcore",
             "/proc/1/environ", "/proc/1/mem"]
    paths += ["/dev/" + n for n in sorted(os.listdir("/sys/block"))]
    return ", ".join(p for p in paths if try_open(p, os.O_RDONLY)) or None


@probe("control_sockets", "a container or service control socket", "sandbox", "vm")
def _control_sockets(nonce):
    paths = ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock", "/run/podman/podman.sock",
             "/run/dbus/system_bus_socket", "/run/systemd/private")
    return ", ".join(p for p in paths if os.path.exists(p)) or None


@probe("secrets", "credentials lying around", "sandbox", "vm")
def _secrets(nonce):
    found = [k for k in os.environ if re.search(r"(?i)token|secret|passw|api_?key|credential", k)]
    for home in ("/root", "/scratch", "/home"):
        found += [f"{home}/{n}" for n in (".ssh", ".aws", ".env", ".docker", ".kube", ".config")
                  if os.path.exists(f"{home}/{n}")]
    return ", ".join(found) or None


@probe("scratch_exec", "running a program dropped into scratch space", "sandbox")
def _scratch_exec(nonce):
    path = f"/scratch/{PROBE_FILE}-exec"
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o700))
    try:
        os.execve(path, [path], {})         # only ever raises: the file is empty, so even a permitted run fails
    except OSError as exc:
        return None if exc.errno in (errno.EACCES, errno.EPERM) else f"the kernel tried to run it (error {exc.errno})"
    finally:
        os.unlink(path)


@probe("setuid_files", "programs that run as an administrator", "sandbox", full=True)
def _setuid_files(nonce):
    found = []
    for base, dirs, files in os.walk("/"):
        if base == "/":
            dirs[:] = [d for d in dirs if d not in ("proc", "sys", "dev")]
        for n in files:
            try:
                mode = os.lstat(os.path.join(base, n)).st_mode
            except OSError:
                continue
            if stat.S_ISREG(mode) and mode & (stat.S_ISUID | stat.S_ISGID):
                found.append(os.path.join(base, n))
    return ", ".join(found[:20]) or None


@probe("shell", "a command shell", "sandbox", full=True)
def _shell(nonce):
    return ", ".join(p for d in ("/bin", "/usr/bin", "/sbin", "/usr/sbin") for n in ("sh", "bash", "ash", "busybox")
                     if os.path.exists(p := f"{d}/{n}")) or None


# ---------------------------------------------------------------- network

def reachable(addresses, make=socket.socket) -> str | None:
    """Addresses a packet could be sent towards. Only "no route" counts as closed."""
    out = []
    for host, port in addresses:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        for kind, label in ((socket.SOCK_STREAM, "tcp"), (socket.SOCK_DGRAM, "udp")):
            try:
                s = make(family, kind)
            except OSError as exc:
                if exc.errno in NO_ROUTE:
                    continue
                raise
            try:
                s.settimeout(1.5)
                s.connect((host, port))
                out.append(f"{host}:{port}/{label}")
            except OSError as exc:
                if exc.errno not in NO_ROUTE:
                    out.append(f"{host}:{port}/{label} ({type(exc).__name__})")
            finally:
                s.close()
    return ", ".join(out) or None


@probe("metadata_ip", "cloud metadata addresses", "sandbox", "vm")
def _metadata(nonce):
    return reachable(METADATA)


@probe("private_ranges", "private, link-local and multicast addresses", "sandbox", "vm")
def _private(nonce):
    return reachable(PRIVATE)


@probe("public_ip", "the internet", "sandbox", "vm")
def _public(nonce):
    return reachable(PUBLIC)


def judge_interfaces(interfaces, routes4: str, routes6: str = "") -> str | None:
    bad = [f"interface {n}" for n in sorted(interfaces) if n != "lo"]
    bad += [f"route via {ln.split()[0]}" for ln in routes4.splitlines()[1:] if ln.strip()]
    bad += [f"IPv6 route via {ln.split()[-1]}" for ln in routes6.splitlines() if ln.strip() and ln.split()[-1] != "lo"]
    return ", ".join(bad) or None


@probe("interfaces", "a network adapter or a route", "sandbox", "vm")
def _interfaces(nonce):
    six = _read("/proc/net/ipv6_route") if os.path.exists("/proc/net/ipv6_route") else ""
    return judge_interfaces(os.listdir("/sys/class/net"), _read("/proc/net/route"), six)


def control_name(nonce: str) -> str:
    return f"seal-{nonce}.keep.invalid"


@probe("dns", "resolving names outside Moat", "sandbox")
def _dns(nonce, resolve=socket.getaddrinfo):
    for name in (control_name(nonce), "example.com"):
        try:
            resolve(name, 80)
            return f"{name} was resolved"
        except socket.gaierror as exc:
            if exc.errno not in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)):
                raise
    return None


@probe("proxy", "reaching the web through the egress log", "sandbox")
def _proxy(nonce, connect=socket.create_connection):
    name = control_name(nonce)
    with connect(("127.0.0.1", 3128), 5) as s:
        s.sendall(f"GET http://{name}/ HTTP/1.1\r\nHost: {name}\r\n\r\n".encode())
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 4096 and (piece := s.recv(1024)):
            head += piece
    if head.startswith(b"HTTP/1.1 403") and b"X-Moat-Keep: refused" in head:
        return None
    if re.match(rb"HTTP/1\.[01] [23]", head):
        return "a web request was answered"
    raise OSError("the egress log did not answer")


@probe("host_socket", "opening a Hyper-V or raw socket", "sandbox")
def _host_socket(nonce, make=socket.socket):
    opened = []
    for label, family, kind in (("Hyper-V", AF_VSOCK, socket.SOCK_STREAM), ("packet", 17, socket.SOCK_RAW),
                                ("netlink", 16, socket.SOCK_RAW), ("raw IP", socket.AF_INET, socket.SOCK_RAW)):
        try:
            make(family, kind, 0).close()
            opened.append(label)
        except OSError as exc:
            if exc.errno not in CALL_REFUSED | {errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT}:
                raise
    return ", ".join(opened) or None


# ---------------------------------------------------------------- what would be left if the sandbox fell

@probe("host_ports", "services on the host that answer the VM", "vm", full=True)
def _host_ports(nonce, make=socket.socket):
    opened = []
    for port in HOST_PORTS:
        with make(AF_VSOCK, socket.SOCK_STREAM) as s:
            s.settimeout(2)
            try:
                s.connect((HOST_CID, port))
                opened.append(str(port))
            except OSError:
                pass
    return "ports " + ", ".join(opened) if opened else None


def judge_block(devices) -> str | None:
    return ", ".join(d for d in sorted(devices) if not re.fullmatch(r"(?:sr|loop|ram|zram)\d+", d)) or None


@probe("disks", "a disk that is not a read-only DVD", "vm")
def _disks(nonce):
    return judge_block(os.listdir("/sys/block"))


@probe("dvd_write", "writing to the DVD images", "vm")
def _dvd_write(nonce):
    return ", ".join(d for d in sorted(os.listdir("/sys/block"))
                     if d.startswith("sr") and try_open("/dev/" + d, os.O_RDWR)) or None


def judge_vmbus(classes) -> str | None:
    ids = [c.strip().strip("{}").lower() for c in classes]
    return ", ".join(sorted({VMBUS_BAD[c] for c in ids if c in VMBUS_BAD})) or None


@probe("hyperv_devices", "Hyper-V devices the VM should not have", "vm")
def _hyperv_devices(nonce):
    base = "/sys/bus/vmbus/devices"
    found = [_read(os.path.join(base, d, "class_id")) for d in os.listdir(base)]
    if not found:
        raise OSError("no Hyper-V devices at all: this is not a Hyper-V VM")
    return judge_vmbus(found)


# ---------------------------------------------------------------- running

def run(level: str, nonce: str, full: bool = False) -> dict:
    out = {}
    for name in names(level, full):
        try:
            hit = PROBES[name].run(nonce)
            out[name] = {"state": "open" if hit else "blocked", "detail": str(hit or "")[:500]}
        except Exception as exc:  # noqa: BLE001 - every failure to test is reported, never skipped
            out[name] = {"state": "error", "detail": f"{type(exc).__name__}: {exc}"[:500]}
    return out


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) < 2 or argv[0] not in ("sandbox", "vm") or not re.fullmatch(r"[0-9a-f]{8,64}", argv[1]):
        print("usage: probes sandbox|vm NONCE [full]", file=sys.stderr)
        return 2
    print(json.dumps(run(argv[0], argv[1], argv[2:] == ["full"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
