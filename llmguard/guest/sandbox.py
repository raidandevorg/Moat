"""
Category: library module + launcher (Keep, guest: drops every privilege before a program starts).

Purpose: The inner wall of the Keep. Turns the current process into an ordinary user with no capabilities, no way to
gain any, small limits and the system call filter from bpf.py, then runs a program in its place. The model runner and
the start-up probes both go through it, so what the probes prove holds for the runner.

Where it fits: agent.py starts `python3 -I -B -m moatguest.sandbox -- PROGRAM ARGS`. The outer wall is the VM itself.

Main entry points: enter(filter_bytes); command(argv) -> list: the wrapped command line; main(argv).

Reads/writes: reads FILTER_PATH. Changes only its own process.

Rules and invariants: Linux, x86-64, started as root. Every step raises on failure and the program is then not
started: a half-applied sandbox never runs anything. Order matters: capabilities out of the bounding set while still
root, then groups and user, then no_new_privs, then the filter last.

Tests: tests/test_keepguest.py checks the order of the steps with a fake libc, and the command line. Not tested: a
real kernel. probes.py checks the result inside the VM at every start.

Gotchas: RLIMIT_NPROC counts threads for the whole user. Core dumps are off because they would hold the prompt. The
kernel clears the parent-death signal when the user changes, so that step comes after setresuid.
"""
from __future__ import annotations

import ctypes
import os
import sys

FILTER_PATH = "/usr/lib/moat/runner.bpf"
SCRATCH = "/scratch"
UID = GID = 10001
ENV = {"PATH": "/usr/bin:/bin", "HOME": SCRATCH, "TMPDIR": SCRATCH, "LANG": "C.UTF-8",
       "http_proxy": "http://127.0.0.1:3128", "https_proxy": "http://127.0.0.1:3128"}
PR_SET_PDEATHSIG, PR_SET_SECCOMP, PR_CAPBSET_DROP, PR_SET_NO_NEW_PRIVS, PR_CAP_AMBIENT = 1, 22, 24, 38, 47
PR_CAP_AMBIENT_CLEAR_ALL, SECCOMP_MODE_FILTER = 4, 2
SIGKILL = 9


class _Fprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def _prctl(libc, what: str, *args: int) -> None:
    if libc.prctl(*[ctypes.c_ulong(a) for a in args + (0,) * (5 - len(args))]) != 0:
        raise OSError(ctypes.get_errno(), f"sandbox step failed: {what}")


def last_cap(path: str = "/proc/sys/kernel/cap_last_cap") -> int:
    with open(path) as fh:
        return int(fh.read())


def _limits() -> None:
    import resource as r
    for kind, value in ((r.RLIMIT_CORE, 0), (r.RLIMIT_NPROC, 512), (r.RLIMIT_NOFILE, 1024)):
        r.setrlimit(kind, (value, value))


def enter(filter_bytes: bytes, libc=None, osmod=os, caps: int | None = None, limits=_limits) -> None:
    """Apply every restriction to this process. Raises if any step fails; the caller must then stop."""
    if not filter_bytes or len(filter_bytes) % 8:
        raise ValueError("the system call filter is missing or damaged")
    libc = libc or ctypes.CDLL(None, use_errno=True)
    limits()
    for cap in range((last_cap() if caps is None else caps) + 1):
        _prctl(libc, f"drop capability {cap}", PR_CAPBSET_DROP, cap)
    _prctl(libc, "clear ambient capabilities", PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL)
    osmod.setgroups([])
    osmod.setresgid(GID, GID, GID)
    osmod.setresuid(UID, UID, UID)
    osmod.umask(0o077)
    _prctl(libc, "die with the agent", PR_SET_PDEATHSIG, SIGKILL)
    _prctl(libc, "no new privileges", PR_SET_NO_NEW_PRIVS, 1)
    buf = ctypes.create_string_buffer(filter_bytes, len(filter_bytes))
    prog = _Fprog(len(filter_bytes) // 8, ctypes.cast(buf, ctypes.c_void_p))
    _prctl(libc, "system call filter", PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.addressof(prog))


def command(argv: list[str]) -> list[str]:
    return ["/usr/bin/python3", "-I", "-B", "-m", "moatguest.sandbox", "--", *argv]


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] != ["--"] or len(argv) < 2 or not argv[1].startswith("/"):
        print("usage: sandbox -- /full/path/program [args]", file=sys.stderr)
        return 2
    if os.uname().machine != "x86_64":
        raise SystemExit("sandbox: x86-64 only")
    with open(FILTER_PATH, "rb") as fh:
        data = fh.read()
    os.chdir(SCRATCH)
    enter(data)
    os.execve(argv[1], argv[1:], dict(ENV))


if __name__ == "__main__":
    sys.exit(main())
