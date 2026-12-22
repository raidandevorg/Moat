"""
Category: pure helper (Keep, guest: system call filter compiler).

Purpose: Turns the project's seccomp allowlist (deploy/seccomp-ollama.json, Docker format) into the binary filter the
Linux kernel loads, so the process that runs a model in the Keep gets the same default-deny list as the container
tier without needing Docker or libseccomp in the VM. It then tightens the list for the VM (EXTRA_DENY, SOCKET_FAMILIES).

Where it fits: deploy/hyperv/build-image.sh runs it once while building the image; sandbox.py loads the result.

Main entry points:
- compile_profile(profile: dict) -> bytes: the filter as packed struct sock_filter entries.
- number(name) -> int | None: x86-64 system call number.
- main(argv): `python -m moatguest.bpf PROFILE.json OUT.bpf`.

Reads/writes: main reads the profile and writes the filter. Nothing else.

Rules and invariants:
- x86-64 only. Any other architecture, and the x32 numbering, is refused first: otherwise the same call could be
  made under another number.
- Default is the profile's error, never allow. Names this table does not know are 32-bit-only calls and are skipped
  (skipping can only deny more).
- socket() is allowed for unix, IPv4 and IPv6 only. Hyper-V sockets (AF_VSOCK) are the one way out of the VM, so the
  model's process must not be able to open one.
- Only the argument test the profile uses (SCMP_CMP_MASKED_EQ) is supported; another one is an error, not ignored.

Tests: tests/test_keepguest.py runs the compiled filter in a small interpreter. Not tested: loading it in a kernel.

Gotchas: seccomp sees arguments as 64-bit values but BPF loads 32 bits at a time, low half first on x86-64.
"""
from __future__ import annotations

import json
import struct
import sys

# In number order, 0 to 334.
_TABLE = """read write open close stat fstat lstat poll lseek mmap mprotect munmap brk rt_sigaction rt_sigprocmask
rt_sigreturn ioctl pread64 pwrite64 readv writev access pipe select sched_yield mremap msync mincore madvise shmget
shmat shmctl dup dup2 pause nanosleep getitimer alarm setitimer getpid sendfile socket connect accept sendto recvfrom
sendmsg recvmsg shutdown bind listen getsockname getpeername socketpair setsockopt getsockopt clone fork vfork execve
exit wait4 kill uname semget semop semctl shmdt msgget msgsnd msgrcv msgctl fcntl flock fsync fdatasync truncate
ftruncate getdents getcwd chdir fchdir rename mkdir rmdir creat link unlink symlink readlink chmod fchmod chown fchown
lchown umask gettimeofday getrlimit getrusage sysinfo times ptrace getuid syslog getgid setuid setgid geteuid getegid
setpgid getppid getpgrp setsid setreuid setregid getgroups setgroups setresuid getresuid setresgid getresgid getpgid
setfsuid setfsgid getsid capget capset rt_sigpending rt_sigtimedwait rt_sigqueueinfo rt_sigsuspend sigaltstack utime
mknod uselib personality ustat statfs fstatfs sysfs getpriority setpriority sched_setparam sched_getparam
sched_setscheduler sched_getscheduler sched_get_priority_max sched_get_priority_min sched_rr_get_interval mlock munlock
mlockall munlockall vhangup modify_ldt pivot_root _sysctl prctl arch_prctl adjtimex setrlimit chroot sync acct
settimeofday mount umount2 swapon swapoff reboot sethostname setdomainname iopl ioperm create_module init_module
delete_module get_kernel_syms query_module quotactl nfsservctl getpmsg putpmsg afs_syscall tuxcall security gettid
readahead setxattr lsetxattr fsetxattr getxattr lgetxattr fgetxattr listxattr llistxattr flistxattr removexattr
lremovexattr fremovexattr tkill time futex sched_setaffinity sched_getaffinity set_thread_area io_setup io_destroy
io_getevents io_submit io_cancel get_thread_area lookup_dcookie epoll_create epoll_ctl_old epoll_wait_old
remap_file_pages getdents64 set_tid_address restart_syscall semtimedop fadvise64 timer_create timer_settime
timer_gettime timer_getoverrun timer_delete clock_settime clock_gettime clock_getres clock_nanosleep exit_group
epoll_wait epoll_ctl tgkill utimes vserver mbind set_mempolicy get_mempolicy mq_open mq_unlink mq_timedsend
mq_timedreceive mq_notify mq_getsetattr kexec_load waitid add_key request_key keyctl ioprio_set ioprio_get inotify_init
inotify_add_watch inotify_rm_watch migrate_pages openat mkdirat mknodat fchownat futimesat newfstatat unlinkat renameat
linkat symlinkat readlinkat fchmodat faccessat pselect6 ppoll unshare set_robust_list get_robust_list splice tee
sync_file_range vmsplice move_pages utimensat epoll_pwait signalfd timerfd_create eventfd fallocate timerfd_settime
timerfd_gettime accept4 signalfd4 eventfd2 epoll_create1 dup3 pipe2 inotify_init1 preadv pwritev rt_tgsigqueueinfo
perf_event_open recvmmsg fanotify_init fanotify_mark prlimit64 name_to_handle_at open_by_handle_at clock_adjtime syncfs
sendmmsg setns getcpu process_vm_readv process_vm_writev kcmp finit_module sched_setattr sched_getattr renameat2
seccomp getrandom memfd_create kexec_file_load bpf execveat userfaultfd membarrier mlock2 copy_file_range preadv2
pwritev2 pkey_mprotect pkey_alloc pkey_free statx io_pgetevents rseq""".split()
_LATE = {"pidfd_send_signal": 424, "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
         "open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433,
         "pidfd_open": 434, "clone3": 435, "close_range": 436, "openat2": 437, "pidfd_getfd": 438, "faccessat2": 439,
         "process_madvise": 440, "epoll_pwait2": 441, "futex_waitv": 449}
SYSCALLS = {name: i for i, name in enumerate(_TABLE)} | _LATE

# Allowed in the container profile, not needed in the VM: io_uring skips seccomp for the calls it makes, memfd and
# execveat run programs that are not on the read-only disk, the rest create devices or open files by handle.
EXTRA_DENY = frozenset({"io_uring_setup", "io_uring_enter", "io_uring_register", "memfd_create", "execveat", "mknod",
                        "mknodat", "name_to_handle_at"})
SOCKET_FAMILIES = (1, 2, 10)    # AF_UNIX, AF_INET, AF_INET6
EAFNOSUPPORT = 97

AUDIT_ARCH_X86_64 = 0xC000003E
X32_BIT = 0x40000000
RET_ALLOW, RET_ERRNO, RET_KILL = 0x7FFF0000, 0x00050000, 0x80000000
LD, JEQ, JGE, AND, RET = 0x20, 0x15, 0x35, 0x54, 0x06    # load a word, jump if equal / greater-equal, and, return
OFF_NR, OFF_ARCH, OFF_ARGS = 0, 4, 16
MAX_INSNS = 4096


def number(name: str) -> int | None:
    return SYSCALLS.get(name)


def _arg_test(arg: dict) -> list[tuple]:
    """Instructions that fall through when the test holds and otherwise jump to FAIL."""
    if arg.get("op") != "SCMP_CMP_MASKED_EQ":
        raise ValueError(f"unsupported argument test {arg.get('op')!r}")
    out: list[tuple] = []
    for shift, off in ((0, 0), (32, 4)):
        mask = arg["value"] >> shift & 0xFFFFFFFF
        want = arg.get("valueTwo", 0) >> shift & 0xFFFFFFFF
        if mask or want:
            out += [(LD, 0, 0, OFF_ARGS + 8 * arg["index"] + off), (AND, 0, 0, mask), (JEQ, 0, "FAIL", want)]
    return out


def compile_profile(profile: dict) -> bytes:
    if profile.get("defaultAction") != "SCMP_ACT_ERRNO":
        raise ValueError("the profile must deny by default")
    deny = RET_ERRNO | int(profile.get("defaultErrnoRet", 1))
    prog: list[tuple] = [(LD, 0, 0, OFF_ARCH), (JEQ, 1, 0, AUDIT_ARCH_X86_64), (RET, 0, 0, RET_KILL),
                         (LD, 0, 0, OFF_NR), (JGE, 0, 1, X32_BIT), (RET, 0, 0, deny)]
    done = set()
    for rule in profile.get("syscalls", []):
        action = rule.get("action")
        if action == "SCMP_ACT_ALLOW":
            ret = RET_ALLOW
        elif action == "SCMP_ACT_ERRNO":
            ret = RET_ERRNO | int(rule.get("errnoRet", 1))
        else:
            raise ValueError(f"unsupported action {action!r}")
        for name in rule["names"]:
            nr = number(name)
            if nr is None or name in EXTRA_DENY:
                continue
            if nr in done:
                raise ValueError(f"{name} is listed twice")
            done.add(nr)
            if name == "socket" and ret == RET_ALLOW:
                body: list[tuple] = [(LD, 0, 0, OFF_ARGS)]       # the kernel takes the family as a 32-bit int
                for fam in SOCKET_FAMILIES:
                    body += [(JEQ, 0, 1, fam), (RET, 0, 0, RET_ALLOW)]
                body.append((RET, 0, 0, RET_ERRNO | EAFNOSUPPORT))
            else:
                body = [i for arg in rule.get("args") or [] for i in _arg_test(arg)]
                fail = len(body) + 1        # index of the refusal, right after the success return
                body = [(c, t, fail - i - 1 if f == "FAIL" else f, k) for i, (c, t, f, k) in enumerate(body)]
                body.append((RET, 0, 0, ret))
                if fail > 1:
                    body.append((RET, 0, 0, deny))
            prog += [(JEQ, 0, len(body), nr)] + body
    prog.append((RET, 0, 0, deny))
    if len(prog) > MAX_INSNS:
        raise ValueError("the filter is too long for the kernel")
    return b"".join(struct.pack("<HBBI", *i) for i in prog)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2:
        print("usage: bpf PROFILE.json OUT.bpf", file=sys.stderr)
        return 2
    with open(argv[0], encoding="utf-8") as fh:
        data = compile_profile(json.load(fh))
    with open(argv[1], "wb") as fh:
        fh.write(data)
    print(f"{argv[1]}: {len(data) // 8} instructions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
