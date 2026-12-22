"""
Category: package marker (Keep, code that runs inside the sealed VM).

Purpose: Holds the modules that deploy/hyperv/build-image.sh copies into the VM image, where the package is called
`moatguest`: bpf.py (system call filter), sandbox.py (drops every privilege), probes.py (escape attempts that must
fail) and agent.py (the VM's first process).

Where it fits: the host side (llmguard/keep.py) imports probes.py for the list of checks it expects, and hashes this
folder with source_hash() so an image built from older guest code is refused.

Main entry points: FILES; source_hash(folder=None) -> str.
Reads/writes: source_hash reads the files next to this one.
Rules and invariants: standard library only, relative imports only, and nothing here may import from llmguard: that
package does not exist inside the VM. Every module must import on Windows, so the tests can run there.
Tests: tests/test_keepguest.py.
Gotchas: line endings are normalised before hashing, because a Windows checkout may use CRLF.
"""
from __future__ import annotations

import hashlib
import os

FILES = ("__init__.py", "agent.py", "bpf.py", "probes.py", "sandbox.py")


def source_hash(folder: str | None = None) -> str:
    folder = folder or os.path.dirname(os.path.abspath(__file__))
    h = hashlib.sha256()
    for name in FILES:
        with open(os.path.join(folder, name), "rb") as fh:
            data = fh.read().replace(b"\r\n", b"\n")
        h.update(f"{name}\0{len(data)}\0".encode() + data)
    return h.hexdigest()
