"""
Category: file-format writer (Keep, host).

Purpose: Writes one big file (a model) into a DVD image, so a VM can be given a model on a disk that Hyper-V itself
keeps read-only. Needs no admin rights, no mounting and no extra tool. Hashes the model while copying it.

Where it fits: keep.py calls write_iso() before each `moat run`; inside the VM, guest/agent.py finds the disc by its
label and mounts it. The system disc is a different one, made by deploy/hyperv/build-image.sh.

Main entry points: write_iso(src, dst, name, label) -> sha256 of the model; image_size(size) -> bytes needed.

Reads/writes: reads src, creates dst (must not exist). A failed write leaves no file behind.

Rules and invariants: plain ISO 9660 level 3, one folder, one file. A file over 4 GiB is stored as several parts of
the same name, which Linux and libarchive join again. dst only counts as good when the returned hash is the expected
one; the caller must compare.

Tests: tests/test_keeprun.py reads the images back with its own parser, and with Windows' tar.exe (libarchive) when
there is one. Not tested: Linux's own driver, or a real file over 4 GiB (the tests lower the part size instead).

Gotchas: Linux shows ISO names in lower case. Every number is stored twice, low byte first and high byte first.
"""
from __future__ import annotations

import hashlib
import os
import re
import struct

SECTOR = 2048
MAX_PART = (1 << 32) - SECTOR       # the size field has 32 bits and every part but the last must fill its sectors
_DATA_START = 21
_MAX_PARTS = 40                     # what fits in one sector of folder entries: about 160 GiB


def _both16(n: int) -> bytes:
    return struct.pack("<H", n) + struct.pack(">H", n)


def _both32(n: int) -> bytes:
    return struct.pack("<I", n) + struct.pack(">I", n)


def _entry(name: bytes, sector: int, size: int, flags: int) -> bytes:
    body = (b"\0" + _both32(sector) + _both32(size) + b"\x7e\x01\x01\0\0\0\0" + bytes([flags]) + b"\0\0"
            + _both16(1) + bytes([len(name)]) + name)
    if len(name) % 2 == 0:
        body += b"\0"
    return bytes([len(body) + 1]) + body


def _parts(size: int, max_part: int) -> list[int]:
    out = []
    while size > max_part:
        out.append(max_part)
        size -= max_part
    return out + [size]


def image_size(size: int) -> int:
    return (_DATA_START + -(-size // SECTOR)) * SECTOR


def write_iso(src: str, dst: str, name: str = "MODEL.GGUF", label: str = "MOATMODEL",
              max_part: int = MAX_PART) -> str:
    if not re.fullmatch(r"[A-Z0-9_]{1,8}\.[A-Z0-9_]{1,4}", name) or not re.fullmatch(r"[A-Z0-9_]{1,32}", label):
        raise ValueError("names on the disc may only use A-Z, 0-9 and _")
    if max_part % SECTOR or max_part > MAX_PART:
        raise ValueError("bad part size")
    size = os.path.getsize(src)
    parts = _parts(size, max_part)
    if not size or len(parts) > _MAX_PARTS:
        raise ValueError("the model file is empty or too large for one disc")

    total = image_size(size) // SECTOR
    folder = _entry(b"\0", 20, SECTOR, 2) + _entry(b"\1", 20, SECTOR, 2)
    sector = _DATA_START
    for i, part in enumerate(parts):
        folder += _entry(name.encode() + b";1", sector, part, 0 if i == len(parts) - 1 else 0x80)
        sector += -(-part // SECTOR)

    date = b"0" * 16 + b"\0"
    pvd = (b"\x01CD001\x01\0" + b" " * 32 + label.encode().ljust(32) + b"\0" * 8 + _both32(total) + b"\0" * 32
           + _both16(1) + _both16(1) + _both16(SECTOR) + _both32(10) + struct.pack("<I", 18) + b"\0" * 4
           + struct.pack(">I", 19) + b"\0" * 4 + _entry(b"\0", 20, SECTOR, 2) + b" " * 128 * 4 + b" " * 37 * 3
           + date * 4 + b"\x01\0")
    head = (b"\0" * 16 * SECTOR + pvd.ljust(SECTOR, b"\0") + b"\xffCD001\x01".ljust(SECTOR, b"\0")
            + (b"\x01\0" + struct.pack("<I", 20) + struct.pack("<H", 1) + b"\0\0").ljust(SECTOR, b"\0")
            + (b"\x01\0" + struct.pack(">I", 20) + struct.pack(">H", 1) + b"\0\0").ljust(SECTOR, b"\0")
            + folder.ljust(SECTOR, b"\0"))

    digest, copied = hashlib.sha256(), 0
    with open(src, "rb") as fin, open(dst, "xb") as out:
        try:
            out.write(head)
            while chunk := fin.read(1 << 22):
                digest.update(chunk)
                copied += len(chunk)
                out.write(chunk)
            if copied != size:
                raise OSError("the model file changed size while it was being copied")
            out.write(b"\0" * (-size % SECTOR))
        except BaseException:
            out.close()
            os.unlink(dst)
            raise
    return digest.hexdigest()
