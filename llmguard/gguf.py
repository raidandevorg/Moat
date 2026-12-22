"""
Category: library module (file-format parser).

Purpose: Minimal, dependency-free reader for the metadata block of GGUF model files
(versions 1-3). It streams the key/value header and stops before tensor data, so a
multi-GB model costs a few MB of reads. Also has a tiny writer used by the tests to
build synthetic GGUF files. It can also work out where the tensor data should end, to find
anything attached after it (malicious GGUFs seen in November 2026 carried a Windows program there).

Where it fits: called by template_scan.py to pull tokenizer.chat_template* strings and
general.* identity fields out of models. Calls only the standard library.

Main entry points:
- read_metadata(path, keep_arrays=False) -> dict[str, object]: header KVs; big arrays are
  skipped and replaced by a Skipped placeholder, "<array type=N len=M>", unless keep_arrays. A field that
  appears twice keeps its first value; the later ones are in meta["__duplicates__"] as [(key, value)].
- tensor_table(path) -> Table(meta, tensors, data_start): [(name, dims, type, offset)] without the data.
- layout_problems(table) -> list[str]: tensors that overlap, leave a gap, share a name or sit off the alignment.
- is_gguf(path) -> bool: magic-byte check.
- data_end(path) -> int | None: the offset where the last tensor ends, from the tensor list; None when
  there are no tensors or one has a type missing from GGML_TYPES.
- tail(path, table=None) -> (extra bytes, 64 KB of them, offset) | None: bytes past data_end, from the first 1 MB block that is
  not all zeros (it reads past at most MAX_ZEROS of padding); negative extra =
  the file is cut short.
- program_kind(data) -> str: names a program or archive signature at the start of data, or "".
- write_gguf(path, kv, tensors=(), after=b""): test helper; GGUF v3, with optional zero-filled tensors
  [(name, dims, type, bytes)] and bytes attached after them.
- GGUFError: raised on malformed or hostile input.

Reads/writes: reads the model file given; write_gguf writes only where told (tests).

Rules and invariants: treat the file as hostile. Every length is bounded (MAX_STR, MAX_KEY, MAX_KV, MAX_ARRAY,
MAX_KEPT for all text together, MAX_WALK for list entries, MAX_DEPTH for lists in lists) and checked against the
bytes left in the file before anything is allocated or skipped. Nothing from the file is evaluated. Every failure
on bad input is a GGUFError, never another exception: a scan that dies has checked nothing.

Tests: tests/test_llmguard.py round-trips write_gguf -> read_metadata, and checks a
truncated file and an absurd string length both raise GGUFError; GGUFTailTests covers data_end/tail; tests/test_gate.py
covers crafted headers (lists in lists, repeated fields, lengths past the end, odd tensor lists); tests/test_bench.py
reads 300 damaged headers and a program hidden behind zeros.

Gotchas: readers disagree about a repeated field: llama.cpp refuses the file, others take the first or the last one,
so a scanner that keeps one of them can be shown a harmless template. `tokenizer.chat_templates` (plural) is a normal
list of template names, not a template. A new ggml type must be added to GGML_TYPES or the tail check is skipped for files using it.
Tool-made files may pad the last tensor up to the alignment, so a tail shorter than that is normal. GGUF v1 used 32-bit counts and lengths; v2+ use 64-bit. Arrays of strings
(tokenizer.ggml.tokens, ~150k entries) must still be walked element by element because
each string carries its own length, so skipping them is O(n) reads, not a seek.
"""
from __future__ import annotations

import os
import struct
from typing import BinaryIO, NamedTuple

MAGIC = b"GGUF"
MAX_STR = 64 * 1024 * 1024      # 64 MiB: far above any real chat template
MAX_KEY = 65_535                # the format's own limit
MAX_KV = 1_000_000
MAX_ARRAY = 50_000_000
MAX_WALK = 10_000_000           # text and nested list entries read one by one; the biggest vocabularies have about 1 million
MAX_KEPT = 256 * 1024 * 1024    # all text held in memory for one file
MAX_DEPTH = 4                   # lists inside lists; real files have none
MAX_DIMS = 4                    # ggml's own limit

T_U8, T_I8, T_U16, T_I16, T_U32, T_I32, T_F32, T_BOOL, T_STR, T_ARR, T_U64, T_I64, T_F64 = range(13)
_SCALAR = {
    T_U8: "<B", T_I8: "<b", T_U16: "<H", T_I16: "<h", T_U32: "<I", T_I32: "<i",
    T_F32: "<f", T_BOOL: "<?", T_U64: "<Q", T_I64: "<q", T_F64: "<d",
}


MAX_TENSORS = 1_000_000
TAIL_SAMPLE = 64 * 1024
MAX_ZEROS = 1 << 30            # how far tail() reads past zeros before it gives up
# ggml type id -> (elements per block, bytes per block); from llama.cpp gguf-py constants.py, 2026-12-17
GGML_TYPES = {
    0: (1, 4), 1: (1, 2), 2: (32, 18), 3: (32, 20), 6: (32, 22), 7: (32, 24), 8: (32, 34), 9: (32, 36),
    10: (256, 84), 11: (256, 110), 12: (256, 144), 13: (256, 176), 14: (256, 210), 15: (256, 292),
    16: (256, 66), 17: (256, 74), 18: (256, 98), 19: (256, 50), 20: (32, 18), 21: (256, 110),
    22: (256, 82), 23: (256, 136), 24: (1, 1), 25: (1, 2), 26: (1, 4), 27: (1, 8), 28: (1, 8),
    29: (256, 56), 30: (1, 2), 34: (256, 54), 35: (256, 66), 39: (32, 17), 40: (64, 36),
    41: (128, 18), 42: (64, 18), 43: (1, 1), 143: (128, 28),
}


class GGUFError(Exception):
    pass


class Skipped(str):
    """Stands in for a list that was not kept. A str, so it prints, but never text from the file."""


class Table(NamedTuple):
    meta: dict
    tensors: list                # [(name, dims, ggml type, offset in the data section)]
    data_start: int


def is_gguf(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == MAGIC
    except OSError:
        return False


class _Reader:
    def __init__(self, fh: BinaryIO, version: int):
        self.fh = fh
        self.wide = version >= 2
        self.size = os.fstat(fh.fileno()).st_size
        self.walked = self.kept = 0

    def skip(self, n: int) -> None:
        if n > self.size - self.fh.tell():
            raise GGUFError("a length points past the end of the file")
        self.fh.seek(n, 1)

    def skip_strings(self, n: int) -> None:
        """Walk n strings. Written for speed (a vocabulary has hundreds of thousands): the end of the file is checked once, after."""
        read, seek, size = self.fh.read, self.fh.seek, struct.Struct("<Q" if self.wide else "<I")
        width, unpack = size.size, size.unpack
        for _ in range(n):
            raw = read(width)
            if len(raw) != width:
                raise GGUFError("truncated file")
            length = unpack(raw)[0]
            if length > MAX_STR:
                raise GGUFError(f"string length {length} exceeds limit")
            seek(length, 1)
        self.skip(0)

    def take(self, n: int) -> bytes:
        b = self.fh.read(n)
        if len(b) != n:
            raise GGUFError("truncated file")
        return b

    def unpack(self, fmt: str):
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))[0]

    def count(self) -> int:
        return self.unpack("<Q" if self.wide else "<I")

    def string(self, skip: bool = False, limit: int = MAX_STR) -> str | None:
        n = self.count()
        if n > limit:
            raise GGUFError(f"string length {n} exceeds limit")
        if skip:
            self.skip(n)
            return None
        self.kept += n
        if self.kept > MAX_KEPT:
            raise GGUFError("too much text in the header")
        return self.take(n).decode("utf-8", errors="replace")

    def value(self, vtype: int, keep_arrays: bool, depth: int = 0):
        if vtype in _SCALAR:
            return self.unpack(_SCALAR[vtype])
        if vtype == T_STR:
            return self.string()
        if vtype == T_ARR:
            etype = self.unpack("<I")
            n = self.count()
            if n > MAX_ARRAY:
                raise GGUFError(f"array length {n} exceeds limit")
            if depth >= MAX_DEPTH:
                raise GGUFError("lists nested too deeply")
            if etype not in _SCALAR or keep_arrays:
                self.walked += n
                if self.walked > MAX_WALK:
                    raise GGUFError("too many list entries in the header")
            if keep_arrays:
                return [self.value(etype, True, depth + 1) for _ in range(n)]
            if etype in _SCALAR:
                self.skip(n * struct.calcsize(_SCALAR[etype]))
            elif etype == T_STR:
                self.skip_strings(n)
            else:
                for _ in range(n):
                    self.value(etype, False, depth + 1)
            return Skipped(f"<array type={etype} len={n}>")
        raise GGUFError(f"unknown value type {vtype}")


def read_metadata(path: str, keep_arrays: bool = False) -> dict[str, object]:
    with open(path, "rb") as fh:
        return _header(fh, keep_arrays)[0]


def _header(fh: BinaryIO, keep_arrays: bool) -> tuple[dict[str, object], _Reader, int]:
    """(metadata, reader standing at the tensor list, tensor count)."""
    if fh.read(4) != MAGIC:
        raise GGUFError("not a GGUF file")
    r = _Reader(fh, 3)
    version = r.unpack("<I")
    if version not in (1, 2, 3):
        raise GGUFError(f"unsupported GGUF version {version}")
    r.wide = version >= 2
    n_tensors = r.count()
    n_kv = r.count()
    if n_kv > MAX_KV:
        raise GGUFError(f"kv count {n_kv} exceeds limit")
    meta: dict[str, object] = {"__gguf_version__": version}
    for _ in range(n_kv):
        key = r.string(limit=MAX_KEY)
        value = r.value(r.unpack("<I"), keep_arrays)
        if key in meta or key.startswith("__"):     # "__" names are this reader's own
            meta.setdefault("__duplicates__", []).append((key, value))
        else:
            meta[key] = value
    return meta, r, n_tensors


def tensor_table(path: str) -> Table:
    with open(path, "rb") as fh:
        meta, r, n = _header(fh, False)
        if n > MAX_TENSORS:
            raise GGUFError(f"tensor count {n} exceeds limit")
        tensors = []
        for _ in range(n):
            name, rank = r.string(limit=MAX_KEY), r.unpack("<I")
            if rank > MAX_DIMS:
                raise GGUFError(f"tensor with {rank} dimensions")
            dims, elements = [r.count() for _ in range(rank)], 1
            for d in dims:
                elements *= d
            kind, offset = r.unpack("<I"), r.unpack("<Q")
            if elements >= 1 << 63 or offset >= 1 << 63:
                raise GGUFError("tensor size or position is impossible")
            tensors.append((name, dims, kind, offset))
        align = meta.get("general.alignment", 32)
        if not isinstance(align, int) or not 1 <= align <= 1 << 20:
            raise GGUFError(f"bad alignment {align!r}")
        return Table(meta, tensors, -(-fh.tell() // align) * align)


def _tensor_bytes(dims, kind: int) -> int | None:
    if kind not in GGML_TYPES:
        return None
    block, size = GGML_TYPES[kind]
    elements = 1
    for d in dims:
        elements *= d
    return -(-elements // block) * size


def layout_problems(table: Table) -> list[str]:
    """What is odd about where the tensors sit. Runners that follow the format lay them end to end."""
    align, out, names, spans = table.meta.get("general.alignment", 32), [], set(), []
    for name, dims, kind, offset in table.tensors:
        if name in names:
            out.append(f"two tensors are called {name[:80]!r}")
        names.add(name)
        if offset % align:
            out.append(f"tensor {name[:80]!r} does not start on the file's alignment")
        size = _tensor_bytes(dims, kind)
        if size is None:
            return out               # an unknown type: the rest cannot be measured
        if size:
            spans.append((offset, offset + size, name))
    end = 0
    for start, stop, name in sorted(spans):
        if start < end:
            out.append(f"tensor {name[:80]!r} overlaps the one before it")
        elif start - end >= align:
            out.append(f"{start - end} bytes before tensor {name[:80]!r} belong to no tensor")
        end = max(end, stop)
    return out


def data_end(path: str, table: Table | None = None) -> int | None:
    """Offset where the last tensor ends, or None when it cannot be worked out."""
    table = table or tensor_table(path)
    ends = []
    for _name, dims, kind, offset in table.tensors:
        size = _tensor_bytes(dims, kind)
        if size is None:
            return None
        ends.append(offset + size)
    return table.data_start + max(ends) if ends else None


def tail(path: str, table: Table | None = None) -> tuple[int, bytes, int] | None:
    """(bytes past the last tensor, the first of them, where they start); None when unknown."""
    end = data_end(path, table)
    if end is None:
        return None
    with open(path, "rb") as fh:
        extra = fh.seek(0, 2) - end
        if extra <= 0:
            return extra, b"", end
        fh.seek(end)
        data, skipped = fh.read(TAIL_SAMPLE), 0
        while data and skipped < MAX_ZEROS and not data.strip(b"\0"):   # something can hide behind a long run of zeros
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            data, skipped = chunk, skipped + len(chunk)
        return extra, data[:TAIL_SAMPLE] if data[:TAIL_SAMPLE].strip(b"\0") else data, end


def program_kind(data: bytes) -> str:
    data = data.lstrip(b"\0")
    for sig, name in ((b"MZ", "Windows program"), (b"\x7fELF", "Linux program"), (b"PK\x03\x04", "ZIP archive"),
                      (b"\xcf\xfa\xed\xfe", "macOS program"), (b"\xca\xfe\xba\xbe", "macOS program"),
                      (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"), (b"Rar!", "RAR archive"), (b"#!", "script")):
        if data.startswith(sig):
            return name
    return ""


def write_gguf(path: str, kv: dict[str, object], tensors=(), after: bytes = b"") -> None:
    """GGUF v3 writer for tests. Supports str, bool, int (as i64), float, list[str]. tensors =
    [(name, dims, ggml type, byte size)], written as zeros; after = bytes attached at the end."""
    def s(x: str) -> bytes:
        b = x.encode("utf-8")
        return struct.pack("<Q", len(b)) + b

    out = bytearray(MAGIC + struct.pack("<I", 3) + struct.pack("<Q", len(tensors)) + struct.pack("<Q", len(kv)))
    for k, v in kv.items():
        out += s(k)
        if isinstance(v, bool):
            out += struct.pack("<I", T_BOOL) + struct.pack("<?", v)
        elif isinstance(v, int):
            out += struct.pack("<I", T_I64) + struct.pack("<q", v)
        elif isinstance(v, float):
            out += struct.pack("<I", T_F64) + struct.pack("<d", v)
        elif isinstance(v, str):
            out += struct.pack("<I", T_STR) + s(v)
        elif isinstance(v, list):
            out += struct.pack("<I", T_ARR) + struct.pack("<I", T_STR) + struct.pack("<Q", len(v))
            for item in v:
                out += s(item)
        else:
            raise TypeError(type(v))
    data = bytearray()
    for name, dims, kind, size in tensors:
        data += bytes(-len(data) % 32)
        out += s(name) + struct.pack("<I", len(dims)) + b"".join(struct.pack("<Q", d) for d in dims)
        out += struct.pack("<IQ", kind, len(data))
        data += bytes(size)
    if tensors:
        out += bytes(-len(out) % 32) + data
    out += after
    with open(path, "wb") as fh:
        fh.write(out)
