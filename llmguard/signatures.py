"""
Category: library module (publisher signatures on model files, Gate / layer 0).

Purpose: Finds the signature files that come with a model, checks them against public keys you chose to trust, and
says for each model file: signed and intact, changed since it was signed, signed by somebody you have not trusted,
or not signed. The answer is stored in the file's provenance record. A signature proves who released a file and that
it was not changed since. It does not prove the model is harmless.

Where it fits: template_scan.scan_paths runs a Checker over every model file it recorded or checked; provenance.py
stores the Result and has the `trust` and `keys` commands. Imports findings.py only.

Main entry points:
- Checker(keys, hash_file).check(path) -> (Result, findings). One Checker per scan: each signature file is read once.
- load_keys(folder=None) -> (list[Key], problems); default_dir(); add_key(src, name, folder=None) -> path.
- parse_key(data, name) -> Key; ecdsa_verify(key, sig_der, digest); ed25519_verify(key, sig, message).
- STATUSES: verified, mismatch, invalid, unknown-key, unsupported, uncovered, none.

Formats read:
- model.sig: OpenSSF Model Signing v1.0 (Sigstore bundle, DSSE, in-toto), signed with an EC key. Lists a sha256 per file.
- FILE.minisig: minisign, Ed25519, both the hashed form and the old one (that one only up to 64 MiB).
- FILE.sig / FILE.sigstore.json / FILE.sigstore / FILE.bundle: cosign sign-blob with a P-256 key.
- Signatures made with a Sigstore identity (a certificate) and OpenPGP ones are reported as "not checked".

Reads/writes: reads signature files beside a model (at most 64 MiB) and the keys in ~/.llmguard/trusted-keys
(or $LLMGUARD_TRUSTED_KEYS). Writes only there, and only from add_key. Public keys only, nothing secret. No network.

Rules and invariants:
- A key counts as trusted only because the user put it in that folder. A key shipped with a model is never used.
- "verified" needs three things: a trusted key, a valid signature, and the file's real sha256 equal to the signed one.
  Anything less is named for what it is, and never called signed.
- Signature files are hostile data: sizes are capped, names that leave the folder are refused, repeated JSON names
  are refused (two readers could see two different lists).

Tests: tests/test_signatures.py checks the maths against RFC 8032 and against signatures made with OpenSSL, and every
status. tests/test_bench.py has a signature family. Not tested: a real publisher's model.sig, real minisign output.

Gotchas:
- The elliptic-curve code only verifies. It is not constant-time and must never be used with a private key.
- The signed list holds paths relative to the folder model.sig is in; Hugging Face caches link files elsewhere, so
  names are joined to that folder and links are followed on purpose.
- model.sig from release 0.2 of the signing tool uses another layout and is reported as "not checked".
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass

from .findings import Finding

ENV_DIR = "LLMGUARD_TRUSTED_KEYS"
STATUSES = ("verified", "mismatch", "invalid", "unknown-key", "unsupported", "uncovered", "none")
MAX_SIG = 64 * 1024 * 1024
MAX_PLAIN = 64 * 1024 * 1024        # old minisign signs the file itself, so it must fit in memory
MAX_FILES = 100_000
IN_TOTO = "application/vnd.in-toto+json"
PREDICATE = "https://model_signing/signature/v1.0"
FILE_SUFFIXES = (".minisig", ".sigstore.json", ".sigstore", ".bundle", ".sig", ".asc")
CODE_EXTS = (".py", ".so", ".dll", ".pyd", ".dylib", ".exe", ".sh", ".bat", ".ps1")
LISTED_EXTS = CODE_EXTS + (".safetensors", ".gguf", ".bin", ".pt", ".pth", ".json", ".jinja", ".model")


class SignatureError(ValueError):
    pass


# ---------------------------------------------------------------- elliptic curves (verification only)

@dataclass(frozen=True)
class Curve:
    name: str
    p: int
    b: int
    n: int
    g: tuple
    hash: str

    @property
    def size(self) -> int:
        return (self.p.bit_length() + 7) // 8


# Constants copied from `openssl ecparam -param_enc explicit`. All three have a = -3.
CURVES = {c.name: c for c in (
    Curve("P-256", 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
          0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
          0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
          (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
           0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5), "sha256"),
    Curve("P-384", 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff,
          0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
          0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
          (0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
           0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f), "sha384"),
    Curve("P-521", 0x1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,
          0x51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00,
          0x1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409,
          (0xc6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66,
           0x11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650), "sha512"),
)}


def _on_curve(c: Curve, pt: tuple) -> bool:
    x, y = pt
    return 0 <= x < c.p and 0 <= y < c.p and (y * y - (x * x * x - 3 * x + c.b)) % c.p == 0


def _ec_double(c: Curve, pt: tuple) -> tuple:
    x, y, z = pt                                   # Jacobian coordinates, a = -3; z = 0 is the point at infinity
    if not z or not y:
        return 0, 1, 0
    p = c.p
    zz = z * z % p
    m = 3 * (x - zz) * (x + zz) % p
    yy = y * y % p
    s = 4 * x * yy % p
    x3 = (m * m - 2 * s) % p
    return x3, (m * (s - x3) - 8 * yy * yy) % p, 2 * y * z % p


def _ec_add(c: Curve, a: tuple, b: tuple) -> tuple:
    if not a[2]:
        return b
    if not b[2]:
        return a
    p = c.p
    z1, z2 = a[2] * a[2] % p, b[2] * b[2] % p
    u1, u2 = a[0] * z2 % p, b[0] * z1 % p
    s1, s2 = a[1] * z2 * b[2] % p, b[1] * z1 * a[2] % p
    if u1 == u2:
        return _ec_double(c, a) if s1 == s2 else (0, 1, 0)
    h, r = u2 - u1, s2 - s1
    hh = h * h % p
    hhh, v = h * hh % p, u1 * hh % p
    x3 = (r * r - hhh - 2 * v) % p
    return x3, (r * (v - x3) - s1 * hhh) % p, h * a[2] * b[2] % p


def _ec_mul(c: Curve, k: int, pt: tuple) -> tuple:
    out = (0, 1, 0)
    for bit in bin(k)[2:]:
        out = _ec_double(c, out)
        if bit == "1":
            out = _ec_add(c, out, pt)
    return out


def _der(data: bytes, at: int, tag: int) -> tuple[bytes, int]:
    """(content, offset after it) of the DER element at `at`, which must have this tag."""
    if at + 2 > len(data) or data[at] != tag:
        raise SignatureError("not the expected DER structure")
    n, at = data[at + 1], at + 2
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4 or at + k > len(data):
            raise SignatureError("bad DER length")
        n, at = int.from_bytes(data[at:at + k], "big"), at + k
    if at + n > len(data):
        raise SignatureError("DER element is cut short")
    return data[at:at + n], at + n


def ecdsa_verify(key: "Key", sig: bytes, digest: bytes) -> bool:
    """sig: DER SEQUENCE of two INTEGERs. digest: the hash of what was signed, made with key.curve.hash."""
    c = key.curve
    if c is None:
        return False
    try:
        body, end = _der(sig, 0, 0x30)
        rb, at = _der(body, 0, 0x02)
        sb, at = _der(body, at, 0x02)
    except SignatureError:
        return False
    if end != len(sig) or at != len(body) or not rb or not sb or rb[0] & 0x80 or sb[0] & 0x80:
        return False
    r, s = int.from_bytes(rb, "big"), int.from_bytes(sb, "big")
    if not (0 < r < c.n and 0 < s < c.n):
        return False
    e = int.from_bytes(digest, "big") >> max(0, 8 * len(digest) - c.n.bit_length())
    w = pow(s, -1, c.n)
    x, _, z = _ec_add(c, _ec_mul(c, e * w % c.n, (*c.g, 1)), _ec_mul(c, r * w % c.n, (*key.point, 1)))
    return bool(z) and x * pow(z, -2, c.p) % c.p % c.n == r


ED_P = 2 ** 255 - 19
ED_L = 2 ** 252 + 27742317777372353535851937790883648493
ED_D = -121665 * pow(121666, -1, ED_P) % ED_P
_ED_I = pow(2, (ED_P - 1) // 4, ED_P)


def _ed_point(raw: bytes) -> tuple | None:
    """The curve point in extended coordinates, or None when the bytes are not one."""
    y = int.from_bytes(raw, "little")
    sign, y = y >> 255, y & (1 << 255) - 1
    if y >= ED_P:
        return None
    xx = (y * y - 1) * pow(ED_D * y * y + 1, -1, ED_P) % ED_P
    x = pow(xx, (ED_P + 3) // 8, ED_P)
    if (x * x - xx) % ED_P:
        x = x * _ED_I % ED_P
    if (x * x - xx) % ED_P or not x and sign:
        return None
    if x & 1 != sign:
        x = ED_P - x
    return x, y, 1, x * y % ED_P


def ed_add(a: tuple, b: tuple) -> tuple:
    p = ED_P
    q, r = (a[1] - a[0]) * (b[1] - b[0]) % p, (a[1] + a[0]) * (b[1] + b[0]) % p
    s, t = 2 * a[3] * b[3] * ED_D % p, 2 * a[2] * b[2] % p
    e, f, g, h = r - q, t - s, t + s, r + q
    return e * f % p, g * h % p, f * g % p, e * h % p


def ed_mul(k: int, pt: tuple) -> tuple:
    out = (0, 1, 1, 0)
    while k:
        if k & 1:
            out = ed_add(out, pt)
        pt, k = ed_add(pt, pt), k >> 1
    return out


ED_BASE = _ed_point((4 * pow(5, -1, ED_P) % ED_P).to_bytes(32, "little"))


def ed25519_verify(key: "Key", sig: bytes, message: bytes) -> bool:
    if key.ed is None or len(sig) != 64:
        return False
    a, r, s = _ed_point(key.ed), _ed_point(sig[:32]), int.from_bytes(sig[32:], "little")
    if a is None or r is None or s >= ED_L:
        return False
    small = ed_mul(8, a)
    if small[0] % ED_P == 0 and (small[1] - small[2]) % ED_P == 0:      # a small-order key accepts signatures nobody made
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + key.ed + message).digest(), "little") % ED_L
    left, right = ed_mul(s, ED_BASE), ed_add(r, ed_mul(k, a))
    return (left[0] * right[2] - right[0] * left[2]) % ED_P == 0 and (left[1] * right[2] - right[1] * left[2]) % ED_P == 0


# ---------------------------------------------------------------- trusted keys

@dataclass(frozen=True)
class Key:
    name: str
    kind: str                       # "P-256", "P-384", "P-521" or "Ed25519"
    curve: Curve | None = None
    point: tuple = ()
    ed: bytes | None = None
    minisign_id: bytes | None = None
    pem_sha256: str = ""            # how model.sig names its key
    key_id: str = ""                # sha256 of the key itself, for people


_OIDS = {bytes.fromhex("2a8648ce3d030107"): "P-256", bytes.fromhex("2b81040022"): "P-384", bytes.fromhex("2b81040023"): "P-521"}


def parse_key(data: bytes, name: str) -> Key:
    """A PEM public key (EC or Ed25519) or a minisign .pub file. Raises SignatureError."""
    text = data.decode("ascii", "replace")
    if "PRIVATE KEY" in text or "minisign encrypted secret key" in text or "minisign secret key" in text:
        raise SignatureError("this is a private key; only a public key belongs here")
    m = re.search(r"-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=\s]+?)-----END PUBLIC KEY-----", text)
    if m:
        try:
            der = base64.b64decode("".join(m.group(1).split()), validate=True)
        except ValueError:
            raise SignatureError("damaged PEM text") from None
        b64 = base64.b64encode(der).decode()
        pem = "-----BEGIN PUBLIC KEY-----\n" + "".join(b64[i:i + 64] + "\n" for i in range(0, len(b64), 64)) + "-----END PUBLIC KEY-----\n"
        ids = {"pem_sha256": hashlib.sha256(pem.encode()).hexdigest(), "key_id": hashlib.sha256(der).hexdigest()}
        body, end = _der(der, 0, 0x30)
        algo, at = _der(body, 0, 0x30)
        bits, at = _der(body, at, 0x03)
        if end != len(der) or at != len(body) or bits[:1] != b"\0":
            raise SignatureError("not a public key")
        bits = bits[1:]
        oid, at = _der(algo, 0, 0x06)
        if oid == bytes.fromhex("2b6570"):
            if len(bits) != 32 or _ed_point(bits) is None:
                raise SignatureError("bad Ed25519 key")
            return Key(name, "Ed25519", ed=bits, **ids)
        if oid == bytes.fromhex("2a8648ce3d0201"):
            curve = CURVES.get(_OIDS.get(_der(algo, at, 0x06)[0], ""))
            if curve and bits[:1] == b"\x04" and len(bits) == 1 + 2 * curve.size:
                pt = int.from_bytes(bits[1:1 + curve.size], "big"), int.from_bytes(bits[1 + curve.size:], "big")
                if _on_curve(curve, pt):
                    return Key(name, curve.name, curve=curve, point=pt, **ids)
        raise SignatureError("unsupported key type (use EC P-256, P-384 or P-521, or Ed25519)")
    for line in text.splitlines():
        try:
            raw = base64.b64decode(line.strip(), validate=True)
        except ValueError:
            continue
        if len(raw) == 42 and raw[:2] == b"Ed" and _ed_point(raw[10:]) is not None:
            return Key(name, "Ed25519", ed=raw[10:], minisign_id=raw[2:10], key_id=hashlib.sha256(raw[10:]).hexdigest())
    raise SignatureError("not a PEM public key or a minisign public key")


def default_dir() -> str:
    return os.environ.get(ENV_DIR) or os.path.join(os.path.expanduser("~"), ".llmguard", "trusted-keys")


def load_keys(folder: str | None = None) -> tuple[list[Key], list[str]]:
    """(keys, problems). A key file that cannot be used is a problem, never silence."""
    folder, keys, bad = folder or default_dir(), [], []
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return [], []
    for fn in names:
        if not fn.lower().endswith((".pub", ".pem")):
            continue
        try:
            with open(os.path.join(folder, fn), "rb") as fh:
                keys.append(parse_key(fh.read(64 * 1024), os.path.splitext(fn)[0]))
        except (OSError, SignatureError) as e:
            bad.append(f"{fn}: {e}")
    return keys, bad


def add_key(src: str, name: str | None = None, folder: str | None = None) -> str:
    """Copy a public key into the trusted folder. Raises SignatureError, or FileExistsError rather than replace one."""
    with open(src, "rb") as fh:
        data = fh.read(64 * 1024)
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name or os.path.splitext(os.path.basename(src))[0]).strip("._")
    if not name:
        raise SignatureError("give the key a name")
    parse_key(data, name)
    folder = folder or default_dir()
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, name + ".pub")
    with open(path, "xb") as fh:
        fh.write(data)
    return path


# ---------------------------------------------------------------- signature files

@dataclass
class Result:
    status: str = "none"
    format: str = ""
    file: str = ""                  # the signature file
    signer: str = ""                # name of the trusted key
    key_id: str = ""
    note: str = ""

    def record(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v}


@dataclass
class _Manifest:
    """What a model.sig says, after its signature was looked at."""
    result: Result                  # verified here means the list itself is genuine
    root: str
    files: dict                     # relative name -> sha256
    actual: dict                    # relative name -> real sha256, "" when the file is missing


def _strict_json(raw: bytes):
    def pairs(kv):
        d = dict(kv)
        if len(d) != len(kv):
            raise SignatureError("the same name appears twice in one object")
        return d
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeDecodeError, RecursionError) as e:
        raise SignatureError(f"unreadable ({type(e).__name__})") from None
    except ValueError as e:
        raise SignatureError(str(e)[:120]) from None


def _read(path: str) -> bytes:
    if os.path.getsize(path) > MAX_SIG:
        raise SignatureError("signature file is too big")
    with open(path, "rb") as fh:
        return fh.read(MAX_SIG)


def _b64(v) -> bytes:
    if not isinstance(v, str):
        raise SignatureError("missing field")
    try:
        return base64.b64decode(v, validate=True)
    except ValueError:
        raise SignatureError("damaged base64") from None


def _get(d, *names):
    for n in names:
        d = d.get(n) if isinstance(d, dict) else None
    return d


def _safe_name(name) -> str | None:
    if not isinstance(name, str) or not name or len(name) > 1024 or re.search(r"[\\:\0]", name):
        return None
    parts = name.split("/")
    return None if any(p in ("", ".", "..") for p in parts) else name


def _pae(payload: bytes) -> bytes:
    return f"DSSEv1 {len(IN_TOTO)} {IN_TOTO} {len(payload)} ".encode() + payload


def _signed_files(payload: bytes) -> tuple[dict, str]:
    """({name: sha256}, why it cannot be used) from an in-toto statement."""
    st = _strict_json(payload)
    if _get(st, "predicateType") != PREDICATE:
        return {}, "a list format Moat does not read"
    res, ser = _get(st, "predicate", "resources"), _get(st, "predicate", "serialization")
    if _get(ser, "method") != "files" or not isinstance(res, list) or not 0 < len(res) <= MAX_FILES:
        return {}, "the model was signed in pieces, not file by file"
    files, total = {}, hashlib.sha256()
    for r in res:
        name, digest = _safe_name(_get(r, "name")), _get(r, "digest")
        if _get(r, "algorithm") != "sha256" or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            return {}, "a hash type other than sha256"
        if name is None or name in files:
            raise SignatureError("the signed list has a bad or repeated file name")
        files[name] = digest
        total.update(bytes.fromhex(digest))
    subject = _get(st, "subject")
    if not isinstance(subject, list) or len(subject) != 1 or _get(subject[0], "digest", "sha256") != total.hexdigest():
        raise SignatureError("the signed list does not add up to its own total")
    return files, ""


class Checker:
    def __init__(self, keys: list[Key], hash_file):
        self.keys, self.hash_file = keys, hash_file
        self._seen: dict[str, _Manifest | None] = {}

    # ---- model.sig

    def _manifest(self, path: str, out: list[Finding]) -> _Manifest | None:
        key = os.path.realpath(path)
        if key not in self._seen:
            self._seen[key] = None
            try:
                self._seen[key] = self._open_manifest(path, out)
            except (SignatureError, OSError) as e:
                out.append(Finding("medium", "signature.invalid", path, f"signature file cannot be read: {e}"))
        return self._seen[key]

    def _open_manifest(self, path: str, out: list[Finding]) -> _Manifest:
        doc, root = _strict_json(_read(path)), os.path.dirname(path)
        env, mat = _get(doc, "dsseEnvelope"), _get(doc, "verificationMaterial")
        sigs = _get(env, "signatures")
        if _get(env, "payloadType") != IN_TOTO or not isinstance(sigs, list) or len(sigs) != 1:
            raise SignatureError("not a model signature")
        payload, sig = _b64(_get(env, "payload")), _b64(_get(sigs[0], "sig"))
        files, why = _signed_files(payload)
        res = Result("unknown-key", "model.sig", path)
        hint = _get(mat, "publicKey", "hint")
        if why:
            res.status, res.note = "unsupported", why
        elif _get(mat, "certificate") or _get(mat, "x509CertificateChain"):
            res.status, res.note = "unsupported", "signed with an online identity (certificate), which Moat cannot check offline"
        else:
            for k in self.keys:
                if k.curve is None or isinstance(hint, str) and hint and hint != k.pem_sha256:
                    continue
                if ecdsa_verify(k, sig, hashlib.new(k.curve.hash, _pae(payload)).digest()):
                    res.status, res.signer, res.key_id = "verified", k.name, k.key_id
                    break
                if hint:                    # it names this key, so the signature itself is wrong
                    res.status, res.signer, res.key_id = "invalid", k.name, k.key_id
            if res.status == "unknown-key":
                res.note = f"key {hint[:16]}" if isinstance(hint, str) else ""
        self._report_manifest(res, out)
        man = _Manifest(res, root, files, {})
        changed, missing = [], []
        for name, want in files.items():
            full = os.path.join(root, *name.split("/"))
            man.actual[name] = self.hash_file(full) if os.path.isfile(full) else ""
            if not man.actual[name]:
                missing.append(name)
            elif man.actual[name] != want:
                changed.append(name)
        if changed:
            out.append(Finding("high" if res.status == "verified" else "medium", "signature.mismatch", path,
                               f"{len(changed)} file(s) are not the ones that were signed: they were changed, or the signature belongs "
                               "to another release", "\n".join(changed[:20])))
        if missing:
            out.append(Finding("low", "signature.missing", path, f"{len(missing)} signed file(s) are not here", "\n".join(missing[:20])))
        if files:
            extra = self._unlisted(root, files, os.path.basename(path))
            code = [n for n in extra if n.lower().endswith(CODE_EXTS)]
            if extra:
                out.append(Finding("medium" if code and res.status == "verified" else "low", "signature.uncovered", path,
                                   f"{len(extra)} file(s) here are not covered by the signature" + (", including code" if code else ""),
                                   "\n".join((code + [n for n in extra if n not in code])[:20])))
        return man

    @staticmethod
    def _unlisted(root: str, files: dict, own: str) -> list[str]:
        out, n = [], 0
        for d, dirs, names in os.walk(root):
            dirs[:] = [x for x in dirs if not x.startswith(".")]
            for fn in names:
                n += 1
                rel = os.path.relpath(os.path.join(d, fn), root).replace(os.sep, "/")
                if fn.lower().endswith(LISTED_EXTS) and rel not in files and rel != own and not fn.endswith(FILE_SUFFIXES):
                    out.append(rel)
                if n >= MAX_FILES:
                    return out
        return out

    @staticmethod
    def _report_manifest(res: Result, out: list[Finding]) -> None:
        if res.status == "verified":
            out.append(Finding("info", "signature.verified", res.file, f"the list of files is signed by your trusted key {res.signer!r}",
                               f"key sha256={res.key_id}"))
        else:
            out.append(Checker._problem(res, res.file))

    @staticmethod
    def _problem(res: Result, target: str) -> Finding:
        if res.status == "invalid":
            return Finding("high", "signature.invalid", target, f"the signature is not valid for your trusted key {res.signer!r}: "
                           "the file or its signature was changed", res.file)
        if res.status == "unknown-key":
            return Finding("low", "signature.unknown", target, "signed, but not by a key you trust, so it proves nothing yet"
                           + (f" ({res.note})" if res.note else ""),
                           "If you have the publisher's public key from their own site: moat provenance trust KEYFILE --name PUBLISHER")
        return Finding("low", "signature.unsupported", target, f"has a signature that was not checked: {res.note}", res.file)

    # ---- one file

    def _detached(self, path: str, sig_path: str) -> Result:
        """A signature file that belongs to one model file."""
        if sig_path.endswith(".minisig"):
            return self._minisign(path, sig_path)
        res = Result("unsupported", "cosign", sig_path)
        raw = _read(sig_path)
        if sig_path.endswith(".asc") or raw.startswith(b"-----BEGIN PGP"):
            res.format, res.note = "openpgp", "OpenPGP signatures are not supported"
            return res
        if raw.lstrip()[:1] == b"{":
            doc = _strict_json(raw)
            ms, mat = _get(doc, "messageSignature"), _get(doc, "verificationMaterial")
            if not isinstance(ms, dict):
                res.note = "a signature format Moat does not read"
                return res
            if _get(mat, "certificate") or _get(mat, "x509CertificateChain"):
                res.note = "signed with an online identity (certificate), which Moat cannot check offline"
                return res
            sig, hint = _b64(_get(ms, "signature")), _get(mat, "publicKey", "hint")
        else:
            try:
                sig, hint = base64.b64decode(raw.strip(), validate=True), None
            except ValueError:
                res.note = "a signature format Moat does not read"
                return res
        digest = bytes.fromhex(self.hash_file(path))
        for k in self.keys:
            if k.curve is not None and k.curve.hash == "sha256" and ecdsa_verify(k, sig, digest):
                res.status, res.signer, res.key_id = "verified", k.name, k.key_id
                return res
        res.status = "unknown-key"
        res.note = "no trusted key fits: another signer, or a changed file" + (f"; key {hint[:40]}" if isinstance(hint, str) and hint else "")
        return res

    def _minisign(self, path: str, sig_path: str) -> Result:
        res = Result("unknown-key", "minisign", sig_path)
        lines = _read(sig_path).decode("utf-8", "replace").splitlines()
        if len(lines) < 4 or not lines[0].startswith("untrusted comment:") or not lines[2].startswith("trusted comment: "):
            raise SignatureError("not a minisign file")
        raw, whole = _b64(lines[1].strip()), _b64(lines[3].strip())
        if len(raw) != 74 or raw[:2] not in (b"Ed", b"ED"):
            raise SignatureError("not a minisign file")
        res.note = f"key {raw[2:10][::-1].hex().upper()}"
        key = next((k for k in self.keys if k.minisign_id == raw[2:10]), None)
        if key is None:
            return res
        if raw[:2] == b"Ed" and os.path.getsize(path) > MAX_PLAIN:
            res.status, res.note = "unsupported", "old minisign form on a big file; ask for a hashed signature (minisign -H)"
            return res
        h = hashlib.blake2b() if raw[:2] == b"ED" else None
        with open(path, "rb") as fh:
            if h is None:
                message = fh.read(MAX_PLAIN + 1)
            else:
                for chunk in iter(lambda: fh.read(1 << 22), b""):
                    h.update(chunk)
                message = h.digest()
        good = ed25519_verify(key, raw[10:], message) and \
            ed25519_verify(key, whole, raw[10:] + lines[2][len("trusted comment: "):].encode("utf-8"))
        res.status, res.signer, res.key_id, res.note = "verified" if good else "invalid", key.name, key.key_id, ""
        return res

    def check(self, path: str) -> tuple[Result, list[Finding]]:
        """The best answer for one model file, and what to tell the user. Never raises."""
        out: list[Finding] = []
        found: list[Result] = []
        for suffix in FILE_SUFFIXES:
            sig_path = path + suffix
            if not os.path.isfile(sig_path):
                continue
            try:
                res = self._detached(path, sig_path)
            except (SignatureError, OSError) as e:
                out.append(Finding("medium", "signature.invalid", path, f"signature file cannot be read: {e}", sig_path))
                found.append(Result("invalid", "", sig_path, note=str(e)[:200]))
                continue
            found.append(res)
            out.append(Finding("info", "signature.verified", path, f"signed by your trusted key {res.signer!r} and unchanged since",
                               f"{sig_path}\nkey sha256={res.key_id}") if res.status == "verified" else self._problem(res, path))
        folder = os.path.dirname(os.path.abspath(path))
        for up in range(4):
            sig_path = os.path.join(folder, "model.sig")
            if os.path.isfile(sig_path):
                man = self._manifest(sig_path, out)
                rel = os.path.relpath(os.path.abspath(path), folder).replace(os.sep, "/")
                if man is None:
                    found.append(Result("invalid", "model.sig", sig_path))
                elif rel in man.files:
                    r = man.result
                    same = man.actual.get(rel) == man.files[rel]
                    found.append(Result(r.status if same else "mismatch", r.format, r.file, r.signer, r.key_id, r.note))
                elif up == 0:
                    found.append(Result("uncovered" if man.files else man.result.status, "model.sig", sig_path, note=man.result.note))
                break
            parent = os.path.dirname(folder)
            if parent == folder:
                break
            folder = parent
        # One bad answer outweighs a good one: a second, wrong signature must not be hidden by the first.
        order = ("mismatch", "invalid", "verified", "uncovered", "unknown-key", "unsupported")
        return min(found, key=lambda r: order.index(r.status), default=Result()), out
