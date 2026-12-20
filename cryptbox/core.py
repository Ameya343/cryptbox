"""
Core cryptography engine for CryptBox.

Three independent layers, each chosen separately.  That separation is the
"crypto-agility" property: a weakness in any one of them is swapped out by
changing a byte in the header, not by rewriting the application.

  1. Key establishment  — where the master secret comes from.
       * passphrase    scrypt (memory-hard)
       * raw key       a 256-bit shared secret
       * hybrid KEM    X25519 + ML-KEM-768/1024  (see pqc.py)

  2. Bulk cipher        — what actually encrypts the bytes.
       * AES-256-GCM
       * ChaCha20-Poly1305
       * cascade of both, with independent subkeys

  3. Signature          — optional ML-DSA authenticity proof (see pqc.py).

Why AES-256 and not a "post-quantum cipher": symmetric ciphers are not broken
by Shor's algorithm the way RSA/ECC are.  Grover's algorithm costs a square
root, so AES-256 retains a ~128-bit margin.  ML-KEM is used for the *key
exchange*, which is the part that is actually quantum-vulnerable.

Container layout (format version 2)
-----------------------------------
    6   magic            b"CRYPTB"
    1   format version   0x02
    1   suite id         bulk cipher suite
    1   key source       1 = passphrase, 2 = raw key, 3 = hybrid KEM
    1   flags            bit0 = signed trailer present
    1   key-source block length
    N   key-source block   (scrypt params + salt, or KEM encapsulation)
    8   nonce seed       fresh random, salts the per-layer HKDF
    ---------------- everything above is the AAD prefix ----------------
    repeated:  4 bytes big-endian ciphertext length, then that many bytes
    4   0x00000000       end-of-chunks terminator
    [optional signature trailer, when flags bit0 is set]

Each chunk is sealed against the header, its own counter, and a final-chunk
flag, so reordering, duplicating, dropping or truncating chunks is detected.
"""

from __future__ import annotations

import base64
import hashlib
import io
import os
import struct
from dataclasses import dataclass, field
from typing import BinaryIO, Callable, Iterator, Optional, Sequence, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .secretmem import secure_zero, zero_bytes

#: Any buffer the primitives accept without a copy. Keys travel as buffers
#: rather than bytes throughout; see cryptbox.secretmem for why.
_Buffer = Union[bytes, bytearray, memoryview]

__all__ = [
    "CryptBoxError", "InvalidContainer", "DecryptionFailed",
    "ScryptParams", "PROFILES", "DEFAULT_PROFILE",
    "SUITES", "DEFAULT_SUITE", "Suite", "Header",
    "generate_key", "key_to_text", "key_from_text", "key_fingerprint",
    "derive_key", "encrypt_bytes", "decrypt_bytes",
    "encrypt_text", "decrypt_text", "encrypt_file", "decrypt_file",
    "verify_file", "peek_header", "looks_like_container",
    "armor", "dearmor", "ENCRYPTED_SUFFIX",
]

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

MAGIC = b"CRYPTB"
FORMAT_VERSION = 2

KEYSRC_PASSPHRASE = 1
KEYSRC_RAW_KEY = 2
KEYSRC_HYBRID_KEM = 3

FLAG_SIGNED = 0x01

KEY_SIZE = 32
SALT_SIZE = 16
NONCE_SEED_SIZE = 8
COUNTER_SIZE = 4
TAG_SIZE = 16

CHUNK_SIZE = 1024 * 1024          # 1 MiB: measurably faster than 64 KiB
MAX_COUNTER = 0xFFFFFFFE          # 0xFFFFFFFF reserved
MAX_KEYSRC_BLOCK = 4096

# magic + version/suite/keysrc/flags + 2-byte key-block length
HEADER_FIXED_SIZE = len(MAGIC) + 4 + 2
ENCRYPTED_SUFFIX = ".cbx"

ARMOR_HEADER = "-----BEGIN CRYPTBOX MESSAGE-----"
ARMOR_FOOTER = "-----END CRYPTBOX MESSAGE-----"

_HKDF_CONTEXT = b"cryptbox/v2/layer"


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------

class CryptBoxError(Exception):
    """Base class for every error this module raises."""


class InvalidContainer(CryptBoxError):
    """The data is not a CryptBox container, or it is damaged."""


class DecryptionFailed(CryptBoxError):
    """Authentication failed: wrong passphrase/key, or the data was altered."""


# --------------------------------------------------------------------------
# Bulk cipher suites
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Suite:
    """A bulk cipher suite: one or more AEAD layers applied in order."""

    id: int
    name: str
    layers: tuple[str, ...]
    summary: str

    @property
    def overhead(self) -> int:
        """Bytes each chunk grows by: one authentication tag per layer."""
        return TAG_SIZE * len(self.layers)

    @property
    def is_cascade(self) -> bool:
        return len(self.layers) > 1


_AEADS = {
    "aes256gcm": AESGCM,
    "chacha20poly1305": ChaCha20Poly1305,
}

SUITES: dict[str, Suite] = {
    "aes256gcm": Suite(
        id=1, name="aes256gcm", layers=("aes256gcm",),
        summary="AES-256-GCM — hardware accelerated, the usual choice.",
    ),
    "chacha20poly1305": Suite(
        id=2, name="chacha20poly1305", layers=("chacha20poly1305",),
        summary="ChaCha20-Poly1305 — fast without AES hardware, different maths to AES.",
    ),
    "cascade": Suite(
        id=3, name="cascade", layers=("aes256gcm", "chacha20poly1305"),
        summary="Cascade: AES-256-GCM wrapped in ChaCha20-Poly1305, independent keys. "
                "Survives a break in either cipher, at roughly double the CPU cost.",
    ),
}
DEFAULT_SUITE = "aes256gcm"
MAX_LAYERS = max(len(s.layers) for s in SUITES.values())
MAX_CT_LEN = CHUNK_SIZE + TAG_SIZE * MAX_LAYERS

_SUITES_BY_ID = {s.id: s for s in SUITES.values()}


def suite_by_id(suite_id: int) -> Suite:
    try:
        return _SUITES_BY_ID[suite_id]
    except KeyError:
        raise InvalidContainer(
            f"This file uses cipher suite {suite_id}, which this build does not know."
        ) from None


def resolve_suite(suite: "str | Suite") -> Suite:
    if isinstance(suite, Suite):
        return suite
    try:
        return SUITES[suite]
    except KeyError:
        raise CryptBoxError(
            f"Unknown cipher suite {suite!r}. Choose one of: {', '.join(SUITES)}."
        ) from None


# --------------------------------------------------------------------------
# Key-derivation profiles
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class ScryptParams:
    """scrypt cost parameters.  N must be a power of two, hence log_n."""

    log_n: int
    r: int = 8
    p: int = 1

    @property
    def n(self) -> int:
        return 1 << self.log_n

    @property
    def memory_bytes(self) -> int:
        return 128 * self.r * self.n * self.p

    def describe(self) -> str:
        return (f"scrypt N=2^{self.log_n} r={self.r} p={self.p} "
                f"(~{self.memory_bytes / (1024 * 1024):.0f} MiB)")


PROFILES: dict[str, ScryptParams] = {
    "fast": ScryptParams(log_n=14),      # ~16 MiB,  ~0.12 s
    "balanced": ScryptParams(log_n=16),  # ~64 MiB,  ~0.43 s
    "paranoid": ScryptParams(log_n=18),  # ~256 MiB, ~1.8 s
}
DEFAULT_PROFILE = "balanced"
_NO_KDF = ScryptParams(log_n=0, r=0, p=0)


# --------------------------------------------------------------------------
# Keys
# --------------------------------------------------------------------------

def generate_key() -> bytes:
    """A fresh 256-bit key from the OS cryptographic RNG."""
    return os.urandom(KEY_SIZE)


def key_to_text(key: bytes) -> str:
    _check_key(key)
    return base64.urlsafe_b64encode(key).decode("ascii")


def key_from_text(text: str) -> bytes:
    cleaned = "".join(text.split())
    if not cleaned:
        raise CryptBoxError("No key text was supplied.")
    try:
        key = base64.urlsafe_b64decode(_pad_b64(cleaned))
    except Exception as exc:  # noqa: BLE001
        raise CryptBoxError("That key is not valid base64 text.") from exc
    _check_key(key)
    return key


def key_fingerprint(key: bytes) -> str:
    """
    Short, shareable identifier for a key.

    Two people can compare these four groups to confirm they hold the same key
    without either of them revealing it.
    """
    _check_key(key)
    digest = hashlib.sha256(b"cryptbox-key-fingerprint\x00" + key).hexdigest()
    return "-".join(digest[i:i + 4].upper() for i in range(0, 16, 4))


def derive_key(passphrase: str, salt: bytes, params: ScryptParams) -> bytes:
    """Stretch a passphrase into a 256-bit master secret with scrypt."""
    if not isinstance(passphrase, str):
        raise CryptBoxError("The passphrase must be text.")
    if not passphrase:
        raise CryptBoxError("The passphrase is empty.")
    kdf = Scrypt(salt=salt, length=KEY_SIZE, n=params.n, r=params.r, p=params.p)
    return kdf.derive(passphrase.encode("utf-8"))


def _check_key(key: _Buffer) -> None:
    # memoryview included deliberately: callers hand the key straight from
    # protected memory (see cryptbox.secretmem), and requiring bytes here
    # would force the copy that work exists to avoid.
    if not isinstance(key, (bytes, bytearray, memoryview)):
        raise CryptBoxError("The key must be raw bytes.")
    if len(key) != KEY_SIZE:
        raise CryptBoxError(
            f"A key must be exactly {KEY_SIZE} bytes ({KEY_SIZE * 8} bits); "
            f"this one is {len(key)}."
        )


def _pad_b64(text: str) -> str:
    return text + "=" * (-len(text) % 4)


# --------------------------------------------------------------------------
# Per-layer subkey derivation
# --------------------------------------------------------------------------

def _layer_secrets(master: _Buffer, nonce_seed: bytes,
                   suite: Suite) -> list[tuple[object, bytes]]:
    """
    Derive an independent (cipher, nonce_prefix) pair per cascade layer.

    HKDF with a distinct ``info`` per layer means the layers' keys are
    independent: recovering one tells an attacker nothing about the other,
    which is the whole point of cascading.  ``nonce_seed`` is fresh per
    container, so no two containers share subkeys even under one master key.
    """
    out = []
    for index, layer_name in enumerate(suite.layers):
        info = _HKDF_CONTEXT + str(index).encode() + b"/" + layer_name.encode()
        okm = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_SIZE + NONCE_SEED_SIZE,
            salt=nonce_seed,
            info=info,
        ).derive(master)
        try:
            # The AEAD object keeps its own copy and zeroizes that on drop;
            # `okm` is this layer's subkey in the clear and has no further use
            # once the cipher and the nonce prefix are taken out of it.
            cipher = _AEADS[layer_name](memoryview(okm)[:KEY_SIZE])
            out.append((cipher, bytes(okm[KEY_SIZE:])))
        finally:
            zero_bytes(okm)
    return out


def _seal(layers, counter: int, plaintext, aad_base: bytes, final: bool) -> bytes:
    """Apply every layer in order, innermost first."""
    data = plaintext
    for index, (cipher, prefix) in enumerate(layers):
        aad = aad_base + struct.pack(">IBB", counter, 1 if final else 0, index)
        data = cipher.encrypt(prefix + struct.pack(">I", counter), data, aad)
    return data


def _open(layers, counter: int, sealed: bytes, aad_base: bytes, final: bool) -> bytes:
    """Peel every layer in reverse order, outermost first."""
    data = sealed
    for index in reversed(range(len(layers))):
        cipher, prefix = layers[index]
        aad = aad_base + struct.pack(">IBB", counter, 1 if final else 0, index)
        try:
            data = cipher.decrypt(prefix + struct.pack(">I", counter), data, aad)
        except InvalidTag as exc:
            raise DecryptionFailed(
                "Could not decrypt. Either the passphrase or key is wrong, "
                "or the file has been altered since it was encrypted."
            ) from exc
    return data


# --------------------------------------------------------------------------
# Header
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Header:
    suite: Suite
    key_source: int
    flags: int
    key_block: bytes
    nonce_seed: bytes
    raw: bytes
    params: ScryptParams = _NO_KDF
    salt: bytes = b""
    # Filled in by decrypt_stream once an ML-DSA trailer has been verified.
    signer: Optional[object] = None

    @property
    def uses_passphrase(self) -> bool:
        return self.key_source == KEYSRC_PASSPHRASE

    @property
    def uses_raw_key(self) -> bool:
        return self.key_source == KEYSRC_RAW_KEY

    @property
    def uses_kem(self) -> bool:
        return self.key_source == KEYSRC_HYBRID_KEM

    @property
    def is_signed(self) -> bool:
        return bool(self.flags & FLAG_SIGNED)

    def describe(self) -> str:
        source = {
            KEYSRC_PASSPHRASE: f"passphrase ({self.params.describe()})",
            KEYSRC_RAW_KEY: "shared key",
            KEYSRC_HYBRID_KEM: "hybrid X25519 + ML-KEM public key",
        }[self.key_source]
        signed = ", signed" if self.is_signed else ""
        return f"{self.suite.summary.split(' — ')[0]} via {source}{signed}"


def _pack_header(suite: Suite, key_source: int, flags: int,
                 key_block: bytes, nonce_seed: bytes) -> bytes:
    if len(key_block) > MAX_KEYSRC_BLOCK:
        raise CryptBoxError("Key-source block is too large.")
    return (
        MAGIC
        + struct.pack(">BBBB", FORMAT_VERSION, suite.id, key_source, flags)
        + struct.pack(">H", len(key_block))
        + key_block
        + nonce_seed
    )


def _parse_header(stream: BinaryIO) -> Header:
    fixed = _read_exact(stream, len(MAGIC) + 4, what="header")
    if fixed[:len(MAGIC)] != MAGIC:
        raise InvalidContainer(
            "This is not a CryptBox file (the identifying header is missing)."
        )
    version, suite_id, key_source, flags = fixed[len(MAGIC):]

    if version != FORMAT_VERSION:
        raise InvalidContainer(
            f"This file uses container format v{version}; this build understands "
            f"v{FORMAT_VERSION}. Use a matching CryptBox version to open it."
        )
    suite = suite_by_id(suite_id)
    if key_source not in (KEYSRC_PASSPHRASE, KEYSRC_RAW_KEY, KEYSRC_HYBRID_KEM):
        raise InvalidContainer("The file header names an unknown key source.")

    (block_len,) = struct.unpack(">H", _read_exact(stream, 2, what="header"))
    if block_len > MAX_KEYSRC_BLOCK:
        raise InvalidContainer("The file header declares an oversized key block.")
    key_block = _read_exact(stream, block_len, what="key block") if block_len else b""
    nonce_seed = _read_exact(stream, NONCE_SEED_SIZE, what="nonce seed")

    params, salt = _NO_KDF, b""
    if key_source == KEYSRC_PASSPHRASE:
        if len(key_block) != 3 + SALT_SIZE:
            raise InvalidContainer("The passphrase parameters in this file are malformed.")
        log_n, r, p = key_block[0], key_block[1], key_block[2]
        if not (1 <= log_n <= 24) or r < 1 or p < 1:
            raise InvalidContainer("The file carries unusable scrypt parameters.")
        params, salt = ScryptParams(log_n=log_n, r=r, p=p), key_block[3:]
    elif key_source == KEYSRC_RAW_KEY and key_block:
        raise InvalidContainer("The file header is internally inconsistent.")

    return Header(
        suite=suite, key_source=key_source, flags=flags,
        key_block=key_block, nonce_seed=nonce_seed,
        raw=fixed + struct.pack(">H", block_len) + key_block + nonce_seed,
        params=params, salt=salt,
    )


# --------------------------------------------------------------------------
# Stream plumbing
# --------------------------------------------------------------------------

def _read_exact(stream: BinaryIO, n: int, *, what: str = "data") -> bytes:
    """
    Read exactly ``n`` bytes or raise.

    There is no "stop at EOF" mode on purpose: the chunk stream ends with an
    explicit terminator, so reaching EOF anywhere else means the container is
    truncated, and silently returning short data would hide that.
    """
    if n == 0:
        return b""
    buf = bytearray()
    while len(buf) < n:
        piece = stream.read(n - len(buf))
        if not piece:
            raise InvalidContainer(
                f"The file ends part-way through the {what}; it is truncated or damaged."
            )
        buf.extend(piece)
    return bytes(buf)


def _fill(stream: BinaryIO, buf: bytearray) -> int:
    """Read into a reusable buffer; avoids allocating a new object per chunk."""
    view = memoryview(buf)
    total = 0
    while total < len(buf):
        try:
            n = stream.readinto(view[total:])
        except AttributeError:  # a stream without readinto
            piece = stream.read(len(buf) - total)
            if not piece:
                break
            view[total:total + len(piece)] = piece
            total += len(piece)
            continue
        if not n:
            break
        total += n
    return total


class _BufferReader:
    """
    A read-only stream over an existing buffer, with no copy of it.

    ``io.BytesIO(data)`` copies its argument into an internal buffer that
    nothing can reach afterwards.  When the payload is a key — which is
    exactly what wrapping a vault key under a password does — that copy is a
    plaintext key left in the heap.  This reads straight out of the caller's
    buffer instead.
    """

    __slots__ = ("_view", "_pos")

    def __init__(self, data: _Buffer):
        self._view = memoryview(data).cast("B")
        self._pos = 0

    def readinto(self, target) -> int:
        view = memoryview(target).cast("B")
        take = min(len(view), len(self._view) - self._pos)
        if take <= 0:
            return 0
        view[:take] = self._view[self._pos:self._pos + take]
        self._pos += take
        return take

    def read(self, size: int = -1) -> bytes:
        end = len(self._view) if size is None or size < 0 else min(
            len(self._view), self._pos + size)
        piece = bytes(self._view[self._pos:end])
        self._pos = end
        return piece


class _ScrubbingSink:
    """
    A write-only stream whose buffer can be zeroed once it is finished with.

    ``io.BytesIO`` is the natural choice, but ``getvalue()`` copies the bytes
    out and leaves the original inside an object with no way to clear it.  For
    a decrypted key that means two plaintext copies where one is unavoidable.
    """

    __slots__ = ("buffer",)

    def __init__(self) -> None:
        self.buffer = bytearray()

    def write(self, data) -> int:
        self.buffer += data
        return len(data)

    def flush(self) -> None:
        pass


def _chunked(stream: BinaryIO, size: int,
             sensitive: bool = False) -> Iterator[tuple[memoryview, bool]]:
    """
    Yield ``(chunk, is_final)`` using two swapped buffers.

    Reading one chunk ahead is what lets the last chunk be flagged, which is
    how a truncated file is detected.  Empty input still yields one empty
    final chunk, so zero-byte files round-trip.
    """
    a, b = bytearray(size), bytearray(size)
    try:
        n_a = _fill(stream, a)
        while True:
            n_b = _fill(stream, b)
            if n_b == 0:
                yield memoryview(a)[:n_a], True
                return
            yield memoryview(a)[:n_a], False
            a, b = b, a
            n_a = n_b
    finally:
        if sensitive:
            # These buffers held the plaintext. For ordinary files that is the
            # user's data and scrubbing it would be theatre -- the plaintext is
            # on their disk anyway. For a key being wrapped it is the key.
            secure_zero(a)
            secure_zero(b)


ProgressFn = Callable[[int, int], None]
"""``progress(bytes_done, bytes_total)``; total is -1 when it isn't known."""


def _resolve_master(
    passphrase: Optional[str], key: Optional[bytes],
    salt: bytes, params: ScryptParams,
) -> bytes:
    if (passphrase is None) == (key is None):
        raise CryptBoxError("Supply exactly one of: a passphrase, or a key.")
    if key is not None:
        _check_key(key)
        # Returned as-is, not as bytes(key): the caller may be handing over a
        # view of protected memory, and copying it would plant the key in the
        # heap for the rest of the process's life.
        return key
    return derive_key(passphrase, salt, params)


# --------------------------------------------------------------------------
# Encrypt / decrypt streams
# --------------------------------------------------------------------------

def encrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    *,
    passphrase: Optional[str] = None,
    key: Optional[bytes] = None,
    recipient: object = None,
    suite: "str | Suite" = DEFAULT_SUITE,
    profile: str = DEFAULT_PROFILE,
    signer: object = None,
    progress: Optional[ProgressFn] = None,
    total: int = -1,
    cancelled: Optional[Callable[[], bool]] = None,
    sensitive: bool = False,
) -> None:
    """
    Encrypt everything readable from ``src`` into ``dst``.

    ``sensitive`` says the plaintext is key material rather than a user's
    file, and makes the internal chunk buffers be zeroed afterwards.  It is
    off by default because for an ordinary file the plaintext is on the disk
    regardless, so scrubbing the buffers would cost time and prove nothing.

    Exactly one of ``passphrase``, ``key`` or ``recipient`` selects how the
    master secret is established.  ``recipient`` is a public identity from
    :mod:`cryptbox.pqc`; ``signer`` is an optional private identity whose
    ML-DSA signature is appended.
    """
    suite = resolve_suite(suite)
    chosen = [x is not None for x in (passphrase, key, recipient)]
    if sum(chosen) != 1:
        raise CryptBoxError(
            "Supply exactly one of: a passphrase, a key, or a recipient public key."
        )

    # True when the master secret is one this call produced, and so is this
    # call's to destroy afterwards. False only for a raw key the caller owns.
    derived_here = True
    if recipient is not None:
        from . import pqc  # imported lazily: PQC is optional at runtime
        master, key_block = pqc.encapsulate(recipient)
        key_source = KEYSRC_HYBRID_KEM
        params = _NO_KDF
    elif passphrase is not None:
        params = PROFILES.get(profile)
        if params is None:
            raise CryptBoxError(
                f"Unknown cost profile {profile!r}. Choose one of: {', '.join(PROFILES)}."
            )
        salt = os.urandom(SALT_SIZE)
        key_block = bytes([params.log_n, params.r, params.p]) + salt
        master = derive_key(passphrase, salt, params)
        key_source = KEYSRC_PASSPHRASE
    else:
        _check_key(key)
        # Passed through, not bytes(key): a copy here is a copy of the caller's
        # key, and it outlives this call in the heap. `derived_here` stays
        # False precisely because this master is not ours to destroy.
        master, key_block, key_source, params = key, b"", KEYSRC_RAW_KEY, _NO_KDF
        derived_here = False

    flags = FLAG_SIGNED if signer is not None else 0
    nonce_seed = os.urandom(NONCE_SEED_SIZE)
    header = _pack_header(suite, key_source, flags, key_block, nonce_seed)
    try:
        layers = _layer_secrets(master, nonce_seed, suite)
    finally:
        if derived_here:
            # A master this function derived has served its only purpose; the
            # per-layer subkeys are what encrypt from here on.
            zero_bytes(master, expect_sole_reference=False)

    dst.write(header)

    # Running digest over the ciphertext, so the signature covers it without
    # needing the whole file in memory.
    digest = hashlib.sha256(header) if signer is not None else None
    done = 0

    for counter, (chunk, final) in enumerate(
            _chunked(src, CHUNK_SIZE, sensitive=sensitive)):
        if counter > MAX_COUNTER:
            raise CryptBoxError("Input is too large for this container format.")
        if cancelled is not None and cancelled():
            raise CryptBoxError("Cancelled.")
        sealed = _seal(layers, counter, chunk, header, final)
        frame = struct.pack(">I", len(sealed))
        dst.write(frame)
        dst.write(sealed)
        if digest is not None:
            digest.update(frame)
            digest.update(sealed)
        done += len(chunk)
        if progress is not None:
            progress(done, total)

    terminator = b"\x00\x00\x00\x00"  # end-of-chunks marker
    dst.write(terminator)
    if digest is not None:
        # Hash the terminator too, so a signature also covers where the
        # chunk stream ends.  The decrypt path folds it in at the same point.
        digest.update(terminator)

    if signer is not None:
        from . import pqc
        dst.write(pqc.make_signature_trailer(signer, digest.digest()))


def decrypt_stream(
    src: BinaryIO,
    dst: Optional[BinaryIO],
    *,
    passphrase: Optional[str] = None,
    key: Optional[bytes] = None,
    identity: object = None,
    progress: Optional[ProgressFn] = None,
    total: int = -1,
    cancelled: Optional[Callable[[], bool]] = None,
    sensitive: bool = False,
) -> Header:
    """
    Decrypt ``src`` into ``dst``.

    Pass ``dst=None`` to verify a container without writing plaintext anywhere.
    Returns the parsed header; when the container is signed, the verified
    signer is recorded on the returned header's ``signer`` attribute.
    """
    header = _parse_header(src)

    derived_here = True
    if header.uses_passphrase:
        if passphrase is None:
            raise CryptBoxError("This file is passphrase-protected; supply its passphrase.")
        master = derive_key(passphrase, header.salt, header.params)
    elif header.uses_raw_key:
        if key is None:
            raise CryptBoxError("This file is key-protected; supply its key.")
        _check_key(key)
        # As in encrypt_stream: the caller's buffer is used directly, and is
        # not this function's to scrub.
        master = key
        derived_here = False
    else:
        if identity is None:
            raise CryptBoxError(
                "This file was encrypted to a public key; unlock the matching "
                "private identity to open it."
            )
        from . import pqc
        master = pqc.decapsulate(identity, header.key_block)

    try:
        layers = _layer_secrets(master, header.nonce_seed, header.suite)
    finally:
        if derived_here:
            zero_bytes(master, expect_sole_reference=False)
    digest = hashlib.sha256(header.raw) if header.is_signed else None

    counter = 0
    done = 0
    pending: Optional[tuple[int, bytes]] = None

    while True:
        frame = _read_exact(src, 4, what="chunk length")
        (ct_len,) = struct.unpack(">I", frame)

        if ct_len == 0:  # terminator: the pending chunk was the final one
            if pending is None:
                raise InvalidContainer(
                    "The file has a valid header but no data; it is truncated."
                )
            idx, sealed = pending
            if cancelled is not None and cancelled():
                raise CryptBoxError("Cancelled.")
            plain = _open(layers, idx, sealed, header.raw, True)
            if dst is not None:
                dst.write(plain)
            done += len(plain)
            if sensitive:
                # The AEAD returns a fresh bytes each time; once written it has
                # no further use, and for key material it must not linger.
                zero_bytes(plain, expect_sole_reference=False)
            if progress is not None:
                progress(done, total)
            if digest is not None:
                digest.update(frame)
            break

        if ct_len < header.suite.overhead or ct_len > MAX_CT_LEN:
            raise InvalidContainer("The file declares an impossible chunk size; it is damaged.")
        sealed = _read_exact(src, ct_len, what="chunk body")

        if pending is not None:
            idx, prev = pending
            if cancelled is not None and cancelled():
                raise CryptBoxError("Cancelled.")
            plain = _open(layers, idx, prev, header.raw, False)
            if dst is not None:
                dst.write(plain)
            done += len(plain)
            if sensitive:
                zero_bytes(plain, expect_sole_reference=False)
            if progress is not None:
                progress(done, total)

        if digest is not None:
            digest.update(frame)
            digest.update(sealed)
        pending = (counter, sealed)
        counter += 1

    if header.is_signed:
        from . import pqc
        trailer = src.read()
        signer = pqc.verify_signature_trailer(trailer, digest.digest())
        object.__setattr__(header, "signer", signer)

    return header


# --------------------------------------------------------------------------
# Convenience: bytes, text, files
# --------------------------------------------------------------------------

def encrypt_bytes(data: _Buffer, *, sensitive: bool = False, **kwargs) -> bytes:
    """
    Encrypt a buffer in memory.

    With ``sensitive``, the plaintext is read in place rather than copied into
    a BytesIO, and the internal chunk buffers are zeroed afterwards.  Pass it
    whenever ``data`` is itself a secret — wrapping a vault key under a
    password is the case this exists for.
    """
    out = io.BytesIO()
    src = _BufferReader(data) if sensitive else io.BytesIO(bytes(data))
    encrypt_stream(src, out, total=len(data), sensitive=sensitive, **kwargs)
    return out.getvalue()


def decrypt_bytes(blob: _Buffer, *, sensitive: bool = False,
                  **kwargs) -> Union[bytes, bytearray]:
    """
    Decrypt a container held in memory.

    With ``sensitive``, the plaintext is delivered as a ``bytearray`` the
    caller can zero, and no un-scrubbable copy is left inside a BytesIO.  The
    caller owns it and is expected to scrub it; ``SecretBytes.take`` does.
    """
    if sensitive:
        sink = _ScrubbingSink()
        decrypt_stream(_BufferReader(blob), sink, sensitive=True, **kwargs)
        return sink.buffer
    out = io.BytesIO()
    decrypt_stream(io.BytesIO(bytes(blob)), out, **kwargs)
    return out.getvalue()


def armor(blob: bytes, line_width: int = 64) -> str:
    """Wrap a container in a labelled base64 block that survives email and chat."""
    body = base64.b64encode(blob).decode("ascii")
    lines = [body[i:i + line_width] for i in range(0, len(body), line_width)]
    return "\n".join([ARMOR_HEADER, *lines, ARMOR_FOOTER])


def dearmor(text: str) -> bytes:
    """Undo :func:`armor`.  Bare base64 (no header lines) is accepted too."""
    stripped = text.strip()
    if not stripped:
        raise CryptBoxError("There is nothing to decrypt.")
    lines = [ln.strip() for ln in stripped.splitlines()]
    lines = [ln for ln in lines
             if ln and not ln.startswith("-----BEGIN") and not ln.startswith("-----END")]
    body = "".join(lines)
    if not body:
        raise CryptBoxError("The message block is empty.")
    try:
        return base64.b64decode(_pad_b64(body), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise InvalidContainer(
            "This does not look like a CryptBox message. Paste the whole block, "
            "including the BEGIN and END lines."
        ) from exc


def encrypt_text(text: str, *, armored: bool = True, **kwargs) -> str:
    blob = encrypt_bytes(text.encode("utf-8"), **kwargs)
    return armor(blob) if armored else base64.b64encode(blob).decode("ascii")


def decrypt_text(message: str, **kwargs) -> str:
    plain = decrypt_bytes(dearmor(message), **kwargs)
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CryptBoxError(
            "This container holds binary data, not text. Use the Files tab to decrypt it."
        ) from exc


def encrypt_file(src_path: str, dst_path: str, *, progress=None,
                 cancelled=None, **kwargs) -> None:
    """
    Encrypt ``src_path`` to ``dst_path``.

    Writes to a temporary file and renames it into place only on success, so
    an interrupted run never leaves a half-written file that looks valid.
    """
    total = os.path.getsize(src_path)
    tmp = _temp_name(dst_path)
    try:
        with open(src_path, "rb") as src, open(tmp, "wb") as dst:
            encrypt_stream(src, dst, progress=progress, total=total,
                           cancelled=cancelled, **kwargs)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(tmp, dst_path)
    except BaseException:
        _quiet_remove(tmp)
        raise


def decrypt_file(src_path: str, dst_path: str, *, progress=None,
                 cancelled=None, **kwargs) -> Header:
    total = os.path.getsize(src_path)
    tmp = _temp_name(dst_path)
    try:
        with open(src_path, "rb") as src, open(tmp, "wb") as dst:
            header = decrypt_stream(src, dst, progress=progress, total=total,
                                    cancelled=cancelled, **kwargs)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(tmp, dst_path)
        return header
    except BaseException:
        _quiet_remove(tmp)
        raise


def verify_file(path: str, **kwargs) -> Header:
    """Check a container decrypts cleanly, without writing the plaintext out."""
    total = os.path.getsize(path)
    with open(path, "rb") as src:
        return decrypt_stream(src, None, total=total, **kwargs)


def peek_header(path: str) -> Header:
    """Read a container's header so the UI can say how it is protected."""
    with open(path, "rb") as src:
        return _parse_header(src)


def looks_like_container(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def _temp_name(path: str) -> str:
    """
    A scratch filename unique to this writer.

    A shared ``<target>.part`` is a concurrency bug in itself: two processes
    encrypting at once would interleave into the same scratch file and then
    publish whichever finished last, producing a corrupt result that still
    looks like a valid container until it fails to decrypt.
    """
    return f"{path}.{os.getpid()}.{os.urandom(6).hex()}.part"


def _quiet_remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass
