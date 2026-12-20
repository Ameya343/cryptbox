"""
Keeping key material out of the rest of the process's memory.

Why this file exists
--------------------
A ``bytearray`` can be zeroed in place, which is why the vault key lives in
one.  That is not enough on its own, and measurement is what showed why.  A
scan of this process's own committed pages, searching for a known 32-byte key
(``tests/test_memory.py`` does exactly this), found that:

* Every copy of the key made by *this* code — ``bytes(some_bytearray)`` on the
  way into a cipher — survived being freed.  CPython returns the block to its
  allocator without overwriting it, so the bytes sit in the heap until
  something happens to reuse that address.  ``del`` and ``gc.collect()`` do
  not help.
* ``cryptography`` itself is **not** the problem.  Constructing an ``AESGCM``
  briefly multiplies the key across several buffers, but once the object is
  dropped every one of them is gone: the Rust layer zeroizes on drop.  An
  earlier version of this project's README blamed OpenSSL for the residue.
  That was wrong, and the measurement is what corrected it.

So the leak was ours, and it is fixable.  Three things are done about it, in
descending order of how much they actually buy:

1. **Do not make the copy.**  Every primitive used here — AES-GCM,
   ChaCha20-Poly1305, HKDF, scrypt, hashes, HMAC — accepts a buffer, so the
   ``bytes(key)`` conversions are unnecessary.  A copy that is never made
   cannot leak.  This is the whole of the fix for keys we pass in.
2. **Zero what cannot be avoided.**  ``Scrypt.derive()`` and ``HKDF.derive()``
   hand back ``bytes``, and the API gives no way to ask for anything else.
   :func:`zero_bytes` overwrites such an object in place through ctypes.
3. **Keep the key unreadable while it is idle**, and off the disk entirely.
   See :class:`SecretBytes`.

What this does not achieve
--------------------------
It does not defeat an attacker who can read this process's memory at a moment
of its choosing — a debugger, a kernel driver, a scraper that catches the
microseconds when a key is in use.  Nothing a program does to itself can stop
that, because the key must become plaintext to be used at all.  What these
measures do is shrink the target: for the long stretches when CryptBox is
merely sitting open, there is no key in memory to find, and nothing is written
to the pagefile for later recovery.  That is a real improvement over leaving
32 known bytes lying in the heap indefinitely, and it is the honest extent of
the claim.
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading
from contextlib import contextmanager
from typing import Iterator, Optional, Union

__all__ = [
    "SecretBytes", "zero_bytes", "secure_zero", "encode_secret",
    "memory_protection_report",
]

_IS_WINDOWS = sys.platform == "win32"

#: CryptProtectMemory insists on a multiple of this.
_BLOCK = 16
_SAME_PROCESS = 0x00

# The offset of a bytes object's payload inside its PyObject allocation.
# Derived, not hard-coded: an empty bytes is all header plus the trailing NUL.
_BYTES_PAYLOAD_OFFSET = sys.getsizeof(b"") - 1
_BYTEARRAY_IS_INDIRECT = True   # bytearray keeps its data in a separate block


# --------------------------------------------------------------------------
# Platform plumbing
# --------------------------------------------------------------------------

class _Platform:
    """Whatever the OS offers, probed once, with every piece optional."""

    def __init__(self) -> None:
        self.lock_pages = None
        self.unlock_pages = None
        self.protect = None
        self.unprotect = None
        self.notes: list[str] = []

        if _IS_WINDOWS:
            self._load_windows()
        else:
            self._load_posix()

    def _load_windows(self) -> None:
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.VirtualLock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            k32.VirtualLock.restype = ctypes.c_int
            k32.VirtualUnlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            k32.VirtualUnlock.restype = ctypes.c_int
            self.lock_pages = k32.VirtualLock
            self.unlock_pages = k32.VirtualUnlock
        except (OSError, AttributeError) as exc:
            self.notes.append(f"page locking unavailable: {exc}")

        try:
            c32 = ctypes.WinDLL("crypt32", use_last_error=True)
            for name in ("CryptProtectMemory", "CryptUnprotectMemory"):
                fn = getattr(c32, name)
                fn.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
                fn.restype = ctypes.c_int
            self.protect = c32.CryptProtectMemory
            self.unprotect = c32.CryptUnprotectMemory
        except (OSError, AttributeError) as exc:
            self.notes.append(f"CryptProtectMemory unavailable: {exc}")

    def _load_posix(self) -> None:
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            libc.mlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            libc.mlock.restype = ctypes.c_int
            libc.munlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            libc.munlock.restype = ctypes.c_int
            # mlock returns 0 on success, the opposite of VirtualLock, so it
            # is wrapped rather than used directly.
            self.lock_pages = lambda a, n: libc.mlock(a, n) == 0
            self.unlock_pages = lambda a, n: libc.munlock(a, n) == 0
        except (OSError, AttributeError) as exc:
            self.notes.append(f"mlock unavailable: {exc}")
        # There is no POSIX equivalent of CryptProtectMemory; SecretBytes
        # falls back to masking with a random pad.


_PLATFORM = _Platform()


# --------------------------------------------------------------------------
# Zeroing
# --------------------------------------------------------------------------

def _address_of(buffer: Union[bytearray, memoryview]) -> int:
    """The address of a mutable buffer's first byte."""
    view = (ctypes.c_char * len(buffer)).from_buffer(buffer)
    return ctypes.addressof(view)


def secure_zero(buffer: Union[bytearray, memoryview]) -> None:
    """
    Overwrite a mutable buffer with zeros.

    ``ctypes.memset`` rather than a Python loop, and not because it is faster:
    a C compiler is allowed to delete a memset whose result is never read,
    which is the classic way secure-erase code quietly stops working.  This
    call crosses an FFI boundary at runtime, so there is no compiler in a
    position to elide it.
    """
    if not len(buffer):
        return
    ctypes.memset(_address_of(buffer), 0, len(buffer))


def zero_bytes(data: bytes, *, expect_sole_reference: bool = True) -> bool:
    """
    Overwrite an immutable ``bytes`` object's payload in place.

    For the objects this project cannot avoid creating: ``Scrypt.derive()``
    and ``HKDF.derive()`` return ``bytes``, and no argument asks them for
    anything else.  Letting a derived key sit in the heap until its address
    happens to be reused is worse than reaching into the object.

    Writing through an immutable object is only safe while nobody else holds
    it, so by default this refuses unless the caller is the sole owner.  The
    refcount seen here is the caller's own variable, this function's parameter
    and ``getrefcount``'s argument — three.  Anything above that means the
    value is shared, and zeroing it would corrupt somebody else's data.

    Returns True if it zeroed, False if it declined.  Never raises for a
    shared value: the caller cannot always know, and a crash in cleanup code
    would be worse than a missed scrub.
    """
    if not isinstance(data, (bytes, bytearray)):
        return False
    if isinstance(data, bytearray):
        secure_zero(data)
        return True
    if not data:
        return False
    # Short bytes can be interned and shared process-wide; b"\x00" and friends
    # are singletons. Overwriting one of those would be a real bug.
    if len(data) < 8:
        return False
    if expect_sole_reference and sys.getrefcount(data) > 3:
        return False
    ctypes.memset(id(data) + _BYTES_PAYLOAD_OFFSET, 0, len(data))
    return True


# --------------------------------------------------------------------------
# SecretBytes
# --------------------------------------------------------------------------

class SecretBytes:
    """
    Key material that is unreadable while idle, unswappable, and zeroed on
    release.

    Three layers, each doing a different job:

    **Zeroed on release.**  The storage is a ``bytearray``, so
    :func:`secure_zero` can overwrite it in place rather than hoping the
    allocator gets round to it.

    **Unswappable.**  The pages are pinned with ``VirtualLock`` (``mlock`` on
    POSIX), so the key cannot be written to the pagefile and recovered from
    the disk afterwards — which would outlast the process by months.  Locking
    is per page, so this pins the page the buffer happens to share with other
    heap data too; that costs nothing and is not a leak.

    **Unreadable while idle.**  Between uses the buffer is encrypted with
    ``CryptProtectMemory``, whose key the OS holds outside this address space:
    a scan of idle memory finds ciphertext, and the plaintext key is simply
    not there to find.  Where that call is unavailable the fallback is an XOR
    mask with a random pad held in a separate allocation, which is weaker —
    an attacker who dumps everything gets both halves — but still defeats a
    scan looking for known key bytes.

    Use it through :meth:`exposed`, which hands over the plaintext for the
    narrowest possible window::

        with secret.exposed() as key:
            aead = AESGCM(key)          # takes a buffer; no bytes copy

    The view yielded is only meaningful inside the block.  Keeping it and
    reading it later is not dangerous, but it will show ciphertext.
    """

    __slots__ = ("_store", "_anchor", "_length", "_padded", "_guard",
                 "_depth", "_closed", "_pad", "_locked", "_protected_by")

    def __init__(self, data: Union[bytes, bytearray, memoryview]):
        self._length = len(data)
        self._padded = max(_BLOCK, ((self._length + _BLOCK - 1) // _BLOCK) * _BLOCK)
        self._store = bytearray(self._padded)
        # Random tail padding, so the block cipher is not fed a run of zeros
        # whose length leaks the key size.
        self._store[self._length:] = os.urandom(self._padded - self._length)
        self._store[:self._length] = data

        # from_buffer pins the bytearray for as long as this view lives, which
        # is the object's whole lifetime. Held so the address stays valid.
        self._anchor = (ctypes.c_char * self._padded).from_buffer(self._store)
        self._guard = threading.RLock()
        self._depth = 0
        self._closed = False
        self._pad: Optional[bytearray] = None
        self._locked = self._try_lock_pages()
        self._protected_by = "none"
        self._protect()

    # -- platform layers --------------------------------------------------
    def _address(self) -> int:
        return ctypes.addressof(self._anchor)

    def _try_lock_pages(self) -> bool:
        if _PLATFORM.lock_pages is None:
            return False
        try:
            return bool(_PLATFORM.lock_pages(
                ctypes.c_void_p(self._address()), ctypes.c_size_t(self._padded)))
        except OSError:
            return False

    def _protect(self) -> None:
        """Make the stored bytes unreadable.  Caller holds the guard."""
        if _PLATFORM.protect is not None:
            if _PLATFORM.protect(ctypes.c_void_p(self._address()),
                                 ctypes.c_ulong(self._padded),
                                 ctypes.c_ulong(_SAME_PROCESS)):
                self._protected_by = "CryptProtectMemory"
                return
        # Fallback: XOR with a random pad kept in its own allocation.
        if self._pad is None:
            self._pad = bytearray(os.urandom(self._padded))
        for i in range(self._padded):
            self._store[i] ^= self._pad[i]
        self._protected_by = "xor-pad"

    def _unprotect(self) -> None:
        """Undo :meth:`_protect`.  Caller holds the guard."""
        if self._protected_by == "CryptProtectMemory":
            if not _PLATFORM.unprotect(ctypes.c_void_p(self._address()),
                                       ctypes.c_ulong(self._padded),
                                       ctypes.c_ulong(_SAME_PROCESS)):
                raise RuntimeError("CryptUnprotectMemory failed; the key is lost.")
        elif self._protected_by == "xor-pad":
            assert self._pad is not None
            for i in range(self._padded):
                self._store[i] ^= self._pad[i]
        self._protected_by = "none"

    # -- the API ----------------------------------------------------------
    def __len__(self) -> int:
        return self._length

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def protection(self) -> str:
        """Which mechanism is shielding the idle buffer, for reporting."""
        return "CryptProtectMemory" if _PLATFORM.protect is not None else "xor-pad"

    @property
    def pages_locked(self) -> bool:
        """True when the key cannot be paged out to disk."""
        return self._locked

    @contextmanager
    def exposed(self) -> Iterator[memoryview]:
        """
        Yield the plaintext key for the duration of the block.

        Re-entrant: nested blocks on one secret share a single unprotect, so
        a caller does not have to care whether its own caller already opened
        it.  Protection returns when the outermost block exits, including by
        exception.
        """
        with self._guard:
            if self._closed:
                raise ValueError("This secret has been destroyed.")
            if self._depth == 0:
                self._unprotect()
            self._depth += 1
        try:
            yield memoryview(self._store)[:self._length]
        finally:
            with self._guard:
                self._depth -= 1
                if self._depth == 0 and not self._closed:
                    self._protect()

    @classmethod
    def random(cls, length: int) -> "SecretBytes":
        """
        A fresh random secret, with no plaintext copy left anywhere.

        ``os.urandom`` returns ``bytes``, so there is always a moment when the
        value exists as an ordinary object.  Generating here rather than in the
        caller means that object is known to be unshared, so it can be — and
        is — scrubbed immediately.  A caller doing ``SecretBytes(os.urandom(32))``
        cannot do that, and leaves the key in the heap.
        """
        raw = os.urandom(length)
        seed = bytearray(raw)
        # os.urandom hands back `bytes`, which cannot be zeroed by rebinding.
        # Scrubbing it is not optional: without this line a freshly generated
        # key had a second, unprotected copy sitting in the heap, which is
        # precisely what this class exists to prevent. The memory scan in
        # tests/test_memory.py is what caught it.
        zero_bytes(raw, expect_sole_reference=False)
        try:
            return cls.take(seed)
        finally:
            secure_zero(seed)

    @classmethod
    def take(cls, source: Union[bytes, bytearray]) -> "SecretBytes":
        """
        Build a secret and destroy the original.

        ``SecretBytes(x)`` deliberately leaves ``x`` alone, because it has no
        way to know whether the caller still needs it.  The cost of that is a
        plaintext copy left in the heap, so when the caller *is* finished with
        the source, this is the constructor to use.
        """
        secret = cls(source)
        if isinstance(source, bytearray):
            secure_zero(source)
        else:
            zero_bytes(source, expect_sole_reference=False)
        return secret

    def copy(self) -> "SecretBytes":
        """A second, independently protected secret with the same value."""
        with self.exposed() as view:
            return SecretBytes(view)

    def equals(self, other: Union[bytes, bytearray, memoryview]) -> bool:
        """Constant-time comparison, for tests and key-identity checks."""
        import hmac
        with self.exposed() as view:
            return hmac.compare_digest(bytes(view), bytes(other))

    def close(self) -> None:
        """Zero the key and release the pages.  Safe to call twice."""
        with self._guard:
            if self._closed:
                return
            self._closed = True
            if self._pad is not None:
                secure_zero(self._pad)
                self._pad = None
            secure_zero(self._store)
            if self._locked and _PLATFORM.unlock_pages is not None:
                try:
                    _PLATFORM.unlock_pages(ctypes.c_void_p(self._address()),
                                           ctypes.c_size_t(self._padded))
                except OSError:
                    pass
                self._locked = False
            self._protected_by = "none"

    def __enter__(self) -> "SecretBytes":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def __del__(self) -> None:
        # A missed close() must not leave the key behind, but __del__ is a
        # backstop and not the plan: it runs whenever the collector gets to it.
        try:
            self.close()
        except Exception:
            pass

    def __repr__(self) -> str:
        state = "destroyed" if self._closed else f"{self._length} bytes, protected"
        return f"<SecretBytes {state}>"


def encode_secret(text: str) -> bytearray:
    """
    Encode a password to a scrubbable buffer, leaving no ``bytes`` behind.

    ``text.encode("utf-8")`` returns an immutable object that cannot be zeroed
    by assignment, and it is a copy of the password. Measurement found exactly
    that copy still in memory after a sign-in. Here the encoding is made,
    copied into a ``bytearray`` the caller can zero, and the intermediate is
    scrubbed before it can be lost track of.

    The ``str`` the caller holds is a separate matter and is not touched: a
    Python ``str`` is immutable and interned, and for an ASCII password its
    internal buffer holds the same bytes. Removing that would mean never
    letting the password be a ``str`` in the first place, which the GUI
    toolkit's entry widgets do not permit. It is a real remaining copy and is
    documented as one rather than papered over.
    """
    encoded = text.encode("utf-8")
    try:
        return bytearray(encoded)
    finally:
        zero_bytes(encoded, expect_sole_reference=False)


def memory_protection_report() -> dict:
    """What this platform actually provides, for the GUI and the CLI."""
    return {
        "page_locking": _PLATFORM.lock_pages is not None,
        "idle_protection": ("CryptProtectMemory" if _PLATFORM.protect is not None
                            else "xor-pad"),
        "notes": list(_PLATFORM.notes),
    }
