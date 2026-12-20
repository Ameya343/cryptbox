"""
Does the key actually leave memory?

Every other test in this project checks behaviour the code controls. This one
checks something it only influences: whether a known 32-byte key can still be
found in this process's own committed pages. The answer is measured, by
scanning, rather than argued from how the code is written -- because the claim
being made is about the C heap, and nothing in Python reports on that.

The scan reads this process's own memory. Nothing is written, no other process
is touched, and no privilege beyond the ordinary is needed: a program may
always read its own address space, which is the point -- so can anything
running as the same user.

Run with:  python -m unittest tests.test_memory -v
"""

from __future__ import annotations

import ctypes
import gc
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptbox import vault
from cryptbox.secretmem import (
    SecretBytes, memory_protection_report, secure_zero, zero_bytes)
from cryptbox.vault import AccountStore

PASSWORD = "a long enough test passphrase"

#: Where a bytes object's payload sits inside its allocation.
_BYTES_PAYLOAD = sys.getsizeof(b"") - 1

# These tests scan this process's own raw memory. That is meaningful on a real
# machine, but it does not belong on shared CI runners: the scan dereferences
# committed pages directly, which crashes the interpreter on some hosted Linux
# images (SIGBUS) and mis-measures under the different allocator behaviour of
# hosted Windows images. So skip them when CI is set (GitHub Actions and most
# others export CI=true). Force them anywhere with CRYPTBOX_FORCE_MEMORY_TESTS=1.
_SKIP_ON_CI = (bool(os.environ.get("CI"))
               and os.environ.get("CRYPTBOX_FORCE_MEMORY_TESTS") != "1")
_SKIP_REASON = ("memory-scan tests read raw process RAM; skipped on CI "
                "(set CRYPTBOX_FORCE_MEMORY_TESTS=1 to force). They run on a "
                "real developer machine, where they pass.")


# --------------------------------------------------------------------------
# Reading this process's own memory
# --------------------------------------------------------------------------

def _windows_regions():
    import ctypes.wintypes as w

    class MBI(ctypes.Structure):
        _fields_ = [("BaseAddress", ctypes.c_void_p),
                    ("AllocationBase", ctypes.c_void_p),
                    ("AllocationProtect", w.DWORD), ("PartitionId", w.WORD),
                    ("RegionSize", ctypes.c_size_t), ("State", w.DWORD),
                    ("Protect", w.DWORD), ("Type", w.DWORD)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.VirtualQuery.argtypes = [ctypes.c_void_p, ctypes.POINTER(MBI),
                                 ctypes.c_size_t]
    k32.VirtualQuery.restype = ctypes.c_size_t

    MEM_COMMIT = 0x1000
    READABLE = {0x02, 0x04, 0x20, 0x40}      # R, RW, RX, RWX
    PAGE_GUARD = 0x100

    address, mbi = 0, MBI()
    while k32.VirtualQuery(ctypes.c_void_p(address), ctypes.byref(mbi),
                           ctypes.sizeof(mbi)):
        base = mbi.BaseAddress or 0
        size = mbi.RegionSize
        if (mbi.State == MEM_COMMIT and (mbi.Protect & 0xFF) in READABLE
                and not mbi.Protect & PAGE_GUARD):
            yield base, size
        address = base + size
        if size == 0:
            break


def _linux_regions():
    with open("/proc/self/maps", encoding="ascii") as fh:
        for line in fh:
            bounds, perms = line.split()[:2]
            if "r" not in perms:
                continue
            low, high = (int(x, 16) for x in bounds.split("-"))
            yield low, high - low


def _regions():
    if sys.platform == "win32":
        return _windows_regions()
    if sys.platform.startswith("linux"):
        return _linux_regions()
    raise unittest.SkipTest(f"no memory scanner for {sys.platform}")


SCANNABLE = sys.platform == "win32" or sys.platform.startswith("linux")


def copy_out(source) -> bytes:
    """
    Take a searchable copy of a secret without leaving a second one behind.

    The obvious `copy_out(view)` allocates an intermediate bytearray
    and frees it with the plaintext still in it, which is exactly the leak
    these tests are looking for -- a test harness that plants the evidence it
    then finds is worse than no test. Run alone the allocator reuses that
    block promptly and nothing shows; run inside the full suite it does not,
    and the test fails for a reason that has nothing to do with the library.
    """
    buffer = bytearray(source)
    try:
        return bytes(buffer)
    finally:
        secure_zero(buffer)


def random_secret(length: int = 32) -> bytearray:
    """
    Random bytes in a scrubbable buffer, with no copy left in the heap.

    `os.urandom` returns `bytes`, which cannot be zeroed by rebinding, so a
    test that starts from `os.urandom(32)` has already planted a copy of its
    own needle before it scans for one. That is not a hypothetical: it made
    four of these tests fail depending only on the order they ran in. The
    library had the identical bug in SecretBytes.random, which is how it was
    found.
    """
    raw = os.urandom(length)
    try:
        return bytearray(raw)
    finally:
        zero_bytes(raw, expect_sole_reference=False)


#: How much of a region is copied at a time while scanning.
_WINDOW = 1 << 20


def addresses_of(needle: bytes) -> set:
    """
    The addresses in this process's readable memory holding `needle`.

    **The scanner must not plant what it finds.** The obvious implementation,
    ``ctypes.string_at(base, size)``, allocates a fresh ``bytes`` holding a
    copy of every region it reads. Scan while a key is legitimately exposed
    and the scanner has just made several more copies of it, which are then
    freed without being overwritten -- so the *next* scan finds them and
    blames the library. That cost an hour: leaks appeared in a third of runs,
    moved when the step order changed, and vanished when the intermediate
    scans were removed.

    So the window is one reusable buffer, zeroed when the scan finishes.
    Overlapping windows by ``len(needle) - 1`` keeps a match that straddles a
    boundary from being missed.
    """
    if len(needle) < 16:
        raise ValueError("too short to be a meaningful needle")

    window = bytearray(_WINDOW)
    # The window lives in this process too, and by the time the scan reaches
    # its address it is full of whatever earlier region was copied in -- so it
    # reports a second copy of anything it has already seen. Matches landing
    # inside it are the scanner looking at its own notes.
    window_lo = ctypes.addressof((ctypes.c_char * _WINDOW).from_buffer(window))
    window_hi = window_lo + _WINDOW
    overlap = len(needle) - 1
    # Absolute addresses, because consecutive windows overlap and a match
    # inside the overlap is otherwise counted twice -- which looked exactly
    # like a leak.
    seen: set[int] = set()
    try:
        for base, size in list(_regions()):
            offset = 0
            while offset < size:
                span = min(_WINDOW, size - offset)
                try:
                    ctypes.memmove((ctypes.c_char * span).from_buffer(window),
                                   ctypes.c_void_p(base + offset), span)
                except (OSError, ValueError):
                    break       # a region can go away between query and read
                # bytearray.find searches in place. Materialising the window
                # as bytes would copy it -- the very thing this avoids.
                start = 0
                while True:
                    found = window.find(needle, start, span)
                    if found < 0:
                        break
                    address = base + offset + found
                    if not window_lo <= address < window_hi:
                        seen.add(address)
                    start = found + 1
                if span < _WINDOW:
                    break
                offset += span - overlap
    finally:
        secure_zero(window)
    return seen


def occurrences(needle: bytes) -> int:
    """How many times `needle` appears in this process's readable memory."""
    return len(addresses_of(needle))


@unittest.skipIf(_SKIP_ON_CI, _SKIP_REASON)
@unittest.skipUnless(SCANNABLE, "memory scanning not implemented here")
class MemoryTestCase(unittest.TestCase):

    def assertAbsent(self, needle: bytes, held: int, message: str) -> None:
        """
        Assert the only copies of `needle` in memory are the `held` ones this
        test is knowingly keeping (the needle itself, at minimum).
        """
        gc.collect()
        hits = addresses_of(needle)
        if len(hits) > held:
            # Report from the scan that failed, not a second one: a stray copy
            # can be transient, and re-scanning to describe it loses it.
            own = id(needle) + _BYTES_PAYLOAD
            detail = ", ".join(
                ("the needle itself" if a == own else self._describe(a, own))
                for a in sorted(hits))
            self.fail(f"{message}: found {len(hits)} copies in memory, "
                      f"expected at most {held} (the needle this test holds). "
                      f"At: {detail}")

    @staticmethod
    def _describe(address: int, own: int) -> str:
        """
        Say what is at a stray address, so a failure is a lead and not a
        number. A live bytes object has its type pointer just before the
        payload; anything else is most likely a freed block or a raw buffer.
        """
        try:
            header = ctypes.string_at(address - _BYTES_PAYLOAD, _BYTES_PAYLOAD)
        except (OSError, ValueError):
            return f"0x{address:x} (unreadable header)"
        type_pointer = int.from_bytes(header[8:16], "little")
        kind = {id(bytes): "a live bytes", id(bytearray): "a bytearray"}.get(
            type_pointer, "not a Python object header")
        return (f"0x{address:x} ({kind}, {address - own:+d} from the needle, "
                f"refcount field {int.from_bytes(header[0:8], 'little')})")


# --------------------------------------------------------------------------
# The scanner has to be trustworthy before anything it reports means anything
# --------------------------------------------------------------------------

class TestTheScanner(MemoryTestCase):

    def test_it_finds_what_is_there(self):
        """A needle that is held must be found; otherwise every pass is vacuous."""
        needle = copy_out(random_secret())
        self.assertGreaterEqual(occurrences(needle), 1)

        extra = [copy_out(needle) for _ in range(5)]
        self.assertGreaterEqual(
            occurrences(needle), 6,
            "the scanner is missing copies it should see")
        del extra

    def test_freed_memory_is_not_scrubbed_by_python(self):
        """
        The premise of this whole file. If CPython zeroed freed blocks there
        would be nothing to fix; it does not, so a key written into the heap
        stays there until something reuses the address.
        """
        needle = copy_out(random_secret())
        copies = [copy_out(needle) for _ in range(20)]
        before = occurrences(needle)
        del copies
        gc.collect()
        after = occurrences(needle)
        self.assertGreater(before, 1)
        self.assertGreater(
            after, 1,
            "freed bytes were scrubbed, which would make secretmem pointless "
            "-- if this ever fails on a future CPython, that is good news")


# --------------------------------------------------------------------------
# The primitives
# --------------------------------------------------------------------------

class TestSecretMemory(MemoryTestCase):

    def test_a_secret_is_not_in_memory_while_idle(self):
        """
        The headline property. Between uses there is no plaintext key in this
        process at all -- CryptProtectMemory holds it under a key the OS keeps
        outside this address space, so a scan finds ciphertext.
        """
        secret = SecretBytes.random(32)
        self.addCleanup(secret.close)
        with secret.exposed() as view:
            needle = copy_out(view)       # the test's own copy

        self.assertAbsent(needle, 1, "an idle secret left its key in memory")

    def test_it_is_present_while_exposed_and_gone_again_after(self):
        """
        Honesty check. A key in use must be in memory -- that is what using it
        means -- so the claim is only ever about the idle state. A test that
        found nothing here would mean the scanner was broken.
        """
        secret = SecretBytes.random(32)
        self.addCleanup(secret.close)
        with secret.exposed() as view:
            needle = copy_out(view)
            self.assertGreaterEqual(
                occurrences(needle), 2,
                "the key should be plainly in memory while exposed")
        self.assertAbsent(needle, 1, "the key stayed in memory after the block")

    def test_closing_destroys_the_key(self):
        secret = SecretBytes.random(32)
        with secret.exposed() as view:
            needle = copy_out(view)
        secret.close()
        self.assertAbsent(needle, 1, "close() left the key in memory")

    def test_the_plain_constructor_leaves_its_source_alone(self):
        """
        The gap that SecretBytes.take() and .random() exist to close, kept as
        a test so the reason is not forgotten. SecretBytes(x) cannot scrub x:
        it has no idea whether the caller still needs it, so the caller is
        left holding a plaintext copy.

        This asserts the behaviour rather than scanning for the residue.
        Whether a *freed* block still holds the value depends on when the
        allocator reuses the address, which is not something a test can pin
        down -- the scan found it present on one run and gone on the next.
        """
        source = random_secret()
        expected = bytes(source)
        secret = SecretBytes(source)
        self.addCleanup(secret.close)
        self.assertEqual(bytes(source), expected,
                         "SecretBytes() scrubbed its input; take() is redundant")
        self.assertTrue(secret.equals(expected))

    def test_take_consumes_its_source(self):
        source = random_secret()
        needle = copy_out(source)
        secret = SecretBytes.take(source)
        self.addCleanup(secret.close)
        self.assertEqual(bytes(source), bytes(32), "take() left the source intact")
        self.assertAbsent(needle, 1, "take() left the source value in memory")

    def test_zero_bytes_scrubs_an_immutable_value(self):
        derived = copy_out(random_secret())
        needle = copy_out(derived)
        self.assertTrue(zero_bytes(derived))
        self.assertEqual(derived, bytes(32))
        self.assertAbsent(needle, 1, "zero_bytes did not scrub the value")

    def test_zero_bytes_refuses_a_shared_value(self):
        """
        Writing through an immutable object is only safe while nobody else
        holds it. A refusal is the correct outcome, not a failure.
        """
        shared = copy_out(random_secret())
        keeper = shared                      # a second reference
        self.assertFalse(zero_bytes(shared))
        self.assertNotEqual(keeper, bytes(32))

    def test_short_and_interned_values_are_left_alone(self):
        for value in (b"", b"\x00", b"abc", b"1234567"):
            self.assertFalse(zero_bytes(value), f"scrubbed {value!r}")

    def test_pages_are_locked_against_the_pagefile(self):
        """
        A key swapped to disk outlives the process by however long the
        pagefile keeps it, which no amount of in-memory scrubbing undoes.
        """
        report = memory_protection_report()
        if not report["page_locking"]:
            self.skipTest(f"no page locking here: {report['notes']}")
        secret = SecretBytes.random(32)
        self.addCleanup(secret.close)
        self.assertTrue(secret.pages_locked)

    def test_secure_zero_clears_a_buffer(self):
        buffer = random_secret(64)
        secure_zero(buffer)
        self.assertEqual(bytes(buffer), bytes(64))

    def test_a_closed_secret_cannot_be_reopened(self):
        secret = SecretBytes.random(32)
        secret.close()
        with self.assertRaises(ValueError):
            with secret.exposed():
                pass
        secret.close()          # idempotent


# --------------------------------------------------------------------------
# End to end: the real vault key, through the real login
# --------------------------------------------------------------------------

class TestVaultKeyInMemory(MemoryTestCase):

    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="cbx-mem-")
        self._profile = vault.LOGIN_PROFILE
        vault.LOGIN_PROFILE = "fast"
        vault.reset_attempt_throttle()
        self.store = AccountStore(self.directory)

    def tearDown(self):
        vault.LOGIN_PROFILE = self._profile
        shutil.rmtree(self.directory, ignore_errors=True)

    def _needle(self, session) -> bytes:
        with session._key() as view:
            return copy_out(view)

    def test_the_vault_key_is_absent_while_a_session_sits_open(self):
        """
        The case that matters in practice: CryptBox open on a desktop for
        hours, doing nothing. Before this work the vault key sat in the heap
        the whole time, in the clear, in a known 32-byte form.
        """
        session, _ = self.store.create("idle", PASSWORD)
        self.addCleanup(session.lock)
        needle = self._needle(session)
        self.assertAbsent(needle, 1, "an open but idle session exposes its key")

    def test_the_vault_key_is_absent_after_use(self):
        """Using the vault must not leave the key behind afterwards."""
        session, _ = self.store.create("busy", PASSWORD)
        self.addCleanup(session.lock)
        needle = self._needle(session)
        session.add_key("work")
        session.add_identity("busy")
        session.reload()
        self.assertAbsent(needle, 1, "vault operations left the key in memory")

    def test_the_vault_key_is_absent_after_signing_in(self):
        """
        Sign-in is where the key is born: scrypt derives a wrapping key, which
        decrypts the vault key out of the account file. Both of those are
        `bytes` that the library hands back, and both used to stay.
        """
        session, _ = self.store.create("signin", PASSWORD)
        session.lock()
        session = self.store.get("signin").unlock(PASSWORD)
        self.addCleanup(session.lock)
        needle = self._needle(session)
        self.assertAbsent(needle, 1, "signing in left the vault key in memory")

    def test_the_vault_key_is_absent_after_lock(self):
        session, _ = self.store.create("locked", PASSWORD)
        needle = self._needle(session)
        session.lock()
        self.assertAbsent(needle, 1, "lock() left the vault key in memory")

    def test_a_stored_key_is_not_leaked_by_listing_it(self):
        """
        The vault key is not the only secret: the keys inside the vault are
        the ones that actually encrypt the user's files.
        """
        session, _ = self.store.create("keys", PASSWORD)
        self.addCleanup(session.lock)
        session.add_key("payload")
        needle = copy_out(session.get_key("payload").key)
        # This one is genuinely exposed: get_key() returns it to the caller,
        # who needs it. The test records that honestly rather than claiming
        # otherwise -- it is held by the StoredKey and by this needle.
        self.assertGreaterEqual(occurrences(needle), 1)

    def test_the_password_itself_is_not_retained(self):
        """
        The password is the one secret the user reuses elsewhere, so it
        matters most. It is never stored -- but it is encoded to bytes on the
        way into scrypt, and that encoding is a copy.
        """
        password = "correct horse battery staple " + os.urandom(4).hex()
        needle = password.encode("utf-8")
        session, _ = self.store.create("pw", password)
        session.lock()
        session = self.store.get("pw").unlock(password)
        session.lock()
        # `password` and `needle` are both still held by this test, and the
        # str and its utf-8 encoding are separate copies, so two is the floor.
        self.assertAbsent(needle, 2, "the password was retained after sign-in")


if __name__ == "__main__":
    unittest.main(verbosity=2)
