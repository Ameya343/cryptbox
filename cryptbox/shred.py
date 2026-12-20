"""
File hashing and best-effort secure deletion.

Read this before relying on :func:`secure_delete`
-------------------------------------------------
Overwriting a file's bytes reliably destroys the data **only on a traditional
spinning hard disk**.  On anything modern it usually does not, because the
storage layer does not overwrite in place:

* **SSDs and flash** (including USB sticks and SD cards) use wear levelling.
  A write goes to a fresh physical page; the old page keeps your data until
  the controller happens to erase it.  You cannot address it from software.
* **Copy-on-write filesystems** (Btrfs, ZFS, APFS, ReFS) write new blocks
  rather than replacing old ones.  Snapshots keep the old content on purpose.
* **Journalling filesystems** (NTFS, ext4) may hold fragments in the journal.
* Backups, shadow copies, cloud sync and swap files all keep their own copies
  that this function cannot reach.

What actually works: encrypt the file, then delete the plaintext normally.
If the plaintext never existed unencrypted on that disk, there is nothing to
shred.  Full-disk encryption makes a discarded drive unreadable regardless.

This function is still offered because on the right hardware it does help,
and because overwriting before unlinking is better than not.  The GUI states
the same caveat rather than implying the data is unrecoverable.
"""

from __future__ import annotations

import hashlib
import os
import secrets
from typing import Callable, Optional

__all__ = ["sha256_file", "hash_file", "secure_delete", "ShredResult", "format_size"]

_READ_SIZE = 1024 * 1024
ALGORITHMS = ("sha256", "sha512", "sha3_256", "blake2b")


class ShredResult:
    """What :func:`secure_delete` actually managed to do."""

    def __init__(self, path: str, passes: int, overwritten: bool, removed: bool,
                 note: str = ""):
        self.path = path
        self.passes = passes
        self.overwritten = overwritten
        self.removed = removed
        self.note = note

    def __bool__(self) -> bool:
        return self.removed

    def __repr__(self) -> str:
        return (f"ShredResult(path={self.path!r}, passes={self.passes}, "
                f"overwritten={self.overwritten}, removed={self.removed})")


def hash_file(path: str, algorithm: str = "sha256",
              progress: Optional[Callable[[int, int], None]] = None) -> str:
    """Hex digest of a file, read in chunks so size does not matter."""
    if algorithm not in ALGORITHMS:
        raise ValueError(f"Unknown algorithm {algorithm!r}. "
                         f"Choose one of: {', '.join(ALGORITHMS)}.")
    digest = hashlib.new(algorithm)
    total = os.path.getsize(path)
    done = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_READ_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            done += len(chunk)
            if progress is not None:
                progress(done, total)
    return digest.hexdigest()


def sha256_file(path: str, progress=None) -> str:
    """Convenience wrapper: SHA-256 of a file."""
    return hash_file(path, "sha256", progress)


def secure_delete(path: str, passes: int = 3,
                  progress: Optional[Callable[[int, int], None]] = None) -> ShredResult:
    """
    Overwrite a file, then delete it.  See the module docstring for the limits.

    The last pass is zeros rather than random, so a casual look at the raw
    device does not show a suspicious block of high-entropy data where the
    file used to be.
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    if passes < 1:
        raise ValueError("At least one pass is required.")

    size = os.path.getsize(path)
    overwritten = False
    note = ""

    try:
        with open(path, "r+b", buffering=0) as fh:
            for index in range(passes):
                final = index == passes - 1
                fh.seek(0)
                written = 0
                while written < size:
                    block = min(_READ_SIZE, size - written)
                    fh.write(bytes(block) if final else secrets.token_bytes(block))
                    written += block
                    if progress is not None:
                        progress(index * size + written, passes * size)
                fh.flush()
                os.fsync(fh.fileno())
        overwritten = True
    except OSError as exc:
        note = (f"Could not overwrite the contents ({exc.strerror or exc}); "
                f"the file will still be deleted.")

    # Rename before unlinking: on many filesystems the directory entry keeps
    # the old name around, which leaks what the file was called.
    target = path
    try:
        directory = os.path.dirname(path) or "."
        for _ in range(3):
            candidate = os.path.join(directory, secrets.token_hex(12))
            if not os.path.exists(candidate):
                os.replace(target, candidate)
                target = candidate
                break
    except OSError:
        pass

    try:
        os.remove(target)
        removed = True
    except OSError as exc:
        removed = False
        note = f"Could not delete the file: {exc.strerror or exc}"

    return ShredResult(path, passes, overwritten, removed, note)


def format_size(count: int) -> str:
    """Human-readable byte count."""
    value = float(count)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"
