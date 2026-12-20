"""
Cross-platform advisory file locking.

CryptBox can be open twice at once — two windows, a window and the CLI, or two
accounts on one machine — and every account file is a read-modify-write.
Without a lock, the second writer silently discards the first one's changes.

Two layers are needed, each for its own reason:

* a **process-wide re-entrant lock**, because the GUI does vault work on
  worker threads, and because two different ``Account`` objects can refer to
  the same file — so ownership is tracked per *path*, not per lock object,
  or the same thread would deadlock against itself;
* an **OS file lock**, because separate processes share nothing else. It is
  taken once per path, by the outermost holder.

The lock is advisory: it coordinates cooperating CryptBox instances and does
not stop anything that ignores it. The security boundary is encryption, which
holds regardless of who writes the file.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from typing import Dict, Optional

__all__ = ["FileLock", "LockTimeout", "fsync_directory", "replace_atomic"]


class LockTimeout(OSError):
    """Another holder kept the lock for too long."""


if sys.platform == "win32":
    import msvcrt

    def _os_acquire(handle) -> None:
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)

    def _os_release(handle) -> None:
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _os_acquire(handle) -> None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _os_release(handle) -> None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


class _PathState:
    """Shared lock state for one lock file, however many objects refer to it."""

    __slots__ = ("rlock", "depth", "handle")

    def __init__(self) -> None:
        # Re-entrant: one thread may legitimately nest lock acquisitions.
        self.rlock = threading.RLock()
        self.depth = 0
        self.handle = None


_STATES: Dict[str, _PathState] = {}
_REGISTRY_GUARD = threading.Lock()


def _state_for(path: str) -> _PathState:
    key = os.path.normcase(os.path.abspath(path))
    with _REGISTRY_GUARD:
        state = _STATES.get(key)
        if state is None:
            state = _PathState()
            _STATES[key] = state
        return state


class FileLock:
    """
    An exclusive advisory lock on ``path + '.lock'``, used as a context manager.

        with account.lock():
            ...read, modify, write...
    """

    def __init__(self, path: str, timeout: float = 20.0, poll: float = 0.01):
        self.path = path + ".lock"
        self.timeout = timeout
        self.poll = poll
        self._state = _state_for(self.path)

    def __enter__(self) -> "FileLock":
        state = self._state
        if not state.rlock.acquire(timeout=self.timeout):
            raise LockTimeout(
                f"Timed out waiting for another part of this program to finish "
                f"with {os.path.basename(self.path)}."
            )
        try:
            if state.depth == 0:
                state.handle = self._open_and_lock()
            state.depth += 1
            return self
        except BaseException:
            state.rlock.release()
            raise

    def __exit__(self, *_exc_info) -> None:
        state = self._state
        state.depth -= 1
        try:
            if state.depth == 0 and state.handle is not None:
                handle, state.handle = state.handle, None
                try:
                    _os_release(handle)
                finally:
                    handle.close()
        finally:
            state.rlock.release()

    def _open_and_lock(self):
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        handle = open(self.path, "a+b")
        try:
            # Windows locks a byte range; locking past EOF is unreliable, so
            # make sure there is a byte to lock.
            if os.fstat(handle.fileno()).st_size == 0:
                handle.write(b"\0")
                handle.flush()
        except OSError:
            pass

        deadline = time.monotonic() + self.timeout
        while True:
            try:
                _os_acquire(handle)
                return handle
            except OSError:
                if time.monotonic() >= deadline:
                    handle.close()
                    raise LockTimeout(
                        f"Timed out waiting for another CryptBox instance to "
                        f"finish writing. If no other copy is running, delete "
                        f"{self.path} and try again."
                    ) from None
                time.sleep(self.poll)


def replace_atomic(src: str, dst: str, *, attempts: int = 60,
                   delay: float = 0.04) -> None:
    """
    ``os.replace`` with a short retry, for Windows.

    On Windows a rename fails outright if *any* process holds the destination
    open — another CryptBox instance part-way through a read, an antivirus
    scanner, a backup agent, or Explorer's preview pane. The rename is still
    atomic; it just needs the moment to pass. Retrying briefly turns a hard
    failure into a short wait.

    POSIX cannot fail this way, so the loop returns on the first attempt.
    """
    last: Optional[OSError] = None
    for attempt in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError as exc:
            last = exc
            if attempt + 1 < attempts:
                time.sleep(delay)
    raise last if last is not None else OSError(f"Could not replace {dst}")


def fsync_directory(path: str) -> None:
    """
    Flush a directory entry, so a rename survives power loss.

    ``os.replace`` is atomic, but on POSIX the *directory entry* may still be
    in cache afterwards. Windows has no equivalent call and does not need one,
    so this is a no-op there.
    """
    if sys.platform == "win32":
        return
    directory = os.path.dirname(os.path.abspath(path)) or "."
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)
