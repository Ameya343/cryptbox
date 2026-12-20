"""
Accounts and encrypted vaults.

The security property that matters
----------------------------------
Logging in is not a check that the UI performs and could skip.  Each account
holds a random 256-bit **vault key**, and that key is stored only in wrapped
form — encrypted under a key derived from the account's password by scrypt.
"Logging in" *is* the act of decrypting the vault key.  A wrong password does
not fail a comparison; it fails authenticated decryption, and the vault stays
unreadable bytes on disk.

Consequences, stated plainly:

* There is **no admin account and no master key**.  Nothing in this program
  can open an account's vault without that account's password or its recovery
  key.  That is a deliberate design choice, not an omission.
* If both the password and the recovery key are lost, the vault is gone.
* Accounts on one machine are isolated from each other cryptographically, not
  merely by a login screen.

Rewriting the account file does not help an attacker.  They can replace the
wrapped vault key with one they control and "log in", but the vault key they
get is their own, and it does not decrypt the vault.  All they achieve is
destroying the account — which anyone able to write the file could do with
``del`` anyway.

Concurrency
-----------
Every mutation is a read-modify-write, and CryptBox can be open more than once
(two windows, a window and the CLI).  So each mutation runs under an exclusive
file lock and **re-reads the vault from disk first**, rather than writing back
a snapshot taken when the session opened.  Without that, the second writer
silently discards the first one's changes.

On the failed-attempt counters
------------------------------
There are two, because they fail in opposite directions.

``failed_attempts`` in the account file survives a restart, but anyone with
write access to that file can zero it.  The in-memory counter in
:class:`_Attempts` is the reverse: rewriting the file does not reach it, but
it dies with the process.

Neither is a security boundary.  The real defence against guessing is
scrypt's cost, which is why the login profile is deliberately slow, and that
cost applies to an offline attacker who ignores both counters.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import stat
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterator, Optional, TypeVar, Union

from . import hardware, pqc
from .secretmem import (
    SecretBytes, encode_secret, secure_zero, zero_bytes)
from .core import (
    CryptBoxError, DecryptionFailed, KEY_SIZE, PROFILES, ScryptParams,
    decrypt_bytes, derive_key, encrypt_bytes, generate_key, key_fingerprint,
)
from .locking import FileLock, LockTimeout, fsync_directory, replace_atomic

__all__ = [
    "VaultError", "AuthenticationError", "AccountExists", "NoSuchAccount",
    "AccountCorrupt", "BackupAvailable", "AccountStore", "Account", "Session",
    "StoredKey", "format_recovery_key",
]

ACCOUNT_FORMAT = "cryptbox-account"
ACCOUNT_VERSION = 1
ACCOUNT_SUFFIX = ".account"
VAULT_SUITE = "cascade"      # the vault is small; cascade costs nothing here
LOGIN_PROFILE = "balanced"   # ~0.43 s per attempt
RECOVERY_BYTES = 20          # 160 bits -> 32 base32 chars

_B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_REQUIRED_FIELDS = ("username", "wrapped_keys", "vault")

#: Anything the cryptographic primitives will accept without a copy being
#: made. Spelled out because passing a buffer rather than ``bytes`` is the
#: point: see cryptbox.secretmem.
_Buffer = Union[bytes, bytearray, memoryview]

T = TypeVar("T")


class VaultError(CryptBoxError):
    """Something went wrong with an account or its vault."""


class AuthenticationError(VaultError):
    """The password or recovery key was wrong."""


class AccountExists(VaultError):
    """An account with that name is already registered."""


class NoSuchAccount(VaultError):
    """No account is registered under that name."""


class AccountCorrupt(VaultError):
    """The account file could not be read or is missing required fields."""


class BackupAvailable(AccountCorrupt):
    """
    The live account file is unreadable, but its ``.bak`` copy is intact.

    This is deliberately raised rather than handled.  A backup is by
    definition an *older* state, so loading one is a rollback: a password the
    user changed, a contact they deleted, or a key they revoked can come back.
    That decision belongs to the person who owns the account, not to code
    recovering quietly in the background.

    Subclasses :class:`AccountCorrupt` so existing handlers still catch it;
    callers that can ask the user should catch this first and offer the
    choice.
    """

    def __init__(self, message: str, *, path: str, reason: str):
        super().__init__(message)
        #: The account file whose backup is on offer.
        self.path = path
        #: Why the live file could not be read.
        self.reason = reason


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _b64(raw: bytes) -> str:
    return base64.b64encode(bytes(raw)).decode("ascii")


def _unb64(text: str) -> bytes:
    if not isinstance(text, str):
        raise AccountCorrupt("A stored field that should be text is not.")
    try:
        return base64.b64decode(text)
    except Exception as exc:  # noqa: BLE001
        raise AccountCorrupt("A stored field is not valid base64.") from exc


def default_data_dir() -> str:
    """Where accounts live, following each platform's convention."""
    if sys.platform == "win32":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
        return os.path.join(base, "CryptBox")
    if sys.platform == "darwin":
        return os.path.expanduser("~/Library/Application Support/CryptBox")
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "cryptbox")


def normalise_username(name: str) -> str:
    cleaned = " ".join(str(name).strip().split())
    if not cleaned:
        raise VaultError("A username is required.")
    if len(cleaned) > 64:
        raise VaultError("That username is too long (64 characters maximum).")
    return cleaned


def _account_id(username: str) -> str:
    """Filename for an account.  Hashed, so any username is filesystem-safe."""
    return hashlib.sha256(normalise_username(username).casefold().encode()).hexdigest()[:32]


def generate_recovery_key() -> bytes:
    return os.urandom(RECOVERY_BYTES)


def format_recovery_key(raw: bytes) -> str:
    """Render a recovery key as readable groups, e.g. ``ABCD-EFGH-...``."""
    text = base64.b32encode(bytes(raw)).decode("ascii").rstrip("=")
    return "-".join(text[i:i + 4] for i in range(0, len(text), 4))


def parse_recovery_key(text: str) -> bytes:
    cleaned = "".join(ch for ch in str(text).upper() if ch in _B32_ALPHABET)
    if not cleaned:
        raise VaultError("That does not look like a recovery key.")
    padded = cleaned + "=" * (-len(cleaned) % 8)
    try:
        raw = base64.b32decode(padded)
    except Exception as exc:  # noqa: BLE001
        raise VaultError("That recovery key is not valid.") from exc
    if len(raw) != RECOVERY_BYTES:
        raise VaultError("That recovery key is the wrong length.")
    return raw


def _wipe(buffer: Optional[bytearray]) -> None:
    """
    Overwrite key material in place.

    Only works because the key is held in a ``bytearray``.  Python copies that
    this code cannot see — the ``bytes`` handed to OpenSSL, for one — are not
    reachable, so this reduces the window rather than closing it.  Guaranteed
    erasure is not available to a pure-Python program.
    """
    if buffer:
        for index in range(len(buffer)):
            buffer[index] = 0


def _atomic_write_json(path: str, document: dict, *, keep_backup: bool = True) -> None:
    """
    Replace ``path`` with ``document``, atomically, keeping the previous copy.

    The temporary file carries the process id and a random suffix: a shared
    ``.part`` name is itself a concurrency bug, because two writers would
    interleave into one file and then publish the result.
    """
    if keep_backup and os.path.exists(path):
        try:
            shutil.copy2(path, path + ".bak")
        except OSError:
            pass  # a missing backup must not block the write

    tmp = f"{path}.{os.getpid()}.{secrets.token_hex(6)}.part"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(document, fh, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        replace_atomic(tmp, path)
        fsync_directory(path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _parse_document(text: str, origin: str) -> dict:
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AccountCorrupt(
            f"{origin} is not readable JSON; the file is damaged."
        ) from exc
    if not isinstance(document, dict):
        raise AccountCorrupt(f"{origin} does not contain an account record.")
    if document.get("format") != ACCOUNT_FORMAT:
        raise AccountCorrupt(f"{origin} is not a CryptBox account file.")
    if document.get("version") != ACCOUNT_VERSION:
        raise AccountCorrupt(
            f"{origin} is account format v{document.get('version')}; "
            f"this build reads v{ACCOUNT_VERSION}."
        )
    missing = [f for f in _REQUIRED_FIELDS if f not in document]
    if missing:
        raise AccountCorrupt(
            f"{origin} is missing required field(s): {', '.join(missing)}."
        )
    if not isinstance(document["wrapped_keys"], list):
        raise AccountCorrupt(f"{origin} has a malformed key-wrapping list.")
    if not isinstance(document["vault"], str):
        raise AccountCorrupt(f"{origin} has a malformed vault field.")
    return document


# --------------------------------------------------------------------------
# Failed-attempt throttling
# --------------------------------------------------------------------------

#: Failures before the backoff starts biting.
_FREE_ATTEMPTS = 5


class _Attempts:
    """
    An in-memory failed-attempt counter for one account file.

    This exists alongside the on-disk counter because the two fail in
    opposite directions.  The disk counter survives a restart but not an
    attacker with write access to the account file, who can simply zero it.
    This one is the reverse: rewriting the file does not reach it, but it
    dies with the process.

    **What is deliberately not here: a cap on concurrent attempts.**  One was
    written and then removed.  The argument for it was that a checked-then-
    released counter lets twenty guesses run at once before any of them
    scores.  True — but it defends against nobody.  An attacker holding the
    account file guesses offline with their own code and never calls this; an
    attacker able to run code in this process can call
    :func:`derive_key_from_secret` directly and skip it too.  The only party a
    cap reliably stopped was a legitimate user signing in from two windows at
    once.  A defence that catches no attacker and does catch the user is worse
    than none.

    Neither counter is a security boundary.  Guessing is expensive because
    scrypt is expensive, and that cost is the only part an attacker cannot
    opt out of.
    """

    __slots__ = ("_guard", "_failures", "_until")

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._failures = 0
        self._until = 0.0

    def remaining(self) -> float:
        with self._guard:
            return max(0.0, self._until - time.time())

    def failed(self) -> None:
        with self._guard:
            self._failures += 1
            if self._failures >= _FREE_ATTEMPTS:
                delay = min(300, 5 * (2 ** (self._failures - _FREE_ATTEMPTS)))
                self._until = time.time() + delay

    def succeeded(self) -> None:
        with self._guard:
            self._failures = 0
            self._until = 0.0


_ATTEMPTS: dict[str, _Attempts] = {}
_ATTEMPTS_GUARD = threading.Lock()


def _attempts_for(path: str) -> _Attempts:
    key = os.path.normcase(os.path.abspath(path))
    with _ATTEMPTS_GUARD:
        state = _ATTEMPTS.get(key)
        if state is None:
            state = _ATTEMPTS[key] = _Attempts()
        return state


def reset_attempt_throttle() -> None:
    """Forget every in-memory attempt counter.  For tests only."""
    with _ATTEMPTS_GUARD:
        _ATTEMPTS.clear()


def _read_document(path: str, *, allow_backup: bool = False) -> tuple[dict, bool]:
    """
    Load an account file under the lock.

    Returns ``(document, used_backup)``.

    Reading takes the lock too, not only writing.  On Windows a rename fails
    if the destination is open, so an unlocked reader makes a concurrent
    writer fail — which is exactly the race that showed up under stress.

    **On the backup, and rollback.**  A backup is by definition an older
    state, so loading one is a rollback: a password that was changed, or a
    contact that was deleted, comes back.  Earlier this happened
    automatically, and that was wrong — not because it hands an attacker a
    new capability (anyone who can write ``.bak`` can overwrite the live file
    with the same old copy) but because it reinstated a revoked password
    without anybody deciding to.

    So the backup is now opt-in.  With ``allow_backup`` false — the default —
    an unreadable live file raises :class:`BackupAvailable`, and the caller
    asks the user.  Only an explicit yes reaches here with it true.
    """
    with FileLock(path):
        return _read_document_unlocked(path, allow_backup=allow_backup)


def _load_candidate(candidate: str, label: str) -> tuple[Optional[dict], Optional[Exception]]:
    """Try one file.  Returns ``(document, None)`` or ``(None, error)``."""
    if not os.path.exists(candidate):
        return None, None
    try:
        with open(candidate, "rb") as fh:
            raw = fh.read()
        return _parse_document(raw.decode("utf-8"), label), None
    except UnicodeDecodeError as exc:
        error: Exception = AccountCorrupt(
            f"{label} contains binary data, not text; it is damaged.")
        error.__cause__ = exc
        return None, error
    except (AccountCorrupt, OSError) as exc:
        return None, exc


def _read_document_unlocked(path: str, *,
                            allow_backup: bool = False) -> tuple[dict, bool]:
    """The body of :func:`_read_document`; the caller must hold the lock."""
    document, primary_error = _load_candidate(path, "This account file")
    if document is not None:
        return document, False

    backup, _ = _load_candidate(path + ".bak", "The backup account file")

    if primary_error is None and backup is None:
        raise NoSuchAccount(f"No account file at {path}.")

    if primary_error is None:
        # No live file at all, only a backup — a rollback all the same.
        primary_error = AccountCorrupt("The live account file is missing.")

    reason = _readable(primary_error, path)

    if backup is not None:
        if not allow_backup:
            raise BackupAvailable(
                f"{reason} A backup copy from "
                f"{backup.get('updated') or backup.get('created') or 'an earlier time'} "
                f"can be loaded instead, but it is an older state: a password "
                f"change, a new key, or a deleted contact made since then "
                f"would be undone. Nothing has been loaded. Choose to use the "
                f"backup only if you accept losing those changes.",
                path=path, reason=reason,
            )
        return backup, True

    raise _as_corrupt(primary_error, reason)


def _readable(error: Exception, path: str) -> str:
    if isinstance(error, VaultError):
        return str(error)
    return f"The account file {path} could not be read: {error}"


def _as_corrupt(error: Exception, reason: str) -> Exception:
    if isinstance(error, VaultError):
        return error
    return AccountCorrupt(reason)


# --------------------------------------------------------------------------
# Vault contents
# --------------------------------------------------------------------------

@dataclass
class StoredKey:
    """A named symmetric key held in a vault."""

    label: str
    key: bytes
    created: str = field(default_factory=_now_iso)
    expires: str = ""
    notes: str = ""
    rotated_from: str = ""

    @property
    def fingerprint(self) -> str:
        return key_fingerprint(self.key)

    @property
    def expires_at(self) -> Optional[datetime]:
        return pqc._parse_iso(self.expires)

    @property
    def is_expired(self) -> bool:
        moment = self.expires_at
        return moment is not None and datetime.now(timezone.utc) > moment

    def days_until_expiry(self) -> Optional[int]:
        moment = self.expires_at
        if moment is None:
            return None
        return (moment - datetime.now(timezone.utc)).days

    def status(self) -> str:
        if self.is_expired:
            return "expired"
        remaining = self.days_until_expiry()
        if remaining is not None and remaining <= 30:
            return "expiring"
        return "valid"

    def to_dict(self) -> dict:
        return {
            "label": self.label, "key": _b64(self.key), "created": self.created,
            "expires": self.expires, "notes": self.notes,
            "rotated_from": self.rotated_from,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "StoredKey":
        try:
            return cls(
                label=data.get("label", "unnamed"),
                key=_unb64(data["key"]),
                created=data.get("created", ""),
                expires=data.get("expires", ""),
                notes=data.get("notes", ""),
                rotated_from=data.get("rotated_from", ""),
            )
        except KeyError as exc:
            raise AccountCorrupt("A stored key is missing its key material.") from exc


def _empty_vault() -> dict:
    return {
        "version": 1,
        "keys": [],
        "identities": [],
        "contacts": [],
        "certificates": [],
        "settings": {},
        "history": [],
    }


def _normalise_vault(data: Any) -> dict:
    """Tolerate a vault written by a slightly different build."""
    if not isinstance(data, dict):
        raise AccountCorrupt("The vault contents are not in the expected format.")
    base = _empty_vault()
    for key, default in base.items():
        value = data.get(key, default)
        if type(value) is not type(default):
            value = default
        base[key] = value
    return base


# --------------------------------------------------------------------------
# Session: an unlocked vault
# --------------------------------------------------------------------------

class Session:
    """
    An account with its vault decrypted in memory.

    Mutations go through :meth:`_mutate`, which takes the account lock and
    re-reads the vault from disk before applying the change.  Two sessions on
    one account therefore interleave safely instead of overwriting each other.
    """

    def __init__(self, account: "Account", vault_key: SecretBytes, data: dict):
        self._account = account
        #: The vault key, encrypted while idle and zeroed on lock(). See
        #: cryptbox.secretmem for what that buys and what it does not.
        self._vault_key = vault_key
        self._data = _normalise_vault(data)
        self._locked = False
        self.last_activity = time.monotonic()

    # -- lifecycle --------------------------------------------------------
    @property
    def username(self) -> str:
        return self._account.username

    @property
    def account(self) -> "Account":
        return self._account

    @property
    def is_locked(self) -> bool:
        return self._locked

    def touch(self) -> None:
        self.last_activity = time.monotonic()

    def idle_seconds(self) -> float:
        return time.monotonic() - self.last_activity

    def lock(self) -> None:
        """Wipe the vault key and contents from memory."""
        self._vault_key.close()
        self._data = _empty_vault()
        self._locked = True

    def _require_open(self) -> None:
        if self._locked:
            raise VaultError("This session is locked. Sign in again to continue.")

    @contextmanager
    def _key(self) -> Iterator[memoryview]:
        """
        Expose the vault key for the duration of the block, and no longer.

        A context manager rather than a getter on purpose: a getter has to
        hand back a copy, and that copy is exactly what used to be left in the
        heap afterwards. Here the plaintext exists only inside the ``with``.
        """
        self._require_open()
        with self._vault_key.exposed() as view:
            yield view

    def _mutate(self, change: Callable[[dict], T]) -> T:
        """
        Apply ``change`` to the vault as it currently is on disk.

        Re-reading inside the lock is the whole point: writing back a snapshot
        from when the session opened is exactly how concurrent edits get lost.
        """
        self._require_open()
        with self._key() as key, self._account.lock():
            self._account.reload()
            data = self._account.read_vault(key)
            result = change(data)
            self._account.write_vault(key, data)
            self._data = data
            return result

    def reload(self) -> None:
        """Refresh this session's view from disk."""
        self._require_open()
        with self._key() as key, self._account.lock():
            self._account.reload()
            self._data = self._account.read_vault(key)

    # There is deliberately no public save(): writing the whole in-memory
    # snapshot back is how concurrent edits get lost. Every change goes
    # through _mutate(), which re-reads first.

    # -- symmetric keys ---------------------------------------------------
    def keys(self) -> list[StoredKey]:
        self._require_open()
        return [StoredKey.from_dict(d) for d in self._data["keys"]]

    def key_labels(self) -> list[str]:
        return [k.label for k in self.keys()]

    def get_key(self, label: str) -> StoredKey:
        for stored in self.keys():
            if stored.label == label:
                return stored
        raise VaultError(f"No key named {label!r} in this vault.")

    def add_key(self, label: str, key: Optional[bytes] = None, *,
                valid_days: Optional[int] = None, notes: str = "",
                rotated_from: str = "") -> StoredKey:
        label = str(label).strip()
        if not label:
            raise VaultError("Give the key a label so you can find it later.")
        expires = ""
        if valid_days is not None:
            moment = datetime.now(timezone.utc) + timedelta(days=valid_days)
            expires = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
        stored = StoredKey(label=label, key=key or generate_key(), expires=expires,
                           notes=notes, rotated_from=rotated_from)

        def change(data: dict) -> StoredKey:
            # Checked inside the lock: another session may have added this
            # label since our snapshot was taken.
            if any(entry.get("label") == label for entry in data["keys"]):
                raise VaultError(f"This vault already has a key named {label!r}.")
            data["keys"].append(stored.to_dict())
            _log(data, f"Added key '{label}'")
            return stored

        return self._mutate(change)

    def remove_key(self, label: str) -> None:
        def change(data: dict) -> None:
            before = len(data["keys"])
            data["keys"] = [d for d in data["keys"] if d.get("label") != label]
            if len(data["keys"]) == before:
                raise VaultError(f"No key named {label!r} in this vault.")
            _log(data, f"Removed key '{label}'")

        self._mutate(change)

    def rotate_key(self, label: str, *, valid_days: Optional[int] = 365) -> StoredKey:
        """
        Replace a key with a fresh one, keeping the old one for decryption.

        The old key is renamed ``<label> (retired <date>)`` rather than being
        deleted — anything already encrypted under it would otherwise become
        unreadable.
        """
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        retired_label = f"{label} (retired {stamp})"

        def change(data: dict) -> StoredKey:
            entries = [e for e in data["keys"] if e.get("label") == label]
            if not entries:
                raise VaultError(f"No key named {label!r} in this vault.")
            old = StoredKey.from_dict(entries[0])
            entries[0]["label"] = retired_label
            entries[0]["notes"] = (
                entries[0].get("notes", "")
                + f"\nRetired {stamp}; replaced by '{label}'."
            ).strip()

            fresh = StoredKey(
                label=label, key=generate_key(),
                expires=(datetime.now(timezone.utc) + timedelta(days=valid_days)
                         ).strftime("%Y-%m-%dT%H:%M:%SZ") if valid_days else "",
                notes=f"Rotated from '{retired_label}' on {stamp}.",
                rotated_from=old.fingerprint,
            )
            data["keys"].append(fresh.to_dict())
            _log(data, f"Rotated key '{label}' (old key kept as '{retired_label}')")
            return fresh

        return self._mutate(change)

    # -- PQC identities ---------------------------------------------------
    def identities(self) -> list[pqc.Identity]:
        self._require_open()
        return [pqc.Identity.from_dict(d) for d in self._data["identities"]]

    def identity_names(self) -> list[str]:
        return [i.name for i in self.identities()]

    def get_identity(self, name: str) -> pqc.Identity:
        for identity in self.identities():
            if identity.name == name:
                return identity
        raise VaultError(f"No identity named {name!r} in this vault.")

    def add_identity(self, name: str, *, kem: str = pqc.DEFAULT_KEM,
                     sig: str = pqc.DEFAULT_SIG,
                     valid_days: Optional[int] = 365) -> pqc.Identity:
        name = str(name).strip()
        if not name:
            raise VaultError("Give the identity a name.")
        identity = pqc.generate_identity(name, kem=kem, sig=sig, valid_days=valid_days)

        def change(data: dict) -> pqc.Identity:
            if any(entry.get("name") == name for entry in data["identities"]):
                raise VaultError(f"This vault already has an identity named {name!r}.")
            data["identities"].append(identity.to_dict())
            _log(data, f"Created identity '{name}' ({kem} / {sig})")
            return identity

        return self._mutate(change)

    def remove_identity(self, name: str) -> None:
        def change(data: dict) -> None:
            before = len(data["identities"])
            data["identities"] = [d for d in data["identities"]
                                  if d.get("name") != name]
            if len(data["identities"]) == before:
                raise VaultError(f"No identity named {name!r} in this vault.")
            _log(data, f"Removed identity '{name}'")

        self._mutate(change)

    # -- contacts ---------------------------------------------------------
    def contacts(self) -> list[pqc.PublicIdentity]:
        self._require_open()
        return [pqc.PublicIdentity.from_dict(d) for d in self._data["contacts"]]

    def contact_names(self) -> list[str]:
        return [c.name for c in self.contacts()]

    def get_contact(self, name: str) -> pqc.PublicIdentity:
        for contact in self.contacts():
            if contact.name == name:
                return contact
        raise VaultError(f"No contact named {name!r} in this vault.")

    def add_contact(self, public: pqc.PublicIdentity) -> pqc.PublicIdentity:
        def change(data: dict) -> pqc.PublicIdentity:
            for entry in data["contacts"]:
                existing = pqc.PublicIdentity.from_dict(entry)
                if existing.fingerprint == public.fingerprint:
                    raise VaultError(
                        f"'{existing.name}' already holds this exact key "
                        f"({public.fingerprint})."
                    )
                if existing.name == public.name:
                    raise VaultError(
                        f"A different contact named '{public.name}' already exists "
                        f"({existing.fingerprint}). Rename one of them, so you do "
                        f"not encrypt to the wrong person."
                    )
            data["contacts"].append(public.to_dict())
            _log(data, f"Added contact '{public.name}' ({public.fingerprint})")
            return public

        return self._mutate(change)

    def remove_contact(self, name: str) -> None:
        def change(data: dict) -> None:
            before = len(data["contacts"])
            data["contacts"] = [d for d in data["contacts"] if d.get("name") != name]
            if len(data["contacts"]) == before:
                raise VaultError(f"No contact named {name!r} in this vault.")
            _log(data, f"Removed contact '{name}'")

        self._mutate(change)

    # -- certificates -----------------------------------------------------
    def certificates(self) -> list[dict]:
        self._require_open()
        return list(self._data.get("certificates", []))

    def store_certificate(self, certificate: dict) -> None:
        def change(data: dict) -> None:
            data.setdefault("certificates", []).append(certificate)
            _log(data, f"Stored certificate for "
                       f"'{certificate.get('subject_name', '?')}'")

        self._mutate(change)

    # -- settings and history ---------------------------------------------
    def setting(self, name: str, default: Any = None) -> Any:
        self._require_open()
        return self._data.get("settings", {}).get(name, default)

    def set_setting(self, name: str, value: Any) -> None:
        def change(data: dict) -> None:
            data.setdefault("settings", {})[name] = value

        self._mutate(change)

    def history(self) -> list[dict]:
        self._require_open()
        return list(self._data.get("history", []))

    def note(self, message: str) -> None:
        """Record an activity line in the vault."""
        self._mutate(lambda data: _log(data, message))

    # -- account maintenance ----------------------------------------------
    def change_password(self, new_password: str) -> None:
        """Re-wrap the vault key under a new password.  The vault is untouched."""
        check_password_policy(new_password)
        with self._key() as key, self._account.lock():
            self._account.reload()
            self._account._rewrap_password(key, new_password)
        self.note("Changed account password")

    def create_recovery_key(self) -> str:
        """
        Generate a recovery key and wrap the vault key under it.

        Returned once, in readable form.  It is not stored anywhere that it
        could be read back, so it cannot be shown again.
        """
        raw = bytearray(generate_recovery_key())
        try:
            with self._key() as key, self._account.lock():
                self._account.reload()
                self._account._rewrap_recovery(key, raw)
            self.note("Generated a new recovery key")
            return format_recovery_key(raw)
        finally:
            # The caller gets the text, which they must write down; the raw
            # bytes have no further use and must not stay in the heap.
            secure_zero(raw)

    # -- hardware binding -------------------------------------------------
    @property
    def is_hardware_bound(self) -> bool:
        return self._account.is_hardware_bound

    @property
    def hardware_info(self) -> Optional[dict]:
        return self._account.hardware_info

    def enable_hardware_binding(self, password: str) -> str:
        """
        Bind this account to this machine, so a stolen file is inert elsewhere.

        Requires the password (it re-wraps the key under password + hardware)
        and an existing recovery key (the only way back in if the TPM is ever
        cleared). Returns the provider that was used, e.g. ``"tpm"``.
        """
        self._require_open()
        if self._account.is_hardware_bound:
            raise VaultError("This account is already bound to this machine.")
        if not self._account.has_recovery_key:
            raise VaultError(
                "Set a recovery key first. Hardware binding means a cleared or "
                "failed TPM would otherwise lock you out permanently, and the "
                "recovery key is the only way back in.")
        # Verify the password before re-wrapping under it: a typo here would
        # otherwise re-wrap under the wrong password and lock the user out.
        self._account.unlock(password).lock()

        binding = hardware.create_binding()
        try:
            with self._key() as key, self._account.lock():
                self._account.reload()
                secret = encode_secret(password)
                try:
                    entry = self._account._wrap("password", key, secret,
                                                binding=binding)
                finally:
                    secure_zero(secret)
                self._account._replace_wrapping(entry)
            self.note(f"Bound to this machine's hardware ({binding.provider})")
            return binding.provider
        except BaseException:
            # On any failure the new TPM key is orphaned; remove it so a retry
            # starts clean and the chip is not littered.
            binding.destroy()
            raise
        finally:
            binding.wipe()

    def disable_hardware_binding(self, password: str) -> None:
        """Remove the machine binding, so the password alone opens the vault."""
        self._require_open()
        if not self._account.is_hardware_bound:
            raise VaultError("This account is not bound to this machine.")
        self._account.unlock(password).lock()          # verify first
        record = self._account.hardware_info

        with self._key() as key, self._account.lock():
            self._account.reload()
            secret = encode_secret(password)
            try:
                # Re-wrap under the password alone *before* deleting the TPM
                # key: if this order were reversed and the write failed, the
                # account would reference a key that no longer exists.
                entry = self._account._wrap("password", key, secret)
            finally:
                secure_zero(secret)
            self._account._replace_wrapping(entry)
        if record:
            hardware.destroy(record["provider"], record.get("name", ""))
        self.note("Removed hardware binding")


def _log(data: dict, message: str) -> None:
    entries = data.setdefault("history", [])
    entries.append({"at": _now_iso(), "what": message})
    del entries[:-200]  # keep the last 200 only


# --------------------------------------------------------------------------
# Account
# --------------------------------------------------------------------------

class Account:
    """One registered user: metadata in the clear, everything else encrypted."""

    def __init__(self, store: "AccountStore", path: str, document: dict,
                 used_backup: bool = False):
        self._store = store
        self._path = path
        self._doc = document
        self._lock = FileLock(path)
        #: True when the live file was unreadable and the backup was used,
        #: which only happens after the user explicitly agreed to it. The
        #: backup is an older state, so anything changed since then has
        #: reverted; callers still say so rather than carry on quietly.
        self.loaded_from_backup = used_backup
        # Once the user has agreed to run on the backup, reloads must not
        # start refusing it again mid-session.
        self._allow_backup = used_backup
        self._attempts = _attempts_for(path)

    @property
    def backup_warning(self) -> str:
        """A message to show when this account came from its backup, else ''."""
        if not self.loaded_from_backup:
            return ""
        return (
            f"The account file for '{self.username}' was unreadable, so its "
            f"backup was loaded instead. The backup is an older copy: recent "
            f"changes — a password change, a new key, a deleted contact — may "
            f"have reverted. Check your keys and contacts, and set your "
            f"password again if you changed it recently."
        )

    # -- metadata ---------------------------------------------------------
    @property
    def username(self) -> str:
        return self._doc["username"]

    @property
    def path(self) -> str:
        return self._path

    @property
    def created(self) -> str:
        return self._doc.get("created", "")

    @property
    def last_login(self) -> str:
        return self._doc.get("last_login", "")

    @property
    def updated(self) -> str:
        """When this account file was last written."""
        return self._doc.get("updated", "")

    @property
    def has_recovery_key(self) -> bool:
        return any(w.get("method") == "recovery" for w in self._doc["wrapped_keys"])

    @property
    def is_hardware_bound(self) -> bool:
        """True when opening by password also requires this machine's TPM."""
        entry = self._wrapping("password")
        return bool(entry and "hardware" in entry)

    @property
    def hardware_info(self) -> Optional[dict]:
        """The provider and key name of the binding, or None if not bound."""
        entry = self._wrapping("password")
        if entry and isinstance(entry.get("hardware"), dict):
            hw = entry["hardware"]
            return {"provider": hw.get("provider", ""), "name": hw.get("name", "")}
        return None

    @property
    def failed_attempts(self) -> int:
        try:
            return int(self._doc.get("failed_attempts", 0))
        except (TypeError, ValueError):
            return 0

    def lockout_remaining(self) -> float:
        """Seconds the GUI should refuse further attempts (advisory only)."""
        try:
            until = float(self._doc.get("lockout_until", 0))
        except (TypeError, ValueError):
            return 0.0
        return max(0.0, until - time.time())

    # -- persistence ------------------------------------------------------
    def lock(self) -> FileLock:
        """Exclusive lock over this account file, for read-modify-write."""
        return self._lock

    def reload(self) -> None:
        self._doc, used_backup = _read_document(
            self._path, allow_backup=self._allow_backup)
        self.loaded_from_backup = self.loaded_from_backup or used_backup

    def _save_doc(self) -> None:
        _atomic_write_json(self._path, self._doc)

    def _wrapping(self, method: str) -> Optional[dict]:
        for entry in self._doc.get("wrapped_keys", []):
            if isinstance(entry, dict) and entry.get("method") == method:
                return entry
        return None

    @staticmethod
    def _params(entry: dict) -> ScryptParams:
        try:
            return ScryptParams(log_n=int(entry["log_n"]), r=int(entry["r"]),
                                p=int(entry["p"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise AccountCorrupt(
                "A key wrapping in this account file has malformed parameters."
            ) from exc

    def read_vault(self, vault_key: _Buffer) -> dict:
        """
        Decrypt the vault blob currently on disk.

        The key is passed straight through as a buffer. Every primitive
        underneath accepts one, so converting to ``bytes`` here would create a
        copy whose only lasting effect is to leave the key in the heap.
        """
        blob = _unb64(self._doc.get("vault", ""))
        if not blob:
            raise AccountCorrupt(
                "This account has no vault stored; the file is damaged."
            )
        try:
            payload = decrypt_bytes(blob, key=vault_key)
            return _normalise_vault(json.loads(payload.decode("utf-8")))
        except (CryptBoxError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise AccountCorrupt(
                "The vault key was accepted, but the vault itself could not be "
                "read. The account file may be damaged; restore it from a backup."
            ) from exc

    def write_vault(self, vault_key: _Buffer, data: dict) -> None:
        payload = json.dumps(data, separators=(",", ":")).encode("utf-8")
        self._doc["vault"] = _b64(
            encrypt_bytes(payload, key=vault_key, suite=VAULT_SUITE))
        self._doc["updated"] = _now_iso()
        self._save_doc()

    # -- authentication ---------------------------------------------------
    def unlock(self, password: str) -> Session:
        """
        Sign in.  Raises :class:`AuthenticationError` if the password is wrong.

        The password is never compared against anything.  It is stretched with
        scrypt and used to decrypt the wrapped vault key; a wrong password
        simply fails the authentication tag.
        """
        if not isinstance(password, str) or not password:
            raise AuthenticationError("Enter your password.")
        secret = encode_secret(password)
        try:
            return self._authenticate(
                "password", secret,
                missing="This account has no password wrapping; the file is "
                        "damaged or was edited.",
                wrong="Incorrect password.",
            )
        finally:
            secure_zero(secret)

    def unlock_with_recovery_key(self, recovery_key: str) -> Session:
        raw = bytearray(parse_recovery_key(recovery_key))
        try:
            return self._authenticate(
                "recovery", raw,
                missing="This account has no recovery key. Without its "
                        "password, the vault cannot be opened by anyone, "
                        "including this program.",
                wrong="That recovery key is not correct.",
            )
        finally:
            secure_zero(raw)

    def _authenticate(self, method: str, secret: bytes, *,
                      missing: str, wrong: str) -> Session:
        """
        The shared body of both sign-in paths, in three phases.

        The reason for the phases is that scrypt is slow on purpose — about
        0.4 s on the balanced profile — and holding the account lock across it
        made every sign-in to one account queue behind every other, including
        the ones that were going to fail.  Nothing in the derivation touches
        shared state, so it does not belong under the lock.
        """
        # Phase 1, under the lock: read the wrapping.  Short.
        with self._lock:
            self.reload()
            self._check_disk_lockout()
            entry = self._wrapping(method)
            if entry is None:
                raise (VaultError(missing) if method == "recovery"
                       else AccountCorrupt(missing))
            params, salt, blob, hw_record = self._wrapping_material(entry)

        # Phase 2, lock released: the expensive part.  Several of these may
        # run at once, deliberately — see _Attempts on why capping them would
        # inconvenience the user without troubling an attacker.
        base = None
        hw_secret = None
        wrapping_key = None
        try:
            base = derive_key_from_secret(secret, salt, params)
            if hw_record is not None:
                # Needs this machine's TPM. On any other machine, or after the
                # TPM key is gone, this raises HardwareUnavailable — handled
                # below as a distinct case from a wrong password.
                hw_secret = hardware.unprotect(
                    hw_record.get("provider", ""),
                    hw_record.get("name", ""),
                    _unb64(hw_record.get("sealed", "")))
                wrapping_key = _combine_with_hardware(base, hw_secret)
            else:
                wrapping_key = base
            # take() scrubs the bytes that decrypt_bytes returned, so the only
            # surviving copy of the vault key is the protected one.
            vault_key = SecretBytes.take(
                decrypt_bytes(blob, key=wrapping_key, sensitive=True))
        except hardware.HardwareUnavailable as exc:
            # Not a wrong password, so it is not scored as a failed attempt:
            # the right password on the wrong machine should not trip the
            # lockout, and the message points at the real fix.
            raise AuthenticationError(
                "This account is bound to a different machine's hardware. "
                "Open it on that machine, or use its recovery key here."
            ) from exc
        except (DecryptionFailed, CryptBoxError) as exc:
            self._attempts.failed()
            self._record_failure()
            raise AuthenticationError(wrong) from exc
        finally:
            if base is not None:
                zero_bytes(base)
            if hw_secret is not None:
                secure_zero(hw_secret)
            if wrapping_key is not None and wrapping_key is not base:
                zero_bytes(wrapping_key)
        self._attempts.succeeded()

        # Phase 3, under the lock again: re-read, because the file may have
        # moved on while scrypt ran.  The vault key is unaffected by anything
        # that could have changed — a password change rewraps the same key —
        # so it stays valid.
        try:
            with self._lock:
                self.reload()
                return self._begin_session(vault_key)
        except BaseException:
            # No session to own the key, so nothing else will close it.
            vault_key.close()
            raise

    def _check_disk_lockout(self) -> None:
        """Caller holds the lock and has just reloaded."""
        remaining = max(self.lockout_remaining(), self._attempts.remaining())
        if remaining > 0:
            raise AuthenticationError(
                f"Too many failed attempts. Try again in "
                f"{int(remaining) + 1} seconds."
            )

    @staticmethod
    def _wrapping_material(entry: dict):
        """
        Pull out everything phase 2 needs, so it can run unlocked.

        Returns ``(params, salt, blob, hardware_record)``; the last is the
        plain metadata dict for a hardware-bound wrapping, or None.
        """
        try:
            salt = _unb64(entry["salt"])
            blob = _unb64(entry["blob"])
        except KeyError as exc:
            raise AccountCorrupt(
                "A key wrapping in this account file is incomplete."
            ) from exc
        return Account._params(entry), salt, blob, entry.get("hardware")

    def _begin_session(self, vault_key: SecretBytes) -> Session:
        # Must hold the lock; callers do.
        with vault_key.exposed() as view:
            data = self.read_vault(view)
        self._doc["failed_attempts"] = 0
        self._doc["lockout_until"] = 0
        self._doc["last_login"] = _now_iso()
        self._save_doc()
        return Session(self, vault_key, data)

    def _record_failure(self) -> None:
        """Bump the on-disk counter.  Takes the lock itself."""
        try:
            with self._lock:
                self.reload()
                count = self.failed_attempts + 1
                self._doc["failed_attempts"] = count
                if count >= _FREE_ATTEMPTS:
                    # Back off: 5s, 10s, 20s, ... capped at five minutes.
                    delay = min(300, 5 * (2 ** (count - _FREE_ATTEMPTS)))
                    self._doc["lockout_until"] = time.time() + delay
                self._save_doc()
        except (VaultError, OSError):
            # Recording the failure is best-effort. If the file has just been
            # deleted or damaged, the wrong password still has to be reported
            # as a wrong password rather than as a file error.
            pass

    # -- key re-wrapping --------------------------------------------------
    def _wrap(self, method: str, vault_key: _Buffer, secret: _Buffer,
              profile: Optional[str] = None,
              binding: "Optional[hardware.Binding]" = None) -> dict:
        # Resolved at call time, not as a default argument: the module-level
        # profile is patched by tests and could be changed at runtime.
        params = PROFILES[profile or LOGIN_PROFILE]
        salt = os.urandom(16)
        base = derive_key_from_secret(secret, salt, params)
        wrapping_key = base
        entry = {
            "method": method,
            "log_n": params.log_n, "r": params.r, "p": params.p,
            "salt": _b64(salt),
            "updated": _now_iso(),
        }
        try:
            if binding is not None:
                # The wrapping key now depends on this machine's TPM as well
                # as the password. The metadata says how to recover the
                # hardware half; the secret itself is never stored.
                entry["hardware"] = binding.record()
                wrapping_key = _combine_with_hardware(base, binding.secret)
            # sensitive=True: here the *plaintext* is the vault key, so the
            # container machinery's own buffers hold it and must be scrubbed.
            entry["blob"] = _b64(encrypt_bytes(vault_key, key=wrapping_key,
                                               suite=VAULT_SUITE,
                                               sensitive=True))
            return entry
        finally:
            # scrypt hands back `bytes`, which cannot be zeroed by assignment.
            # It is scrubbed in place instead; see secretmem.zero_bytes.
            zero_bytes(base)
            if wrapping_key is not base:
                zero_bytes(wrapping_key)

    def _replace_wrapping(self, entry: dict) -> None:
        others = [w for w in self._doc["wrapped_keys"]
                  if w.get("method") != entry["method"]]
        self._doc["wrapped_keys"] = others + [entry]
        self._save_doc()

    def _rewrap_password(self, vault_key: _Buffer, new_password: str) -> None:
        check_password_policy(new_password)
        secret = encode_secret(new_password)
        try:
            self._replace_wrapping(self._wrap("password", vault_key, secret))
        finally:
            secure_zero(secret)

    def _rewrap_recovery(self, vault_key: _Buffer, raw: _Buffer) -> None:
        self._replace_wrapping(self._wrap("recovery", vault_key, raw))


def derive_key_from_secret(secret: _Buffer, salt: bytes,
                           params: ScryptParams) -> bytes:
    """
    Stretch raw secret bytes into a wrapping key.

    Separate from :func:`core.derive_key` because recovery keys are raw bytes
    rather than text, and both paths must use the same scrypt construction.
    """
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    # `secret` is passed through as a buffer: Scrypt accepts one, and a
    # bytes() conversion here would copy the password into the heap for good.
    # The return value is bytes because the API offers nothing else; callers
    # scrub it with secretmem.zero_bytes once the wrapping is built.
    return Scrypt(salt=salt, length=32, n=params.n, r=params.r,
                  p=params.p).derive(secret)


_HW_COMBINE_INFO = b"cryptbox/hardware-bind/v1"


def _combine_with_hardware(base: bytes, hw_secret: _Buffer) -> bytes:
    """
    Fold a hardware secret into a scrypt-derived wrapping key.

    Both inputs are required to reproduce the result, which is the point: the
    password gives ``base`` (via scrypt) and only this machine's TPM gives
    ``hw_secret``.  HKDF binds them; neither half alone is the wrapping key.
    The ikm is a bytearray so it can be scrubbed -- HKDF.derive takes a buffer
    and makes no bytes copy of it.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    ikm = bytearray(base) + bytearray(hw_secret)
    try:
        return HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=None,
                    info=_HW_COMBINE_INFO).derive(ikm)
    finally:
        secure_zero(ikm)


def check_password_policy(password: str) -> None:
    """
    The one hard floor.  Everything above it is advice, shown by the meter.

    A short minimum beats a rule about symbols: length is what actually makes
    a passphrase expensive to guess, and arbitrary composition rules push
    people toward predictable patterns like ``Password1!``.
    """
    if not isinstance(password, str):
        raise VaultError("The password must be text.")
    if len(password) < 10:
        raise VaultError(
            "Use at least 10 characters. A short phrase of a few unrelated words "
            "is both stronger and easier to remember than a mangled single word."
        )


# --------------------------------------------------------------------------
# Account store
# --------------------------------------------------------------------------

class AccountStore:
    """The set of accounts registered on this machine."""

    #: Scratch files older than this are assumed to be from a crashed run.
    STALE_TEMP_AGE = 3600.0

    def __init__(self, directory: Optional[str] = None):
        self.directory = directory or default_data_dir()
        os.makedirs(self.directory, exist_ok=True)
        # Serialises account creation, so two processes cannot both "win".
        self._store_lock = FileLock(os.path.join(self.directory, "store"))
        self.sweep_stale_temp_files()

    def sweep_stale_temp_files(self, older_than: Optional[float] = None) -> int:
        """
        Delete scratch files left behind by a process that was killed.

        Only files older than ``older_than`` are touched, so a write genuinely
        in flight in another process is never disturbed — the age threshold is
        what makes this safe to run at startup without coordination.
        """
        limit = self.STALE_TEMP_AGE if older_than is None else older_than
        now = time.time()
        removed = 0
        try:
            entries = os.listdir(self.directory)
        except OSError:
            return 0
        for entry in entries:
            if not entry.endswith(".part"):
                continue
            full = os.path.join(self.directory, entry)
            try:
                if now - os.path.getmtime(full) > limit:
                    os.remove(full)
                    removed += 1
            except OSError:
                pass        # in use, or already gone
        return removed

    def _path_for(self, username: str) -> str:
        return os.path.join(self.directory,
                            f"{_account_id(username)}{ACCOUNT_SUFFIX}")

    def list_accounts(self) -> list[str]:
        """Names of readable accounts.  A damaged file is skipped, not fatal."""
        names = []
        try:
            entries = sorted(os.listdir(self.directory))
        except OSError:
            return []
        for entry in entries:
            if not entry.endswith(ACCOUNT_SUFFIX):
                continue
            try:
                document, _ = _read_document(os.path.join(self.directory, entry))
                names.append(document["username"])
            except (VaultError, OSError):
                continue
        return sorted(names, key=str.casefold)

    def damaged_accounts(self) -> list[tuple[str, str]]:
        """``(filename, reason)`` for each account file that will not load."""
        broken = []
        try:
            entries = sorted(os.listdir(self.directory))
        except OSError:
            return []
        for entry in entries:
            if not entry.endswith(ACCOUNT_SUFFIX):
                continue
            try:
                _read_document(os.path.join(self.directory, entry))
            except (VaultError, OSError) as exc:
                broken.append((entry, str(exc)))
        return broken

    def exists(self, username: str) -> bool:
        return os.path.exists(self._path_for(username))

    def get(self, username: str, *, allow_backup: bool = False) -> Account:
        """
        Open an account.

        ``allow_backup`` is the user's explicit yes to running from the
        ``.bak`` copy after the live file turned out to be unreadable.  Left
        false, a damaged file raises :class:`BackupAvailable` instead, because
        rolling an account back is not a decision this code should take on
        anyone's behalf.
        """
        path = self._path_for(username)
        if not os.path.exists(path) and not os.path.exists(path + ".bak"):
            raise NoSuchAccount(f"No account named {username!r} on this machine.")
        document, used_backup = _read_document(path, allow_backup=allow_backup)
        return Account(self, path, document, used_backup)

    def create(self, username: str, password: str, *,
               with_recovery_key: bool = True) -> tuple[Session, Optional[str]]:
        """
        Register a new account and sign straight in.

        Returns ``(session, recovery_key)``; the recovery key is shown once and
        then exists only in whatever the user wrote it down in.
        """
        username = normalise_username(username)
        check_password_policy(password)
        path = self._path_for(username)

        with self._store_lock:
            # Re-checked inside the lock. Checking outside it is a race: two
            # processes both see "free" and both create the account.
            if os.path.exists(path):
                raise AccountExists(f"An account named {username!r} already exists.")

            # Generated straight into protected memory: generate_key() would
            # return `bytes`, and that object is what used to stay in the heap
            # for the life of the process.
            vault_key = SecretBytes.random(KEY_SIZE)
            document = {
                "format": ACCOUNT_FORMAT,
                "version": ACCOUNT_VERSION,
                "username": username,
                "created": _now_iso(),
                "last_login": "",
                "failed_attempts": 0,
                "lockout_until": 0,
                "wrapped_keys": [],
                "vault": "",
            }
            account = Account(self, path, document)
            raw = bytearray()
            try:
                with vault_key.exposed() as key:
                    secret = encode_secret(password)
                    try:
                        document["wrapped_keys"].append(
                            account._wrap("password", key, secret))
                    finally:
                        secure_zero(secret)

                    recovery_text = None
                    if with_recovery_key:
                        raw = bytearray(generate_recovery_key())
                        document["wrapped_keys"].append(
                            account._wrap("recovery", key, raw))
                        recovery_text = format_recovery_key(raw)

                    data = _empty_vault()
                    _log(data, "Account created")
                    # No backup on first write: there is nothing to back up,
                    # and a stale .bak from a deleted account must not be
                    # resurrected.
                    account.write_vault(key, data)
                return Session(account, vault_key, data), recovery_text
            except BaseException:
                vault_key.close()
                raise
            finally:
                secure_zero(raw)

    def delete(self, username: str, password: str) -> None:
        """
        Remove an account.  The password is required: without it this would be
        a way for one user to destroy another's vault.
        """
        account = self.get(username)
        account.unlock(password).lock()   # proves ownership
        path = self._path_for(username)
        for suffix in ("", ".bak", ".lock"):
            try:
                os.remove(path + suffix)
            except OSError:
                pass
