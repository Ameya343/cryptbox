"""
Saving and loading key files.

A key file is small JSON so you can read it, back it up, and see what it is
months later.  The key itself is base64.  Optionally the key is *itself*
encrypted with a passphrase, which gives you two-factor encryption: an
attacker needs both the file and the passphrase.

    {
      "format": "cryptbox-key",
      "version": 1,
      "algorithm": "AES-256-GCM",
      "created": "2026-12-20T09:15:00Z",
      "fingerprint": "B6A3-35D6-9211-170A",
      "protected": false,
      "key": "<base64>"
    }

When ``protected`` is true, ``key`` holds a base64 CryptBox container wrapping
the raw key instead of the raw key itself.
"""

from __future__ import annotations

import base64
import json
import os
import stat
from datetime import datetime, timezone
from typing import Optional

from . import core

__all__ = ["KEY_SUFFIX", "save_key", "load_key", "inspect_key_file", "is_protected"]

KEY_SUFFIX = ".cbxkey"
FORMAT_NAME = "cryptbox-key"
KEY_FILE_VERSION = 1


def save_key(
    path: str,
    key: bytes,
    *,
    passphrase: Optional[str] = None,
    profile: str = core.DEFAULT_PROFILE,
    label: str = "",
) -> None:
    """
    Write ``key`` to ``path``.

    If ``passphrase`` is given, the key is encrypted before it is written, so
    the file on disk is useless on its own.
    """
    core._check_key(key)

    if passphrase:
        payload = base64.b64encode(
            core.encrypt_bytes(key, passphrase=passphrase, profile=profile)
        ).decode("ascii")
        protected = True
    else:
        payload = core.key_to_text(key)
        protected = False

    document = {
        "format": FORMAT_NAME,
        "version": KEY_FILE_VERSION,
        "algorithm": "AES-256-GCM",
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "fingerprint": core.key_fingerprint(key),
        "protected": protected,
        "label": label,
        "key": payload,
    }

    tmp = core._temp_name(path)
    try:
        # Create with owner-only permissions from the start, so the key is
        # never briefly world-readable.  (Meaningful on Unix; Windows uses
        # inherited ACLs, where the user profile folder is already private.)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = os.open(tmp, flags, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(document, fh, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        core._quiet_remove(tmp)
        raise


def _read_document(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            document = json.load(fh)
    except json.JSONDecodeError as exc:
        raise core.CryptBoxError(
            "That key file is not readable JSON. If you saved a bare key, "
            "paste its text into the key box instead."
        ) from exc
    except OSError as exc:
        raise core.CryptBoxError(f"Could not open the key file: {exc}") from exc

    if not isinstance(document, dict) or document.get("format") != FORMAT_NAME:
        raise core.CryptBoxError("That file is not a CryptBox key file.")
    version = document.get("version")
    if version != KEY_FILE_VERSION:
        raise core.CryptBoxError(
            f"That key file is version {version}; this build reads version {KEY_FILE_VERSION}."
        )
    if not isinstance(document.get("key"), str):
        raise core.CryptBoxError("That key file has no key in it.")
    return document


def is_protected(path: str) -> bool:
    """True if the key file needs a passphrase to open."""
    return bool(_read_document(path).get("protected"))


def inspect_key_file(path: str) -> dict:
    """Read a key file's metadata without needing the passphrase."""
    document = _read_document(path)
    return {
        "fingerprint": document.get("fingerprint", "unknown"),
        "created": document.get("created", "unknown"),
        "label": document.get("label", ""),
        "protected": bool(document.get("protected")),
        "algorithm": document.get("algorithm", "unknown"),
    }


def load_key(path: str, *, passphrase: Optional[str] = None) -> bytes:
    """
    Read a key from ``path``.

    Raises if the file is passphrase-protected and no passphrase was supplied.
    """
    document = _read_document(path)
    payload = document["key"]

    if document.get("protected"):
        if not passphrase:
            raise core.CryptBoxError(
                "This key file is passphrase-protected. Enter its passphrase to unlock it."
            )
        try:
            blob = base64.b64decode(core._pad_b64("".join(payload.split())), validate=True)
        except Exception as exc:  # noqa: BLE001
            raise core.CryptBoxError("The protected key in this file is damaged.") from exc
        key = core.decrypt_bytes(blob, passphrase=passphrase)
    else:
        key = core.key_from_text(payload)

    core._check_key(key)

    # A mismatch here means the file was edited by hand or corrupted.
    recorded = document.get("fingerprint")
    if recorded and recorded != core.key_fingerprint(key):
        raise core.CryptBoxError(
            "The key in this file does not match the fingerprint recorded in it. "
            "The file may be corrupted."
        )
    return key
