"""
Tamper-evidence for the installed code.

What this is for
----------------
If someone edits the installed CryptBox files — to log your password, to weaken
the key derivation, to skip the hardware check — nothing in the program's
*output* would look wrong. This module makes such a change *visible*: it hashes
every source file and compares against a reference recorded when the install
was blessed.

What it is, precisely
---------------------
Tamper-**evident**, not tamper-**proof**. Be clear about the difference, since
overstating it is its own kind of insecurity:

* The plain check (:func:`check_against_reference`) compares the current files
  to a manifest shipped alongside them. It reliably catches accidental
  corruption and any change made by something that edited the code but not the
  manifest — a careless patch, a botched update, a file swapped in transit. It
  does **not** stop an attacker who rewrites the manifest too; that attacker
  needs no more than the access they already used to edit the code.

* The hardware pin (:func:`pin_to_hardware`, :func:`verify_against_hardware`)
  closes most of that gap. The blessed digest is sealed to this machine and
  user via DPAPI, which authenticates it, so a modified install cannot present
  a matching pin unless the attacker can also run as this user on this machine
  and re-pin. It catches modification done off-machine, by another user, or at
  any time the attacker could not also invoke the pin.

* Genuine tamper-**resistance** — stopping execution of modified code at all —
  needs the operating system: Authenticode-signing a packaged executable, so
  Windows refuses to run a tampered binary. That is a distribution step, not
  something source code can do to itself, and it is the honest recommendation
  for a hostile environment. This module is the in-band check that works
  without a code-signing certificate.

None of this helps against malware already running as you while CryptBox is
open; that is the endpoint's problem, not the file format's.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Dict, List, Optional

from . import hardware

__all__ = [
    "compute_manifest", "manifest_digest", "diff_manifests", "write_reference",
    "check_against_reference", "pin_to_hardware", "verify_against_hardware",
    "startup_warnings", "REFERENCE_NAME",
]

#: The reference manifest shipped inside the package.
REFERENCE_NAME = "_manifest.json"
#: The hardware-sealed pin, kept next to the user's accounts (not in the
#: package, which may be read-only and is the thing being verified).
PIN_NAME = "install.seal"

_PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
_MANIFEST_VERSION = 1
#: Files excluded from hashing: the reference itself (it contains the hashes,
#: so it cannot contain its own), caches, and compiled artefacts.
_SKIP_NAMES = {REFERENCE_NAME, "__pycache__"}
_SKIP_SUFFIXES = (".pyc", ".pyo")


def _iter_source_files():
    """Yield (relative_path, absolute_path) for every hashable source file."""
    for root, dirs, files in os.walk(_PACKAGE_DIR):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_NAMES)
        for name in sorted(files):
            if name in _SKIP_NAMES or name.endswith(_SKIP_SUFFIXES):
                continue
            absolute = os.path.join(root, name)
            relative = os.path.relpath(absolute, _PACKAGE_DIR).replace(os.sep, "/")
            yield relative, absolute


def _hash_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def compute_manifest() -> Dict[str, str]:
    """A map of relative path to SHA-256 for every source file, as it is now."""
    return {relative: _hash_file(absolute)
            for relative, absolute in _iter_source_files()}


def manifest_digest(manifest: Dict[str, str]) -> str:
    """One SHA-256 over the whole manifest, for sealing or comparison."""
    canonical = json.dumps(manifest, sort_keys=True,
                           separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _reference_path() -> str:
    return os.path.join(_PACKAGE_DIR, REFERENCE_NAME)


def write_reference(manifest: Optional[Dict[str, str]] = None) -> str:
    """
    Record the current files as the trusted reference ("bless" the install).

    Run after an intended install or update. Returns the digest written.
    """
    manifest = manifest or compute_manifest()
    document = {"version": _MANIFEST_VERSION,
                "digest": manifest_digest(manifest),
                "files": manifest}
    path = _reference_path()
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return document["digest"]


def _load_reference() -> Optional[dict]:
    path = _reference_path()
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(document, dict) or "files" not in document:
        return None
    return document


def diff_manifests(current: Dict[str, str],
                   expected: Dict[str, str]) -> dict:
    """
    Compare two manifests. Pure, so the comparison can be tested without
    touching any file on disk.
    """
    result = {"changed": [], "added": [], "removed": [], "status": "ok"}
    for path, digest in sorted(current.items()):
        if path not in expected:
            result["added"].append(path)
        elif expected[path] != digest:
            result["changed"].append(path)
    for path in sorted(expected):
        if path not in current:
            result["removed"].append(path)
    if result["changed"] or result["added"] or result["removed"]:
        result["status"] = "modified"
    return result


def check_against_reference() -> dict:
    """
    Compare the installed files to the shipped reference manifest.

    Returns ``{"status": ..., "changed": [...], "added": [...],
    "removed": [...], "digest": ..., "reference_digest": ...}``. ``status`` is
    ``"ok"``, ``"modified"``, or ``"no-reference"`` when the install was never
    blessed.
    """
    reference = _load_reference()
    current = compute_manifest()
    if reference is None:
        return {"changed": [], "added": [], "removed": [],
                "digest": manifest_digest(current),
                "reference_digest": None, "status": "no-reference"}
    result = diff_manifests(current, reference["files"])
    result["digest"] = manifest_digest(current)
    result["reference_digest"] = reference.get("digest")
    return result


def _pin_path(store_dir: str) -> str:
    return os.path.join(store_dir, PIN_NAME)


def pin_to_hardware(store_dir: str) -> str:
    """
    Seal the current code's digest to this machine, so a later check has a
    reference an off-machine attacker cannot forge. Returns the pinned digest.
    """
    if not hardware.local_sealing_available():
        raise hardware.HardwareUnavailable(
            "This machine offers no local sealing (DPAPI unavailable).")
    digest = manifest_digest(compute_manifest())
    sealed = hardware.seal_local(digest.encode("ascii"))
    os.makedirs(store_dir, exist_ok=True)
    with open(_pin_path(store_dir), "w", encoding="utf-8") as handle:
        json.dump({"sealed": base64.b64encode(sealed).decode("ascii")}, handle)
    return digest


def verify_against_hardware(store_dir: str) -> dict:
    """
    Check the current code against the hardware-sealed pin.

    Returns ``{"status": ...}`` where status is ``"ok"``, ``"modified"``
    (the code changed since it was pinned), ``"no-pin"``, or ``"unavailable"``
    (the pin exists but could not be unsealed — wrong machine, or tampered).
    """
    path = _pin_path(store_dir)
    if not os.path.exists(path):
        return {"status": "no-pin"}
    try:
        with open(path, encoding="utf-8") as handle:
            sealed = base64.b64decode(json.load(handle)["sealed"])
    except (OSError, ValueError, KeyError):
        return {"status": "unavailable"}
    try:
        pinned = hardware.unseal_local(sealed)
    except hardware.HardwareError:
        return {"status": "unavailable"}
    try:
        expected = bytes(pinned).decode("ascii")
    finally:
        from .secretmem import secure_zero
        secure_zero(pinned)
    current = manifest_digest(compute_manifest())
    return {"status": "ok" if current == expected else "modified",
            "digest": current}


def startup_warnings(store_dir: Optional[str] = None) -> List[str]:
    """
    Human-readable warnings for the app to show at launch. Empty when the
    install verifies (or was never blessed, which is not an alarm by itself).
    """
    warnings: List[str] = []
    reference = check_against_reference()
    if reference["status"] == "modified":
        parts = []
        if reference["changed"]:
            parts.append(f"{len(reference['changed'])} changed")
        if reference["added"]:
            parts.append(f"{len(reference['added'])} added")
        if reference["removed"]:
            parts.append(f"{len(reference['removed'])} missing")
        warnings.append(
            "The program files do not match their reference manifest ("
            + ", ".join(parts) + "). If you did not just update or reinstall, "
            "the code may have been modified. Reinstall from a trusted source.")
    if store_dir is not None:
        pinned = verify_against_hardware(store_dir)
        if pinned["status"] == "modified":
            warnings.append(
                "The program files differ from the version pinned to this "
                "machine. The code changed since it was last trusted here.")
        elif pinned["status"] == "unavailable":
            warnings.append(
                "An install pin exists but could not be verified on this "
                "machine. If this is not the computer where it was pinned, "
                "that is expected.")
    return warnings
