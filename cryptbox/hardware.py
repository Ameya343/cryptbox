"""
Binding an account to this physical machine, so a stolen file is inert.

What this adds, in one sentence
-------------------------------
With hardware binding on, opening the vault by password needs *both* the
password *and* this specific machine's TPM; the account file copied to any
other computer cannot be attacked at all, because part of the key never left
the chip.

Why that matters
----------------
Without it, an attacker who steals ``<user>.account`` takes it home and
guesses the password offline, as fast as their own hardware allows, for as
long as they like.  scrypt makes each guess expensive, but the attempt is
unlimited and unobserved.  Bind the account to the TPM and that whole attack
disappears: the password wrapping now also depends on a 256-bit secret the
TPM will only reveal on this machine, to this Windows user, and which cannot
be exported from the chip.  An offline attacker is left with nothing to
grind against.

The honest shape of the guarantee
---------------------------------
* It protects the **password path only**.  The recovery key stays portable on
  purpose — it is the escape hatch for when the machine dies — so an attacker
  who steals the file still faces the recovery wrapping.  That wrapping is a
  160-bit random secret, not a password, so grinding it offline is infeasible
  regardless.  Net: offline, the attacker must break 160-bit random or the
  TPM; on-device, password + TPM.
* The TPM private key is **non-exportable** and generated inside the chip.
  This code never sees it; it only asks the chip to decrypt.
* It is **opt-in per account**, and enabling it requires a recovery key,
  because a cleared or failed TPM would otherwise lock you out for good.
* Where there is no TPM, a software fallback (Windows DPAPI) gives machine +
  user binding but **not** hardware isolation.  It is reported as what it is.

None of this defends a machine that is already compromised while you are
signed in: the TPM hands the secret to this process, and malware in this
process can take it then.  Hardware binding kills the *offline* attack on a
stolen file; it is not an endpoint-security product.
"""

from __future__ import annotations

import ctypes
import os
import sys
from ctypes import wintypes
from dataclasses import dataclass
from typing import Optional

from .secretmem import secure_zero

__all__ = [
    "HardwareError", "HardwareUnavailable", "Binding",
    "create_binding", "unprotect", "destroy", "hardware_report",
    "seal_local", "unseal_local", "local_sealing_available",
    "PROVIDER_TPM", "PROVIDER_DPAPI",
]

PROVIDER_TPM = "tpm"
PROVIDER_DPAPI = "dpapi"

_IS_WINDOWS = sys.platform == "win32"
_TPM_PROVIDER_NAME = "Microsoft Platform Crypto Provider"
_KEY_PREFIX = "cryptbox/"
#: Per-binding secret size. 256 bits, mixed into the password wrapping.
_SECRET_SIZE = 32


class HardwareError(Exception):
    """A hardware-binding operation failed."""


class HardwareUnavailable(HardwareError):
    """
    The hardware this account is bound to is not usable here.

    Raised when the TPM is absent, the sealed key is gone, or the file has
    been moved to a different machine or user.  Callers turn this into "use
    your recovery key", never into a crash.
    """


# --------------------------------------------------------------------------
# CNG / NCrypt plumbing (TPM-backed keys)
# --------------------------------------------------------------------------

_HANDLE = ctypes.c_void_p
_NCRYPT_PAD_OAEP_FLAG = 0x4
_NCRYPT_OVERWRITE_KEY_FLAG = 0x80


class _OaepPaddingInfo(ctypes.Structure):
    _fields_ = [("pszAlgId", wintypes.LPCWSTR),
                ("pbLabel", ctypes.c_void_p),
                ("cbLabel", wintypes.ULONG)]


def _load_ncrypt():
    lib = ctypes.WinDLL("ncrypt.dll")
    sig = {
        "NCryptOpenStorageProvider":
            [ctypes.POINTER(_HANDLE), wintypes.LPCWSTR, wintypes.DWORD],
        "NCryptCreatePersistedKey":
            [_HANDLE, ctypes.POINTER(_HANDLE), wintypes.LPCWSTR,
             wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD],
        "NCryptSetProperty":
            [_HANDLE, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD,
             wintypes.DWORD],
        "NCryptFinalizeKey": [_HANDLE, wintypes.DWORD],
        "NCryptOpenKey":
            [_HANDLE, ctypes.POINTER(_HANDLE), wintypes.LPCWSTR,
             wintypes.DWORD, wintypes.DWORD],
        "NCryptEncrypt":
            [_HANDLE, ctypes.c_char_p, wintypes.DWORD, ctypes.c_void_p,
             ctypes.c_char_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
             wintypes.DWORD],
        "NCryptDecrypt":
            [_HANDLE, ctypes.c_char_p, wintypes.DWORD, ctypes.c_void_p,
             ctypes.c_char_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
             wintypes.DWORD],
        "NCryptDeleteKey": [_HANDLE, wintypes.DWORD],
        "NCryptFreeObject": [_HANDLE],
    }
    for name, argtypes in sig.items():
        fn = getattr(lib, name)
        fn.argtypes = argtypes
        fn.restype = ctypes.c_long
    return lib


_ncrypt = None
if _IS_WINDOWS:
    try:
        _ncrypt = _load_ncrypt()
    except (OSError, AttributeError):
        _ncrypt = None


def _tpm_available() -> bool:
    if _ncrypt is None:
        return False
    provider = _HANDLE()
    status = _ncrypt.NCryptOpenStorageProvider(
        ctypes.byref(provider), _TPM_PROVIDER_NAME, 0)
    if status == 0:
        _ncrypt.NCryptFreeObject(provider)
        return True
    return False


class _Tpm:
    """A context manager owning an open TPM provider handle."""

    def __init__(self):
        if _ncrypt is None:
            raise HardwareUnavailable("CNG is not available on this system.")
        self.provider = _HANDLE()
        status = _ncrypt.NCryptOpenStorageProvider(
            ctypes.byref(self.provider), _TPM_PROVIDER_NAME, 0)
        if status != 0:
            raise HardwareUnavailable(
                f"No usable TPM here (0x{status & 0xffffffff:08x}).")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.provider:
            _ncrypt.NCryptFreeObject(self.provider)
            self.provider = _HANDLE()

    def create_key(self, name: str) -> _HANDLE:
        key = _HANDLE()
        status = _ncrypt.NCryptCreatePersistedKey(
            self.provider, ctypes.byref(key), "RSA", name, 0, 0)
        if status != 0:
            raise HardwareError(
                f"Could not create a TPM key (0x{status & 0xffffffff:08x}).")
        length = wintypes.DWORD(2048)
        _ncrypt.NCryptSetProperty(key, "Length", ctypes.byref(length), 4, 0)
        status = _ncrypt.NCryptFinalizeKey(key, 0)
        if status != 0:
            _ncrypt.NCryptFreeObject(key)
            raise HardwareError(
                f"The TPM would not finalize the key "
                f"(0x{status & 0xffffffff:08x}).")
        return key

    def open_key(self, name: str) -> _HANDLE:
        key = _HANDLE()
        status = _ncrypt.NCryptOpenKey(
            self.provider, ctypes.byref(key), name, 0, 0)
        if status != 0:
            raise HardwareUnavailable(
                f"This machine's TPM has no key named {name!r}; the account "
                f"was bound on a different machine, or the key was removed "
                f"(0x{status & 0xffffffff:08x}).")
        return key

    def free(self, key: _HANDLE) -> None:
        if key:
            _ncrypt.NCryptFreeObject(key)


def _oaep() -> _OaepPaddingInfo:
    return _OaepPaddingInfo("SHA256", None, 0)


def _tpm_encrypt(key: _HANDLE, data: bytes) -> bytes:
    pad = _oaep()
    need = wintypes.DWORD(0)
    status = _ncrypt.NCryptEncrypt(key, data, len(data), ctypes.byref(pad),
                                   None, 0, ctypes.byref(need),
                                   _NCRYPT_PAD_OAEP_FLAG)
    if status != 0:
        raise HardwareError(f"TPM encrypt sizing failed "
                            f"(0x{status & 0xffffffff:08x}).")
    out = ctypes.create_string_buffer(need.value)
    status = _ncrypt.NCryptEncrypt(key, data, len(data), ctypes.byref(pad),
                                   out, need.value, ctypes.byref(need),
                                   _NCRYPT_PAD_OAEP_FLAG)
    if status != 0:
        raise HardwareError(f"TPM encrypt failed "
                            f"(0x{status & 0xffffffff:08x}).")
    return out.raw[:need.value]


def _tpm_decrypt(key: _HANDLE, blob: bytes) -> bytearray:
    pad = _oaep()
    need = wintypes.DWORD(0)
    status = _ncrypt.NCryptDecrypt(key, blob, len(blob), ctypes.byref(pad),
                                   None, 0, ctypes.byref(need),
                                   _NCRYPT_PAD_OAEP_FLAG)
    if status != 0:
        raise HardwareUnavailable(f"TPM decrypt sizing failed "
                                  f"(0x{status & 0xffffffff:08x}).")
    out = ctypes.create_string_buffer(need.value)
    status = _ncrypt.NCryptDecrypt(key, blob, len(blob), ctypes.byref(pad),
                                   out, need.value, ctypes.byref(need),
                                   _NCRYPT_PAD_OAEP_FLAG)
    if status != 0:
        raise HardwareUnavailable(f"TPM decrypt failed "
                                  f"(0x{status & 0xffffffff:08x}).")
    try:
        # Copy into a scrubbable buffer and wipe the ctypes one: the recovered
        # secret is exactly what we are trying not to leave lying around.
        return bytearray(out.raw[:need.value])
    finally:
        ctypes.memset(ctypes.addressof(out), 0, len(out))


# --------------------------------------------------------------------------
# DPAPI plumbing (software fallback: machine + user bound, not hardware)
# --------------------------------------------------------------------------

class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.c_void_p)]


_crypt32 = None
_kernel32 = None
if _IS_WINDOWS:
    try:
        _crypt32 = ctypes.WinDLL("crypt32.dll")
        _kernel32 = ctypes.WinDLL("kernel32.dll")
        _crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(_DataBlob), wintypes.LPCWSTR,
            ctypes.POINTER(_DataBlob), ctypes.c_void_p, ctypes.c_void_p,
            wintypes.DWORD, ctypes.POINTER(_DataBlob)]
        _crypt32.CryptProtectData.restype = wintypes.BOOL
        _crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(_DataBlob), ctypes.c_void_p,
            ctypes.POINTER(_DataBlob), ctypes.c_void_p, ctypes.c_void_p,
            wintypes.DWORD, ctypes.POINTER(_DataBlob)]
        _crypt32.CryptUnprotectData.restype = wintypes.BOOL
        # Without explicit types, ctypes passes the 64-bit pointer as a 32-bit
        # int and LocalFree raises OverflowError.
        _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        _kernel32.LocalFree.restype = ctypes.c_void_p
    except (OSError, AttributeError):
        _crypt32 = None


def _blob(data: bytes) -> _DataBlob:
    buf = ctypes.create_string_buffer(data, len(data))
    return _DataBlob(len(data), ctypes.cast(buf, ctypes.c_void_p)), buf


def _dpapi_available() -> bool:
    return _crypt32 is not None


def _dpapi_protect(data: bytes) -> bytes:
    if _crypt32 is None:
        raise HardwareUnavailable("DPAPI is not available.")
    in_blob, _keep = _blob(data)
    out = _DataBlob()
    ok = _crypt32.CryptProtectData(ctypes.byref(in_blob), "cryptbox",
                                   None, None, None, 0, ctypes.byref(out))
    if not ok:
        raise HardwareError("DPAPI protect failed.")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        _kernel32.LocalFree(out.pbData)


def _dpapi_unprotect(blob: bytes) -> bytearray:
    if _crypt32 is None:
        raise HardwareUnavailable("DPAPI is not available.")
    in_blob, _keep = _blob(blob)
    out = _DataBlob()
    ok = _crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None,
                                     None, 0, ctypes.byref(out))
    if not ok:
        raise HardwareUnavailable(
            "DPAPI could not unprotect this value; it was sealed by a "
            "different Windows user or on a different machine.")
    try:
        return bytearray(ctypes.string_at(out.pbData, out.cbData))
    finally:
        _kernel32.LocalFree(out.pbData)


# --------------------------------------------------------------------------
# The public interface
# --------------------------------------------------------------------------

@dataclass
class Binding:
    """
    A machine-binding just created for an account.

    Holds the per-binding secret so the caller can mix it into the password
    wrapping, and the metadata to persist so the secret can be recovered
    later on this machine.  Call :meth:`wipe` once the secret is wrapped.
    """
    provider: str
    name: str
    sealed: bytes          # the secret, protected by the hardware
    secret: bytearray      # the plaintext secret, caller must wipe

    def record(self) -> dict:
        """The JSON-safe metadata to store in the account's key wrapping."""
        import base64
        return {"provider": self.provider, "name": self.name,
                "sealed": base64.b64encode(self.sealed).decode("ascii")}

    def wipe(self) -> None:
        secure_zero(self.secret)

    def destroy(self) -> None:
        """Roll back: remove any hardware key this binding created."""
        destroy(self.provider, self.name)
        self.wipe()


def create_binding(*, allow_software: bool = False) -> Binding:
    """
    Make a fresh machine-binding, preferring the TPM.

    With ``allow_software`` false (the default), the absence of a TPM is an
    error rather than a silent downgrade: "hardware binding" that quietly
    becomes software binding would be a lie by omission.  A caller that has
    told the user what DPAPI does and does not do may pass it true.
    """
    secret = bytearray(os.urandom(_SECRET_SIZE))
    try:
        if _tpm_available():
            name = _KEY_PREFIX + os.urandom(12).hex()
            with _Tpm() as tpm:
                key = tpm.create_key(name)
                try:
                    sealed = _tpm_encrypt(key, bytes(secret))
                finally:
                    tpm.free(key)
            return Binding(PROVIDER_TPM, name, sealed, secret)

        if allow_software and _dpapi_available():
            sealed = _dpapi_protect(bytes(secret))
            return Binding(PROVIDER_DPAPI, "", sealed, secret)

        raise HardwareUnavailable(
            "This machine has no TPM available for hardware binding."
            if not allow_software else
            "No hardware or software key protection is available here.")
    except BaseException:
        secure_zero(secret)
        raise


def unprotect(provider: str, name: str, sealed: bytes) -> bytearray:
    """
    Recover a binding's secret on this machine.  Raises
    :class:`HardwareUnavailable` if this is not the machine it was sealed on.
    """
    if provider == PROVIDER_TPM:
        with _Tpm() as tpm:
            key = tpm.open_key(name)
            try:
                return _tpm_decrypt(key, sealed)
            finally:
                tpm.free(key)
    if provider == PROVIDER_DPAPI:
        return _dpapi_unprotect(sealed)
    raise HardwareError(f"Unknown hardware provider {provider!r}.")


def destroy(provider: str, name: str) -> None:
    """Remove a binding's hardware key.  Best effort; never raises."""
    if provider == PROVIDER_TPM and name and _ncrypt is not None:
        try:
            with _Tpm() as tpm:
                key = tpm.open_key(name)
                _ncrypt.NCryptDeleteKey(key, 0)   # also frees the handle
        except HardwareError:
            pass
    # DPAPI has no per-binding key to delete; the OS master stays.


def local_sealing_available() -> bool:
    """Whether :func:`seal_local` can be used on this machine."""
    return _dpapi_available()


def seal_local(data: bytes) -> bytes:
    """
    Bind a (not necessarily secret) value to this machine and user.

    Used to pin things whose *authenticity* matters more than their secrecy —
    the integrity manifest's digest, for one. DPAPI authenticates what it
    seals, so a value cannot be forged without this user's DPAPI master, which
    does not leave the machine.
    """
    return _dpapi_protect(data)


def unseal_local(blob: bytes) -> bytearray:
    """Reverse :func:`seal_local`; raises if sealed elsewhere or tampered."""
    return _dpapi_unprotect(blob)


def hardware_report() -> dict:
    """What machine binding this computer can offer, for the GUI and CLI."""
    tpm = _tpm_available()
    dpapi = _dpapi_available()
    if tpm:
        best, detail = PROVIDER_TPM, "TPM 2.0 (keys never leave the chip)"
    elif dpapi:
        best, detail = PROVIDER_DPAPI, "Windows DPAPI (machine + user, software)"
    else:
        best, detail = "none", "no machine binding available"
    return {"tpm": tpm, "dpapi": dpapi, "best": best, "detail": detail}
