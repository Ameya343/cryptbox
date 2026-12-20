"""
Post-quantum public-key support: ML-KEM key establishment and ML-DSA signatures.

Why hybrid
----------
Encryption to a public key uses **X25519 and ML-KEM together**, never ML-KEM
alone.  Both shared secrets are fed into one HKDF, so the result is secure if
*either* scheme holds.  That guards two ways at once: X25519 covers the risk
that a flaw is found in ML-KEM (it is a much younger design), and ML-KEM
covers the risk of a cryptographically relevant quantum computer breaking
X25519.  This is the same construction TLS 1.3 deploys as X25519MLKEM768.

What is NOT here
----------------
SLH-DSA (SPHINCS+) and FN-DSA (FALCON) are deliberately absent.  OpenSSL 4.0.3
exposes no SLH-DSA through this binding, and FN-DSA is not standardised yet.
Shipping a hand-rolled or unvetted implementation of either would be worse
than not offering them, so CryptBox offers ML-DSA and says so plainly.

An identity bundles three keypairs:

    X25519   classical key agreement
    ML-KEM   post-quantum key encapsulation   (768 or 1024)
    ML-DSA   post-quantum signatures          (65 or 87)
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .core import CryptBoxError, InvalidContainer

__all__ = [
    "KEM_ALGORITHMS", "SIG_ALGORITHMS", "DEFAULT_KEM", "DEFAULT_SIG",
    "Identity", "PublicIdentity", "SignatureInfo",
    "generate_identity", "encapsulate", "decapsulate",
    "make_signature_trailer", "verify_signature_trailer",
    "PUBLIC_SUFFIX", "IDENTITY_SUFFIX",
]

PUBLIC_SUFFIX = ".cbxpub"
IDENTITY_SUFFIX = ".cbxid"

X25519_PUB_SIZE = 32
FP_SIZE = 8
SIG_MAGIC = b"CBSG"

_HYBRID_INFO = b"cryptbox/hybrid-kem/v1"
_SIG_CONTEXT = b"cryptbox/container-signature/v1"
_SELF_SIG_CONTEXT = b"cryptbox/identity-self-signature/v1"


def _identity_payload(name: str, kem_name: str, sig_name: str, created: str,
                      expires: str, x25519_pub: bytes, kem_pub: bytes,
                      sig_pub: bytes) -> bytes:
    """
    The bytes an identity signs about itself.

    The fingerprint covers only the keys, so without this an attacker could
    relabel someone's public key file and the fingerprint would still check
    out.  Signing the name, validity dates and algorithms with the identity's
    own ML-DSA key makes every one of those fields tamper-evident on import,
    without needing a third party to vouch for them.
    """
    return json.dumps({
        "name": name, "kem": kem_name, "sig": sig_name,
        "created": created, "expires": expires,
        "x25519_pub": base64.b64encode(x25519_pub).decode(),
        "kem_pub": base64.b64encode(kem_pub).decode(),
        "sig_pub": base64.b64encode(sig_pub).decode(),
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")


# --------------------------------------------------------------------------
# Algorithm tables  (crypto-agility: add a row, the format follows)
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class KemAlg:
    id: int
    name: str
    private_cls: type
    public_cls: type
    summary: str


@dataclass(frozen=True)
class SigAlg:
    id: int
    name: str
    private_cls: type
    public_cls: type
    summary: str


KEM_ALGORITHMS: dict[str, KemAlg] = {
    "ml-kem-768": KemAlg(
        1, "ml-kem-768", mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey,
        "ML-KEM-768 + X25519 — NIST level 3. The recommended default.",
    ),
    "ml-kem-1024": KemAlg(
        2, "ml-kem-1024", mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey,
        "ML-KEM-1024 + X25519 — NIST level 5, larger keys and ciphertexts.",
    ),
}

SIG_ALGORITHMS: dict[str, SigAlg] = {
    "ml-dsa-44": SigAlg(
        1, "ml-dsa-44", mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey,
        "ML-DSA-44 — NIST level 2, smallest signatures (~2.4 kB).",
    ),
    "ml-dsa-65": SigAlg(
        2, "ml-dsa-65", mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey,
        "ML-DSA-65 — NIST level 3. The recommended default (~3.3 kB).",
    ),
    "ml-dsa-87": SigAlg(
        3, "ml-dsa-87", mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey,
        "ML-DSA-87 — NIST level 5, largest signatures (~4.6 kB).",
    ),
}

DEFAULT_KEM = "ml-kem-768"
DEFAULT_SIG = "ml-dsa-65"

_KEM_BY_ID = {a.id: a for a in KEM_ALGORITHMS.values()}
_SIG_BY_ID = {a.id: a for a in SIG_ALGORITHMS.values()}


def _kem_alg(name: str) -> KemAlg:
    try:
        return KEM_ALGORITHMS[name]
    except KeyError:
        raise CryptBoxError(
            f"Unknown KEM {name!r}. Choose one of: {', '.join(KEM_ALGORITHMS)}."
        ) from None


def _sig_alg(name: str) -> SigAlg:
    try:
        return SIG_ALGORITHMS[name]
    except KeyError:
        raise CryptBoxError(
            f"Unknown signature algorithm {name!r}. "
            f"Choose one of: {', '.join(SIG_ALGORITHMS)}."
        ) from None


# --------------------------------------------------------------------------
# Identities
# --------------------------------------------------------------------------

def _fingerprint(x_pub: bytes, kem_pub: bytes, sig_pub: bytes) -> str:
    digest = hashlib.sha256(
        b"cryptbox-identity\x00" + x_pub + b"\x00" + kem_pub + b"\x00" + sig_pub
    ).hexdigest()
    return "-".join(digest[i:i + 4].upper() for i in range(0, 16, 4))


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(text: str) -> Optional[datetime]:
    if not text:
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


@dataclass
class PublicIdentity:
    """The shareable half of an identity: hand this to anyone."""

    name: str
    kem_name: str
    sig_name: str
    x25519_pub: bytes
    kem_pub: bytes
    sig_pub: bytes
    created: str = ""
    expires: str = ""
    self_sig: bytes = b""

    @property
    def fingerprint(self) -> str:
        return _fingerprint(self.x25519_pub, self.kem_pub, self.sig_pub)

    def _payload(self) -> bytes:
        return _identity_payload(self.name, self.kem_name, self.sig_name,
                                 self.created, self.expires, self.x25519_pub,
                                 self.kem_pub, self.sig_pub)

    def verify_self_signature(self) -> None:
        """Raise unless this identity's own key signs its own details."""
        if not self.self_sig:
            raise CryptBoxError(
                "This public identity carries no self-signature, so its name and "
                "expiry cannot be trusted. Ask for a current export."
            )
        alg = _sig_alg(self.sig_name)
        try:
            alg.public_cls.from_public_bytes(self.sig_pub).verify(
                self.self_sig, self._payload(), context=_SELF_SIG_CONTEXT)
        except (InvalidSignature, ValueError) as exc:
            raise CryptBoxError(
                "This public identity has been altered since it was exported — "
                "its name, dates or algorithms do not match its own signature. "
                "Treat it as forged."
            ) from exc

    @property
    def fingerprint_bytes(self) -> bytes:
        return hashlib.sha256(
            b"cryptbox-identity\x00" + self.x25519_pub + b"\x00"
            + self.kem_pub + b"\x00" + self.sig_pub
        ).digest()[:FP_SIZE]

    # -- expiry -----------------------------------------------------------
    @property
    def expires_at(self) -> Optional[datetime]:
        return _parse_iso(self.expires)

    @property
    def is_expired(self) -> bool:
        moment = self.expires_at
        return moment is not None and _now() > moment

    def days_until_expiry(self) -> Optional[int]:
        moment = self.expires_at
        if moment is None:
            return None
        return (moment - _now()).days

    def status(self) -> str:
        if self.is_expired:
            return "expired"
        remaining = self.days_until_expiry()
        if remaining is not None and remaining <= 30:
            return "expiring"
        return "valid"

    # -- serialisation ----------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "format": "cryptbox-public-identity",
            "version": 1,
            "name": self.name,
            "kem": self.kem_name,
            "sig": self.sig_name,
            "created": self.created,
            "expires": self.expires,
            "fingerprint": self.fingerprint,
            "x25519_pub": base64.b64encode(self.x25519_pub).decode(),
            "kem_pub": base64.b64encode(self.kem_pub).decode(),
            "sig_pub": base64.b64encode(self.sig_pub).decode(),
            "self_sig": base64.b64encode(self.self_sig).decode(),
        }

    def to_text(self) -> str:
        return json.dumps(self.to_dict(), indent=2) + "\n"

    @classmethod
    def from_dict(cls, data: dict) -> "PublicIdentity":
        if data.get("format") != "cryptbox-public-identity":
            raise CryptBoxError("That is not a CryptBox public identity.")
        try:
            identity = cls(
                name=data.get("name", "unnamed"),
                kem_name=data["kem"],
                sig_name=data["sig"],
                x25519_pub=base64.b64decode(data["x25519_pub"]),
                kem_pub=base64.b64decode(data["kem_pub"]),
                sig_pub=base64.b64decode(data["sig_pub"]),
                created=data.get("created", ""),
                expires=data.get("expires", ""),
                self_sig=base64.b64decode(data.get("self_sig", "")),
            )
        except (KeyError, ValueError) as exc:
            raise CryptBoxError("That public identity file is malformed.") from exc

        _kem_alg(identity.kem_name)
        _sig_alg(identity.sig_name)
        if len(identity.x25519_pub) != X25519_PUB_SIZE:
            raise CryptBoxError("That public identity has a malformed X25519 key.")
        recorded = data.get("fingerprint")
        if recorded and recorded != identity.fingerprint:
            raise CryptBoxError(
                "This identity's fingerprint does not match its keys; it may be corrupted "
                "or tampered with."
            )
        identity.verify_self_signature()
        return identity

    @classmethod
    def from_text(cls, text: str) -> "PublicIdentity":
        try:
            return cls.from_dict(json.loads(text))
        except json.JSONDecodeError as exc:
            raise CryptBoxError("That public identity is not readable JSON.") from exc


@dataclass
class Identity:
    """A full identity, private halves included.  Never share this."""

    name: str
    kem_name: str
    sig_name: str
    x25519_priv: x25519.X25519PrivateKey
    kem_priv: object
    sig_priv: object
    created: str = ""
    expires: str = ""

    def public(self) -> PublicIdentity:
        x_pub = self.x25519_priv.public_key().public_bytes_raw()
        kem_pub = self.kem_priv.public_key().public_bytes_raw()
        sig_pub = self.sig_priv.public_key().public_bytes_raw()
        payload = _identity_payload(self.name, self.kem_name, self.sig_name,
                                    self.created, self.expires, x_pub, kem_pub,
                                    sig_pub)
        return PublicIdentity(
            name=self.name,
            kem_name=self.kem_name,
            sig_name=self.sig_name,
            x25519_pub=x_pub,
            kem_pub=kem_pub,
            sig_pub=sig_pub,
            created=self.created,
            expires=self.expires,
            self_sig=self.sig_priv.sign(payload, context=_SELF_SIG_CONTEXT),
        )

    @property
    def fingerprint(self) -> str:
        return self.public().fingerprint

    @property
    def is_expired(self) -> bool:
        return self.public().is_expired

    def to_dict(self) -> dict:
        return {
            "format": "cryptbox-identity",
            "version": 1,
            "name": self.name,
            "kem": self.kem_name,
            "sig": self.sig_name,
            "created": self.created,
            "expires": self.expires,
            "fingerprint": self.fingerprint,
            "x25519_priv": base64.b64encode(self.x25519_priv.private_bytes_raw()).decode(),
            "kem_priv": base64.b64encode(self.kem_priv.private_bytes_raw()).decode(),
            "sig_priv": base64.b64encode(self.sig_priv.private_bytes_raw()).decode(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Identity":
        if data.get("format") != "cryptbox-identity":
            raise CryptBoxError("That is not a CryptBox identity.")
        try:
            kem = _kem_alg(data["kem"])
            sig = _sig_alg(data["sig"])
            return cls(
                name=data.get("name", "unnamed"),
                kem_name=data["kem"],
                sig_name=data["sig"],
                x25519_priv=x25519.X25519PrivateKey.from_private_bytes(
                    base64.b64decode(data["x25519_priv"])),
                kem_priv=kem.private_cls.from_seed_bytes(
                    base64.b64decode(data["kem_priv"])),
                sig_priv=sig.private_cls.from_seed_bytes(
                    base64.b64decode(data["sig_priv"])),
                created=data.get("created", ""),
                expires=data.get("expires", ""),
            )
        except (KeyError, ValueError) as exc:
            raise CryptBoxError("That identity file is malformed.") from exc


def generate_identity(
    name: str,
    *,
    kem: str = DEFAULT_KEM,
    sig: str = DEFAULT_SIG,
    valid_days: Optional[int] = 365,
) -> Identity:
    """Create a fresh identity.  ``valid_days=None`` means it never expires."""
    kem_alg = _kem_alg(kem)
    sig_alg = _sig_alg(sig)
    created = _now()
    # `is not None`, not truthiness: valid_days=0 means "expires now", which
    # is a legitimate request and must not be read as "never expires".
    expires = created + timedelta(days=valid_days) if valid_days is not None else None
    return Identity(
        name=name or "unnamed",
        kem_name=kem,
        sig_name=sig,
        x25519_priv=x25519.X25519PrivateKey.generate(),
        kem_priv=kem_alg.private_cls.generate(),
        sig_priv=sig_alg.private_cls.generate(),
        created=_iso(created),
        expires=_iso(expires) if expires else "",
    )


# --------------------------------------------------------------------------
# Hybrid key establishment
# --------------------------------------------------------------------------

def _combine(ss_classical: bytes, ss_pq: bytes, transcript: bytes) -> bytes:
    """
    Fold both shared secrets into one 256-bit key.

    Both secrets and the full transcript go into HKDF, so the output depends on
    every public value in the exchange.  Binding the transcript stops an
    attacker from swapping in their own ephemeral key or KEM ciphertext.
    """
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=_HYBRID_INFO + b"\x00" + transcript,
    ).derive(ss_classical + ss_pq)


def encapsulate(recipient: PublicIdentity) -> tuple[bytes, bytes]:
    """
    Produce ``(master_secret, key_block)`` for a recipient's public identity.

    The key block travels in the container header and lets only the holder of
    the matching private identity recover the master secret.
    """
    if not isinstance(recipient, PublicIdentity):
        raise CryptBoxError("A recipient must be a CryptBox public identity.")
    if recipient.is_expired:
        raise CryptBoxError(
            f"{recipient.name}'s key expired on {recipient.expires[:10]}. "
            "Ask them for a current key, or clear the expiry if you still trust it."
        )

    kem_alg = _kem_alg(recipient.kem_name)

    ephemeral = x25519.X25519PrivateKey.generate()
    eph_pub = ephemeral.public_key().public_bytes_raw()
    ss_classical = ephemeral.exchange(
        x25519.X25519PublicKey.from_public_bytes(recipient.x25519_pub)
    )

    kem_pub = kem_alg.public_cls.from_public_bytes(recipient.kem_pub)
    ss_pq, kem_ct = kem_pub.encapsulate()

    fp = recipient.fingerprint_bytes
    key_block = (
        fp
        + bytes([kem_alg.id])
        + eph_pub
        + struct.pack(">H", len(kem_ct))
        + kem_ct
    )
    master = _combine(ss_classical, ss_pq,
                      fp + eph_pub + kem_ct + recipient.kem_pub)
    return master, key_block


def decapsulate(identity: Identity, key_block: bytes) -> bytes:
    """Recover the master secret from a container's key block."""
    if not isinstance(identity, Identity):
        raise CryptBoxError("Decrypting a public-key container needs a private identity.")

    head = FP_SIZE + 1 + X25519_PUB_SIZE + 2
    if len(key_block) < head:
        raise InvalidContainer("The public-key block in this file is truncated.")

    fp = key_block[:FP_SIZE]
    kem_id = key_block[FP_SIZE]
    eph_pub = key_block[FP_SIZE + 1:FP_SIZE + 1 + X25519_PUB_SIZE]
    (ct_len,) = struct.unpack(">H", key_block[FP_SIZE + 1 + X25519_PUB_SIZE:head])
    kem_ct = key_block[head:head + ct_len]
    if len(kem_ct) != ct_len:
        raise InvalidContainer("The public-key block in this file is truncated.")

    public = identity.public()
    if fp != public.fingerprint_bytes:
        raise CryptBoxError(
            f"This file was encrypted to a different key. It is addressed to "
            f"{fp.hex().upper()}, but '{identity.name}' is {public.fingerprint}."
        )
    alg = _KEM_BY_ID.get(kem_id)
    if alg is None or alg.name != identity.kem_name:
        raise InvalidContainer("This file uses a KEM that does not match the identity.")

    ss_classical = identity.x25519_priv.exchange(
        x25519.X25519PublicKey.from_public_bytes(eph_pub)
    )
    ss_pq = identity.kem_priv.decapsulate(kem_ct)
    return _combine(ss_classical, ss_pq, fp + eph_pub + kem_ct + public.kem_pub)


# --------------------------------------------------------------------------
# Signatures
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class SignatureInfo:
    """Who signed a container, as recovered from its trailer."""

    algorithm: str
    public_key: bytes
    name: str

    @property
    def key_id(self) -> str:
        digest = hashlib.sha256(b"cryptbox-sigkey\x00" + self.public_key).hexdigest()
        return "-".join(digest[i:i + 4].upper() for i in range(0, 16, 4))

    def matches(self, public: PublicIdentity) -> bool:
        return public.sig_pub == self.public_key


def make_signature_trailer(signer: Identity, digest: bytes) -> bytes:
    """
    Sign a container's running SHA-256 digest and frame the result.

    Encrypt-then-sign: the signature covers the ciphertext, so it can be
    checked before anything is decrypted.  The trade-off is that the signer's
    public key is visible to anyone holding the file — authenticity is public,
    while the contents stay private.
    """
    if not isinstance(signer, Identity):
        raise CryptBoxError("Signing needs a private identity.")
    alg = _sig_alg(signer.sig_name)
    name = signer.name.encode("utf-8")[:255]
    signature = signer.sig_priv.sign(digest, context=_SIG_CONTEXT)
    sig_pub = signer.sig_priv.public_key().public_bytes_raw()
    return (
        SIG_MAGIC
        + bytes([alg.id, len(name)])
        + name
        + struct.pack(">H", len(sig_pub)) + sig_pub
        + struct.pack(">H", len(signature)) + signature
    )


def verify_signature_trailer(trailer: bytes, digest: bytes) -> SignatureInfo:
    """Check a signature trailer against the digest; raise if it does not hold."""
    if len(trailer) < len(SIG_MAGIC) + 2 or trailer[:len(SIG_MAGIC)] != SIG_MAGIC:
        raise InvalidContainer(
            "This file claims to be signed, but its signature block is missing or damaged."
        )
    pos = len(SIG_MAGIC)
    alg_id, name_len = trailer[pos], trailer[pos + 1]
    pos += 2

    try:
        name = trailer[pos:pos + name_len].decode("utf-8", "replace")
        pos += name_len
        (pub_len,) = struct.unpack(">H", trailer[pos:pos + 2]); pos += 2
        sig_pub = trailer[pos:pos + pub_len]; pos += pub_len
        (sig_len,) = struct.unpack(">H", trailer[pos:pos + 2]); pos += 2
        signature = trailer[pos:pos + sig_len]; pos += sig_len
    except struct.error as exc:
        raise InvalidContainer("The signature block in this file is damaged.") from exc

    if len(sig_pub) != pub_len or len(signature) != sig_len:
        raise InvalidContainer("The signature block in this file is truncated.")

    alg = _SIG_BY_ID.get(alg_id)
    if alg is None:
        raise InvalidContainer(
            f"This file is signed with algorithm {alg_id}, which this build does not know."
        )

    try:
        public = alg.public_cls.from_public_bytes(sig_pub)
        public.verify(signature, digest, context=_SIG_CONTEXT)
    except (InvalidSignature, ValueError) as exc:
        raise CryptBoxError(
            "The signature on this file is not valid. The file was altered after "
            "signing, or it was not signed by the key it claims."
        ) from exc

    return SignatureInfo(algorithm=alg.name, public_key=sig_pub, name=name)
