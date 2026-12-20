"""
Certificates: signed statements that a public key belongs to someone.

The problem a certificate solves
--------------------------------
A fingerprint proves two people hold the *same* key.  It does not prove whose
key it is.  If an attacker hands you their key labelled "Alice", the
fingerprint matches theirs perfectly — it is simply the wrong person's key.

A certificate is one identity signing another's public key with ML-DSA, which
turns "I trust this fingerprint" into "someone I already trust vouched for
this fingerprint".  That is delegated trust, and it is only as good as the
issuer: a certificate from a key you have not verified out of band proves
nothing.  Verify at least one key by reading its fingerprint aloud over a
channel the attacker does not control, then let certificates extend from it.

This is a small web-of-trust, not a PKI.  There is no revocation list and no
certificate authority — if an issuer's key is compromised, delete it and
anything it vouched for.  The expiry date is the only automatic limit.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from cryptography.exceptions import InvalidSignature

from .core import CryptBoxError
from . import pqc

__all__ = ["Certificate", "issue_certificate", "verify_certificate", "CERT_SUFFIX"]

CERT_SUFFIX = ".cbxcert"
CERT_FORMAT = "cryptbox-certificate"
_CERT_CONTEXT = b"cryptbox/certificate/v1"


def _canonical(payload: dict) -> bytes:
    """
    The exact bytes that get signed.

    Sorted keys and no insignificant whitespace, so the same payload always
    produces the same bytes — otherwise a re-serialised certificate would
    fail to verify for no good reason.
    """
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class Certificate:
    """An issuer's signed assertion about a subject's public identity."""

    payload: dict
    signature: bytes
    issuer_sig_pub: bytes
    algorithm: str

    @property
    def subject_name(self) -> str:
        return self.payload.get("subject_name", "?")

    @property
    def subject_fingerprint(self) -> str:
        return self.payload.get("subject_fingerprint", "?")

    @property
    def issuer_name(self) -> str:
        return self.payload.get("issuer_name", "?")

    @property
    def issuer_fingerprint(self) -> str:
        return self.payload.get("issuer_fingerprint", "?")

    @property
    def issued(self) -> str:
        return self.payload.get("issued", "")

    @property
    def expires(self) -> str:
        return self.payload.get("expires", "")

    @property
    def is_expired(self) -> bool:
        moment = pqc._parse_iso(self.expires)
        return moment is not None and datetime.now(timezone.utc) > moment

    def subject(self) -> pqc.PublicIdentity:
        """The public identity this certificate vouches for."""
        return pqc.PublicIdentity.from_dict(self.payload["subject"])

    def to_dict(self) -> dict:
        return {
            "format": CERT_FORMAT,
            "version": 1,
            "payload": self.payload,
            "algorithm": self.algorithm,
            "issuer_sig_pub": base64.b64encode(self.issuer_sig_pub).decode(),
            "signature": base64.b64encode(self.signature).decode(),
        }

    def to_text(self) -> str:
        return json.dumps(self.to_dict(), indent=2) + "\n"

    @classmethod
    def from_dict(cls, data: dict) -> "Certificate":
        if data.get("format") != CERT_FORMAT:
            raise CryptBoxError("That is not a CryptBox certificate.")
        try:
            return cls(
                payload=data["payload"],
                signature=base64.b64decode(data["signature"]),
                issuer_sig_pub=base64.b64decode(data["issuer_sig_pub"]),
                algorithm=data["algorithm"],
            )
        except (KeyError, ValueError) as exc:
            raise CryptBoxError("That certificate file is malformed.") from exc

    @classmethod
    def from_text(cls, text: str) -> "Certificate":
        try:
            return cls.from_dict(json.loads(text))
        except json.JSONDecodeError as exc:
            raise CryptBoxError("That certificate is not readable JSON.") from exc


def issue_certificate(
    issuer: pqc.Identity,
    subject: pqc.PublicIdentity,
    *,
    valid_days: int = 365,
    note: str = "",
) -> Certificate:
    """Sign a statement that ``subject``'s public key is genuinely theirs."""
    if not isinstance(issuer, pqc.Identity):
        raise CryptBoxError("Issuing a certificate needs one of your own identities.")
    if not isinstance(subject, pqc.PublicIdentity):
        raise CryptBoxError("A certificate subject must be a public identity.")

    issuer_public = issuer.public()
    if issuer_public.fingerprint == subject.fingerprint:
        raise CryptBoxError(
            "An identity cannot certify itself — that would prove nothing. "
            "Certify someone else's key, or have someone certify yours."
        )

    now = datetime.now(timezone.utc)
    payload = {
        "subject": subject.to_dict(),
        "subject_name": subject.name,
        "subject_fingerprint": subject.fingerprint,
        "issuer_name": issuer.name,
        "issuer_fingerprint": issuer_public.fingerprint,
        "issued": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires": (now + timedelta(days=valid_days)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "note": note,
    }
    signature = issuer.sig_priv.sign(_canonical(payload), context=_CERT_CONTEXT)
    return Certificate(
        payload=payload,
        signature=signature,
        issuer_sig_pub=issuer_public.sig_pub,
        algorithm=issuer.sig_name,
    )


def verify_certificate(
    certificate: Certificate,
    *,
    trusted_issuer: Optional[pqc.PublicIdentity] = None,
) -> str:
    """
    Check a certificate's signature and internal consistency.

    Returns a short human-readable verdict.  Raises :class:`CryptBoxError` if
    the signature does not hold, if the embedded subject does not match what
    the certificate claims, or if ``trusted_issuer`` is given and is not the
    key that actually signed it.
    """
    alg = pqc.SIG_ALGORITHMS.get(certificate.algorithm)
    if alg is None:
        raise CryptBoxError(
            f"This certificate uses {certificate.algorithm}, which this build "
            "does not know."
        )

    # The embedded identity must match the fingerprint the payload asserts,
    # or an attacker could swap the key while leaving the readable name alone.
    subject = certificate.subject()
    if subject.fingerprint != certificate.subject_fingerprint:
        raise CryptBoxError(
            "This certificate is inconsistent: the key it carries does not match "
            "the fingerprint it claims. Treat it as forged."
        )

    try:
        public = alg.public_cls.from_public_bytes(certificate.issuer_sig_pub)
        public.verify(certificate.signature, _canonical(certificate.payload),
                      context=_CERT_CONTEXT)
    except (InvalidSignature, ValueError) as exc:
        raise CryptBoxError(
            "This certificate's signature is not valid. It was altered after "
            "signing, or it was not signed by the key it names."
        ) from exc

    if trusted_issuer is not None:
        if trusted_issuer.sig_pub != certificate.issuer_sig_pub:
            raise CryptBoxError(
                f"This certificate was not signed by '{trusted_issuer.name}'. "
                "It carries a different issuer key than the one you selected."
            )

    if certificate.is_expired:
        return (f"Signature is valid, but the certificate expired on "
                f"{certificate.expires[:10]}.")
    return (f"Valid: '{certificate.issuer_name}' ({certificate.issuer_fingerprint}) "
            f"vouches for '{certificate.subject_name}' "
            f"({certificate.subject_fingerprint}).")
