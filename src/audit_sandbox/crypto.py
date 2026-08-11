"""Cryptographic primitives for the audit sandbox.

Thin, auditable wrappers over ``cryptography``'s modern primitives. Everything
the protocol needs is expressed in terms of four operations:

* **hash / commit**  -- SHA-256 commitments over weights, probes and responses.
* **sign / verify**  -- Ed25519 signatures for attestation quotes and the
  tamper-evident transcript.
* **seal / unseal**  -- hybrid X25519 + AES-256-GCM encryption used to seal
  weights and probes *to the enclave* so the host OS sees only ciphertext.

The point of this module is that it is small enough to read in one sitting --
the security of the whole sandbox rests on these ~150 lines, so they are kept
deliberately boring.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

# --------------------------------------------------------------------------- #
# Hashing / commitments
# --------------------------------------------------------------------------- #


def sha256(data: bytes) -> bytes:
    """Return the raw 32-byte SHA-256 digest of ``data``."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Return the hex-encoded SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def commit(data: bytes, *, salt: bytes = b"") -> str:
    """Produce a hiding-ish commitment ``H(salt || data)`` as hex.

    Used for the pre-audit weight commitment and for probe/response digests in
    the transcript. Callers that need the binding property only (weights) may
    pass an empty salt; callers that also want hiding pass a random salt.
    """
    return sha256_hex(salt + data)


# --------------------------------------------------------------------------- #
# Signing (Ed25519)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class SigningKey:
    """An Ed25519 signing keypair."""

    _private: ed25519.Ed25519PrivateKey

    @classmethod
    def generate(cls) -> "SigningKey":
        return cls(ed25519.Ed25519PrivateKey.generate())

    def sign(self, message: bytes) -> bytes:
        return self._private.sign(message)

    @property
    def public_bytes(self) -> bytes:
        return self._private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    @property
    def public_hex(self) -> str:
        return self.public_bytes.hex()


def verify_signature(public_bytes: bytes, message: bytes, signature: bytes) -> bool:
    """Return ``True`` iff ``signature`` is valid for ``message`` under the key."""
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public_bytes).verify(
            signature, message
        )
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# Sealing (X25519 ECDH -> HKDF -> AES-256-GCM)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class SealingKey:
    """An X25519 keypair used to *receive* sealed payloads (the enclave holds
    the private half; the developer and auditor seal to the public half)."""

    _private: x25519.X25519PrivateKey

    @classmethod
    def generate(cls) -> "SealingKey":
        return cls(x25519.X25519PrivateKey.generate())

    @property
    def public_bytes(self) -> bytes:
        return self._private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    @property
    def public_hex(self) -> str:
        return self.public_bytes.hex()

    def unseal(self, sealed: "SealedBox") -> bytes:
        shared = self._private.exchange(
            x25519.X25519PublicKey.from_public_bytes(sealed.ephemeral_public)
        )
        key = _derive_key(shared, sealed.ephemeral_public + self.public_bytes)
        return AESGCM(key).decrypt(sealed.nonce, sealed.ciphertext, sealed.aad)


@dataclass(frozen=True)
class SealedBox:
    """An opaque sealed payload. Only the holder of the matching X25519 private
    key can open it; everyone else (crucially, the host OS) sees ciphertext."""

    ephemeral_public: bytes
    nonce: bytes
    ciphertext: bytes
    aad: bytes = b""


def seal(recipient_public: bytes, plaintext: bytes, *, aad: bytes = b"") -> SealedBox:
    """Seal ``plaintext`` to an X25519 ``recipient_public`` key.

    A fresh ephemeral keypair is used per call, giving forward secrecy and
    ensuring identical plaintexts yield different ciphertexts.
    """
    ephemeral = x25519.X25519PrivateKey.generate()
    ephemeral_public = ephemeral.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    shared = ephemeral.exchange(
        x25519.X25519PublicKey.from_public_bytes(recipient_public)
    )
    key = _derive_key(shared, ephemeral_public + recipient_public)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return SealedBox(ephemeral_public, nonce, ciphertext, aad)


def _derive_key(shared_secret: bytes, context: bytes) -> bytes:
    """HKDF-SHA256 down to a 32-byte AES key, binding the transcript context."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"audit-sandbox/seal/v1|" + context,
    ).derive(shared_secret)
