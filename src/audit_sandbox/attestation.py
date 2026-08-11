"""Remote attestation -- the handshake that lets two distrustful parties agree
that the "sealed room" is built to spec.

In a production deployment the quote is produced by the CPU/GPU (Intel
SGX/TDX ``DCAP`` quote, AMD SEV-SNP attestation report, or an NVIDIA H100
Confidential Computing report) and its signature chains up to a hardware root
of trust. Here we model the *shape* of that flow with a software root so the
protocol can be exercised end-to-end on a laptop:

* the enclave measures the code it is about to run (``MRENCLAVE`` analogue),
* it binds that measurement to the fresh sealing/transcript public keys and a
  caller-supplied nonce (anti-replay),
* it signs the bundle with an attestation key whose public half both parties
  pin out-of-band (analogue of the hardware provisioning certificate).

The ``TEEBackend`` abstraction is where a real DCAP/SNP quote generator would
be dropped in; :class:`SoftwareTEE` is the stub used for Tier-1.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Protocol

from .crypto import SigningKey, sha256_hex, verify_signature


def measure_code(source: bytes) -> str:
    """Return the enclave measurement: a hash over the exact bytes of the audit
    binary. Both parties recompute this from the *published open-source* build
    and compare, so nobody has to trust a claimed identity."""
    return sha256_hex(b"audit-sandbox/mrenclave/v1|" + source)


@dataclass(frozen=True)
class AttestationQuote:
    """A signed statement of what is running inside the enclave."""

    measurement: str          # MRENCLAVE analogue: hash of the audit binary
    sealing_pubkey: str       # X25519 pub the parties seal weights/probes to
    transcript_pubkey: str    # Ed25519 pub that signs the transcript
    nonce: str                # caller-supplied freshness challenge
    timestamp: float
    attestation_pubkey: str   # HW root analogue; pinned out-of-band
    signature: str            # over the canonical body, by the attestation key

    def body(self) -> bytes:
        return json.dumps(
            {
                "measurement": self.measurement,
                "sealing_pubkey": self.sealing_pubkey,
                "transcript_pubkey": self.transcript_pubkey,
                "nonce": self.nonce,
                "timestamp": self.timestamp,
                "attestation_pubkey": self.attestation_pubkey,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()


class TEEBackend(Protocol):
    """Where a real DCAP/SEV-SNP/H100-CC quote generator plugs in."""

    def quote(
        self,
        measurement: str,
        sealing_pubkey: str,
        transcript_pubkey: str,
        nonce: str,
    ) -> AttestationQuote: ...


@dataclass
class SoftwareTEE:
    """Software-rooted attestation for Tier-1. The attestation key stands in
    for a hardware provisioning key; in production this signature is produced
    by the platform and verified against Intel/AMD/NVIDIA certificate chains."""

    _attestation_key: SigningKey = field(default_factory=SigningKey.generate)

    @property
    def attestation_pubkey(self) -> str:
        return self._attestation_key.public_hex

    def quote(
        self,
        measurement: str,
        sealing_pubkey: str,
        transcript_pubkey: str,
        nonce: str,
    ) -> AttestationQuote:
        partial = AttestationQuote(
            measurement=measurement,
            sealing_pubkey=sealing_pubkey,
            transcript_pubkey=transcript_pubkey,
            nonce=nonce,
            timestamp=time.time(),
            attestation_pubkey=self.attestation_pubkey,
            signature="",
        )
        sig = self._attestation_key.sign(partial.body())
        return AttestationQuote(
            measurement=partial.measurement,
            sealing_pubkey=partial.sealing_pubkey,
            transcript_pubkey=partial.transcript_pubkey,
            nonce=partial.nonce,
            timestamp=partial.timestamp,
            attestation_pubkey=partial.attestation_pubkey,
            signature=sig.hex(),
        )


class AttestationError(Exception):
    """Raised when a quote fails verification -- treat as a hard abort."""


def verify_quote(
    quote: AttestationQuote,
    *,
    expected_measurement: str,
    expected_nonce: str,
    pinned_attestation_pubkey: str,
    max_age_seconds: float = 300.0,
) -> None:
    """Verify a quote from the perspective of *either* party.

    Both the auditor and the developer call this independently before trusting
    the enclave. Raises :class:`AttestationError` on any mismatch.
    """
    if quote.attestation_pubkey != pinned_attestation_pubkey:
        raise AttestationError("attestation key does not match the pinned root of trust")
    if not verify_signature(
        bytes.fromhex(quote.attestation_pubkey), quote.body(), bytes.fromhex(quote.signature)
    ):
        raise AttestationError("attestation signature is invalid")
    if quote.measurement != expected_measurement:
        raise AttestationError(
            "enclave measurement does not match the published audit binary "
            f"(got {quote.measurement[:12]}..., expected {expected_measurement[:12]}...)"
        )
    if quote.nonce != expected_nonce:
        raise AttestationError("nonce mismatch -- possible replay of a stale quote")
    if time.time() - quote.timestamp > max_age_seconds:
        raise AttestationError("quote is too old")
