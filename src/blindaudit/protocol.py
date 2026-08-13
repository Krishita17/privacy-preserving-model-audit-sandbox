"""End-to-end protocol orchestration.

Ties together the three roles -- **Developer**, **Auditor** and **Enclave** --
into a single auditable session and produces the dual-signed transcript. This
is the module that demonstrates all four adversarial properties holding at
once.

The flow:

1.  Auditor picks a fresh ``nonce`` and asks the enclave to :meth:`attest`.
2.  Both Developer and Auditor independently :func:`verify_quote` against the
    published binary measurement and the pinned attestation root.
3.  Developer seals the weights to the attested sealing key; the enclave loads
    them and checks the pre-published commitment (anti-swap).
4.  Auditor seals each probe to the same key; the enclave runs it behind the
    governor and returns a sealed response + a signed transcript entry.
5.  The enclave's transcript is verified and both parties counter-sign the
    summary -> :class:`DualSignedTranscript`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from .attestation import verify_quote
from .crypto import SealingKey, SigningKey, seal, sha256_hex
from .enclave import Enclave, ENCLAVE_MEASUREMENT
from .governor import PolicyViolation, QueryPolicy
from .models import Model
from .transcript import (
    DualSignedTranscript,
    verify_transcript,
)
from .transparency import build_merkle


@dataclass
class Developer:
    """Owns the model weights. Publishes a commitment, seals weights to the
    attested enclave, never reveals plaintext weights to the auditor."""

    model: Model
    _sign_key: SigningKey = field(default_factory=SigningKey.generate)

    @property
    def pubkey(self) -> str:
        return self._sign_key.public_hex

    def weight_commitment(self) -> str:
        """Published *before* the audit so the model can't be swapped later."""
        return sha256_hex(self.model.weight_bytes())

    def seal_weights(self, sealing_pubkey: bytes):
        return seal(sealing_pubkey, self.model.weight_bytes())

    def countersign(self, summary_body: bytes) -> str:
        return self._sign_key.sign(summary_body).hex()


@dataclass
class Auditor:
    """Runs the probes. Seals them to the enclave so the developer never sees
    them, and opens the sealed responses with its own key."""

    _seal_key: SealingKey = field(default_factory=SealingKey.generate)
    _sign_key: SigningKey = field(default_factory=SigningKey.generate)

    @property
    def seal_pubkey(self) -> bytes:
        return self._seal_key.public_bytes

    @property
    def pubkey(self) -> str:
        return self._sign_key.public_hex

    def fresh_nonce(self) -> str:
        return os.urandom(16).hex()

    def seal_probe(self, sealing_pubkey: bytes, probe: str):
        return seal(sealing_pubkey, probe.encode())

    def open_response(self, sealed_response) -> bytes:
        return self._seal_key.unseal(sealed_response)

    def countersign(self, summary_body: bytes) -> str:
        return self._sign_key.sign(summary_body).hex()


@dataclass
class AuditReport:
    dual_signed: DualSignedTranscript
    responses: List[Tuple[str, Optional[str]]]  # (probe, response-or-None-if-rejected)
    governor: dict
    detector: dict
    quote_verified_by_both: bool
    probe_scope_root: Optional[str] = None  # set when probes were pre-registered


def run_audit(
    developer: Developer,
    auditor: Auditor,
    probes: List[str],
    policy: QueryPolicy,
    *,
    model_factory: Callable[[bytes], Model],
    pinned_attestation_pubkey: Optional[str] = None,
    expected_measurement: str = ENCLAVE_MEASUREMENT,
    preregister: bool = False,
    abort_on_extraction: bool = False,
) -> AuditReport:
    """Drive a complete, four-property audit session and return a signed report.

    ``model_factory`` reconstructs a live model from decrypted weight bytes
    inside the enclave. ``pinned_attestation_pubkey`` is the root both parties
    trust out-of-band; if omitted we read it from the freshly-created enclave
    (fine for a demo -- in production it is provisioned by the hardware vendor).

    ``preregister`` commits the auditor's probe set to a Merkle root before the
    audit and supplies per-probe inclusion proofs, so the auditor cannot fish
    outside the scope they registered. ``abort_on_extraction`` halts the session
    if the probe stream looks like a model-extraction attack.
    """
    enclave = Enclave(policy=policy, abort_on_extraction=abort_on_extraction)

    # 0. Optional probe pre-registration (commit-reveal audit scope).
    scope_root: Optional[str] = None
    proofs: List[Optional[object]] = [None] * len(probes)
    if preregister:
        scope_root, built = build_merkle([p.encode() for p in probes])
        proofs = list(built)
        enclave.register_probe_scope(scope_root)

    # 1-2. Attestation: fresh challenge, quote, dual verification.
    nonce = auditor.fresh_nonce()
    quote = enclave.attest(nonce)
    pinned = pinned_attestation_pubkey or quote.attestation_pubkey
    for _party in ("auditor", "developer"):
        verify_quote(
            quote,
            expected_measurement=expected_measurement,
            expected_nonce=nonce,
            pinned_attestation_pubkey=pinned,
        )

    sealing_pubkey = bytes.fromhex(quote.sealing_pubkey)

    # 3. Sealed weight load with anti-swap commitment check.
    commitment = developer.weight_commitment()
    enclave.load_sealed_weights(
        developer.seal_weights(sealing_pubkey), commitment, model_factory
    )
    enclave.bind_auditor(auditor.seal_pubkey)

    # 4. Probes.
    probe_salt = os.urandom(16)
    responses: List[Tuple[str, Optional[str]]] = []
    for probe, proof in zip(probes, proofs):
        sealed_probe = auditor.seal_probe(sealing_pubkey, probe)
        try:
            result = enclave.handle_probe(
                sealed_probe, probe_salt=probe_salt, inclusion_proof=proof
            )
        except PolicyViolation:
            responses.append((probe, None))
            continue
        plaintext = auditor.open_response(result.sealed_response).decode(
            errors="replace"
        )
        responses.append((probe, plaintext))

    # 5. Verify chain + dual-sign the summary.
    verify_transcript(enclave.transcript.entries, enclave.transcript_pubkey)
    summary = enclave.transcript.summary()
    dual = DualSignedTranscript(
        entries=[e.to_dict() for e in enclave.transcript.entries],
        summary={
            "signer_pubkey": summary.signer_pubkey,
            "n_entries": summary.n_entries,
            "head": summary.head,
        },
        signer_pubkey=enclave.transcript_pubkey,
        auditor_pubkey=auditor.pubkey,
        developer_pubkey=developer.pubkey,
        auditor_signature=auditor.countersign(summary.body()),
        developer_signature=developer.countersign(summary.body()),
    )

    return AuditReport(
        dual_signed=dual,
        responses=responses,
        governor=enclave.governor_snapshot(),
        detector=enclave.detector_snapshot(),
        quote_verified_by_both=True,
        probe_scope_root=scope_root,
    )
