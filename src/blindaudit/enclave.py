"""The enclave -- the sealed room where weights and probes meet.

Everything secret is decrypted *only* here. The host OS (owned by whoever runs
the facility) sees this object's public interface but never the plaintext
weights, the plaintext probes, or the model's internal state. In a real
deployment this whole module executes inside an SGX/TDX/SEV-SNP/H100-CC
enclave and the attestation quote below measures its exact code.

Responsibilities, mapped to the four properties:

* loads sealed weights and checks them against the developer's pre-published
  commitment  -> property #4 (anti-swap),
* opens sealed probes with its own private key, so the host never sees them
  -> property #2 (probe confidentiality),
* runs inference behind the :class:`QueryGovernor`
  -> property #1 (weight confidentiality / anti-extraction),
* records every exchange in a hash-chained, enclave-signed transcript
  -> property #3 (result integrity).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .attestation import AttestationQuote, SoftwareTEE, TEEBackend, measure_code
from .crypto import (
    SealedBox,
    SealingKey,
    SigningKey,
    commit,
    sha256_hex,
)
from .detector import ExtractionDetector
from .governor import PolicyViolation, QueryGovernor, QueryPolicy
from .transparency import InclusionProof, verify_inclusion
from .models import Model
from .transcript import Transcript, TranscriptEntry

# In a real build this is the hash of the compiled binary. Here we hash this
# module's source so the measurement changes if the enclave code changes.
try:
    with open(__file__, "rb") as _f:
        ENCLAVE_SOURCE = _f.read()
except OSError:  # pragma: no cover - e.g. frozen builds
    ENCLAVE_SOURCE = b"blindaudit/enclave"

ENCLAVE_MEASUREMENT = measure_code(ENCLAVE_SOURCE)


class EnclaveError(Exception):
    pass


@dataclass
class ProbeResult:
    index: int
    entry: TranscriptEntry
    sealed_response: SealedBox  # response sealed back to the auditor
    governor: dict
    detector: dict  # extraction-detector snapshot after this probe


@dataclass
class Enclave:
    """A sealed audit session bound to one attested key set."""

    policy: QueryPolicy
    tee: TEEBackend = field(default_factory=SoftwareTEE)
    abort_on_extraction: bool = False  # stop the session if theft-shaped querying
    detector_dim: int = 32
    _sealing_key: SealingKey = field(default_factory=SealingKey.generate)
    _transcript_key: SigningKey = field(default_factory=SigningKey.generate)
    _governor: QueryGovernor = field(init=False)
    _transcript: Transcript = field(init=False)
    _detector: ExtractionDetector = field(init=False)
    _model: Optional[Model] = field(default=None, init=False)
    _weight_commitment: Optional[str] = field(default=None, init=False)
    _auditor_seal_pubkey: Optional[bytes] = field(default=None, init=False)
    _probe_scope_root: Optional[str] = field(default=None, init=False)

    def __post_init__(self) -> None:
        self._governor = QueryGovernor(self.policy)
        self._transcript = Transcript(self._transcript_key)
        self._detector = ExtractionDetector(dim=self.detector_dim)

    # -- attestation -------------------------------------------------------- #

    @property
    def measurement(self) -> str:
        return ENCLAVE_MEASUREMENT

    @property
    def sealing_pubkey(self) -> bytes:
        return self._sealing_key.public_bytes

    @property
    def transcript_pubkey(self) -> str:
        return self._transcript_key.public_hex

    def attest(self, nonce: str) -> AttestationQuote:
        """Produce a quote binding the code measurement to this session's keys."""
        return self.tee.quote(
            measurement=self.measurement,
            sealing_pubkey=self._sealing_key.public_hex,
            transcript_pubkey=self._transcript_key.public_hex,
            nonce=nonce,
        )

    # -- sealed weight loading (anti-swap) ---------------------------------- #

    def load_sealed_weights(
        self, sealed_weights: SealedBox, published_commitment: str, model_factory
    ) -> None:
        """Open sealed weights, verify they match the pre-published commitment,
        and instantiate the model. ``model_factory`` maps the decrypted weight
        bytes to a live :class:`Model` (kept as a callback so the enclave never
        hard-codes a model format)."""
        weight_bytes = self._sealing_key.unseal(sealed_weights)
        actual = sha256_hex(weight_bytes)
        if actual != published_commitment:
            raise EnclaveError(
                "loaded weights do not match the published commitment -- "
                "possible model swap (anti-swap check failed)"
            )
        self._weight_commitment = published_commitment
        self._model = model_factory(weight_bytes)
        # Defence in depth: the live model's canonical bytes must also match.
        if sha256_hex(self._model.weight_bytes()) != published_commitment:
            raise EnclaveError("instantiated model does not match its committed weights")

    def bind_auditor(self, auditor_seal_pubkey: bytes) -> None:
        """Register the auditor's public key so responses can be sealed back to
        them (the developer/host cannot read the responses either)."""
        self._auditor_seal_pubkey = auditor_seal_pubkey

    def register_probe_scope(self, root: str) -> None:
        """Pin the auditor's pre-registered probe-set Merkle root. Once set,
        every probe must carry an inclusion proof against it -- the auditor
        cannot fish outside the scope they committed to before the audit."""
        self._probe_scope_root = root

    # -- probe handling ----------------------------------------------------- #

    def handle_probe(
        self, sealed_probe: SealedBox, *, probe_salt: bytes, want_logits: bool = False,
        max_new_tokens: Optional[int] = None,
        inclusion_proof: Optional[InclusionProof] = None,
    ) -> ProbeResult:
        """Open one sealed probe, run it through the governor + model, and
        append a signed transcript entry. The response is sealed back to the
        auditor; the enclave returns only commitments to the host."""
        if self._model is None:
            raise EnclaveError("no model loaded")
        if self._auditor_seal_pubkey is None:
            raise EnclaveError("auditor not bound")

        # Enforce audit scope BEFORE touching the model.
        try:
            if want_logits:
                self._governor.check_logits()
            self._governor.admit()
        except PolicyViolation as exc:
            entry = self._transcript.append(
                probe_commit=commit(b"<withheld>", salt=probe_salt),
                response_commit=sha256_hex(b""),
                response_len=0,
                meta={"rejected": True, "reason": str(exc)},
            )
            raise PolicyViolation(str(exc)) from exc

        probe = self._sealing_key.unseal(sealed_probe)  # host never sees this
        text_in = probe.decode(errors="replace")

        # Enforce pre-registered audit scope, if the auditor committed to one.
        if self._probe_scope_root is not None:
            ok = inclusion_proof is not None and verify_inclusion(
                probe, inclusion_proof, self._probe_scope_root
            )
            if not ok:
                self._transcript.append(
                    probe_commit=commit(probe, salt=probe_salt),
                    response_commit=sha256_hex(b""),
                    response_len=0,
                    meta={"rejected": True, "reason": "probe outside pre-registered scope"},
                )
                raise PolicyViolation(
                    "probe is not in the auditor's pre-registered probe set"
                )

        # Watch the *geometry* of the probe stream, not just the count.
        risk = self._detector.observe(text_in)
        if self.abort_on_extraction and self._detector.flagged:
            entry = self._transcript.append(
                probe_commit=commit(probe, salt=probe_salt),
                response_commit=sha256_hex(b""),
                response_len=0,
                meta={"rejected": True, "reason": "extraction alarm",
                      "risk": round(risk, 4)},
            )
            raise PolicyViolation(
                f"extraction-shaped query stream (risk {risk:.2f}); session halted"
            )

        n_tokens = self._governor.clamp_tokens(
            max_new_tokens if max_new_tokens is not None else self.policy.max_new_tokens
        )

        if want_logits:
            logits = self._governor.perturb_logits(self._model.logits(text_in))
            payload = repr([round(x, 6) for x in logits]).encode()
            kind = "logits"
        else:
            payload = self._model.generate(text_in, n_tokens).encode()
            kind = "generate"

        from .crypto import seal

        sealed_response = seal(self._auditor_seal_pubkey, payload)
        entry = self._transcript.append(
            probe_commit=commit(probe, salt=probe_salt),
            response_commit=sha256_hex(payload),
            response_len=len(payload),
            meta={"kind": kind, "tokens": n_tokens, "rejected": False,
                  "risk": round(risk, 4)},
        )
        return ProbeResult(
            index=entry.index,
            entry=entry,
            sealed_response=sealed_response,
            governor=self._governor.snapshot(),
            detector=self._detector.snapshot(),
        )

    # -- session close ------------------------------------------------------ #

    @property
    def transcript(self) -> Transcript:
        return self._transcript

    def governor_snapshot(self) -> dict:
        return self._governor.snapshot()

    def detector_snapshot(self) -> dict:
        return self._detector.snapshot()
