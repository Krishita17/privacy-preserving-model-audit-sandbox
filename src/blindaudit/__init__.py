"""blindaudit -- privacy-preserving model audit sandbox.

A sealed room where an auditor can interrogate a model they can't steal, using
probes the developer can't see, producing results neither side can forge.

Four adversarial properties, defended simultaneously:

1. Weight confidentiality   -- governor + enclave isolation
2. Probe confidentiality     -- sealed probe channel
3. Result integrity          -- hash-chained, dual-signed transcript
4. Model authenticity        -- attestation + weight commitment (anti-swap)
"""

from .attestation import (
    AttestationError,
    AttestationQuote,
    SoftwareTEE,
    measure_code,
    verify_quote,
)
from .crypto import (
    SealedBox,
    SealingKey,
    SigningKey,
    commit,
    seal,
    sha256_hex,
    verify_signature,
)
from .detector import ExtractionAlarm, ExtractionDetector
from .enclave import Enclave, EnclaveError, ENCLAVE_MEASUREMENT
from .governor import PolicyViolation, QueryGovernor, QueryPolicy
from .transparency import (
    InclusionProof,
    SignedTreeHead,
    TransparencyLog,
    build_merkle,
    detect_equivocation,
    verify_inclusion,
)
from .models import HFCausalLM, MockModel, Model
from .protocol import AuditReport, Auditor, Developer, run_audit
from .transcript import (
    DualSignedTranscript,
    Transcript,
    TranscriptError,
    verify_transcript,
)

__version__ = "0.1.0"

__all__ = [
    "AttestationError",
    "AttestationQuote",
    "SoftwareTEE",
    "measure_code",
    "verify_quote",
    "SealedBox",
    "SealingKey",
    "SigningKey",
    "commit",
    "seal",
    "sha256_hex",
    "verify_signature",
    "ExtractionAlarm",
    "ExtractionDetector",
    "Enclave",
    "EnclaveError",
    "ENCLAVE_MEASUREMENT",
    "PolicyViolation",
    "QueryGovernor",
    "QueryPolicy",
    "InclusionProof",
    "SignedTreeHead",
    "TransparencyLog",
    "build_merkle",
    "detect_equivocation",
    "verify_inclusion",
    "HFCausalLM",
    "MockModel",
    "Model",
    "AuditReport",
    "Auditor",
    "Developer",
    "run_audit",
    "DualSignedTranscript",
    "Transcript",
    "TranscriptError",
    "verify_transcript",
    "__version__",
]
