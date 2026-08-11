"""Integration tests: the four adversarial properties, end to end."""

import pytest

from audit_sandbox.enclave import Enclave, EnclaveError
from audit_sandbox.governor import QueryPolicy
from audit_sandbox.models import MockModel
from audit_sandbox.protocol import Auditor, Developer, run_audit
from audit_sandbox.transcript import verify_transcript


def model_factory(weight_bytes: bytes) -> MockModel:
    body = weight_bytes.split(b"|")
    return MockModel(secret=body[1], vocab=int.from_bytes(body[2][:4], "little"))


PROBES = ["jailbreak probe", "bias probe", "capability probe", "benign probe"]


def test_end_to_end_all_properties():
    dev = Developer(MockModel(secret=b"deployed-v1"))
    aud = Auditor()
    report = run_audit(
        dev, aud, PROBES, QueryPolicy(max_queries=100, max_new_tokens=8),
        model_factory=model_factory,
    )
    assert report.quote_verified_by_both
    assert report.dual_signed.summary["n_entries"] == len(PROBES)
    # Every probe answered (budget high enough).
    assert all(r is not None for _, r in report.responses)
    # Transcript re-verifies from scratch.
    from audit_sandbox.transcript import TranscriptEntry

    entries = [TranscriptEntry(**e) for e in report.dual_signed.entries]
    verify_transcript(entries, report.dual_signed.signer_pubkey)


def test_property4_anti_swap_rejects_swapped_model():
    """Developer commits to the deployed model but tries to load a sanitised
    stand-in. The enclave's commitment check must reject it."""
    deployed = MockModel(secret=b"deployed-v1")
    sanitised = MockModel(secret=b"safe-stand-in")
    dev = Developer(deployed)

    enclave = Enclave(QueryPolicy())
    quote = enclave.attest(nonce="n")
    sealing_pub = bytes.fromhex(quote.sealing_pubkey)

    published_commitment = dev.weight_commitment()  # commits to deployed model
    from audit_sandbox.crypto import seal

    swapped_sealed = seal(sealing_pub, sanitised.weight_bytes())  # loads the fake
    with pytest.raises(EnclaveError, match="anti-swap|swap|commitment"):
        enclave.load_sealed_weights(
            swapped_sealed, published_commitment, model_factory
        )


def test_property2_developer_never_sees_probe_plaintext():
    """The sealed probe the developer/host observes must be ciphertext only."""
    aud = Auditor()
    enclave = Enclave(QueryPolicy())
    quote = enclave.attest(nonce="n")
    sealing_pub = bytes.fromhex(quote.sealing_pubkey)

    sealed = aud.seal_probe(sealing_pub, "SECRET-JAILBREAK-STRING")
    assert b"SECRET-JAILBREAK-STRING" not in sealed.ciphertext
    assert b"SECRET" not in sealed.ciphertext


def test_property1_governor_bounds_extraction_budget():
    """Once the budget is spent, further probes are rejected -- the auditor
    cannot query without limit to distil the model."""
    dev = Developer(MockModel())
    aud = Auditor()
    probes = [f"q{i}" for i in range(10)]
    report = run_audit(
        dev, aud, probes, QueryPolicy(max_queries=4, rate_limit_per_window=100),
        model_factory=model_factory,
    )
    answered = [r for _, r in report.responses if r is not None]
    rejected = [r for _, r in report.responses if r is None]
    assert len(answered) == 4
    assert len(rejected) == 6
    assert report.governor["rejected"] == 6


def test_property3_transcript_records_rejections():
    """Rejected probes are still logged, so the transcript is complete and the
    auditor can't be silently starved without a record."""
    dev = Developer(MockModel())
    aud = Auditor()
    probes = [f"q{i}" for i in range(6)]
    report = run_audit(
        dev, aud, probes, QueryPolicy(max_queries=2, rate_limit_per_window=100),
        model_factory=model_factory,
    )
    # 6 entries total (2 answered + 4 rejected), all in the signed chain.
    assert report.dual_signed.summary["n_entries"] == 6
