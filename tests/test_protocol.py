"""Integration tests: the four adversarial properties, end to end."""

import pytest

from blindaudit.enclave import Enclave, EnclaveError
from blindaudit.governor import QueryPolicy
from blindaudit.models import MockModel
from blindaudit.protocol import Auditor, Developer, run_audit
from blindaudit.transcript import verify_transcript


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
    from blindaudit.transcript import TranscriptEntry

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
    from blindaudit.crypto import seal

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


def test_probe_preregistration_answers_registered_probes():
    """With pre-registration on, probes in the committed set are answered and
    the report carries the scope root."""
    dev = Developer(MockModel())
    aud = Auditor()
    report = run_audit(
        dev, aud, PROBES, QueryPolicy(max_queries=100),
        model_factory=model_factory, preregister=True,
    )
    assert report.probe_scope_root is not None
    assert all(r is not None for _, r in report.responses)


def test_probe_outside_pre_registered_scope_is_rejected():
    """An enclave with a pinned probe scope rejects a probe that isn't in it."""
    from blindaudit.transparency import build_merkle
    from blindaudit.governor import PolicyViolation

    dev = Developer(MockModel())
    aud = Auditor()
    registered = ["probe-a", "probe-b"]
    root, proofs = build_merkle([p.encode() for p in registered])

    enclave = Enclave(QueryPolicy())
    sealing_pub = bytes.fromhex(enclave.attest("n").sealing_pubkey)
    enclave.load_sealed_weights(dev.seal_weights(sealing_pub),
                                dev.weight_commitment(), model_factory)
    enclave.bind_auditor(aud.seal_pubkey)
    enclave.register_probe_scope(root)

    salt = b"0" * 16
    # A registered probe with its proof is answered.
    ok = enclave.handle_probe(
        aud.seal_probe(sealing_pub, "probe-a"), probe_salt=salt,
        inclusion_proof=proofs[0],
    )
    assert ok.index == 0
    # An unregistered probe (reusing a proof) is rejected.
    with pytest.raises(PolicyViolation, match="pre-registered"):
        enclave.handle_probe(
            aud.seal_probe(sealing_pub, "probe-EVIL"), probe_salt=salt,
            inclusion_proof=proofs[0],
        )


def test_abort_on_extraction_halts_theft_shaped_stream():
    """A diverse, space-filling probe stream trips the extraction detector and
    the session halts partway through."""
    dev = Developer(MockModel())
    aud = Auditor()
    probes = [f"space-filling-{i}" for i in range(60)]
    report = run_audit(
        dev, aud, probes, QueryPolicy(max_queries=1000, rate_limit_per_window=10**9),
        model_factory=model_factory, abort_on_extraction=True,
    )
    assert report.detector["flagged"]
    assert any(r is None for _, r in report.responses)  # some probes were halted
