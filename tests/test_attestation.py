import pytest

from audit_sandbox.attestation import (
    AttestationError,
    SoftwareTEE,
    measure_code,
    verify_quote,
)


def _quote(tee, measurement, nonce="abc"):
    return tee.quote(
        measurement=measurement,
        sealing_pubkey="aa" * 32,
        transcript_pubkey="bb" * 32,
        nonce=nonce,
    )


def test_valid_quote_verifies():
    tee = SoftwareTEE()
    m = measure_code(b"binary")
    q = _quote(tee, m)
    verify_quote(
        q,
        expected_measurement=m,
        expected_nonce="abc",
        pinned_attestation_pubkey=tee.attestation_pubkey,
    )


def test_wrong_measurement_rejected():
    tee = SoftwareTEE()
    q = _quote(tee, measure_code(b"real"))
    with pytest.raises(AttestationError):
        verify_quote(
            q,
            expected_measurement=measure_code(b"different-binary"),
            expected_nonce="abc",
            pinned_attestation_pubkey=tee.attestation_pubkey,
        )


def test_replayed_nonce_rejected():
    tee = SoftwareTEE()
    m = measure_code(b"binary")
    q = _quote(tee, m, nonce="stale")
    with pytest.raises(AttestationError):
        verify_quote(
            q,
            expected_measurement=m,
            expected_nonce="fresh",
            pinned_attestation_pubkey=tee.attestation_pubkey,
        )


def test_untrusted_attestation_root_rejected():
    tee = SoftwareTEE()
    m = measure_code(b"binary")
    q = _quote(tee, m)
    with pytest.raises(AttestationError):
        verify_quote(
            q,
            expected_measurement=m,
            expected_nonce="abc",
            pinned_attestation_pubkey="cc" * 32,  # attacker's key
        )
