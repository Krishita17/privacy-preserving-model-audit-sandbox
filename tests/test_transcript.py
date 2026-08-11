import dataclasses

import pytest

from audit_sandbox.crypto import SigningKey, sha256_hex
from audit_sandbox.transcript import (
    Transcript,
    TranscriptError,
    verify_transcript,
)


def _build(n=3):
    t = Transcript(SigningKey.generate())
    for i in range(n):
        t.append(
            probe_commit=sha256_hex(f"probe{i}".encode()),
            response_commit=sha256_hex(f"resp{i}".encode()),
            response_len=5,
            meta={"kind": "generate"},
        )
    return t


def test_valid_chain_verifies():
    t = _build()
    verify_transcript(t.entries, t.signer_pubkey)


def test_tampered_entry_detected():
    t = _build()
    bad = dataclasses.replace(t.entries[1], response_commit=sha256_hex(b"forged"))
    entries = list(t.entries)
    entries[1] = bad
    with pytest.raises(TranscriptError):
        verify_transcript(entries, t.signer_pubkey)


def test_dropped_entry_breaks_chain():
    t = _build()
    entries = [t.entries[0], t.entries[2]]  # drop the middle one
    with pytest.raises(TranscriptError):
        verify_transcript(entries, t.signer_pubkey)


def test_reordering_breaks_chain():
    t = _build()
    entries = [t.entries[0], t.entries[2], t.entries[1]]
    with pytest.raises(TranscriptError):
        verify_transcript(entries, t.signer_pubkey)


def test_foreign_signer_rejected():
    t = _build()
    other = SigningKey.generate()
    with pytest.raises(TranscriptError):
        verify_transcript(t.entries, other.public_hex)
