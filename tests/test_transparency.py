import pytest

from blindaudit.transparency import (
    TransparencyLog,
    build_merkle,
    detect_equivocation,
    verify_inclusion,
)


def test_inclusion_proof_verifies_for_every_leaf():
    log = TransparencyLog()
    commitments = [f"{i:064x}" for i in range(7)]  # odd count exercises promotion
    for c in commitments:
        log.append(c)
    root = log.root()
    for i, c in enumerate(commitments):
        proof = log.inclusion_proof(i)
        assert verify_inclusion(bytes.fromhex(c), proof, root)


def test_inclusion_proof_fails_for_wrong_entry():
    log = TransparencyLog()
    for i in range(4):
        log.append(f"{i:064x}")
    proof = log.inclusion_proof(2)
    assert not verify_inclusion(bytes.fromhex(f"{99:064x}"), proof, log.root())


def test_signed_tree_head_verifies():
    log = TransparencyLog()
    log.append("aa" * 32)
    sth = log.signed_tree_head()
    assert sth.verify()
    assert sth.size == 1


def test_equivocation_is_detectable():
    # Two logs (same key) that diverge at the same size = provable equivocation.
    log = TransparencyLog()
    log.append("11" * 32)
    sth_a = log.signed_tree_head()
    # A second, conflicting head at the same size signed by the same log key.
    forked = TransparencyLog(_key=log._key)
    forked.append("22" * 32)
    sth_b = forked.signed_tree_head()
    assert detect_equivocation(sth_a, sth_b)


def test_no_false_equivocation_for_consistent_heads():
    log = TransparencyLog()
    log.append("11" * 32)
    a = log.signed_tree_head()
    b = log.signed_tree_head()  # same root, same size
    assert not detect_equivocation(a, b)


def test_build_merkle_roundtrip():
    entries = [b"probe-a", b"probe-b", b"probe-c"]
    root, proofs = build_merkle(entries)
    for e, p in zip(entries, proofs):
        assert verify_inclusion(e, p, root)
    # An entry not in the set has no valid proof against the root.
    assert not verify_inclusion(b"probe-z", proofs[0], root)
