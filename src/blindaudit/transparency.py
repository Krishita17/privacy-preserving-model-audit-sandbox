"""Deployment transparency log -- non-equivocable anti-swap anchoring.

The pairwise weight commitment in :mod:`blindaudit.enclave` stops a developer
from swapping the model *during* one audit. But a developer could still
**equivocate**: commit to model A when audited by regulator X and to model B
when audited by regulator Y, since the two never compare notes.

This module borrows the idea behind Certificate Transparency / key
transparency: every weight commitment is appended to a public, append-only
**Merkle log**. Auditors receive an *inclusion proof* that the committed model
is in the log, and a *signed tree head* (STH). Because the log is append-only
and globally visible:

* the developer cannot show different commitments to different auditors
  without producing two STHs of the same size with different roots -- which is
  a self-authenticating cryptographic proof of misbehaviour
  (:func:`detect_equivocation`), and
* anyone can later verify that the model a given audit ran against is the same
  entry every other auditor saw.

This is the novel strengthening of property #4: anti-swap not just within an
audit, but *across* audits and *across* auditors.

Hashing follows RFC 6962 domain separation (leaf prefix ``0x00``, node prefix
``0x01``) so the tree is second-preimage resistant.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Tuple

from .crypto import SigningKey, sha256, sha256_hex, verify_signature

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def leaf_hash(data: bytes) -> bytes:
    return sha256(LEAF_PREFIX + data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(NODE_PREFIX + left + right)


def _merkle_root(leaves: List[bytes]) -> bytes:
    if not leaves:
        return sha256(b"")  # conventional empty-tree root
    level = list(leaves)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(node_hash(level[i], level[i + 1]))
            else:
                nxt.append(level[i])  # promote odd node (RFC 6962)
        level = nxt
    return level[0]


@dataclass(frozen=True)
class InclusionProof:
    index: int
    size: int
    audit_path: List[Tuple[str, str]]  # (sibling_hash_hex, "L"|"R")


def _inclusion_path(leaves: List[bytes], index: int) -> List[Tuple[str, str]]:
    path: List[Tuple[str, str]] = []
    level = list(leaves)
    idx = index
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                parent = node_hash(level[i], level[i + 1])
                if i == idx:
                    path.append((level[i + 1].hex(), "R"))
                elif i + 1 == idx:
                    path.append((level[i].hex(), "L"))
            else:
                parent = level[i]  # odd node promoted; no sibling recorded
            nxt.append(parent)
        idx //= 2
        level = nxt
    return path


def build_merkle(entries: List[bytes]) -> Tuple[str, List[InclusionProof]]:
    """Build a Merkle commitment over a fixed set of ``entries``, returning the
    root and one inclusion proof per entry.

    Used for **probe pre-registration**: the auditor commits to their probe set
    (root) before attestation, then must supply a proof that each probe is in
    the committed set -- so they cannot fish outside the pre-registered audit
    scope. A novel governance binding wired to the same Merkle machinery.
    """
    hashed = [leaf_hash(e) for e in entries]
    root = _merkle_root(hashed).hex()
    proofs = [
        InclusionProof(index=i, size=len(entries), audit_path=_inclusion_path(hashed, i))
        for i in range(len(entries))
    ]
    return root, proofs


def verify_inclusion(entry: bytes, proof: InclusionProof, root_hex: str) -> bool:
    """Recompute the root from a leaf + audit path and compare to ``root_hex``."""
    h = leaf_hash(entry)
    for sibling_hex, side in proof.audit_path:
        sibling = bytes.fromhex(sibling_hex)
        h = node_hash(sibling, h) if side == "L" else node_hash(h, sibling)
    return h.hex() == root_hex


@dataclass(frozen=True)
class SignedTreeHead:
    size: int
    root: str
    signature: str
    log_pubkey: str

    def body(self) -> bytes:
        return f"STH|{self.size}|{self.root}".encode()

    def verify(self) -> bool:
        return verify_signature(
            bytes.fromhex(self.log_pubkey), self.body(), bytes.fromhex(self.signature)
        )


@dataclass
class TransparencyLog:
    """An append-only Merkle log of weight commitments run by a neutral party."""

    _key: SigningKey = field(default_factory=SigningKey.generate)
    _leaves: List[bytes] = field(default_factory=list)

    @property
    def size(self) -> int:
        return len(self._leaves)

    @property
    def pubkey(self) -> str:
        return self._key.public_hex

    def append(self, commitment_hex: str) -> int:
        """Append a weight commitment; returns its immutable log index."""
        self._leaves.append(bytes.fromhex(commitment_hex))
        return len(self._leaves) - 1

    def _hashed_leaves(self) -> List[bytes]:
        # RFC 6962: leaves are leaf-hashed before the tree is built, so
        # verify_inclusion (which leaf-hashes the entry) stays consistent.
        return [leaf_hash(leaf) for leaf in self._leaves]

    def root(self) -> str:
        return _merkle_root(self._hashed_leaves()).hex()

    def inclusion_proof(self, index: int) -> InclusionProof:
        if not 0 <= index < len(self._leaves):
            raise IndexError("index out of range")
        return InclusionProof(
            index=index,
            size=len(self._leaves),
            audit_path=_inclusion_path(self._hashed_leaves(), index),
        )

    def signed_tree_head(self) -> SignedTreeHead:
        root = self.root()
        size = len(self._leaves)
        sig = self._key.sign(f"STH|{size}|{root}".encode()).hex()
        return SignedTreeHead(size=size, root=root, signature=sig, log_pubkey=self.pubkey)


def detect_equivocation(
    sth_a: SignedTreeHead, sth_b: SignedTreeHead
) -> bool:
    """Return ``True`` iff the two signed heads are cryptographic proof of
    equivocation: same log, same size, valid signatures, but different roots."""
    return (
        sth_a.log_pubkey == sth_b.log_pubkey
        and sth_a.size == sth_b.size
        and sth_a.root != sth_b.root
        and sth_a.verify()
        and sth_b.verify()
    )
