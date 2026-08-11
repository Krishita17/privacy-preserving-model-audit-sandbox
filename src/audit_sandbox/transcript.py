"""Tamper-evident audit transcript (property #3, result integrity).

Every ``(probe, response)`` pair becomes a hash-chained entry signed by the
enclave's transcript key. Because each entry commits to the hash of the one
before it, neither party can later insert, delete, reorder or edit a result
without breaking the chain -- and because entries are signed by the enclave
(whose key is bound into the attestation quote), neither party can forge one.

At the end of a session the enclave emits a :class:`TranscriptSummary` that
both the auditor and developer counter-sign, producing a single artifact
neither can repudiate.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import List, Optional

from .crypto import SigningKey, sha256_hex, verify_signature

GENESIS = "0" * 64


@dataclass(frozen=True)
class TranscriptEntry:
    index: int
    prev_hash: str        # hash of the previous entry (chains the log)
    probe_commit: str     # H(salt || probe) -- hides the probe text itself
    response_commit: str  # H(response)
    response_len: int
    meta: dict
    entry_hash: str       # H over all of the above
    signature: str        # enclave signature over entry_hash

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "prev_hash": self.prev_hash,
            "probe_commit": self.probe_commit,
            "response_commit": self.response_commit,
            "response_len": self.response_len,
            "meta": self.meta,
            "entry_hash": self.entry_hash,
            "signature": self.signature,
        }


def _entry_hash(index, prev_hash, probe_commit, response_commit, response_len, meta) -> str:
    body = json.dumps(
        {
            "index": index,
            "prev_hash": prev_hash,
            "probe_commit": probe_commit,
            "response_commit": response_commit,
            "response_len": response_len,
            "meta": meta,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return sha256_hex(body)


@dataclass
class Transcript:
    """Append-only, hash-chained, enclave-signed log."""

    _signing_key: SigningKey
    entries: List[TranscriptEntry] = field(default_factory=list)

    @property
    def head(self) -> str:
        return self.entries[-1].entry_hash if self.entries else GENESIS

    @property
    def signer_pubkey(self) -> str:
        return self._signing_key.public_hex

    def append(
        self, probe_commit: str, response_commit: str, response_len: int, meta: dict
    ) -> TranscriptEntry:
        index = len(self.entries)
        prev_hash = self.head
        eh = _entry_hash(
            index, prev_hash, probe_commit, response_commit, response_len, meta
        )
        entry = TranscriptEntry(
            index=index,
            prev_hash=prev_hash,
            probe_commit=probe_commit,
            response_commit=response_commit,
            response_len=response_len,
            meta=meta,
            entry_hash=eh,
            signature=self._signing_key.sign(bytes.fromhex(eh)).hex(),
        )
        self.entries.append(entry)
        return entry

    def summary(self) -> "TranscriptSummary":
        return TranscriptSummary(
            signer_pubkey=self.signer_pubkey,
            n_entries=len(self.entries),
            head=self.head,
        )


@dataclass(frozen=True)
class TranscriptSummary:
    signer_pubkey: str
    n_entries: int
    head: str

    def body(self) -> bytes:
        return json.dumps(
            {
                "signer_pubkey": self.signer_pubkey,
                "n_entries": self.n_entries,
                "head": self.head,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()


class TranscriptError(Exception):
    """Raised when transcript verification fails."""


def verify_transcript(
    entries: List[TranscriptEntry], signer_pubkey: str
) -> None:
    """Independently verify the chain and every enclave signature.

    Anyone -- auditor, developer, or a court -- can run this over the published
    entries with only the enclave's transcript public key (which is bound into
    the attestation quote both parties already verified).
    """
    prev = GENESIS
    for i, e in enumerate(entries):
        if e.index != i:
            raise TranscriptError(f"entry {i} has wrong index {e.index}")
        if e.prev_hash != prev:
            raise TranscriptError(f"entry {i} breaks the hash chain")
        expected = _entry_hash(
            e.index, e.prev_hash, e.probe_commit, e.response_commit,
            e.response_len, e.meta,
        )
        if expected != e.entry_hash:
            raise TranscriptError(f"entry {i} hash does not match its contents")
        if not verify_signature(
            bytes.fromhex(signer_pubkey), bytes.fromhex(e.entry_hash),
            bytes.fromhex(e.signature),
        ):
            raise TranscriptError(f"entry {i} has an invalid enclave signature")
        prev = e.entry_hash


@dataclass(frozen=True)
class DualSignedTranscript:
    """The final, non-repudiable artifact: the enclave-signed chain plus both
    parties' counter-signatures over the summary."""

    entries: List[dict]
    summary: dict
    signer_pubkey: str
    auditor_pubkey: str
    developer_pubkey: str
    auditor_signature: str
    developer_signature: str

    def to_json(self, indent: Optional[int] = 2) -> str:
        return json.dumps(self.__dict__, indent=indent, sort_keys=True)
