"""Extraction-shaped-query detector -- the governor learns to tell an *audit*
from a *theft*.

A query budget is a blunt instrument: it treats every probe as equally
dangerous. But the extraction experiment
([experiments/extraction_curve.py](../../experiments/extraction_curve.py))
shows *what actually enables theft*: a surrogate needs roughly ``d`` linearly
**independent**, space-filling queries to span the model's input-relevant
subspace. A genuine audit does the opposite -- it clusters redundantly around a
handful of behavioural categories (many jailbreak variants, many bias prompts).

So instead of only counting queries, the enclave watches the *geometry* of the
probe stream. Each (plaintext, enclave-only) probe is embedded and fed through
an incremental Gram-Schmidt basis; the **spanned dimension** is the tell:

* audit-shaped stream  -> rank saturates early (redundant, clustered),
* extraction-shaped stream -> rank keeps climbing ~1:1 with the query count.

The detector emits a risk score in ``[0, 1]`` (fraction of the subspace already
spanned) and flags a session once the auditor has probed enough independent
directions to reconstruct the model -- *before* the budget alone would stop
them. It is pure-Python (no numpy) so it can live inside the minimal enclave.

This is a novel contribution: an online, in-enclave *model-stealing detector*
wired to the same geometric quantity the extraction curve identifies as the
theft-enabling resource.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field
from typing import List


def embed(probe: str, dim: int) -> List[float]:
    """Deterministic public featuriser: ``dim`` independent hashed features."""
    out = []
    for j in range(dim):
        h = hashlib.sha256(f"{probe}|f{j}".encode()).digest()
        out.append(int.from_bytes(h[:4], "little") / 2**31 - 1.0)
    return out


def _dot(a: List[float], b: List[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


def _norm(a: List[float]) -> float:
    return math.sqrt(_dot(a, a))


class ExtractionAlarm(Exception):
    """Raised when the probe stream looks like a model-extraction attack."""


@dataclass
class ExtractionDetector:
    """Incremental subspace-rank monitor over the embedded probe stream."""

    dim: int = 32
    tol: float = 1e-6           # residual norm below this = not a new direction
    flag_fraction: float = 0.75  # flag once this fraction of the space is spanned
    _basis: List[List[float]] = field(default_factory=list)  # orthonormal
    _count: int = 0

    @property
    def count(self) -> int:
        return self._count

    @property
    def rank(self) -> int:
        """Dimension of the subspace the auditor's probes have spanned."""
        return len(self._basis)

    @property
    def independence(self) -> float:
        """rank / count: 1.0 means every probe explored a fresh direction."""
        return self.rank / self._count if self._count else 0.0

    def risk(self) -> float:
        """Fraction of the model's input subspace already probed (0..1)."""
        return min(1.0, self.rank / self.dim)

    @property
    def flagged(self) -> bool:
        return self.risk() >= self.flag_fraction

    def observe(self, probe: str, *, raise_on_flag: bool = False) -> float:
        """Feed one probe; update the spanned subspace; return the risk score.

        Uses modified Gram-Schmidt: project the new embedding onto the current
        orthonormal basis and keep the residual. A large residual means the
        probe explored a genuinely new direction -> rank grows.
        """
        v = embed(probe, self.dim)
        for b in self._basis:
            proj = _dot(v, b)
            v = [vi - proj * bi for vi, bi in zip(v, b)]
        residual = _norm(v)
        if residual > self.tol and self.rank < self.dim:
            self._basis.append([vi / residual for vi in v])
        self._count += 1

        if raise_on_flag and self.flagged:
            raise ExtractionAlarm(
                f"extraction-shaped query stream: spanned {self.rank}/{self.dim} "
                f"independent directions (risk {self.risk():.2f})"
            )
        return self.risk()

    def snapshot(self) -> dict:
        return {
            "count": self._count,
            "rank": self.rank,
            "independence": round(self.independence, 4),
            "risk": round(self.risk(), 4),
            "flagged": self.flagged,
        }
