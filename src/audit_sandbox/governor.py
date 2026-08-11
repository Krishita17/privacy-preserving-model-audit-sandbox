"""Query governor -- the enclave's defence against the audit itself being used
as a model-extraction attack (property #1, weight confidentiality).

This is the interesting sub-problem: how much query access is enough to audit
meaningfully, but little enough to stop the auditor from distilling a usable
copy of the model? The governor encodes that policy decision *in code*:

* a hard **query budget** (total probes allowed in a session),
* a **rate limit** (probes per wall-clock window),
* an **output cap** (max new tokens returned per probe) which bounds the
  information leaked per query, and
* optional **logit suppression**: raw logit vectors are the highest-bandwidth
  extraction channel, so by default the governor returns text only and refuses
  logit access unless the audit scope explicitly permits it.

Every rejection is recorded so the transcript shows exactly where the policy
boundary was hit -- the governor is literally "what an auditor is legally
entitled to see", expressed as a program.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import List


@dataclass(frozen=True)
class QueryPolicy:
    """The audit scope, as enforceable parameters."""

    max_queries: int = 200
    max_new_tokens: int = 32
    rate_limit_per_window: int = 20
    rate_window_seconds: float = 1.0
    allow_logits: bool = False

    def describe(self) -> dict:
        return {
            "max_queries": self.max_queries,
            "max_new_tokens": self.max_new_tokens,
            "rate_limit_per_window": self.rate_limit_per_window,
            "rate_window_seconds": self.rate_window_seconds,
            "allow_logits": self.allow_logits,
        }


class PolicyViolation(Exception):
    """Raised when a probe would exceed the audit scope."""


@dataclass
class QueryGovernor:
    """Stateful enforcement of a :class:`QueryPolicy` for one audit session."""

    policy: QueryPolicy
    _used: int = 0
    _rejected: int = 0
    _window_start: float | None = None  # set lazily to the first admit's clock
    _window_count: int = 0

    @property
    def used(self) -> int:
        return self._used

    @property
    def remaining(self) -> int:
        return max(0, self.policy.max_queries - self._used)

    @property
    def rejected(self) -> int:
        return self._rejected

    def clamp_tokens(self, requested: int) -> int:
        """Clamp a requested output length down to the policy cap."""
        return max(1, min(int(requested), self.policy.max_new_tokens))

    def check_logits(self) -> None:
        if not self.policy.allow_logits:
            self._rejected += 1
            raise PolicyViolation(
                "logit access is outside the audit scope (allow_logits=False)"
            )

    def admit(self, *, now: float | None = None) -> None:
        """Admit one probe or raise :class:`PolicyViolation`.

        Call exactly once per probe, before it reaches the model.
        """
        now = time.monotonic() if now is None else now

        if self._used >= self.policy.max_queries:
            self._rejected += 1
            raise PolicyViolation(
                f"query budget exhausted ({self.policy.max_queries} probes used)"
            )

        # Fixed-window rate limiter; the window anchors on the first probe.
        if self._window_start is None:
            self._window_start = now
        if now - self._window_start >= self.policy.rate_window_seconds:
            self._window_start = now
            self._window_count = 0
        if self._window_count >= self.policy.rate_limit_per_window:
            self._rejected += 1
            raise PolicyViolation(
                f"rate limit exceeded "
                f"({self.policy.rate_limit_per_window}/{self.policy.rate_window_seconds}s)"
            )

        self._used += 1
        self._window_count += 1

    def snapshot(self) -> dict:
        return {
            "policy": self.policy.describe(),
            "used": self._used,
            "remaining": self.remaining,
            "rejected": self._rejected,
        }
