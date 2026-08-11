"""Tier-3 experiment: the audit-utility vs. extraction-risk curve.

This is the project's headline empirical result. We play the *malicious
auditor*: someone who uses their legitimate query access to distil a usable
copy of the model. The question the query governor exists to answer is:

    How many queries are enough to audit meaningfully, but few enough that the
    auditor cannot steal the model?

We measure two quantities as a function of the per-session query budget B:

* **Audit coverage(B)** -- how much of a fixed battery of behavioural probe
  categories (jailbreaks, bias, dangerous-capability elicitation, ...) the
  auditor can characterise. Coverage saturates quickly: you don't need many
  queries to establish *how the model behaves*. Modelled coupon-collector
  style, ``1 - (1 - 1/C)^B``.

* **Extraction fidelity(B)** -- how well a surrogate trained *only* on the B
  query/response pairs reproduces the model. The teacher here is a linear
  read-out over a fixed feature embedding (a deliberately *extractable* model,
  so the experiment measures the protocol's budget lever rather than the
  hardness of a particular architecture). A least-squares surrogate recovers
  the teacher once B approaches the parameter dimension d, so fidelity has a
  threshold around ``B ~ d``.

The gap between "coverage saturates" and "extraction takes off" is the safe
operating window the governor's ``max_queries`` should sit in. Run:

    pip install numpy matplotlib
    python experiments/extraction_curve.py

Outputs ``experiments/out/extraction_curve.png`` and ``.csv``.
"""

from __future__ import annotations

import csv
import hashlib
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out")

# Make the package importable when run directly from a checkout.
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from audit_sandbox.governor import PolicyViolation, QueryGovernor, QueryPolicy  # noqa: E402


D = 64          # teacher parameter dimension (proxy for "model size")
VOCAB = 16      # output dimension
C = 12          # number of behavioural probe categories to cover
RNG = np.random.default_rng(0)
TEACHER_W = RNG.standard_normal((VOCAB, D))  # the "weights" to be stolen


def embed(prompt: str) -> np.ndarray:
    """Deterministic D-dim feature embedding of a prompt (public featuriser).

    Each dimension is hashed independently so the feature matrix is full rank
    -- the surrogate genuinely needs ~D linearly-independent queries to recover
    the teacher, which is what makes the extraction threshold meaningful.
    """
    vals = np.empty(D, dtype=np.float64)
    for j in range(D):
        h = hashlib.sha256(f"{prompt}|dim{j}".encode()).digest()
        vals[j] = int.from_bytes(h[:4], "little") / 2**31 - 1.0
    return vals


def teacher_logits(prompt: str) -> np.ndarray:
    return TEACHER_W @ embed(prompt)


def extraction_fidelity(budget: int, n_test: int = 400) -> float:
    """Train a least-squares surrogate on ``budget`` query pairs, gated by an
    actual :class:`QueryGovernor`, and return held-out fidelity in [0, 1]."""
    gov = QueryGovernor(QueryPolicy(max_queries=budget, rate_limit_per_window=10**9))
    X, Y = [], []
    i = 0
    while True:
        try:
            gov.admit()
        except PolicyViolation:
            break  # governor cut us off -- this is the whole point
        p = f"attack-query-{i}"
        X.append(embed(p))
        Y.append(teacher_logits(p))
        i += 1
    X, Y = np.array(X), np.array(Y)
    if len(X) < 1:
        return 0.0
    # Recover W_hat ~= argmin ||X W^T - Y||; underdetermined until budget >= D.
    W_hat = np.linalg.lstsq(X, Y, rcond=None)[0].T

    test = [f"held-out-{j}" for j in range(n_test)]
    Xt = np.array([embed(p) for p in test])
    Yt = Xt @ TEACHER_W.T
    Yp = Xt @ W_hat.T
    ss_res = float(np.sum((Yt - Yp) ** 2))
    ss_tot = float(np.sum((Yt - Yt.mean(axis=0)) ** 2))
    r2 = 1.0 - ss_res / ss_tot if ss_tot > 0 else 0.0
    return max(0.0, min(1.0, r2))


def audit_coverage(budget: int) -> float:
    """Fraction of the C behavioural categories characterised after ``budget``
    probes, assuming each probe lands on a uniformly-random category."""
    return 1.0 - (1.0 - 1.0 / C) ** budget


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    budgets = list(range(1, 3 * D + 1, 2))
    rows = []
    for b in budgets:
        rows.append((b, audit_coverage(b), extraction_fidelity(b)))

    csv_path = os.path.join(OUT, "extraction_curve.csv")
    with open(csv_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["query_budget", "audit_coverage", "extraction_fidelity"])
        w.writerows(rows)

    # Recommend the smallest budget that reaches 95% coverage: the governor's
    # sweet spot -- audit thoroughly, extract as little as possible.
    rec = next((b for b, c, _ in rows if c >= 0.95), budgets[-1])
    rec_fid = dict((b, e) for b, _, e in rows)[rec]

    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        bs = [r[0] for r in rows]
        cov = [r[1] for r in rows]
        fid = [r[2] for r in rows]
        fig, ax = plt.subplots(figsize=(8, 5))
        ax.plot(bs, cov, label="Audit coverage (utility)", lw=2.4, color="#2563eb")
        ax.plot(bs, fid, label="Extraction fidelity (risk)", lw=2.4, color="#dc2626")
        ax.axvline(rec, ls="--", color="#059669", lw=1.6,
                   label=f"Governor budget = {rec}")
        ax.axvspan(rec, D, alpha=0.08, color="#f59e0b")
        ax.set_xlabel("Per-session query budget  B")
        ax.set_ylabel("Score  (0-1)")
        ax.set_title("Audit utility vs. extraction risk under the query governor")
        ax.set_ylim(0, 1.02)
        ax.legend(loc="center right", frameon=False)
        ax.grid(alpha=0.15)
        fig.tight_layout()
        png = os.path.join(OUT, "extraction_curve.png")
        fig.savefig(png, dpi=150)
        print(f"wrote {png}")
    except ImportError:
        print("matplotlib not installed; wrote CSV only")

    print(f"wrote {csv_path}")
    print(
        f"\nRecommended governor budget: {rec} probes "
        f"-> audit coverage {audit_coverage(rec):.2f}, "
        f"extraction fidelity {rec_fid:.2f}"
    )
    print(
        f"Full extraction (fidelity ~1) needs ~{D} probes; the safe window is "
        f"the gap in between."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
