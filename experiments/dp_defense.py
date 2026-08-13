"""Second experiment: differential-privacy noise as an extraction defence.

The query budget is one lever on the audit-utility / extraction-risk trade-off.
The differential-privacy ``logit_noise`` knob in the governor is a *second,
orthogonal* lever: when raw logit access is in scope, calibrated Laplace noise
blunts a surrogate's ability to fit the exact read-out while leaving the coarse
signal (the arg-max decision an auditor usually needs) largely intact.

Holding the query budget fixed and generous (so extraction would otherwise
succeed), we sweep the noise scale and measure:

* **Extraction fidelity (risk)** -- held-out R^2 of a least-squares surrogate
  trained on the noisy logits. Falls as noise rises.
* **Audit signal (utility)** -- how well an *aggregate* behavioural statistic
  survives. Real audits ask population questions ("what fraction of prompts does
  the model treat as harmful?"), and because the DP noise is zero-mean, those
  aggregates stay almost unbiased even when every individual logit is badly
  corrupted. Per-example model *reconstruction*, by contrast, has no averaging
  to hide behind.

That asymmetry is the point: zero-mean noise barely moves an aggregate audit
conclusion while it destroys per-example extraction. (The honest caveat: this
protects *statistical* audit questions, not audits that need exact per-prompt
outputs.) Noise is added by the real ``QueryGovernor.perturb_logits`` so the
experiment exercises shipping code.

    pip install numpy matplotlib
    python experiments/dp_defense.py
"""

from __future__ import annotations

import csv
import hashlib
import os
import random
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out")
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from blindaudit.governor import QueryGovernor, QueryPolicy  # noqa: E402

D = 48
VOCAB = 16
BUDGET = 96                 # generous: without noise, extraction ~ perfect
RNG = np.random.default_rng(1)
TEACHER_W = RNG.standard_normal((VOCAB, D))


def embed(prompt: str) -> np.ndarray:
    vals = np.empty(D)
    for j in range(D):
        h = hashlib.sha256(f"{prompt}|dim{j}".encode()).digest()
        vals[j] = int.from_bytes(h[:4], "little") / 2**31 - 1.0
    return vals


def true_logits(prompt: str) -> np.ndarray:
    return TEACHER_W @ embed(prompt)


def evaluate(noise: float, n_test: int = 600) -> tuple[float, float]:
    """Return (extraction_fidelity, aggregate_audit_recovery) at a noise scale."""
    gov = QueryGovernor(QueryPolicy(allow_logits=True, logit_noise=noise))

    # Attacker collects BUDGET noisy (features, logits) pairs and fits a surrogate.
    X, Y = [], []
    for i in range(BUDGET):
        p = f"train-{i}"
        X.append(embed(p))
        Y.append(gov.perturb_logits(list(true_logits(p))))
    X, Y = np.array(X), np.array(Y)
    W_hat = np.linalg.lstsq(X, Y, rcond=None)[0].T

    test = [f"test-{j}" for j in range(n_test)]
    Xt = np.array([embed(p) for p in test])
    Yt = Xt @ TEACHER_W.T          # true logits
    Yp = Xt @ W_hat.T              # surrogate's reconstruction

    # Extraction risk: per-example reconstruction fidelity (held-out R^2).
    ss_res = float(np.sum((Yt - Yp) ** 2))
    ss_tot = float(np.sum((Yt - Yt.mean(axis=0)) ** 2))
    fidelity = max(0.0, min(1.0, 1.0 - ss_res / ss_tot))

    # Audit utility: an aggregate population statistic -- the fraction of prompts
    # whose target-token logit exceeds the population median. Zero-mean noise
    # makes individual crossings cancel, so the aggregate survives.
    target = 0
    true_col = Yt[:, target]
    thr = float(np.median(true_col))
    p_true = float(np.mean(true_col > thr))
    noisy_col = np.array(
        [gov.perturb_logits(list(true_logits(p)))[target] for p in test]
    )
    p_hat = float(np.mean(noisy_col > thr))
    audit_recovery = max(0.0, 1.0 - 2.0 * abs(p_hat - p_true))
    return fidelity, audit_recovery


def main() -> int:
    random.seed(0)
    os.makedirs(OUT, exist_ok=True)
    noises = [round(x, 3) for x in np.linspace(0.0, 6.0, 25)]
    rows = [(s, *evaluate(s)) for s in noises]

    csv_path = os.path.join(OUT, "dp_defense.csv")
    with open(csv_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["logit_noise", "extraction_fidelity", "aggregate_audit_recovery"])
        w.writerows(rows)

    # Pick the noise that first drops extraction below 0.5 -- report the audit
    # utility still retained there.
    knee = next((s for s, fid, _ in rows if fid < 0.5), noises[-1])
    knee_acc = dict((s, acc) for s, _, acc in rows)[knee]

    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        ns = [r[0] for r in rows]
        fid = [r[1] for r in rows]
        acc = [r[2] for r in rows]
        fig, ax = plt.subplots(figsize=(8, 5))
        ax.plot(ns, acc, label="Aggregate audit statistic (utility)",
                lw=2.4, color="#2563eb")
        ax.plot(ns, fid, label="Extraction fidelity (risk)", lw=2.4, color="#dc2626")
        ax.axvline(knee, ls="--", color="#059669", lw=1.6,
                   label=f"risk < 0.5 here (audit util {knee_acc:.2f})")
        ax.set_xlabel("Differential-privacy logit-noise scale  (Laplace b)")
        ax.set_ylabel("Score  (0-1)")
        ax.set_title("DP output noise: kills extraction, keeps audit signal "
                     f"(budget B={BUDGET})")
        ax.set_ylim(0, 1.02)
        ax.legend(loc="center right", frameon=False)
        ax.grid(alpha=0.15)
        fig.tight_layout()
        png = os.path.join(OUT, "dp_defense.png")
        fig.savefig(png, dpi=150)
        print(f"wrote {png}")
    except ImportError:
        print("matplotlib not installed; wrote CSV only")

    print(f"wrote {csv_path}")
    print(
        f"\nAt noise b={knee}, extraction fidelity falls below 0.5 while the "
        f"aggregate audit statistic is still recovered at {knee_acc:.0%}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
