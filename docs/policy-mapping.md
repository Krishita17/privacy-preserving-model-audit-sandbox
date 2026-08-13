# Regulation-as-code: mapping the sandbox to audit law

The technical design is only half the project. The other half is the claim that
each cryptographic property corresponds to a real governance requirement, and
that the query governor is literally a *policy decision about audit scope,
compiled to code*. This document makes that mapping explicit — including the
honest gaps.

## Properties → regulatory hooks

| Property | EU AI Act hook | US / NIST hook |
|----------|----------------|----------------|
| #4 Model authenticity (anti-swap) | Art. 43 conformity assessment presumes the *deployed* system is the one assessed; Art. 15 accuracy/robustness claims must hold for the real model | NIST AI RMF **MAP-1**, **MEASURE-2.x**: the thing measured must be the thing deployed |
| #2 Probe confidentiality | Recitals on protecting audit integrity; notified-body independence (Art. 33) is undermined if the provider can pre-learn the tests | NIST AI RMF **MEASURE-1.1**: independent, non-gameable evaluation methods |
| #3 Result integrity | Art. 12 logging / record-keeping; technical documentation (Art. 11, Annex IV) must be trustworthy | NIST AI RMF **GOVERN-1.x** accountability; auditable records |
| #1 Weight confidentiality | Trade-secret protection (Art. 78 confidentiality) — auditors get access *without* the provider losing IP | NIST AI RMF **GOVERN-6**: third-party risk without over-disclosure |

The point is not that the sandbox *satisfies* these provisions — a repo can't —
but that its four properties are each the *technical precondition* for a
provision to be enforceable at all.

## The query governor as encoded audit scope

"What is an auditor legally entitled to see?" is a policy question. In this
sandbox it is a set of numbers in a `QueryPolicy`:

```python
QueryPolicy(
    max_queries=50,          # how much interrogation is "enough"?
    max_new_tokens=24,       # how much output per probe?
    rate_limit_per_window=25,
    allow_logits=False,      # raw logits = high-bandwidth IP disclosure
)
```

Changing `allow_logits` from `False` to `True` is not a code tweak — it is a
regulatory decision that the auditor's need to inspect calibration outweighs
the developer's IP exposure. Encoding it here forces that decision to be
*explicit, reviewable, and logged* rather than left to operator discretion.

## Who runs the enclave host? (governance options)

Someone owns the metal. The attestation protects the computation, but host
choice still shapes trust, availability, and jurisdiction.

| Model | Pros | Cons |
|-------|------|------|
| **Developer-hosted** | Cheap; weights never leave premises | Auditor must trust attestation fully; developer controls availability |
| **Auditor/regulator-hosted** | Regulator controls scheduling | Developer must ship (sealed) weights off-site; political resistance |
| **Neutral third party** (cloud CC, standards body) | Both parties equidistant | New trusted intermediary; cost |
| **Government facility** | Strong legal backing | Jurisdiction limits; capacity |
| **Mutual escrow** (n-of-m keys) | No single point of trust | Operational complexity |

Attestation narrows what the host can do, but does **not** eliminate host
choice as a governance question — availability, jurisdiction, and side-channel
exposure still depend on it.

## Coverage table (the honest gaps)

| Audit need | Satisfiable here? | Notes |
|------------|-------------------|-------|
| Confirm deployed==audited model | ✅ | Weight commitment + attestation |
| Same model shown to *every* auditor | ✅ | Transparency log + equivocation proof (`transparency.py`) |
| Keep probes secret from provider | ✅ | Sealed channel |
| Fix audit scope in advance | ✅ | Commit–reveal probe pre-registration |
| Non-forgeable results | ✅ | Signed hash chain |
| Detect audit-as-theft in progress | ✅ | Extraction-shaped-query detector (`detector.py`) |
| Bound IP leakage from queries | ⚠️ partial | Governor budget + DP noise bound *query-based* extraction (two levers; see the curves). DP protects *statistical* audit questions, not exact per-prompt outputs, and neither bounds leakage through the *conclusions* an auditor draws |
| Verify training-data provenance | ❌ | Out of scope; needs proof-of-training / zkML |
| Defeat TEE side channels | ❌ | Assumed sound; future work |
| Semantic weight-format binding | ⚠️ | Commitment binds bytes, not that bytes implement the claimed architecture |

The ❌/⚠️ rows are deliberately kept — they are the "future work" that makes the
scope of the contribution honest.
