# Architecture

```
        ┌─────────────────────────────────────────────┐
        │            Trusted Execution Env             │
        │        (SGX / SEV-SNP / H100 CC mode)        │
        │                                              │
 Auditor│   ┌────────────┐        ┌───────────────┐    │Developer
   ──────►  │ Sealed     │        │ Model runtime │  ◄──────
 encrypted  │ probe      ├───────►│ (weights      │  encrypted
  probes    │ decryptor  │        │  sealed in)   │  weights
        │   └────────────┘        └───────┬───────┘    │
        │          ▲                      │            │
        │          │              ┌───────▼───────┐    │
        │   remote attestation    │ Output filter │    │
        │   quote (both parties   │ + query       │    │
        │   verify enclave        │ governor      │    │
        │   identity)             └───────┬───────┘    │
        └──────────────────────────┼──────┼───────────┘
                                    │      │
                         signed transcript ▼
                    ┌──────────────────────────────┐
                    │  Tamper-evident audit log     │
                    │  (hash-chained, dual-signed)  │
                    └──────────────────────────────┘
```

## Module map

| Module | Role | Property |
|--------|------|----------|
| [`crypto.py`](../src/audit_sandbox/crypto.py) | hash/commit, Ed25519 sign, X25519+AES-GCM seal | all |
| [`attestation.py`](../src/audit_sandbox/attestation.py) | quote generation + dual verification; `TEEBackend` plug-point | #4 |
| [`enclave.py`](../src/audit_sandbox/enclave.py) | the sealed room: load, decrypt, run, record | all |
| [`governor.py`](../src/audit_sandbox/governor.py) | query budget / rate / token / logit policy | #1 |
| [`transcript.py`](../src/audit_sandbox/transcript.py) | hash-chained, signed, dual-countersigned log | #3 |
| [`models.py`](../src/audit_sandbox/models.py) | `MockModel` (default) + `HFCausalLM` (Tier-2) | — |
| [`protocol.py`](../src/audit_sandbox/protocol.py) | orchestrates a full session | all |

## Implementation tiers

* **Tier 1 (this repo).** Full protocol against a software-rooted enclave and a
  dependency-free mock model. The *protocol correctness* is the deliverable —
  every property is exercised and tested.
* **Tier 2 (stretch).** Swap `SoftwareTEE` for a real DCAP/SEV-SNP/H100-CC quote
  generator and run `HFCausalLM` inside the enclave. Deliverable: measured TEE
  inference overhead (under-measured in the literature).
* **Tier 3 (research payoff).** The
  [extraction curve](../experiments/extraction_curve.py): quantify audit
  utility vs. extraction risk as a function of the governor's budget.

## Where a real TEE plugs in

`attestation.TEEBackend` is a `Protocol` with a single `quote(...)` method.
`SoftwareTEE` implements it with an Ed25519 software root. A production backend
implements the same interface by:

1. calling the platform quote generator (`sgx_qe`, SEV-SNP `SNP_GET_REPORT`, or
   the NVIDIA CC attestation SDK) with `report_data = H(sealing_pk ||
   transcript_pk || nonce)`, and
2. returning the platform quote so `verify_quote` (extended to walk the
   vendor's certificate chain) can check it.

Nothing else in the protocol changes — the enclave already binds its session
keys into the quoted `report_data`, which is exactly what hardware attestation
signs over.
