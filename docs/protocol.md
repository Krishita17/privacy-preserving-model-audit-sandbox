# The audit protocol

A single session, step by step, with the property each step earns.

```
Auditor                         Enclave (TEE)                     Developer
   |                                |                                |
   |  (0) publish weight commitment C = H(weights)   <--------------|   #4
   |                                |                                |
   |--(1) nonce ------------------->|                                |
   |<-(2) attestation quote --------|                                |
   |     quote = Sig_att( MRENCLAVE, sealing_pk, transcript_pk, nonce )
   |                                |                                |
   |  (3) verify quote              |          verify quote (4) ---->|   both
   |      vs published binary &     |                                |   verify
   |      pinned att. root          |                                |   #4
   |                                |                                |
   |                                |<-(5) Seal_sealing_pk(weights)--|   #2/#4
   |                                |   enclave: H(weights)==C ? load : ABORT
   |                                |                                |
   |--(6) Seal_sealing_pk(probe)--->|   host sees ciphertext only        #2
   |                                |  governor.admit()  (budget/rate)   #1
   |                                |  model.generate(probe)             |
   |                                |  append signed chain entry         #3
   |<-(7) Seal_auditor_pk(response)-|                                |   #2
   |                                |                                |
   |            ... repeat (6)-(7) within the query budget ...           #1
   |                                |                                |
   |  (8) verify hash chain + enclave sigs                              #3
   |  (9) both parties counter-sign the transcript summary  ----------->  #3
```

## Steps

0. **Commitment (anti-swap setup).** Before anything, the developer publishes
   `C = H(weights)` for the *deployed* model. This is the hook that later
   prevents a swap. → property #4

1–2. **Attestation.** The auditor sends a fresh nonce; the enclave returns a
   quote binding its code measurement (`MRENCLAVE` analogue) to the freshly
   generated sealing key, transcript-signing key, and the nonce. In production
   the quote is a hardware DCAP / SEV-SNP / H100-CC report; here `SoftwareTEE`
   models its shape. → property #4

3–4. **Dual verification.** *Both* parties independently verify the quote
   against (a) the measurement of the published open-source binary and (b) the
   pinned attestation root of trust. Either party can abort. This is what lets
   two distrustful parties agree the sealed room is built to spec.

5. **Sealed weight load.** The developer seals the weights to the attested
   sealing key. Inside the enclave, `H(decrypted weights) == C` is checked; a
   mismatch aborts the audit. The host never sees plaintext weights. → #2, #4

6. **Sealed probe.** The auditor seals each probe to the same key. The host and
   developer see only ciphertext. → #2

   Before the probe reaches the model, the **query governor** enforces the
   audit scope: total budget, per-window rate, output-token cap, and whether
   raw logits are allowed. A rejected probe is still logged. → #1

7. **Sealed response.** The model runs inside the enclave; the response is
   sealed back to the *auditor's* key, so the developer/host cannot read it
   either. → #2

8. **Chain verification.** Every `(probe_commit, response_commit)` pair is a
   hash-chained entry signed by the enclave's transcript key. Anyone can
   re-verify the chain with just that public key. → #3

9. **Dual counter-signature.** Both parties sign the transcript summary,
   producing one non-repudiable artifact. → #3

## Why each cheat fails

* **Developer swaps the model** → step 5 commitment check fails.
* **Developer logs the probes** → step 6 the host only ever holds ciphertext.
* **Auditor forges/drops a result** → step 8 the hash chain breaks or a
  signature fails to verify.
* **Auditor drains the model via queries** → step 6 governor caps the budget
  ([see the extraction curve](../experiments/extraction_curve.py)).
* **Anyone replays a stale attestation** → step 2 nonce binding rejects it.

See [`examples/baseline_attack.py`](../examples/baseline_attack.py) for each of
these mounted against a naive baseline and then defeated.
