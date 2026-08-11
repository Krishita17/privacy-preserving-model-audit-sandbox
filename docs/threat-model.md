# Threat model: the dual-adversary audit

Most privacy-preserving-ML work assumes **one** honest party protecting itself
from **one** adversary. A model audit is different: the two parties who *must*
cooperate have directly opposed interests, and each is an adversary of the
other. Formally specifying that setting is the first contribution of this
project.

## Principals

| Principal | Holds | Wants | Will cheat by… |
|-----------|-------|-------|----------------|
| **Developer** | Model weights (IP worth millions) | Pass the audit; hide audit methodology | Swapping in a "safe" model; logging the auditor's probes |
| **Auditor / Regulator** | Sensitive probes (jailbreaks, bias tests, dangerous-capability elicitation) | Trustworthy results they can't be tricked on | Exfiltrating weights via queries; forging/dropping results |
| **Host operator** | The physical machine the audit runs on | (Depends who runs it) | Reading enclave memory; tampering with I/O |
| **Outsider** | Network position | Steal weights or probes | MITM, replay, side channels |

The host is called out separately because *someone* has to own the metal, and
that someone can see everything the OS can see unless a TEE stops them. Who
that someone should be is a governance question analysed in
[policy-mapping.md](policy-mapping.md).

## The four properties

| # | Property | Adversary defended against | Primitive |
|---|----------|---------------------------|-----------|
| 1 | **Weight confidentiality** | Auditor (extraction-by-query) + host | Enclave isolation + query governor |
| 2 | **Probe confidentiality** | Developer + host | Sealed probe channel (X25519 + AES-GCM) |
| 3 | **Result integrity** | Both parties | Hash-chained, enclave-signed, dual-countersigned transcript |
| 4 | **Model authenticity (anti-swap)** | Developer | Attestation + pre-published weight commitment |

Existing systems typically deliver one or two of these. The open contribution
is getting **all four at once**, and mapping each to the primitive that earns
it.

## Trust assumptions (be honest about these)

* **The hardware root of trust is sound.** We assume the TEE's attestation key
  and isolation hold. Real TEEs have had breaks (foreshadow, SGAxe, µarch side
  channels); those are out of scope here and are the reason the design keeps
  the attested codebase small and open-source.
* **The published audit binary is what both parties reviewed.** Attestation
  proves the enclave runs a specific measurement; it does not prove that
  measurement is *good*. Both parties must review the open-source build.
* **The featuriser / model format is agreed in advance.** The weight
  commitment binds bytes, not semantics.
* **Side channels are out of scope for Tier-1.** Timing/power/cache leakage
  against the enclave is real and belongs in future work.

## Explicitly out of scope

* Proving the model's *training data* provenance (a different, complementary
  problem — see zkML / proof-of-training lines of work).
* Defending against a malicious *hardware vendor*.
* Physical attacks on a decapped chip.

## What "success" means

An audit is successful when, at the end, **a third party holding only the
enclave's public key** can verify: (a) the attestation quote, (b) that the
audited weights matched the pre-published commitment, and (c) that the signed
transcript is an intact, complete record — *without* either the developer or
the auditor being able to have manipulated any of it.
