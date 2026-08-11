# Security policy

## Status: research prototype — do not deploy as-is

This repository demonstrates a **protocol** for privacy-preserving model audits.
It is a research artifact, not a production security product. In particular:

- The Tier-1 enclave is **software-emulated** (`SoftwareTEE`). It models the
  *shape* of hardware attestation with a software root of trust. It provides
  **no** hardware isolation, and offers no protection against a malicious host
  reading process memory. A real deployment must run inside a genuine TEE
  (Intel TDX, AMD SEV-SNP, or NVIDIA H100 Confidential Computing) with vendor
  certificate-chain verification.
- **Side channels** (timing, cache, power, µarch) are explicitly out of scope
  (see [docs/threat-model.md](docs/threat-model.md)).
- The weight commitment binds **bytes**, not the semantics of the model format.
- The extraction governor bounds **query-based** extraction only; it does not
  bound information an auditor infers from the conclusions they draw.

## Reporting a vulnerability

If you find a flaw in the protocol or implementation, please open a
[GitHub issue](https://github.com/Krishita17/privacy-preserving-model-audit-sandbox/issues)
describing it, or — for anything you consider sensitive — mark the issue as such
and request a private channel. There is no bug bounty; this is an academic
project.

## Cryptography

All primitives come from [`cryptography`](https://cryptography.io/):
Ed25519 (signing), X25519 + AES-256-GCM (sealing), HKDF-SHA256 (key
derivation), SHA-256 (commitments). No cryptography is hand-rolled; the goal of
[`src/audit_sandbox/crypto.py`](src/audit_sandbox/crypto.py) is to be small
enough to read in one sitting.
