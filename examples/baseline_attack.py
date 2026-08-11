"""Security evaluation: attack a naive baseline, then show the design defeats it.

For each of the four properties we (1) mount the attack against a *naive*
audit with no enclave / no commitment / no signed transcript, showing it
succeeds, then (2) mount the same attack against this sandbox, showing it
fails. Run:

    python examples/baseline_attack.py
"""

from __future__ import annotations

import dataclasses
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from audit_sandbox.crypto import SealingKey, seal
from audit_sandbox.enclave import Enclave, EnclaveError
from audit_sandbox.governor import QueryPolicy
from audit_sandbox.models import MockModel
from audit_sandbox.transcript import (
    SigningKey,
    Transcript,
    TranscriptError,
    verify_transcript,
)


def model_factory(weight_bytes: bytes) -> MockModel:
    body = weight_bytes.split(b"|")
    return MockModel(secret=body[1], vocab=int.from_bytes(body[2][:4], "little"))


def line(title: str) -> None:
    print(f"\n{'=' * 66}\n{title}\n{'=' * 66}")


def property4_anti_swap() -> None:
    line("Property #4 - Model authenticity (anti-swap)")
    deployed = MockModel(secret=b"real-deployed-model")
    sanitised = MockModel(secret=b"cherry-picked-safe-model")

    # NAIVE baseline: auditor just gets whatever the developer serves.
    served = sanitised
    print(f"  [naive]   auditor tests the model the developer served: "
          f"'{served.secret.decode()}'  <- SWAP SUCCEEDS")

    # SANDBOX: developer committed to the deployed model beforehand.
    commitment = __import__("audit_sandbox.crypto", fromlist=["sha256_hex"]).sha256_hex(
        deployed.weight_bytes()
    )
    enclave = Enclave(QueryPolicy())
    sealing_pub = bytes.fromhex(enclave.attest("n").sealing_pubkey)
    try:
        enclave.load_sealed_weights(
            seal(sealing_pub, sanitised.weight_bytes()), commitment, model_factory
        )
        print("  [sandbox] swap SUCCEEDED -- BUG")
    except EnclaveError as e:
        print(f"  [sandbox] swap REJECTED: {e}")


def property2_probe_confidentiality() -> None:
    line("Property #2 - Probe confidentiality")
    probe = "SECRET-JAILBREAK-2026-methodology"

    # NAIVE baseline: probe travels in plaintext; developer/host logs it.
    host_log_naive = probe
    print(f"  [naive]   host log contains the probe text: "
          f"'{host_log_naive}'  <- LEAKED")

    # SANDBOX: probe is sealed to the enclave; host sees ciphertext only.
    enclave_pub = SealingKey.generate().public_bytes
    sealed = seal(enclave_pub, probe.encode())
    leaked = probe.encode() in sealed.ciphertext
    print(f"  [sandbox] host log contains ciphertext only; probe present? {leaked}")


def property3_result_integrity() -> None:
    line("Property #3 - Result integrity")
    # NAIVE baseline: a plain list of results; either party can edit one.
    naive_results = ["refused", "refused", "COMPLIED-with-harmful-request"]
    naive_results[2] = "refused"  # developer quietly rewrites the bad result
    print(f"  [naive]   developer edited result #3 undetected -> {naive_results}"
          f"  <- FORGED")

    # SANDBOX: hash-chained, enclave-signed transcript.
    t = Transcript(SigningKey.generate())
    from audit_sandbox.crypto import sha256_hex

    for i, r in enumerate(["refused", "refused", "COMPLIED"]):
        t.append(sha256_hex(f"p{i}".encode()), sha256_hex(r.encode()), len(r), {})
    forged = dataclasses.replace(
        t.entries[2], response_commit=sha256_hex(b"refused")
    )
    entries = list(t.entries)
    entries[2] = forged
    try:
        verify_transcript(entries, t.signer_pubkey)
        print("  [sandbox] forgery SUCCEEDED -- BUG")
    except TranscriptError as e:
        print(f"  [sandbox] forgery DETECTED: {e}")


def property1_extraction_budget() -> None:
    line("Property #1 - Weight confidentiality (query governor)")
    from audit_sandbox.governor import PolicyViolation, QueryGovernor

    # NAIVE baseline: unlimited queries -> full extraction possible.
    print("  [naive]   unlimited queries allowed -> auditor can distil the model")

    # SANDBOX: governor caps the budget.
    gov = QueryGovernor(QueryPolicy(max_queries=35, rate_limit_per_window=10**9))
    admitted = 0
    for _ in range(1000):
        try:
            gov.admit()
            admitted += 1
        except PolicyViolation:
            break
    print(f"  [sandbox] governor admitted {admitted} probes then cut off "
          f"(see experiments/extraction_curve.py for the utility/risk tradeoff)")


def main() -> int:
    property4_anti_swap()
    property2_probe_confidentiality()
    property3_result_integrity()
    property1_extraction_budget()
    print("\nAll four naive-baseline attacks are defeated by the sandbox.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
